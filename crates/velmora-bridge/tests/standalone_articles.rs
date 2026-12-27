mod nntp_support;

use nntp_support::*;
use velmora::yenc::decode_part_to;
use velmora_bridge::fetch::ColdFetch;
use velmora_bridge::recovery::ArticleManifest;
use velmora_bridge::*;

const PLAIN_LEN: usize = 1_500_000;
/// Usenet providers commonly cap an article near 1 MiB; ours stay under.
const ARTICLE_BOUND: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Form {
    Standalone,
    Legacy,
}

struct Framing {
    begin: String,
    part: Option<String>,
    end: String,
}

fn framing(article: &[u8]) -> Framing {
    let text = String::from_utf8_lossy(article);
    let line = |prefix: &str| {
        text.split("\r\n")
            .find(|l| l.starts_with(prefix))
            .map(str::to_owned)
    };
    Framing {
        begin: line("=ybegin ").expect("=ybegin line"),
        part: line("=ypart "),
        end: line("=yend ").expect("=yend line"),
    }
}

impl Rig {
    async fn posted_as(&self, n: u8, form: Form) -> (Seeded, Vec<ArticleRow>) {
        let s = self.seed(n, &marked_plaintext(PLAIN_LEN)).await;
        if form == Form::Legacy {
            self.server().set_posting_allowed(false).await;
            assert_ne!(self.run_post(&s).await, JobOutcome::Ack);
            self.server().set_posting_allowed(true).await;
            self.bridge.catalog.edit(&s.extent, |e| {
                for a in &mut e.articles {
                    a.yenc_name = None;
                }
            });
            self.bridge.clock.advance_secs(60);
        }
        let plan = self.post(&s).await;
        let named = plan.iter().all(|a| a.yenc_name.is_some());
        assert_eq!(named, form == Form::Standalone, "{form:?}");
        (s, plan)
    }

    async fn article(&self, id: &str) -> Vec<u8> {
        let mut client = self.raw_client(0).await;
        let mut article = Vec::new();
        client.article_to(id, &mut article).await.unwrap();
        client.quit().await;
        article
    }

    async fn body(&self, id: &str) -> Vec<u8> {
        let mut client = self.raw_client(0).await;
        let mut body = Vec::new();
        NntpSession::body(&mut client, id, &mut body).await.unwrap();
        NntpSession::quit(client).await;
        body
    }
}

#[tokio::test]
async fn new_plans_post_standalone_single_part_articles() {
    let rig = simple_rig().await;
    let (s, plan) = rig.posted_as(1, Form::Standalone).await;
    assert_eq!(plan.len(), 3);
    let extent_size = format!("size={}", s.cipher.len());
    let mut names = std::collections::BTreeSet::new();
    for row in &plan {
        let name = row.yenc_name.clone().unwrap();
        assert_eq!(name.len(), 12);
        assert!(name
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase()));
        assert!(!row.message_id.contains(&name), "the name echoes the id");
        names.insert(name.clone());

        let article = rig.article(&row.message_id).await;
        let f = framing(&article);
        assert_eq!(
            f.begin,
            format!("=ybegin line=128 size={} name={name}", row.cipher_len)
        );
        assert_eq!(f.part, None);
        let crc_at = f.end.find(" crc32=").expect("crc32= in =yend");
        assert_eq!(&f.end[..crc_at], format!("=yend size={}", row.cipher_len));
        assert_eq!(f.end.len() - crc_at, " crc32=".len() + 8);
        for multipart in ["part=", "total=", "pcrc32=", "begin=", "end="] {
            assert!(!f.begin.contains(multipart) && !f.end.contains(multipart));
        }
        assert!(!String::from_utf8_lossy(&article).contains(&extent_size));

        let mut payload = vec![0u8; row.cipher_len as usize];
        let part = decode_part_to(
            &row.message_id,
            &rig.body(&row.message_id).await,
            &mut payload,
        )
        .unwrap();
        assert!(!part.multipart);
        assert_eq!(part.written as u64, row.cipher_len);
        let start = row.cipher_offset as usize;
        assert_eq!(payload, s.cipher[start..start + payload.len()]);
        assert!(article.len() <= ARTICLE_BOUND, "{} bytes", article.len());
    }
    assert_eq!(names.len(), plan.len(), "every article has its own name");
}

#[tokio::test]
async fn legacy_rows_keep_the_multi_part_form() {
    let rig = simple_rig().await;
    let (s, plan) = rig.posted_as(2, Form::Legacy).await;
    for row in &plan {
        let article = rig.article(&row.message_id).await;
        let f = framing(&article);
        assert_eq!(
            f.begin,
            format!(
                "=ybegin part={} total=3 line=128 size={} name={}",
                row.idx + 1,
                s.cipher.len(),
                &row.message_id[..12]
            )
        );
        assert_eq!(
            f.part,
            Some(format!(
                "=ypart begin={} end={}",
                row.cipher_offset + 1,
                row.cipher_offset + row.cipher_len
            ))
        );
        assert!(f.end.starts_with(&format!(
            "=yend size={} part={} pcrc32=",
            row.cipher_len,
            row.idx + 1
        )));
        let mut payload = vec![0u8; row.cipher_len as usize];
        let part = decode_part_to(
            &row.message_id,
            &rig.body(&row.message_id).await,
            &mut payload,
        )
        .unwrap();
        assert!(part.multipart);
        assert_eq!(part.part_number, Some(u64::from(row.idx) + 1));
        assert!(article.len() <= ARTICLE_BOUND, "{} bytes", article.len());
    }
}

async fn repost_is_byte_identical_in(form: Form, n: u8) {
    let rig = simple_rig().await;
    let s = rig.seed(n, &marked_plaintext(PLAIN_LEN)).await;
    if form == Form::Legacy {
        rig.server().set_posting_allowed(false).await;
        assert_ne!(rig.run_post(&s).await, JobOutcome::Ack);
        rig.server().set_posting_allowed(true).await;
        rig.bridge.catalog.edit(&s.extent, |e| {
            for a in &mut e.articles {
                a.yenc_name = None;
            }
        });
        rig.bridge.clock.advance_secs(LEASE_SECS + 1);
    }
    rig.bridge.catalog.fail_mark_posted.set(2);
    rig.run_post(&s).await;
    let plan = rig.plan(&s).await;
    assert_eq!(plan[0].yenc_name.is_some(), form == Form::Standalone);
    let id = plan[0].message_id.clone();
    let first = rig.article(&id).await;

    rig.server().hide(&id).await;
    rig.bridge.clock.advance_secs(LEASE_SECS + 1);
    assert_eq!(rig.run_post(&s).await, JobOutcome::Ack);
    let second = rig.article(&id).await;
    assert!(!first.is_empty());
    assert_eq!(first, second, "{form:?}");
    assert_eq!(rig.server().posted_count().await, 3);
}

#[tokio::test]
async fn repost_of_a_standalone_article_is_byte_identical() {
    repost_is_byte_identical_in(Form::Standalone, 3).await;
}

#[tokio::test]
async fn repost_of_a_legacy_article_is_byte_identical() {
    repost_is_byte_identical_in(Form::Legacy, 4).await;
}

async fn verify_and_cold_read_in(form: Form, n: u8) {
    let rig = simple_rig().await;
    let (s, _) = rig.posted_as(n, form).await;
    assert_eq!(rig.run(&s, OutboxStage::Verify).await, JobOutcome::Ack);
    let rows = rig.bridge.catalog.verifications(&s.extent);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].result, VerifyResult::Ok, "{form:?}");
    assert_eq!((rows[0].articles_ok, rows[0].articles_total), (3, 3));

    rig.bridge
        .safety
        .delete(&s.extent.safety_key())
        .await
        .unwrap();
    let extent = rig.bridge.catalog.extent(&s.extent);
    assert_eq!(
        rig.bridge.fetch_cold(&extent).await.unwrap(),
        ColdFetch::Filled(s.cipher.clone()),
        "{form:?}"
    );
}

#[tokio::test]
async fn standalone_articles_verify_and_read_cold() {
    verify_and_cold_read_in(Form::Standalone, 5).await;
}

#[tokio::test]
async fn legacy_articles_verify_and_read_cold() {
    verify_and_cold_read_in(Form::Legacy, 6).await;
}

#[expect(clippy::disallowed_methods)]
#[tokio::test]
async fn the_plan_record_keeps_each_rows_form() {
    let rig = simple_rig().await;
    let (s, mut plan) = rig.posted_as(7, Form::Standalone).await;
    plan[1].yenc_name = None;
    let extent = rig.bridge.catalog.extent(&s.extent);
    let record = ArticleManifest::new(&extent, &plan);
    let json = serde_json::to_value(&record).unwrap();
    let articles = json["articles"].as_array().unwrap();
    assert_eq!(articles[0]["yenc_name"], plan[0].yenc_name.clone().unwrap());
    assert!(articles[1].get("yenc_name").is_none());

    let back: ArticleManifest = serde_json::from_value(json).unwrap();
    let rows = back.rows(ArticleState::Posted).unwrap();
    let names: Vec<_> = rows.iter().map(|a| a.yenc_name.clone()).collect();
    let want: Vec<_> = plan.iter().map(|a| a.yenc_name.clone()).collect();
    assert_eq!(names, want);
}

#[expect(clippy::disallowed_methods)]
#[tokio::test]
async fn the_plan_record_carries_a_seeded_plan() {
    use velmora_bridge::plan::{
        expand, pack_explicit, plan_seeded, repack, same_plan, seed_of, StoredPlan,
    };
    use velmora_bridge::recovery::ArticleRecord;

    #[derive(serde::Deserialize)]
    struct Before {
        plan_rev: u32,
        articles: Vec<ArticleRecord>,
    }

    let rig = simple_rig().await;
    let (s, plan) = rig.posted_as(8, Form::Standalone).await;
    let extent = rig.bridge.catalog.extent(&s.extent);
    let size = extent.cipher_size;
    let groups = ["alt.binaries.test"];
    let rng = &mut velmora::rng::SystemRng;
    let (blob, rows) = plan_seeded(rng, 1_800_000_000, &groups, &extent.id, size, |span| {
        plan.iter()
            .find(|a| a.cipher_offset == span.start)
            .map(|a| a.payload_sha256)
    })
    .unwrap();
    assert_eq!(rows.len(), plan.len());

    let seeded = StoredPlan {
        rows: rows.clone(),
        packed: Some(blob.clone()),
        parity: None,
    };
    let record = ArticleManifest::of(&extent, &seeded);
    assert_eq!(record.packed.as_deref(), Some(&blob[..]));
    assert_eq!(
        record.articles,
        ArticleManifest::new(&extent, &rows).articles
    );
    let json = serde_json::to_value(&record).unwrap();
    assert!(json["packed"].is_string());
    let back: ArticleManifest = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(back, record);
    let before: Before = serde_json::from_value(json).unwrap();
    assert_eq!((before.plan_rev, &before.articles), (1, &record.articles));
    let replayed = back.rows(ArticleState::Posted).unwrap();
    assert!(same_plan(&replayed, &rows));
    let again = repack(&extent.id, size, &replayed, back.packed.as_deref());
    assert_eq!(again.as_deref(), Some(&blob[..]));

    let explicit = pack_explicit(&extent.id, size, &plan).unwrap();
    let stored = StoredPlan {
        rows: plan.clone(),
        packed: Some(explicit.clone()),
        parity: None,
    };
    let record = ArticleManifest::of(&extent, &stored);
    assert_eq!(record, ArticleManifest::new(&extent, &plan));
    let json = serde_json::to_value(&record).unwrap();
    assert!(json.get("packed").is_none());
    let replayed = record.rows(ArticleState::Posted).unwrap();
    assert_eq!(repack(&extent.id, size, &replayed, None), Some(explicit));

    let got = repack(&extent.id, size, &replayed, Some(&blob)).unwrap();
    assert_eq!(seed_of(&got), None);
    let expanded = expand(&extent.id, size, &got, None, None).unwrap();
    assert!(same_plan(&expanded, &plan));
    let mut odd = replayed.clone();
    odd[0].cipher_len -= 1;
    assert_eq!(repack(&extent.id, size, &odd, Some(&blob)), None);
}

#[expect(clippy::disallowed_methods)]
#[tokio::test]
async fn the_plan_record_carries_the_parity_addendum() {
    use velmora_bridge::parity;
    use velmora_bridge::plan::{plan_seeded, StoredPlan};
    use velmora_bridge::recovery::ArticleRecord;

    #[derive(serde::Deserialize)]
    struct Before {
        plan_rev: u32,
        articles: Vec<ArticleRecord>,
        packed: Option<String>,
    }

    let rig = simple_rig().await;
    let (s, plan) = rig.posted_as(9, Form::Standalone).await;
    let extent = rig.bridge.catalog.extent(&s.extent);
    let size = extent.cipher_size;
    let groups = ["alt.binaries.test"];
    let rng = &mut velmora::rng::SystemRng;
    let (blob, rows) = plan_seeded(rng, 1_800_000_000, &groups, &extent.id, size, |span| {
        plan.iter()
            .find(|a| a.cipher_offset == span.start)
            .map(|a| a.payload_sha256)
    })
    .unwrap();
    let shards: Vec<(u16, [u8; 32])> = parity::new_rows(rows.len())
        .into_iter()
        .map(|row| (row, [row as u8 + 1; 32]))
        .collect();
    let addendum = parity::build(
        rng,
        1_800_000_000,
        &groups,
        &extent.id,
        size,
        &blob,
        &shards,
    )
    .unwrap();

    let stored = StoredPlan {
        rows: rows.clone(),
        packed: Some(blob.clone()),
        parity: Some(addendum.clone()),
    };
    let record = ArticleManifest::of(&extent, &stored);
    assert_eq!(record.parity.as_deref(), Some(&addendum[..]));
    assert_eq!(record.articles.len(), rows.len());
    let json = serde_json::to_value(&record).unwrap();
    assert!(json["parity"].is_string());
    let back: ArticleManifest = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(back, record);
    let read = parity::expand(
        &extent.id,
        size,
        back.packed.as_deref().unwrap(),
        back.parity.as_deref().unwrap(),
    )
    .unwrap();
    assert_eq!(read.articles.len(), shards.len());
    let before: Before = serde_json::from_value(json.clone()).unwrap();
    assert_eq!((before.plan_rev, &before.articles), (1, &record.articles));
    assert_eq!(
        before.packed.as_ref(),
        json["packed"].as_str().map(String::from).as_ref()
    );

    let plain = StoredPlan {
        parity: None,
        ..stored.clone()
    };
    let without = ArticleManifest::of(&extent, &plain);
    let plain_json = serde_json::to_value(&without).unwrap();
    assert!(plain_json.get("parity").is_none());
    let mut stripped = json;
    stripped.as_object_mut().unwrap().remove("parity");
    assert_eq!(stripped, plain_json);
    let back: ArticleManifest = serde_json::from_value(plain_json).unwrap();
    assert_eq!((back.parity.as_ref(), &back), (None, &without));

    let as_rows = StoredPlan {
        packed: None,
        ..stored
    };
    let record = ArticleManifest::of(&extent, &as_rows);
    assert_eq!((record.packed, record.parity), (None, None));
}

/// Writes the bridge's own plan records and catalogue rows that
/// `ops/test_pg_inventory_integrity.py` reads: `VELMORA_PLAN_FIXTURE=<path>
/// cargo test -p velmora-bridge --features testkit --test
/// standalone_articles -- --ignored inventory_plan_fixture`.
#[tokio::test]
#[ignore = "writes the inventory plan fixture"]
async fn inventory_plan_fixture() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use velmora_bridge::recovery::read_article_plan;

    let path = std::env::var("VELMORA_PLAN_FIXTURE").expect("set VELMORA_PLAN_FIXTURE");
    let mut plans = Vec::new();
    for (n, form) in [(21u8, "rows"), (22, "seeded"), (23, "explicit")] {
        let mut rig = simple_rig().await;
        (rig.bridge.cfg.packed_plans, rig.bridge.cfg.parity) = (form == "seeded", form == "seeded");
        let s = rig.seed(n, &marked_plaintext(PLAIN_LEN)).await;
        let rows = rig.post(&s).await;
        let extent = rig.bridge.catalog.extent(&s.extent);
        let stored = rig.bridge.catalog.stored_plan(&s.extent).await.unwrap();
        let read = read_article_plan(&rig.bridge.safety, &rig.bridge.kek, &s.extent)
            .await
            .unwrap();
        let (Some(record), Some(name)) = (read.record, read.name) else {
            panic!("the bridge stored no plan record");
        };
        // The pack pass stores posted rows in the explicit form and drops them.
        let packed = match form {
            "explicit" => Some(
                velmora_bridge::plan::pack_explicit(&extent.id, extent.cipher_size, &rows).unwrap(),
            ),
            _ => stored.packed.clone(),
        };
        assert_eq!(packed.is_some(), form != "rows");
        assert_eq!(record.packed.is_some(), form == "seeded");
        let b64 = |b: &Option<Vec<u8>>| b.as_ref().map(|b| STANDARD.encode(b));
        let articles: Vec<_> = if packed.is_some() {
            &[][..]
        } else {
            &stored.rows[..]
        }
        .iter()
        .map(|a| {
            serde_json::json!({"idx": a.idx, "message_id": a.message_id, "newsgroup": a.newsgroup,
                    "headers": STANDARD.encode(&a.headers), "cipher_offset": a.cipher_offset,
                    "cipher_len": a.cipher_len, "payload_sha256": STANDARD.encode(a.payload_sha256),
                    "yenc_name": a.yenc_name, "state": a.state.as_str()})
        })
        .collect();
        plans.push(serde_json::json!({
            "form": form, "name": name, "record": record,
            "extent": {"id": extent.id.as_str(), "plain_size": extent.plain_size,
                       "cipher_size": extent.cipher_size, "plan_rev": extent.plan_rev},
            "catalogue": {"packed": b64(&packed), "parity": b64(&stored.parity),
                          "article_count": rows.len(), "articles": articles},
        }));
    }
    let fixture = serde_json::to_string_pretty(&serde_json::json!({"plans": plans})).unwrap();
    std::fs::write(path, fixture + "\n").unwrap();
}
