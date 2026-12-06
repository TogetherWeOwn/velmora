//! Catalogue round trips of GET and HEAD, measured on the real bridge over
//! the test catalogue (SQLite, or PostgreSQL with `VELMORA_TEST_PG_URL` and
//! the `testkit-pg` feature).
//!
//! A request signed under a secret this isolate has verified asks for its
//! object in the statement that reads its authority. The first request of
//! a key in an isolate (most requests of production, which runs in many
//! short-lived isolates) cannot: nothing of an object is read before its
//! signature is judged. It reads the authority, judges the signature, then
//! reads the live generation and the extents of its range as one statement
//! (not the generation and its extents in turn). Both must answer alike.

mod service_support;

use service_support::*;
use velmora_bridge::*;

const BUCKET: &str = "read-trips";
const COLD: &str = "AKIDCOLDREADTRIPS01";
/// Above the size under which a read of a fresh extent is stamped again.
const BODY: usize = 1024 * 1024 + 4096;

struct Seen {
    cold: (u32, Resp),
    warm: (u32, Resp),
}

async fn read_twice(range: Option<&str>, head: bool) -> Seen {
    let rig = rig_selected();
    let (b, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", &pattern(5, BODY))
        .await
        .expect(200);
    // The first read of an extent stamps it, once; keep that out of the
    // counts below.
    rig.call(&signer, Method::Get, &path(BUCKET, "k"), &[], &[], b"")
        .await
        .expect(200);
    // A key this isolate has not verified.
    rig.key(COLD, secret(), KeyStatus::Active).await;
    rig.grant(COLD, &b, Perm::Rw).await;
    let cold = Signer::new(COLD, secret());
    let headers: Vec<(&str, &str)> = range.map(|r| ("range", r)).into_iter().collect();
    let mut seen = Vec::new();
    for _ in 0..2 {
        let before = rig.round_trips();
        let method = if head { Method::Head } else { Method::Get };
        let resp = rig
            .call(&cold, method, &path(BUCKET, "k"), &[], &headers, b"")
            .await;
        seen.push((rig.round_trips() - before, resp));
    }
    let warm = seen.pop().unwrap();
    let cold = seen.pop().unwrap();
    Seen { cold, warm }
}

fn same(a: &Resp, b: &Resp) {
    assert_eq!(a.status, b.status);
    assert_eq!(a.body, b.body);
    for name in [
        "content-length",
        "content-range",
        "etag",
        "last-modified",
        "x-amz-version-id",
    ] {
        assert_eq!(a.header(name), b.header(name), "{name}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_get_by_a_key_not_yet_verified_is_two_round_trips() {
    let seen = read_twice(None, false).await;
    seen.cold.1.expect(200);
    eprintln!(
        "round trips: GET cold {}, warm {}",
        seen.cold.0, seen.warm.0
    );
    assert_eq!((seen.cold.0, seen.warm.0), (2, 1));
    assert_eq!(seen.cold.1.body, pattern(5, BODY));
    same(&seen.cold.1, &seen.warm.1);
}

#[tokio::test(flavor = "current_thread")]
async fn a_ranged_get_by_a_key_not_yet_verified_is_two_round_trips() {
    let range = format!("bytes={}-{}", BODY - 100, BODY - 1);
    let seen = read_twice(Some(&range), false).await;
    seen.cold.1.expect(206);
    assert_eq!((seen.cold.0, seen.warm.0), (2, 1));
    assert_eq!(seen.cold.1.body, pattern(5, BODY)[BODY - 100..]);
    same(&seen.cold.1, &seen.warm.1);
}

#[tokio::test(flavor = "current_thread")]
async fn a_head_by_a_key_not_yet_verified_is_two_round_trips() {
    let seen = read_twice(None, true).await;
    seen.cold.1.expect(200);
    eprintln!(
        "round trips: HEAD cold {}, warm {}",
        seen.cold.0, seen.warm.0
    );
    assert_eq!((seen.cold.0, seen.warm.0), (2, 1));
    same(&seen.cold.1, &seen.warm.1);
}

/// The first request of a key and the second of the same key, for a
/// request that is not the plain read of the tests above.
async fn pair(
    rig: &Rig,
    b: &Bucket,
    akid: &str,
    key: &str,
    query: &[(&str, &str)],
) -> (Resp, Resp) {
    rig.key(akid, secret(), KeyStatus::Active).await;
    rig.grant(akid, b, Perm::Rw).await;
    let signer = Signer::new(akid, secret());
    let first = rig
        .call(&signer, Method::Get, &path(BUCKET, key), query, &[], b"")
        .await;
    let second = rig
        .call(&signer, Method::Get, &path(BUCKET, key), query, &[], b"")
        .await;
    (first, second)
}

#[tokio::test(flavor = "current_thread")]
async fn a_first_read_in_a_versioned_bucket_answers_as_the_second_does() {
    let rig = rig_selected();
    let (b, signer) = rig.standard(BUCKET).await;
    let on = b"<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
               <Status>Enabled</Status></VersioningConfiguration>";
    rig.call(
        &signer,
        Method::Put,
        &format!("/{BUCKET}"),
        &[("versioning", "")],
        &[],
        on,
    )
    .await
    .expect(200);
    let old = rig.put(&signer, BUCKET, "k", b"first").await;
    old.expect(200);
    let old = old.header("x-amz-version-id").expect("a version id");
    rig.put(&signer, BUCKET, "k", b"second").await.expect(200);
    // The current version, an old one by its id, and a key without one.
    let (a, z) = pair(&rig, &b, "AKIDCOLDVERSIONED1", "k", &[]).await;
    a.expect(200);
    assert_eq!(a.body, b"second");
    assert!(a.header("x-amz-version-id").is_some());
    same(&a, &z);
    let (a, z) = pair(&rig, &b, "AKIDCOLDVERSIONED2", "k", &[("versionId", old)]).await;
    a.expect(200);
    assert_eq!(a.body, b"first");
    same(&a, &z);
    let (a, z) = pair(&rig, &b, "AKIDCOLDVERSIONED3", "never", &[]).await;
    assert_eq!(a.status, 404);
    same(&a, &z);
}

#[tokio::test(flavor = "current_thread")]
async fn a_key_without_a_grant_still_reads_nothing() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "k", b"secret object")
        .await
        .expect(200);
    // Active, with a valid signature, but no grant on the bucket: the
    // authority read refuses it before the lookup of this change runs; the
    // statement's own gate (an active key with a grant on a bucket of its
    // principal) is the second line.
    let other = rig.key(COLD, secret(), KeyStatus::Active).await;
    let resp = rig
        .call(&other, Method::Get, &path(BUCKET, "k"), &[], &[], b"")
        .await;
    assert_ne!(resp.status, 200);
    assert!(!String::from_utf8_lossy(&resp.body).contains("secret object"));
}
