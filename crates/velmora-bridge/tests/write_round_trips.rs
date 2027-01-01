mod service_support;

use service_support::*;
use velmora_bridge::recovery::write_key_revocation;
use velmora_bridge::*;

const BUCKET: &str = "write-trips";

const PUT_TRIPS: u32 = 3;
const UPLOAD_PART_TRIPS: u32 = 2;

async fn create_upload(rig: &Rig, signer: &Signer, key: &str) -> String {
    let created = rig
        .call(
            signer,
            Method::Post,
            &path(BUCKET, key),
            &[("uploads", "")],
            &[],
            b"",
        )
        .await;
    created.expect(200);
    created.values("UploadId").remove(0)
}

async fn upload_part(rig: &Rig, signer: &Signer, key: &str, id: &str) -> Resp {
    rig.call(
        signer,
        Method::Put,
        &path(BUCKET, key),
        &[("partNumber", "1"), ("uploadId", id)],
        &[],
        &pattern(7, 64 * 1024),
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn small_put_and_upload_part_round_trips() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    rig.put(&signer, BUCKET, "warm", b"warm").await.expect(200);

    let before = rig.round_trips();
    rig.put(&signer, BUCKET, "small", &pattern(3, 4096))
        .await
        .expect(200);
    let put = rig.round_trips() - before;
    assert!(rig.live(&bucket, "small").await.is_some());

    let id = create_upload(&rig, &signer, "parted").await;
    let before = rig.round_trips();
    upload_part(&rig, &signer, "parted", &id).await.expect(200);
    let part = rig.round_trips() - before;

    eprintln!("round trips: PutObject {put}, UploadPart {part}");
    assert_eq!((put, part), (PUT_TRIPS, UPLOAD_PART_TRIPS));
}

#[tokio::test(flavor = "current_thread")]
async fn a_pending_replay_refuses_put_and_upload_part() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let id = create_upload(&rig, &signer, "parted").await;
    arm_restore_fixture(&rig);

    let forged = Signer {
        secret: format!("{}x", signer.secret),
        ..signer.clone()
    };
    rig.put(&forged, BUCKET, "forged", b"no")
        .await
        .expect_error(403, "SignatureDoesNotMatch");
    upload_part(&rig, &forged, "parted", &id)
        .await
        .expect_error(403, "SignatureDoesNotMatch");

    let put = rig.put(&signer, BUCKET, "refused", b"no").await;
    put.expect_error(503, "ServiceUnavailable");
    assert!(rig.live(&bucket, "refused").await.is_none());

    upload_part(&rig, &signer, "parted", &id)
        .await
        .expect_error(503, "SlowDown");

    write_key_revocation(&rig.bridge.safety, &rig.bridge.kek, &signer.akid, rig.now())
        .await
        .unwrap();
    for (who, part_status, part_code) in [
        (&signer, 503, "SlowDown"),
        (&forged, 403, "SignatureDoesNotMatch"),
    ] {
        rig.put(who, BUCKET, "refused", b"no")
            .await
            .expect_error(403, "InvalidAccessKeyId");
        upload_part(&rig, who, "parted", &id)
            .await
            .expect_error(part_status, part_code);
    }
    assert!(rig.live(&bucket, "refused").await.is_none());
}

/// The status of the upload comes with the authority, and each answer
/// that depends on it is as it was: an upload that is gone, closed,
/// another key's or never issued is `NoSuchUpload`, after the one read.
#[tokio::test(flavor = "current_thread")]
async fn upload_part_reads_the_upload_state_with_its_authority() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let open = create_upload(&rig, &signer, "open").await;
    let doomed = create_upload(&rig, &signer, "doomed").await;
    rig.call(
        &signer,
        Method::Delete,
        &path(BUCKET, "doomed"),
        &[("uploadId", &doomed)],
        &[],
        b"",
    )
    .await
    .expect(204);
    let never = "0".repeat(32);

    for (key, id, why) in [
        ("doomed", &doomed, "aborted"),
        ("other", &open, "another key's"),
        ("open", &never, "never issued"),
    ] {
        let before = rig.round_trips();
        upload_part(&rig, &signer, key, id)
            .await
            .expect_error(404, "NoSuchUpload");
        assert_eq!(rig.round_trips() - before, 1, "{why}: the authority only");
    }
    upload_part(&rig, &signer, "open", &open).await.expect(200);
}

/// A refusal that does not depend on the upload does not wait for it: the
/// answer is the same while no upload can be read.
#[tokio::test(flavor = "current_thread")]
async fn upload_part_is_refused_before_its_upload_is_read() {
    let rig = rig_selected();
    let (bucket, signer) = rig.standard(BUCKET).await;
    let id = create_upload(&rig, &signer, "k").await;
    let reader = rig
        .key("AKIDTESTREADER000001", secret(), KeyStatus::Active)
        .await;
    rig.grant(&reader.akid, &bucket, Perm::Ro).await;
    let forged = Signer {
        secret: format!("{}x", signer.secret),
        ..signer.clone()
    };

    *rig.bridge.catalog.sql.fail_matching.borrow_mut() = Some(("FROM uploads", 0));
    for (who, status, code) in [
        (&forged, 403, "SignatureDoesNotMatch"),
        (&reader, 403, "AccessDenied"),
        (&signer, 500, "InternalError"),
    ] {
        upload_part(&rig, who, "k", &id)
            .await
            .expect_error(status, code);
    }
}

/// A key whose stored secret has another form than the plain one may carry
/// limits, which are checked after this read: its upload is left alone.
#[tokio::test(flavor = "current_thread")]
async fn the_upload_of_a_key_that_may_be_limited_is_not_read_with_its_authority() {
    let rig = rig_selected();
    let (_, signer) = rig.standard(BUCKET).await;
    let id = UploadId::new(create_upload(&rig, &signer, "k").await);
    let catalog = &rig.bridge.catalog;

    let (authority, status) = catalog
        .part_authority(&signer.akid, BUCKET, "k", &id)
        .await
        .unwrap();
    assert!(matches!(status, Some(Ok(Some((UploadState::Open, false))))));

    let mut limited = authority.key.unwrap().secret_wrapped;
    limited.insert(0, 2);
    catalog
        .sql
        .inner
        .fixture_exec(
            "UPDATE access_keys SET secret_wrapped = ?1",
            &[SqlValue::Blob(limited)],
        )
        .await
        .unwrap();
    let (authority, status) = catalog
        .part_authority(&signer.akid, BUCKET, "k", &id)
        .await
        .unwrap();
    assert!(authority.key.is_some() && authority.bucket.is_some());
    assert!(status.is_none());
}
