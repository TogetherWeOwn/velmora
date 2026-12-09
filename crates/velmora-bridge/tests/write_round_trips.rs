//! Catalogue round trips of the hot write requests: a small PutObject and
//! an UploadPart, measured on the real bridge over the test catalogue
//! (SQLite, or PostgreSQL with `VELMORA_TEST_PG_URL` and the `testkit-pg`
//! feature). The replay flag that refuses writes during a restore is read
//! in the statement that authenticates the request, so it costs no round
//! trip of its own, and a pending replay still refuses both.

mod service_support;

use service_support::*;
use velmora_bridge::*;

const BUCKET: &str = "write-trips";

/// PutObject of one small extent: the authority with the replay flag,
/// the floor of the key, and the batch that publishes.
const PUT_TRIPS: u32 = 3;
/// UploadPart of one extent: the authority with the replay flag and the
/// upload's state, and the batch that stores the part.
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
    // Warm: the first request of an isolate is no different, but keep
    // the measured ones clear of anything a first request might set up.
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

    // The flag comes with the authority, but a request whose signature
    // does not verify learns nothing of the replay: it is refused as
    // before, by its signature.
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
