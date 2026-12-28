#[path = "../tests/nntp_support/mod.rs"]
mod nntp_support;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use velmora_bridge::config::VerifyMode;
use velmora_bridge::verify::MISSING_BACKOFF_SECS;
use velmora_bridge::{
    Job, JobOutcome, OutboxStage, SizeCommand, VerifyKind, VerifyResult, JOB_VERSION,
};

async fn verify(how: SizeCommand, before: &str, after: &str) -> VerifyResult {
    let mut rig = nntp_support::simple_rig().await;
    let seeded = rig.seed(1, &[7; 1000]).await;
    let plan = rig.post(&seeded).await;
    assert_eq!(plan.len(), 1);
    let id = format!("<{}>", plan[0].message_id);
    let (command, reply) = match how {
        SizeCommand::Hdr => (
            format!("HDR :bytes {id}"),
            format!("225 headers\r\n{before}0 1883\r\n{after}.\r\n"),
        ),
        SizeCommand::Over => (
            format!("OVER {id}"),
            format!(
                "224 overview\r\n{before}0\tsubject\tfrom\tdate\t{id}\t\t1883\t1\r\n{after}.\r\n"
            ),
        ),
        SizeCommand::Head => unreachable!(),
    };

    // The test server can post articles, but cannot add records to a size reply.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge = &mut rig.bridge;
    bridge.cfg.providers[0].port = listener.local_addr().unwrap().port();
    bridge.cfg.verify.mode = VerifyMode::Light;
    bridge.cfg.verify.sample_ppm = 0;
    bridge.cfg.verify.size_commands = vec![("p0".into(), how)];
    bridge.cfg.propagation_grace_secs = 86_400;
    let provider = async {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (read, mut write) = socket.split();
            let mut lines = BufReader::new(read).lines();
            write.write_all(b"200 ready\r\n").await.unwrap();
            while let Some(line) = lines.next_line().await.unwrap() {
                let answer = match line.as_str() {
                    "MODE READER" => "200 ready\r\n",
                    "QUIT" => break,
                    _ if line.starts_with("AUTHINFO USER ") => "281 accepted\r\n",
                    _ if line == command => &reply,
                    _ if line == format!("STAT {id}") => "430 missing\r\n",
                    _ => panic!("unexpected NNTP command {line}"),
                };
                write.write_all(answer.as_bytes()).await.unwrap();
            }
        }
    };
    let job = Job::Extent {
        v: JOB_VERSION,
        extent: seeded.extent.clone(),
        generation: seeded.generation,
        stage: OutboxStage::Verify,
    };
    let run = async {
        let mut waits = MISSING_BACKOFF_SECS.into_iter();
        loop {
            let outcome = bridge.run_job(&job).await;
            let rows = bridge.catalog.verifications(&seeded.extent);
            if let [row] = rows.as_slice() {
                if row.result != VerifyResult::Missing {
                    assert_eq!((row.kind, row.result), (VerifyKind::Size, VerifyResult::Ok));
                    assert_eq!(outcome, JobOutcome::Ack);
                }
                return row.result;
            }
            let delay_secs = waits.next().expect("no verification after all retries");
            assert_eq!(outcome, JobOutcome::Retry { delay_secs });
            bridge.clock.advance_secs(delay_secs);
        }
    };
    tokio::select! {
        result = run => result,
        () = provider => unreachable!(),
    }
}

#[tokio::test]
async fn control_one_size_record_passes_but_two_require_stat() {
    for how in [SizeCommand::Hdr, SizeCommand::Over] {
        assert_eq!(verify(how, "", "").await, VerifyResult::Ok);
        let extra = match how {
            SizeCommand::Hdr => "1 1883\r\n",
            SizeCommand::Over => "1\tsubject\tfrom\tdate\t<other@example.invalid>\t\t1883\t1\r\n",
            SizeCommand::Head => unreachable!(),
        };
        assert_eq!(verify(how, "", extra).await, VerifyResult::Missing);
    }
}

/// bug cb074345: Light verification should record a missing article when a blank
/// record makes the size reply ambiguous and STAT reports the article missing.
#[tokio::test]
async fn bug_cb074345_blank_records_in_hdr_or_over_should_leave_a_missing_article_missing() {
    let results = [
        verify(SizeCommand::Hdr, "\r\n", "").await,
        verify(SizeCommand::Hdr, "", "\r\n").await,
        verify(SizeCommand::Over, "\r\n", "").await,
        verify(SizeCommand::Over, "", "\r\n").await,
    ];
    assert_eq!(results, [VerifyResult::Missing; 4], "bug cb074345");
}
