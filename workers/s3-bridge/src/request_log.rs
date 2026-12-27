use velmora_bridge::ingress;
use velmora_bridge::metrics::{RequestError, RequestObservation};
use worker::ResponseBody;

/// The body bytes an answer sends. The runtime adds the `Content-Length` of
/// a buffered body only after the record is written, so its own length counts;
/// `declared` is the length of a streamed one, 0 when unknown.
pub fn bytes_out(method: &str, body: &ResponseBody, declared: u64) -> u64 {
    match body {
        _ if method == "HEAD" => 0,
        ResponseBody::Empty => 0,
        ResponseBody::Body(bytes) => bytes.len() as u64,
        ResponseBody::Stream(_) => declared,
    }
}

pub struct Answered<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub request_id: &'a str,
    pub admin: bool,
    pub sub: bool,
    pub answer: ingress::Answer<'a>,
}

impl Answered<'_> {
    pub fn finish(&self, intended: u16, wire: u16, observed: &mut RequestObservation) -> u16 {
        let (counted, line) = ingress::settled_record(
            self.method,
            self.target,
            self.request_id,
            self.admin,
            intended,
            wire,
            &self.answer,
            observed,
        );
        write_line(&line);
        if matches!(wire, 500..=599) {
            crate::metrics::write_request_error(&RequestError {
                method: self.method,
                operation: ingress::request_operation(self.method, self.target, self.answer.copy),
                admin: self.admin,
                sub: self.sub,
                colo: self.answer.colo,
                status: wire,
                s3_code: self.answer.s3_code.filter(|_| intended == wire),
                observed,
            });
        }
        counted
    }
}

/// Logs the record as an object, so Workers Logs indexes its fields; as
/// text if that fails.
#[cfg(not(test))]
fn write_line(line: &str) {
    use worker::js_sys::{global, Function, Reflect, JSON};
    use worker::wasm_bindgen::{JsCast, JsValue};
    let logged = JSON::parse(line).ok().and_then(|record| {
        let console = Reflect::get(&global(), &JsValue::from_str("console")).ok()?;
        let log = Reflect::get(&console, &JsValue::from_str("log"))
            .ok()?
            .dyn_into::<Function>()
            .ok()?;
        log.call1(&console, &record).ok()
    });
    if logged.is_none() {
        worker::console_log!("{line}");
    }
}

#[cfg(test)]
thread_local! {
    static WRITTEN: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn write_line(line: &str) {
    WRITTEN.with(|w| w.borrow_mut().push(line.to_owned()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use velmora_bridge::metrics::{FailureStage, Fault};
    use velmora_bridge::BridgeError;

    fn written() -> Vec<String> {
        WRITTEN.with(|w| std::mem::take(&mut *w.borrow_mut()))
    }

    fn answered(target: &str) -> Answered<'_> {
        Answered {
            method: "PUT",
            target,
            request_id: "a634c543b84792ce",
            admin: false,
            sub: false,
            answer: ingress::Answer {
                colo: "CDG",
                elapsed_ms: 12,
                bytes_in: 5,
                bytes_out: 0,
                s3_code: None,
                copy: false,
            },
        }
    }

    #[expect(clippy::disallowed_types)]
    fn json(line: &str) -> serde_json::Value {
        serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}"))
    }

    #[test]
    fn bytes_out_is_the_body_the_answer_sends() {
        use worker::wasm_bindgen::{JsCast, JsValue};
        let listing = ResponseBody::Body(b"<ListBucketResult/>".to_vec());
        assert_eq!(bytes_out("GET", &listing, 0), 19);
        assert_eq!(bytes_out("HEAD", &listing, 0), 0);
        assert_eq!(bytes_out("HEAD", &ResponseBody::Empty, 4_194_304), 0);
        assert_eq!(bytes_out("GET", &ResponseBody::Empty, 0), 0);
        let object = ResponseBody::Stream(JsValue::NULL.unchecked_into());
        assert_eq!(bytes_out("GET", &object, 4_194_304), 4_194_304);
        assert_eq!(bytes_out("GET", &object, 0), 0);
    }

    #[expect(clippy::disallowed_methods)]
    #[test]
    fn each_answer_writes_one_record_with_the_wire_status_and_its_reason() {
        written();
        let mut observed = RequestObservation::default();
        observed.mark_error(
            FailureStage::R2,
            &BridgeError::Blob("r2: put failed: internal (10001)".into()),
        );
        let counted = answered("/member-photos/secret-key?X-Amz-Signature=abc").finish(
            500,
            500,
            &mut observed,
        );
        assert_eq!(counted, 500);
        let mut observed = RequestObservation::default();
        observed.mark_fault(FailureStage::Other, Fault::named("RequestConversion"));
        answered("-").finish(500, 500, &mut observed);
        let mut observed = RequestObservation::default();
        let counted = answered("/b/k").finish(200, 500, &mut observed);
        assert_eq!(counted, 500);
        answered("/b/k").finish(200, 200, &mut RequestObservation::default());

        let lines = written();
        assert_eq!(lines.len(), 4, "{lines:?}");
        for line in &lines {
            for fragment in ["secret-key", "member-photos", "X-Amz", "abc"] {
                assert!(
                    !line.contains(fragment),
                    "a target fragment is in the record"
                );
            }
        }
        let first = json(&lines[0]);
        assert_eq!(first["msg"], "req");
        assert_eq!(first["requestId"], "a634c543b84792ce");
        assert_eq!(first["cfRay"], "a634c543b84792ce-CDG");
        assert_eq!(first["op"], "PutObject");
        assert_eq!(first["status"], 500);
        assert_eq!(first["durationMs"], 12);
        assert_eq!(first["bytesIn"], 5);
        assert_eq!(first["errorClass"], "Blob");
        assert_eq!(
            (&first["stage"], &first["err"], &first["code"]),
            (
                &serde_json::json!("r2"),
                &serde_json::json!("Blob"),
                &serde_json::json!("r2_put_internal_10001")
            )
        );
        assert_eq!(first["bucketHash"].as_str().map(str::len), Some(16));
        let early = json(&lines[1]);
        assert_eq!(early["op"], "unrouted");
        assert_eq!(early["err"], "RequestConversion");
        assert_eq!(early["bucketHash"], serde_json::Value::Null);
        assert_eq!(json(&lines[2])["err"], "ResponseConversion");
        let ok = json(&lines[3]);
        assert_eq!(ok["status"], 200);
        assert_eq!(ok["errorClass"], serde_json::Value::Null);
        assert!(ok.get("stage").is_none(), "{ok}");
    }
}
