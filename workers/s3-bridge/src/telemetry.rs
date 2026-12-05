//! Best-effort RPC projection of an answered S3 request.

use worker::js_sys::{futures::JsFuture, Math, Object, Promise, Reflect};
use worker::wasm_bindgen::{self, prelude::*};
use worker::{Context, Env};

use crate::request_log::Answered;

#[wasm_bindgen]
extern "C" {
    type ObservationRelay;

    #[wasm_bindgen(method, catch)]
    fn record(this: &ObservationRelay, observation: &Object) -> Result<Promise, JsValue>;

    #[wasm_bindgen(js_namespace = crypto, js_name = randomUUID, catch)]
    fn random_uuid() -> Result<JsValue, JsValue>;
}

pub fn emit(env: &Env, ctx: &Context, answered: &Answered<'_>, status: u16) {
    if !(100..600).contains(&status) || (answered.sub && status < 500) {
        return;
    }
    let percent = env
        .var("TELEMETRY_SAMPLE_PERCENT")
        .ok()
        .and_then(|value| value.to_string().parse::<u8>().ok())
        .filter(|&value| value <= 100)
        .unwrap_or(0);
    if percent == 0 || Math::random() * 100.0 >= f64::from(percent) {
        return;
    }
    let Ok(relay) = env.service("TELEMETRY") else {
        return;
    };
    let Ok(id) = random_uuid() else {
        return;
    };
    let operation = velmora_bridge::ingress::request_operation(
        answered.method,
        answered.target,
        answered.answer.copy,
    );
    let data = Object::new();
    for (field, value) in [
        ("operation", JsValue::from_str(operation)),
        ("status", JsValue::from(status)),
        (
            "latencyMs",
            JsValue::from(answered.answer.elapsed_ms.min(300_000) as u32),
        ),
        ("correlationId", id),
    ] {
        if !matches!(
            Reflect::set(&data, &JsValue::from_str(field), &value),
            Ok(true)
        ) {
            return;
        }
    }
    ctx.wait_until(async move {
        let relay: ObservationRelay = relay.into_rpc();
        if let Ok(result) = relay.record(&data) {
            let _ = JsFuture::from(result).await;
        }
    });
}
