pub const MAX_SEGMENT_ID_BYTES: usize = 250;

/// Whether `id` is a usable segment identity under the shared rule.
///
/// Bare printable ASCII with exactly one non-edge `@`, at most
/// [`MAX_SEGMENT_ID_BYTES`] bytes, validated exactly as given — never
/// trimmed, unbracketed, or otherwise normalized.
pub fn valid_segment_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_SEGMENT_ID_BYTES {
        return false;
    }
    if !id.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return false;
    }
    if id.contains('<') || id.contains('>') {
        return false;
    }
    let mut parts = id.split('@');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(local), Some(domain), None) if !local.is_empty() && !domain.is_empty()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(bytes: usize) -> String {
        format!("{}@b", "a".repeat(bytes - 2))
    }

    #[test]
    fn shared_rule_pins_the_wire_ceiling_and_bare_shape() {
        assert!(valid_segment_id("a@b"));
        assert!(valid_segment_id("!~@synthetic.invalid"));
        assert!(valid_segment_id(&id(249)));
        assert!(valid_segment_id(&id(250)));
        assert!(!valid_segment_id(&id(251)));
        assert!(!valid_segment_id(&id(512)));
        assert!(!valid_segment_id(&id(513)));
        assert!(!valid_segment_id("<seg@synthetic.invalid>"));
        assert!(!valid_segment_id(" seg@synthetic.invalid"));
        assert!(!valid_segment_id("seg@synthetic.invalid "));
        assert!(!valid_segment_id("  <seg@synthetic.invalid>  "));
        assert!(!valid_segment_id("\tseg@synthetic.invalid"));
        assert!(!valid_segment_id("seg@synthetic.invalid\r"));
        assert!(!valid_segment_id("\nseg@synthetic.invalid"));
        assert!(!valid_segment_id("x@y>\r\nQUIT\r\n<z"));
        assert!(!valid_segment_id("se g@synthetic.invalid"));
        assert!(!valid_segment_id("seg@@synthetic.invalid"));
        assert!(!valid_segment_id("@synthetic.invalid"));
        assert!(!valid_segment_id("seg@"));
        assert!(!valid_segment_id("not-a-message-id"));
        assert!(!valid_segment_id(""));
        assert!(!valid_segment_id("se\0g@synthetic.invalid"));
        assert!(!valid_segment_id("seg@synthetic.\x7finvalid"));
        assert!(!valid_segment_id("s\u{e9}g@synthetic.invalid"));
    }
}
