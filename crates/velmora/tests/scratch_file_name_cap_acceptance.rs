use velmora::par2::scratch::{validate_file_name, MAX_FILE_NAME_BYTES};

const FILE_NAME_CAP: usize = 255;

#[test]
fn cap_value_is_pinned() {
    assert_eq!(FILE_NAME_CAP, 255, "local literal must be 255 bytes");
    assert_eq!(
        MAX_FILE_NAME_BYTES, FILE_NAME_CAP,
        "crate cap moved; this pin exists to catch exactly that"
    );
}

#[test]
fn boundary_255_accepts_256_rejects() {
    let at_cap = "a".repeat(FILE_NAME_CAP);
    assert_eq!(at_cap.len(), 255);
    assert!(
        validate_file_name(&at_cap),
        "exactly 255 bytes must validate"
    );
    let over_cap = "a".repeat(FILE_NAME_CAP + 1);
    assert_eq!(over_cap.len(), 256);
    assert!(
        !validate_file_name(&over_cap),
        "256 bytes must fail validation"
    );

    let prefix = "é".repeat(127);
    assert!(validate_file_name(&format!("{prefix}a")));
    assert!(!validate_file_name(&format!("{prefix}é")));
}

#[test]
fn hostile_single_component_shapes_still_reject() {
    assert!(!validate_file_name(""), "empty rejects");
    assert!(!validate_file_name("."), "dot rejects");
    assert!(!validate_file_name(".."), "dot-dot rejects");
    assert!(
        !validate_file_name("dir/track.flac"),
        "forward-slash separator rejects"
    );
    assert!(
        !validate_file_name("dir\\track.flac"),
        "backslash separator rejects"
    );
    assert!(!validate_file_name("track\0.flac"), "embedded NUL rejects");
    assert!(validate_file_name("track01.flac"));
}
