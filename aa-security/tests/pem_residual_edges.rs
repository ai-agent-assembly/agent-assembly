//! ADR 0015 PEM residuals (AAASM-6553 follow-up), through the public
//! scan -> redact pipeline. Bodies are obviously fake (`QUFB…` is base64 of `AAA…`).
use aa_security::CredentialScanner;

const BEGIN: &str = "-----BEGIN RSA PRIVATE KEY-----";
const END: &str = "-----END RSA PRIVATE KEY-----";
const BODY: &str = "MIIEowIBAAKCAQEA2a2rwplBQLzHPZe5TNJCR7S7MIIEowIBAAKCAQEA2a2rwplB";
/// 24 chars, low entropy: the entropy pass does not flag it, so only the PEM span can.
const LO: &str = "QUFBQUFBQUFBQUFBQUFBQUFB";

fn red(t: &str) -> String {
    CredentialScanner::new().scan(t).redact(t)
}

/// R2: a same-label decoy END ahead of the rest of the body must not end the span.
#[test]
fn decoy_same_label_end_mid_body_does_not_leak_remainder() {
    for tail in [LO, "wJ8dK3mQ9xZ2pL7vN4cB6sRtYuHgFeAa", "wJ8="] {
        let t = format!("k={BEGIN}\n{BODY}\n{END}\n{tail}\n{END}");
        assert_eq!(red(&t), "k=[REDACTED:RsaPrivateKey]", "tail {tail}");
    }
    // Escaped (JSON) form stays one valid JSON string.
    let t = format!(r#"{{"k":"{BEGIN}\n{BODY}\n{END}\n{LO}\n{END}","n":"keep"}}"#);
    let out = red(&t);
    assert_eq!(out, r#"{"k":"[REDACTED:RsaPrivateKey]","n":"keep"}"#);
    serde_json::from_str::<serde_json::Value>(&out).unwrap();
}

/// R2: a single END followed by more body lines (decoy is the last END).
#[test]
fn body_lines_after_the_only_end_are_absorbed() {
    let t = format!("k={BEGIN}\n{BODY}\n{END}\n{LO}");
    assert_eq!(red(&t), "k=[REDACTED:RsaPrivateKey]");
}

/// R2: an unescaped quote between the header and the body of a block with no END.
#[test]
fn quote_before_body_without_end_does_not_leak() {
    for tail in [LO, "wJ8dK3mQ9xZ2pL7vN4cB6sRtYuHgFeAa"] {
        let t = format!("k={BEGIN}\"\n{tail}");
        assert_eq!(red(&t), "k=[REDACTED:RsaPrivateKey]", "{tail}");
    }
    // Short final line after a full body line.
    let t = format!("k={BEGIN}\"\n{BODY}\nwJ8=");
    assert_eq!(red(&t), "k=[REDACTED:RsaPrivateKey]");
}

/// The JSON-string bound and the surrounding text are unchanged.
#[test]
fn json_string_bound_and_trailing_text_are_unchanged() {
    let t = format!(r#"{{"a":"{BEGIN}\n{BODY}","b":"keep me","c":"also keep"}}"#);
    assert_eq!(
        red(&t),
        r#"{"a":"[REDACTED:RsaPrivateKey]","b":"keep me","c":"also keep"}"#
    );
    for after in ["\nOK", "\ndone", " tail", "\nnext=1", "\nsee the docs"] {
        let t = format!("k={BEGIN}\n{BODY}\n{END}{after}");
        assert_eq!(red(&t), format!("k=[REDACTED:RsaPrivateKey]{after}"), "{after:?}");
    }
}

/// R1 is pinned, not fixed: a matching END in a later JSON string is honoured and
/// the fields between are over-redacted (no secret leaks). Bounding the search at
/// a quote would leave the body of PEM text split across string literals.
#[test]
fn r1_end_in_later_string_over_redacts_pinned() {
    let t = format!(r#"{{"a":"{BEGIN}","b":"keep me","c":"{END}"}}"#);
    assert_eq!(red(&t), r#"{"a":"[REDACTED:RsaPrivateKey]"}"#);
    let split = format!("\"{BEGIN}\\n\" +\n \"{BODY}\\n\" +\n \"{END}\"");
    assert!(!red(&split).contains("MIIEow"));
}

/// R3: many headers with no END must not be O(headers x input).
#[test]
fn many_unterminated_headers_scan_in_linear_time() {
    let mut s = String::new();
    while s.len() < 1_000_000 {
        s.push_str(BEGIN);
        s.push('\n');
        s.push_str(&"QUFB".repeat(5));
        s.push(' ');
    }
    let t0 = std::time::Instant::now();
    let out = red(&s);
    let dt = t0.elapsed();
    assert!(out.len() < 100, "whole tail redacted");
    assert!(dt.as_secs() < 20, "took {dt:?}");
}
