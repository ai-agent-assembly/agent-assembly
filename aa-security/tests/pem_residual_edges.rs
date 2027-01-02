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

const LABEL_OUT: &str = "[REDACTED:RsaPrivateKey]";

/// Review M2: the leaks a decoy END could still use after the first fix.
#[test]
fn decoy_end_tail_variants_do_not_leak() {
    let hi2 = "wJ8dK3mQ9xZ2pL7vN4cB6sRtYuHgFeAa";
    let cases: Vec<(&str, String)> = vec![
        ("short first line", format!("k={BEGIN}\n{BODY}\n{END}\nabc\n{LO}\n{LO}")),
        ("space after END", format!("k={BEGIN}\n{BODY}\n{END} \n{LO}")),
        ("indented body", format!("k={BEGIN}\n{BODY}\n{END}\n    {LO}\n    {LO}")),
        (
            "trailing space on line",
            format!("k={BEGIN}\n{BODY}\n{END}\n{LO} \n{LO}"),
        ),
        ("crlf", format!("k={BEGIN}\r\n{BODY}\r\n{END}\r\n{LO}\r\n{END}")),
        ("doubly escaped", format!(r"k={BEGIN}\\n{BODY}\\n{END}\\n{LO}\\n{END}")),
        ("escaped single", format!(r"k={BEGIN}\n{BODY}\n{END}\n{LO}\n{END}")),
        (
            "lowercase decoy",
            format!("k={BEGIN}\n{BODY}\n-----end rsa private key-----\n{LO}\n{END}"),
        ),
        ("tail hi", format!("k={BEGIN}\n{BODY}\n{END}\n{hi2}\n{hi2}")),
    ];
    let bad: Vec<String> = cases
        .into_iter()
        .filter_map(|(name, t)| {
            let out = red(&t);
            (out != format!("k={LABEL_OUT}")).then(|| format!("{name}: {out:?}"))
        })
        .collect();
    assert!(bad.is_empty(), "leaking variants: {bad:#?}");
}

/// Review L1: pinned behaviour around the tail rule.
#[test]
fn tail_rule_pins() {
    // A 16+ char base64-charset line right after END is absorbed (fail-safe over-redaction).
    let t = format!("k={BEGIN}\n{BODY}\n{END}\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4");
    assert_eq!(red(&t), format!("k={LABEL_OUT}"));
    // Short words, prose and non-ASCII after END survive.
    for after in [
        "\nOK",
        "\nabc",
        " tail",
        "\nécole",
        " é tail",
        "\r\nnext=1",
        "\nsee the docs\nmore",
    ] {
        let t = format!("k={BEGIN}\n{BODY}\n{END}{after}");
        assert_eq!(red(&t), format!("k={LABEL_OUT}{after}"), "{after:?}");
    }
    // A lone short line after the last decoy END is a documented residual.
    let t = format!("k={BEGIN}\n{BODY}\n{END}\nwJ8=");
    assert_eq!(red(&t), format!("k={LABEL_OUT}\nwJ8="));
    // Two blocks in one scan, the first with a decoy END.
    let a = format!("{BEGIN}\n{BODY}\n{END}\n{LO}\n{END}");
    let b =
        "-----BEGIN EC PRIVATE KEY-----\nMHQCAQEEIOaRgVBExLFbHznv7gHsepSPpLUFKr\nwJ8=\n-----END EC PRIVATE KEY-----";
    let t = format!("one {a} between {b} done");
    assert_eq!(red(&t), format!("one {LABEL_OUT} between [REDACTED:EcPrivateKey] done"));
}

/// Review M1: N back-to-back valid blocks must stay linear in the number of
/// headers. The guard is RELATIVE, not a wall-clock bound: the same total text
/// is scanned as many small blocks and as a few large blocks, and the many-block
/// scan may cost at most `MAX_RATIO` times the few-block scan. A per-header
/// rescan of the remaining text (the O(headers^2) the span cache prevents) makes
/// the many-block scan cost ~headers times more, while a slow runner or llvm-cov
/// instrumentation slows both scans alike (a fixed 10 s bound failed main's
/// Coverage lane at 15-27 s, AAASM-6561). The absolute bound is only a backstop.
/// Measured (debug, 2 MB): healthy many=3.2 s few=3.8 s (ratio 0.8); with a
/// per-header whole-tail scan injected many=37.8 s few=3.8 s (ratio 10), so a
/// bound of 5 fails that regression with margin on both sides.
#[test]
fn many_back_to_back_valid_blocks_do_not_regress_scan_time() {
    const TOTAL: usize = 2_000_000;
    const FEW: usize = 16;
    const MAX_RATIO: u32 = 5;
    let scan = |t: &str, blocks: usize| {
        let t0 = std::time::Instant::now();
        let out = red(t);
        let dt = t0.elapsed();
        assert_eq!(out, format!("{LABEL_OUT}\n").repeat(blocks));
        dt
    };

    let one = format!("{BEGIN}\n{BODY}\n{END}\n");
    let many_n = TOTAL / one.len();
    let many = scan(&one.repeat(many_n), many_n);

    let body_lines = TOTAL / FEW / (BODY.len() + 1);
    let big = format!("{BEGIN}\n{}{END}\n", format!("{BODY}\n").repeat(body_lines));
    let few = scan(&big.repeat(FEW), FEW);

    let floor = std::time::Duration::from_millis(50);
    eprintln!("back-to-back valid blocks: many({many_n} blocks)={many:?} few({FEW} blocks)={few:?}");
    assert!(
        many <= few.max(floor) * MAX_RATIO,
        "many-block scan {many:?} vs few-block scan {few:?}"
    );
    assert!(many.as_secs() < 120, "took {many:?}");
}
