//! Size- and depth-bounded JSON parsing for request data that reaches serde
//! outside axum's typed `Json` extractor (AAASM-6525).
//!
//! Why: `serde_json` alone accepts any input up to the transport body limit and
//! nests up to its internal recursion cap. For the few handlers that parse a
//! caller-supplied JSON string or raw bytes themselves (topology edge
//! `metadata_json`, destination create/update bodies) the API states its own
//! limits explicitly and refuses over-limit input *before* deserialization, so
//! the bound is a property of this crate rather than of a library default.
//! Over-limit input is a client error (400), never a panic or an unbounded
//! allocation.

use serde::de::DeserializeOwned;

/// Why bounded parsing refused or failed.
#[derive(Debug, PartialEq, Eq)]
pub enum BoundedJsonError {
    /// Input is longer than the allowed number of bytes.
    TooLarge { max_bytes: usize },
    /// Arrays/objects nest deeper than the allowed depth.
    TooDeep { max_depth: usize },
    /// Input is not valid JSON for the target type (serde's message).
    Invalid(String),
}

impl std::fmt::Display for BoundedJsonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { max_bytes } => write!(f, "JSON input exceeds {max_bytes} bytes"),
            Self::TooDeep { max_depth } => write!(f, "JSON nesting exceeds depth {max_depth}"),
            Self::Invalid(msg) => f.write_str(msg),
        }
    }
}

/// Greatest array/object nesting in `bytes`, ignoring brackets inside string
/// literals. Stops early once `limit` is exceeded, so cost is bounded by input
/// length. Input that is not JSON yields whatever depth its brackets imply;
/// serde rejects it afterwards.
fn exceeds_depth(bytes: &[u8], limit: usize) -> bool {
    let (mut depth, mut in_str, mut escaped) = (0usize, false, false);
    for &b in bytes {
        if in_str {
            match (escaped, b) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_str = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > limit {
                    return true;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// Deserialize `bytes` as `T` after enforcing `max_bytes` and `max_depth`.
pub fn from_slice_bounded<T: DeserializeOwned>(
    bytes: &[u8],
    max_bytes: usize,
    max_depth: usize,
) -> Result<T, BoundedJsonError> {
    if bytes.len() > max_bytes {
        return Err(BoundedJsonError::TooLarge { max_bytes });
    }
    if exceeds_depth(bytes, max_depth) {
        return Err(BoundedJsonError::TooDeep { max_depth });
    }
    serde_json::from_slice(bytes).map_err(|e| BoundedJsonError::Invalid(e.to_string()))
}

/// [`from_slice_bounded`] for a JSON document carried in a string.
pub fn from_str_bounded<T: DeserializeOwned>(
    s: &str,
    max_bytes: usize,
    max_depth: usize,
) -> Result<T, BoundedJsonError> {
    from_slice_bounded(s.as_bytes(), max_bytes, max_depth)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn accepts_input_within_both_limits() {
        let v: Value = from_str_bounded(r#"{"a":[1,2,{"b":"x"}]}"#, 64, 4).unwrap();
        assert_eq!(v["a"][2]["b"], "x");
    }

    #[test]
    fn refuses_input_over_the_byte_limit() {
        let err = from_str_bounded::<Value>(r#"{"a":"0123456789"}"#, 10, 8).unwrap_err();
        assert_eq!(err, BoundedJsonError::TooLarge { max_bytes: 10 });
    }

    #[test]
    fn refuses_input_over_the_depth_limit_before_parsing() {
        let deep = "[".repeat(40) + &"]".repeat(40);
        let err = from_str_bounded::<Value>(&deep, 1024, 16).unwrap_err();
        assert_eq!(err, BoundedJsonError::TooDeep { max_depth: 16 });
    }

    #[test]
    fn depth_exactly_at_the_limit_is_accepted() {
        let at = "[".repeat(16) + &"]".repeat(16);
        assert!(from_str_bounded::<Value>(&at, 1024, 16).is_ok());
    }

    #[test]
    fn brackets_inside_strings_and_escapes_do_not_count_as_nesting() {
        let s = r#"{"k":"[[[[[[[[[[[[[[[[[[[[ \" [[[[ ]]]]"}"#;
        assert!(from_str_bounded::<Value>(s, 1024, 2).is_ok());
    }

    #[test]
    fn malformed_json_reports_invalid_not_a_bound_error() {
        assert!(matches!(
            from_str_bounded::<Value>("{not json", 64, 4),
            Err(BoundedJsonError::Invalid(_))
        ));
    }

    #[test]
    fn typed_targets_are_still_type_checked() {
        let err = from_slice_bounded::<Vec<u8>>(br#"{"a":1}"#, 64, 4).unwrap_err();
        assert!(matches!(err, BoundedJsonError::Invalid(_)));
    }
}
