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

/// Why bounded parsing refused or failed.
#[derive(Debug, PartialEq, Eq)]
pub enum BoundedJsonError {
    /// Input is longer than the allowed number of bytes.
    TooLarge { max_bytes: usize },
    /// Arrays/objects nest deeper than the allowed depth.
    TooDeep { max_depth: usize },
}

impl std::fmt::Display for BoundedJsonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { max_bytes } => write!(f, "JSON input exceeds {max_bytes} bytes"),
            Self::TooDeep { max_depth } => write!(f, "JSON nesting exceeds depth {max_depth}"),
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

/// Refuse `bytes` that nest arrays/objects deeper than `max_depth`.
///
/// The byte-length bound is deliberately NOT here: callers compare
/// `len()` against their own named constant immediately before the serde call,
/// so the size guard sits in the same function as the deserialization it
/// protects and is readable next to it. This is for readers, not for CodeQL:
/// the `rust/unsafe-deserialization` query has no length or depth barrier, so
/// these guards do not clear (or hide) its alert.
pub fn ensure_max_depth(bytes: &[u8], max_depth: usize) -> Result<(), BoundedJsonError> {
    if exceeds_depth(bytes, max_depth) {
        Err(BoundedJsonError::TooDeep { max_depth })
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_nesting_within_the_limit() {
        assert!(ensure_max_depth(br#"{"a":[1,2,{"b":"x"}]}"#, 4).is_ok());
    }

    #[test]
    fn refuses_nesting_over_the_limit() {
        let deep = "[".repeat(40) + &"]".repeat(40);
        assert_eq!(
            ensure_max_depth(deep.as_bytes(), 16),
            Err(BoundedJsonError::TooDeep { max_depth: 16 })
        );
    }

    #[test]
    fn depth_exactly_at_the_limit_is_accepted() {
        let at = "[".repeat(16) + &"]".repeat(16);
        assert!(ensure_max_depth(at.as_bytes(), 16).is_ok());
    }

    #[test]
    fn brackets_inside_strings_and_escapes_do_not_count_as_nesting() {
        let s = r#"{"k":"[[[[[[[[[[[[[[[[[[[[ \" [[[[ ]]]]"}"#;
        assert!(ensure_max_depth(s.as_bytes(), 2).is_ok());
    }

    #[test]
    fn unbalanced_closers_do_not_underflow() {
        assert!(ensure_max_depth(b"]]]]{", 2).is_ok());
    }
}
