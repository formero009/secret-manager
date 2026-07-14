//! Redact known secret values from command output.

pub const REDACTED: &str = "***REDACTED***";

/// Replace each known secret value with [`REDACTED`]. Longer secrets first.
/// Returns `(redacted_text, did_redact)`.
pub fn redact_str(input: &str, secrets: &[impl AsRef<str>]) -> (String, bool) {
    let mut values: Vec<&str> = secrets
        .iter()
        .map(|s| s.as_ref())
        .filter(|s| !s.is_empty())
        .collect();
    values.sort_by_key(|s| std::cmp::Reverse(s.len()));
    values.dedup();

    if values.is_empty() {
        return (input.to_string(), false);
    }

    let mut out = input.to_string();
    let mut did = false;
    for v in values {
        if out.contains(v) {
            out = out.replace(v, REDACTED);
            did = true;
        }
    }
    (out, did)
}

/// Redact UTF-8 lossy text from bytes.
pub fn redact_bytes(input: &[u8], secrets: &[impl AsRef<str>]) -> (String, bool) {
    let s = String::from_utf8_lossy(input);
    redact_str(&s, secrets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_replace() {
        let (out, did) = redact_str("token=ghp_secret_abc end", &["ghp_secret_abc"]);
        assert!(did);
        assert_eq!(out, format!("token={REDACTED} end"));
        assert!(!out.contains("ghp_secret_abc"));
    }

    #[test]
    fn longer_first() {
        let (out, _) = redact_str("aaabbb", &["aaa", "aaabbb"]);
        assert_eq!(out, REDACTED);
    }

    #[test]
    fn empty_secret_ignored() {
        let (out, did) = redact_str("hello", &[""]);
        assert!(!did);
        assert_eq!(out, "hello");
    }
}
