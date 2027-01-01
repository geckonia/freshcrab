//! Digest and key shape validators: the one spelling of
//! each shape freshcrab judges.
//!
//! Gate tree keys and stamp keys are sha256 digests the
//! gate prints as exactly 64 lowercase hex chars; every leg
//! that accepts one — capture, broker authorize, skill
//! verdict parse, collect — judges the same shape here, so
//! a key one leg accepts is never refused by the next for
//! its spelling. OBS srcmd5 and commit pins are a different
//! rule (case-insensitive, compared case-insensitively);
//! their shape judge is `is_hex_digest` here, the named
//! wrappers stay in `obs_gateway`.

/// Whether `value` is exactly `len` lowercase hex chars.
pub(crate) fn is_lower_hex_digest(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `value` is exactly `len` hex chars, either case:
/// the OBS srcmd5 / commit-pin shape, compared
/// case-insensitively by its callers.
pub(crate) fn is_hex_digest(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether `value` is a gate-stamp tree key: exactly 64
/// lowercase hex chars. A tree of any other shape never
/// came from the gate.
pub(crate) fn is_gate_tree_key(value: &str) -> bool {
    is_lower_hex_digest(value, 64)
}

/// Whether `value` is a stamp key: the same 64-lowercase-
/// hex sha256 shape as a gate tree key, named for the
/// surface that carries it.
pub(crate) fn is_stamp_key(value: &str) -> bool {
    is_lower_hex_digest(value, 64)
}

/// Whether `value` can name a gate tree key by prefix: 12
/// or more lowercase hex chars. The bind against the full
/// key is case-sensitive, so an uppercase prefix names
/// nothing.
pub(crate) fn is_gate_tree_prefix(value: &str) -> bool {
    value.len() >= 12 && is_lower_hex_digest(value, value.len())
}

/// Constant-time equality over SHA-256 digests, so the
/// comparison leaks neither length nor prefix. The one
/// constant-time compare in the workspace: API token,
/// decision revision, worker-broker/egress tokens and the
/// freshcrab-ui session/CSRF/user compares all judge
/// through here (re-exported at the crate root for the UI
/// crate, which depends on this one).
pub fn constant_time_eq(presented: &[u8], expected: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq as _;
    Sha256::digest(presented)
        .ct_eq(&Sha256::digest(expected))
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lowercase_hex_shapes_are_exact() {
        assert!(is_gate_tree_key(&"a".repeat(64)));
        assert!(is_stamp_key(&"0123456789abcdef".repeat(4)));
        assert!(!is_stamp_key(&"A".repeat(64)));
        assert!(!is_stamp_key(&"a".repeat(63)));
        assert!(!is_stamp_key(&"g".repeat(64)));
        assert!(!is_gate_tree_key(&"A".repeat(64)));
        assert!(!is_gate_tree_key(&"a".repeat(63)));
        assert!(!is_gate_tree_key(&"g".repeat(64)));
        assert!(is_lower_hex_digest(&"a".repeat(32), 32));
        assert!(!is_lower_hex_digest(&"a".repeat(32), 64));
        assert!(is_gate_tree_prefix("abcdef012345"));
        assert!(!is_gate_tree_prefix("ABCDEF012345"));
        assert!(!is_gate_tree_prefix("abcdef01234"));
    }

    #[test]
    fn hex_digest_shape_is_exact_either_case() {
        assert!(is_hex_digest(&"0123456789abcdef".repeat(2), 32));
        assert!(is_hex_digest(&"0123456789ABCDEF".repeat(2), 32));
        assert!(!is_hex_digest(&"g".repeat(32), 32));
        assert!(!is_hex_digest(&"a".repeat(31), 32));
        assert!(!is_hex_digest(&"a".repeat(33), 32));
        assert!(!is_hex_digest("", 32));
    }

    #[test]
    fn constant_time_eq_judges_equality_only() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreu"));
        assert!(!constant_time_eq(b"secret", b"secret-longer"));
        assert!(!constant_time_eq(b"", b"x"));
        assert!(constant_time_eq(b"", b""));
    }
}
