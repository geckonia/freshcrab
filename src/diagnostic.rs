//! Shared bounds for diagnostic messages built from
//! submitter-controlled names: one definition, so a bound
//! change cannot silently diverge between judges.

/// One diagnostic message, length-bounded: a single
/// submitter-controlled token (a baselibs reference, a
/// %files path, a signing file name) must not mint a
/// message as large as the listing it came from. The
/// truncation is named, never silent.
pub(crate) fn bounded_message(message: String) -> String {
    const MAX_MESSAGE_CHARS: usize = 512;
    if message.chars().count() <= MAX_MESSAGE_CHARS {
        return message;
    }
    let mut bounded: String = message.chars().take(MAX_MESSAGE_CHARS).collect();
    bounded.push_str("... (truncated)");
    bounded
}

/// A name list for one diagnostic, sampled: the first names
/// plus the count of the remainder, so a listing naming
/// thousands of files cannot mint a message per name.
pub(crate) fn sampled_join<'a>(names: impl IntoIterator<Item = &'a str>) -> String {
    const SAMPLE: usize = 8;
    let names: Vec<&str> = names.into_iter().collect();
    if names.len() <= SAMPLE {
        return names.join(", ");
    }
    format!(
        "{}, and {} more",
        names[..SAMPLE].join(", "),
        names.len() - SAMPLE
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_at_the_bound_passes_unchanged() {
        let message = "x".repeat(512);
        assert_eq!(bounded_message(message.clone()), message);
    }

    #[test]
    fn message_over_the_bound_truncates_named() {
        let bounded = bounded_message("x".repeat(513));
        assert_eq!(bounded, format!("{}... (truncated)", "x".repeat(512)));
    }

    #[test]
    fn bound_counts_chars_not_bytes() {
        // 513 two-byte chars: truncation keeps 512 whole chars.
        let bounded = bounded_message("é".repeat(513));
        assert_eq!(
            bounded.chars().count(),
            512 + "... (truncated)".chars().count()
        );
        assert!(bounded.starts_with(&"é".repeat(512)));
    }

    #[test]
    fn sample_at_the_bound_joins_every_name() {
        let names: Vec<String> = (0..8).map(|i| format!("n{i}")).collect();
        assert_eq!(
            sampled_join(names.iter().map(String::as_str)),
            "n0, n1, n2, n3, n4, n5, n6, n7"
        );
    }

    #[test]
    fn sample_over_the_bound_names_remainder_count() {
        let names: Vec<String> = (0..11).map(|i| format!("n{i}")).collect();
        assert_eq!(
            sampled_join(names.iter().map(String::as_str)),
            "n0, n1, n2, n3, n4, n5, n6, n7, and 3 more"
        );
    }

    #[test]
    fn empty_sample_joins_to_empty() {
        assert_eq!(sampled_join([] as [&str; 0]), "");
    }
}
