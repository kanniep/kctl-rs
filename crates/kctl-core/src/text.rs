//! Pure text helpers for table cells and log lines (no terminal dependency).

/// Truncate to `max` chars, appending an ellipsis when shortened.
pub fn ellipsize(s: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max - 1).collect();
    out.push('…');
    out
}

/// Collapse all whitespace (newlines, tabs, runs of spaces) into single spaces.
pub fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ellipsize_bounds() {
        assert_eq!(ellipsize("abc", 5), "abc");
        assert_eq!(ellipsize("abc", 3), "abc");
        assert_eq!(ellipsize("abcd", 3), "ab…");
        assert_eq!(ellipsize("abc", 0), "");
        assert_eq!(ellipsize("abc", 1), "…");
        assert_eq!(ellipsize("héllo世界", 4), "hél…");
    }

    #[test]
    fn one_line_collapses() {
        assert_eq!(one_line("a\nb\tc  d"), "a b c d");
        assert_eq!(one_line("  spaced  out  "), "spaced out");
        assert_eq!(one_line(""), "");
    }
}
