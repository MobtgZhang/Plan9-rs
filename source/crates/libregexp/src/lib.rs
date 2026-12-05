//! Regular Expression Library
//!
//! Implements Plan 9 style regular expressions.
//! Based on the Plan 9 regexp implementation.
//!
//! Features:
//! - Basic matching (., ^, $, literals)
//! - Quantifiers (*, +, ?)
//! - Character classes ([abc], [a-z], [^abc])
//! - Capture groups ((...))
//! - Alternation (|)
//! - Escape sequences (\d, \s, \w, etc.)
//! - Substitution (regsub)
//! - Unicode/Rune support

#![no_std]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;

mod engine;
pub use engine::Regexp;

/// Match result
#[derive(Debug, Clone)]
pub struct Match {
    /// Start position of match (byte index)
    pub start: usize,
    /// End position of match (byte index)
    pub end: usize,
    /// Subexpression matches [(start, end), ...]
    pub submatches: Vec<(usize, usize)>,
}

impl Match {
    /// Get matched text from original string
    pub fn text<'a>(&self, text: &'a str) -> &'a str {
        &text[self.start..self.end]
    }

    /// Get the nth submatch text
    pub fn subtext<'a>(&self, n: usize, text: &'a str) -> Option<&'a str> {
        let &(start, end) = self.submatches.get(n)?;
        text.get(start..end)
    }
}

/// Regex compilation error
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegexError {
    /// Unclosed character class
    UnclosedClass,
    /// Invalid escape sequence
    InvalidEscape,
    /// Unmatched parenthesis
    UnmatchedParen,
    InvalidRepeat,
    InvalidRange,
    NestingLimit,
}

impl core::fmt::Display for RegexError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RegexError::UnclosedClass => write!(f, "unclosed character class"),
            RegexError::InvalidEscape => write!(f, "invalid escape sequence"),
            RegexError::UnmatchedParen => write!(f, "unmatched parenthesis"),
            RegexError::InvalidRepeat => write!(f, "quantifier without an operand"),
            RegexError::InvalidRange => write!(f, "invalid character range"),
            RegexError::NestingLimit => write!(f, "regular expression nesting limit exceeded"),
        }
    }
}

// ============================================================================
// Substitution functions (regsub)
// ============================================================================

/// Substitute using match results, following Plan 9 regsub semantics.
///
/// The replacement string can contain:
/// - `&` - replaced with the entire match
/// - `\0` to `\9` - replaced with the corresponding capture group
/// - `\\` - replaced with a single backslash
/// - `\&` - replaced with a literal ampersand
pub fn regex_sub(text: &str, pattern: &str, replacement: &str) -> Option<String> {
    let re = Regexp::compile(pattern).ok()?;
    let m = re.execute(text)?;

    let mut result = String::new();

    // Add text before match
    result.push_str(&text[..m.start]);

    // Apply substitution
    let replaced = sub_one(&text, &m, replacement);
    result.push_str(&replaced);

    // Add text after match
    result.push_str(&text[m.end..]);

    Some(result)
}

/// Substitute the first match of pattern in text with replacement
fn sub_one(text: &str, m: &Match, replacement: &str) -> String {
    let mut result = String::new();
    let mut chars = replacement.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(&next) = chars.peek() {
                chars.next();
                match next {
                    '0' => result.push_str(m.text(text)),
                    '1'..='9' => {
                        if let Some(capture) = m.subtext(next as usize - '1' as usize, text) {
                            result.push_str(capture);
                        }
                    }
                    '\\' => result.push('\\'),
                    '&' => result.push('&'),
                    'n' => result.push('\n'),
                    't' => result.push('\t'),
                    'r' => result.push('\r'),
                    _ => {
                        // Unknown escape, keep the backslash and char
                        result.push('\\');
                        result.push(next);
                    }
                }
            } else {
                result.push('\\');
            }
        } else if c == '&' {
            // & means the full match
            result.push_str(&text[m.start..m.end]);
        } else {
            result.push(c);
        }
    }

    result
}

/// Substitute all matches of pattern in text with replacement
pub fn regex_replace(text: &str, pattern: &str, replacement: &str) -> Option<String> {
    let re = Regexp::compile(pattern).ok()?;
    let matches = re.find_all(text);

    if matches.is_empty() {
        return Some(text.to_string());
    }

    let mut result = String::with_capacity(text.len());
    let mut last_end = 0;

    for m in &matches {
        // Add text before this match
        result.push_str(&text[last_end..m.start]);

        // Apply substitution
        let replaced = sub_one(text, m, replacement);
        result.push_str(&replaced);

        last_end = m.end;
    }

    // Add remaining text
    result.push_str(&text[last_end..]);

    Some(result)
}

/// Split text by pattern, returning parts between matches
pub fn regex_split<'a>(text: &'a str, pattern: &str) -> Option<Vec<&'a str>> {
    let re = Regexp::compile(pattern).ok()?;
    let matches = re.find_all(text);

    let mut result = Vec::new();
    let mut last_end = 0;

    for m in &matches {
        if m.start > last_end {
            result.push(&text[last_end..m.start]);
        }
        last_end = m.end;
    }

    if last_end < text.len() {
        result.push(&text[last_end..]);
    }

    Some(result)
}

// ============================================================================
// Convenience functions
// ============================================================================

/// Compile and execute a regular expression
pub fn regex_match(pattern: &str, text: &str) -> Option<Match> {
    Regexp::compile(pattern).ok()?.execute(text)
}

/// Check if pattern matches text
pub fn regex_contains(pattern: &str, text: &str) -> bool {
    regex_match(pattern, text).is_some()
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    // Substitution tests
    #[test]
    fn test_sub_basic() {
        let result = regex_sub("hello world", "world", "rust");
        assert_eq!(result, Some("hello rust".to_string()));
    }

    #[test]
    fn test_sub_ampersand() {
        let result = regex_sub("hello world", "world", "<&>");
        assert_eq!(result, Some("hello <world>".to_string()));
    }

    #[test]
    fn test_sub_capture_group() {
        let result = regex_sub("hello world", r"(world)", r"(\1)");
        assert_eq!(result, Some("hello (world)".to_string()));
    }

    #[test]
    fn test_sub_escape_backslash() {
        let result = regex_sub("hello world", "world", "\\\\");
        assert_eq!(result, Some("hello \\".to_string()));
    }

    #[test]
    fn test_replace_all() {
        let result = regex_replace("aaa", "a", "b");
        assert_eq!(result, Some("bbb".to_string()));
    }

    #[test]
    fn test_replace_no_match() {
        let result = regex_replace("hello", "xyz", "world");
        assert_eq!(result, Some("hello".to_string()));
    }

    #[test]
    fn test_split() {
        let result = regex_split("a,b,c", ",");
        assert_eq!(result, Some(vec!["a", "b", "c"]));
    }

    #[test]
    fn test_split_no_match() {
        let result = regex_split("abc", ",");
        assert_eq!(result, Some(vec!["abc"]));
    }

    // Alternation tests
    #[test]
    fn test_alternation_basic() {
        let re = Regexp::compile("a|b").unwrap();
        assert!(re.execute("a").is_some());
        assert!(re.execute("b").is_some());
        assert!(re.execute("c").is_none());
    }

    #[test]
    fn test_alternation_longer() {
        let re = Regexp::compile("ab|cd").unwrap();
        assert!(re.execute("ab").is_some());
        assert!(re.execute("cd").is_some());
    }

    #[test]
    fn test_alternation_in_pattern() {
        let re = Regexp::compile("hello (world|there)").unwrap();
        let m1 = re.execute("hello world").unwrap();
        assert_eq!(m1.submatches.len(), 1);
        let m2 = re.execute("hello there").unwrap();
        assert_eq!(m2.submatches.len(), 1);
    }

    // Unicode tests
    #[test]
    fn test_unicode_chinese() {
        let re = Regexp::compile("你好").unwrap();
        assert!(re.execute("你好世界").is_some());
    }

    #[test]
    fn test_unicode_emoji() {
        let re = Regexp::compile("😀").unwrap();
        assert!(re.execute("😀😁").is_some());
    }

    #[test]
    fn test_dot_matches_unicode() {
        let re = Regexp::compile("你.世界").unwrap();
        assert!(re.execute("你好世界").is_some());
    }

    // Negated character class tests
    #[test]
    fn test_negated_class() {
        let re = Regexp::compile("[^0-9]").unwrap();
        assert!(re.execute("a").is_some());
        assert!(re.execute("z").is_some());
        assert!(re.execute("5").is_none());
    }

    #[test]
    fn test_negated_class_in_pattern() {
        let re = Regexp::compile("a[^0-9]b").unwrap();
        assert!(re.execute("aab").is_some());
        assert!(re.execute("azb").is_some());
        assert!(re.execute("a5b").is_none());
    }

    #[test]
    fn test_negated_class_no_newline() {
        // Negated class should never match newline
        let re = Regexp::compile("[^a]").unwrap();
        assert!(re.execute("\n").is_none());
    }

    // Escape sequence tests
    #[test]
    fn test_escape_d() {
        let re = Regexp::compile(r"\d").unwrap();
        assert!(re.execute("5").is_some());
        assert!(re.execute("a").is_none());
    }

    #[test]
    fn test_escape_not_digit() {
        let re = Regexp::compile(r"\D").unwrap();
        assert!(re.execute("a").is_some());
        assert!(re.execute("5").is_none());
    }

    #[test]
    fn test_escape_s() {
        let re = Regexp::compile(r"\s").unwrap();
        assert!(re.execute(" ").is_some());
        assert!(re.execute("\t").is_some());
        assert!(re.execute("a").is_none());
    }

    #[test]
    fn test_escape_not_space() {
        let re = Regexp::compile(r"\S").unwrap();
        assert!(re.execute("a").is_some());
        assert!(re.execute(" ").is_none());
    }

    #[test]
    fn test_escape_w() {
        let re = Regexp::compile(r"\w").unwrap();
        assert!(re.execute("a").is_some());
        assert!(re.execute("5").is_some());
        assert!(re.execute("_").is_some());
        assert!(re.execute("-").is_none());
    }

    #[test]
    fn test_escape_not_word() {
        let re = Regexp::compile(r"\W").unwrap();
        assert!(re.execute("-").is_some());
        assert!(re.execute("a").is_none());
    }

    #[test]
    fn test_escape_n() {
        let re = Regexp::compile("a\nb").unwrap();
        assert!(re.execute("a\nb").is_some());
    }

    #[test]
    fn test_escape_t() {
        let re = Regexp::compile("a\\tb").unwrap();
        assert!(re.execute("a\tb").is_some());
    }

    #[test]
    fn test_escaped_special_chars() {
        let re = Regexp::compile(r"\.\*").unwrap();
        assert!(re.execute(".*").is_some());
    }

    #[test]
    fn test_find_all() {
        let re = Regexp::compile("a").unwrap();
        let matches = re.find_all("banana");
        assert_eq!(matches.len(), 3);
    }

    #[test]
    fn test_capture_in_alternation() {
        let re = Regexp::compile("(a|b)+").unwrap();
        let m = re.execute("aaa").unwrap();
        assert_eq!(m.submatches.len(), 1);
    }

    #[test]
    fn nested_alternatives_and_repeated_groups_keep_capture_numbers() {
        let text = "éabcabc!";
        let found = Regexp::compile("((a|ab)c)+")
            .unwrap()
            .execute(text)
            .unwrap();
        assert_eq!((found.start, found.end), (2, 8));
        assert_eq!(found.subtext(0, text), Some("abc"));
        assert_eq!(found.subtext(1, text), Some("ab"));
        assert_eq!(
            regex_sub(text, "((a|ab)c)+", r"\2/\0/\&"),
            Some("éab/abcabc/&!".into())
        );
    }

    #[test]
    fn longest_match_and_lazy_unicode_repetition() {
        let text = "é😀😀\nsecond";
        assert_eq!(regex_match("😀|😀😀", text).unwrap().text(text), "😀😀");
        assert_eq!(regex_match("(?:😀)+?", text).unwrap().text(text), "😀");
        assert_eq!(regex_match("^second$", text).unwrap().text(text), "second");
    }

    #[test]
    fn nullable_repeats_terminate_and_backrefs_use_their_own_branch() {
        assert!(!regex_contains("(a?)*z", &"a".repeat(4096)));
        assert_eq!(
            regex_match(r"\b(é|éé)\1\b", "éééé!")
                .unwrap()
                .subtext(0, "éééé!"),
            Some("éé")
        );
        let found = regex_match("(x)?()", "").unwrap();
        assert_eq!(found.subtext(0, ""), None);
        assert_eq!(found.subtext(1, ""), Some(""));
    }
}
