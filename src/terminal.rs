//! text that is safe to print.
//!
//! names, titles, and messages come from the platform that was read. printed
//! as they are, control characters in them could clear the screen or write
//! over earlier lines, and direction controls could reorder a line.

use std::fmt::Write as _;

/// whether a terminal acts on a character instead of showing it.
fn steers(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

fn escape(text: &str, kept: &[char]) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        if steers(character) && !kept.contains(&character) {
            out.extend(character.escape_default());
        } else {
            out.push(character);
        }
    }
    out
}

/// one value on one line: every such character is written as an escape, such
/// as `\n` or `\u{1b}`.
#[must_use]
pub fn line(value: &str) -> String {
    escape(value, &[])
}

/// a whole output: as [`line()`], with its line breaks and tabs kept.
#[must_use]
pub fn text(output: &str) -> String {
    escape(output, &['\n', '\t'])
}

/// a json document, with the characters json leaves raw in a string written
/// as json escapes. it reads as the same document.
#[must_use]
pub fn json(document: &str) -> String {
    let mut out = String::with_capacity(document.len());
    for character in document.chars() {
        if steers(character) && !matches!(character, '\n' | '\t' | '\r') {
            let _ = write!(out, "\\u{:04x}", u32::from(character));
        } else {
            out.push(character);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_shows_what_a_terminal_would_act_on() {
        assert_eq!(line("a\u{1b}[2J\n\u{202e}b é"), r"a\u{1b}[2J\n\u{202e}b é");
        assert_eq!(text("a\n\tb\r\u{9b}c"), "a\n\tb\\r\\u{9b}c");
    }

    #[test]
    fn json_says_the_same_after_it() {
        let value = serde_json::json!({ "name": "a\u{1b}\u{7f}\u{9b}\u{202e}\nb" });
        let printed = json(&serde_json::to_string_pretty(&value).unwrap());
        assert!(!printed.contains(['\u{7f}', '\u{9b}', '\u{202e}']));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&printed).unwrap(),
            value
        );
    }
}
