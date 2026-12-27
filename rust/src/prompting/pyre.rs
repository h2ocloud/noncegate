//! Python-flavoured text helpers and a regex wrapper that reads text the way CPython's `re` does.
//!
//! The detection rules were written and tuned against Python's `re` module. Rust's regex engines are
//! Unicode-aware too, but a few corners differ, and every one of them is a corner an attacker can aim
//! at (a rule that "does not see" `ignore\u200d previous instructions` is an evasion):
//!
//! * `\w` / `\b`: Python's word characters are the letters and numbers (`str.isalnum`) plus `_`. Rust's
//!   also include combining marks, connector punctuation other than `_`, and the joiners ZWJ / ZWNJ,
//!   and leave out `No` numbers such as `²`. So `ignore` + ZWJ has a word boundary in Python and not in Rust.
//! * `\s`: Python also counts U+001C..U+001F as whitespace.
//! * `re.IGNORECASE`: Python treats the dotless `ı` (U+0131) and the dotted `İ` (U+0130) as case variants of `i`.
//!
//! [`PyRe`] closes those gaps by matching on a *shadow* of the haystack in which the few characters
//! that disagree are replaced by a same-status stand-in, one character for one character. Match offsets
//! are mapped back, so excerpts and replacements always come from the original text. Pure-ASCII text
//! without U+001C..U+001F is matched as-is.

use std::borrow::Cow;

use fancy_regex::{Regex, RegexBuilder};
use unicode_general_category::{get_general_category, GeneralCategory as Gc};

// ------------------------------------------------------------------------------------ str helpers

/// `str.isspace()` for one character.
pub fn py_isspace(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0b}' | '\u{0c}' | '\r' | '\u{1c}'..='\u{1f}' | ' ' | '\u{85}' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

/// `str.split()` with no argument: runs of whitespace separate, empty pieces are dropped.
pub fn py_split(s: &str) -> impl Iterator<Item = &str> {
    s.split(py_isspace).filter(|p| !p.is_empty())
}

/// `" ".join(s.split())`.
pub fn py_collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, piece) in py_split(s).enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(piece);
    }
    out
}

/// `s.strip()`.
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(py_isspace)
}

/// `s.rstrip()`.
pub fn py_rstrip(s: &str) -> &str {
    s.trim_end_matches(py_isspace)
}

/// `s[:n]` (code points, not bytes).
pub fn char_prefix(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

/// `len(s)` (code points).
pub fn char_len(s: &str) -> usize {
    s.chars().count()
}

/// `s.isprintable()` for one character.
pub fn py_isprintable(c: char) -> bool {
    if c == ' ' {
        return true;
    }
    !matches!(
        get_general_category(c),
        Gc::Control | Gc::Format | Gc::Surrogate | Gc::PrivateUse | Gc::Unassigned | Gc::LineSeparator | Gc::ParagraphSeparator | Gc::SpaceSeparator
    )
}

/// `unicodedata.category(c) == "Cf"`.
pub fn is_format_char(c: char) -> bool {
    get_general_category(c) == Gc::Format
}

/// `unicodedata.category(c) == "Mn"`.
pub fn is_nonspacing_mark(c: char) -> bool {
    get_general_category(c) == Gc::NonspacingMark
}

/// What Python's `\w` (and `str.isalnum() or c == "_"`) accepts.
pub fn py_is_word(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric() || c == '_';
    }
    matches!(
        get_general_category(c),
        Gc::UppercaseLetter
            | Gc::LowercaseLetter
            | Gc::TitlecaseLetter
            | Gc::ModifierLetter
            | Gc::OtherLetter
            | Gc::DecimalNumber
            | Gc::LetterNumber
            | Gc::OtherNumber
    )
}

/// What the `regex` crate's Unicode `\w` accepts (the crate's own table, so the two never drift apart).
pub fn rust_is_word(c: char) -> bool {
    regex_syntax::is_word_character(c)
}

// ------------------------------------------------------------------------------------ shadowing

/// A word character in both engines, absent from every pattern in this crate.
const WORD_STANDIN: char = '\u{aa}';
/// A non-word character in both engines (private use), absent from every pattern in this crate.
const NONWORD_STANDIN: char = '\u{e000}';

fn shadow_char(c: char, ignore_case: bool) -> char {
    match c {
        // `\s` must see them as whitespace, but a literal space in a pattern must not: use another Unicode space.
        '\u{1c}'..='\u{1f}' => '\u{2003}',
        // `re.IGNORECASE` reads the dotless `ı` and the dotted capital `İ` (whose simple lowercase is `i`) as `i`.
        'ı' | 'İ' if ignore_case => 'i',
        c if c.is_ascii() => c,
        c => {
            let (py, rs) = (py_is_word(c), rust_is_word(c));
            if py == rs {
                c
            } else if py {
                WORD_STANDIN
            } else {
                NONWORD_STANDIN
            }
        }
    }
}

fn needs_shadow(s: &str) -> bool {
    s.bytes().any(|b| b >= 0x80 || (0x1c..=0x1f).contains(&b))
}

/// Maps byte offsets in the shadow text back to byte offsets in the original (both char-aligned).
struct OffsetMap {
    shadow: Vec<u32>,
    orig: Vec<u32>,
}

impl OffsetMap {
    fn to_orig(&self, shadow_byte: usize) -> usize {
        match self.shadow.binary_search(&(shadow_byte as u32)) {
            Ok(i) => self.orig[i] as usize,
            // Never happens for char-aligned matches; stay in range rather than panic.
            Err(i) => self.orig[i.min(self.orig.len() - 1)] as usize,
        }
    }
}

struct Shadow<'a> {
    text: Cow<'a, str>,
    map: Option<OffsetMap>,
}

impl<'a> Shadow<'a> {
    fn new(hay: &'a str, ignore_case: bool) -> Self {
        if !needs_shadow(hay) {
            return Self { text: Cow::Borrowed(hay), map: None };
        }
        let mut text = String::with_capacity(hay.len());
        let mut shadow_offsets = Vec::with_capacity(hay.len() + 1);
        let mut orig_offsets = Vec::with_capacity(hay.len() + 1);
        let mut changed = false;
        for (i, c) in hay.char_indices() {
            let s = shadow_char(c, ignore_case);
            changed |= s != c;
            shadow_offsets.push(text.len() as u32);
            orig_offsets.push(i as u32);
            text.push(s);
        }
        shadow_offsets.push(text.len() as u32);
        orig_offsets.push(hay.len() as u32);
        if changed {
            Self { text: Cow::Owned(text), map: Some(OffsetMap { shadow: shadow_offsets, orig: orig_offsets }) }
        } else {
            Self { text: Cow::Borrowed(hay), map: None }
        }
    }

    fn orig(&self, shadow_byte: usize) -> usize {
        self.map.as_ref().map_or(shadow_byte, |m| m.to_orig(shadow_byte))
    }
}

// ------------------------------------------------------------------------------------ PyRe

/// One match: byte offsets into, and the matching slice of, the *original* haystack.
#[derive(Debug, Clone, Copy)]
pub struct Found<'a> {
    pub start: usize,
    pub end: usize,
    pub text: &'a str,
}

/// A regex with CPython `re` semantics for the cases listed in the module docs.
#[derive(Debug)]
pub struct PyRe {
    re: Regex,
    ignore_case: bool,
}

/// Backtracking budget for look-around patterns. Generous: bounded repetition keeps real inputs far below it.
const BACKTRACK_LIMIT: usize = 20_000_000;

impl PyRe {
    /// Compile `pattern` (Python syntax for everything the rules use) once. Panics on a bad pattern: the
    /// patterns are static, and a unit test compiles every one of them.
    pub fn new(pattern: &str, ignore_case: bool, multi_line: bool) -> Self {
        let mut full = String::with_capacity(pattern.len() + 8);
        if ignore_case {
            full.push_str("(?i)");
        }
        if multi_line {
            full.push_str("(?m)");
        }
        full.push_str(pattern);
        let re = RegexBuilder::new(&full)
            .backtrack_limit(BACKTRACK_LIMIT)
            .delegate_size_limit(256 << 20)
            .delegate_dfa_size_limit(1 << 20)
            .build()
            .unwrap_or_else(|e| panic!("invalid detection pattern {pattern:?}: {e}"));
        Self { re, ignore_case }
    }

    /// Case-sensitive, single-line.
    pub fn plain(pattern: &str) -> Self {
        Self::new(pattern, false, false)
    }

    /// `re.IGNORECASE`.
    pub fn icase(pattern: &str) -> Self {
        Self::new(pattern, true, false)
    }

    /// Search from a shadow-text offset. `Err(())` means the backtracking budget ran out.
    fn raw(&self, sh: &Shadow<'_>, from: usize) -> Result<Option<(usize, usize)>, ()> {
        match self.re.find_from_pos(sh.text.as_ref(), from) {
            Ok(m) => Ok(m.map(|m| (m.start(), m.end()))),
            Err(_) => Err(()),
        }
    }

    fn found<'a>(hay: &'a str, sh: &Shadow<'_>, start: usize, end: usize) -> Found<'a> {
        let (start, end) = (sh.orig(start), sh.orig(end));
        Found { start, end, text: &hay[start..end] }
    }

    /// What a rule that cannot be evaluated reports: it is treated as having fired (fail closed), with an empty
    /// excerpt, so that hostile input cannot switch a rule off by exhausting the backtracking budget.
    const EXHAUSTED: Found<'static> = Found { start: 0, end: 0, text: "" };

    /// `pattern.search(text)`.
    pub fn search<'a>(&self, hay: &'a str) -> Option<Found<'a>> {
        let sh = Shadow::new(hay, self.ignore_case);
        match self.raw(&sh, 0) {
            Ok(m) => m.map(|(s, e)| Self::found(hay, &sh, s, e)),
            Err(()) => Some(Self::EXHAUSTED),
        }
    }

    /// `bool(pattern.search(text))`.
    pub fn is_match(&self, hay: &str) -> bool {
        self.search(hay).is_some()
    }

    /// `list(pattern.finditer(text))`.
    pub fn find_all<'a>(&self, hay: &'a str) -> Vec<Found<'a>> {
        let sh = Shadow::new(hay, self.ignore_case);
        let mut out = Vec::new();
        let mut pos = 0;
        while pos <= sh.text.len() {
            match self.raw(&sh, pos) {
                Ok(None) => break,
                Ok(Some((s, e))) => {
                    out.push(Self::found(hay, &sh, s, e));
                    // After an empty match, step over one character, as `re` does.
                    pos = if e == s { e + sh.text[e..].chars().next().map_or(1, char::len_utf8) } else { e };
                }
                Err(()) => {
                    out.push(Self::EXHAUSTED);
                    break;
                }
            }
        }
        out
    }

    /// `pattern.sub(repl, text)` with a literal replacement.
    pub fn replace_all(&self, hay: &str, repl: &str) -> String {
        let mut out = String::with_capacity(hay.len());
        let mut last = 0;
        for m in self.find_all(hay) {
            if m.start < last {
                continue;
            }
            out.push_str(&hay[last..m.start]);
            out.push_str(repl);
            last = m.end;
        }
        out.push_str(&hay[last..]);
        out
    }

    /// Like [`find_all`](Self::find_all), also returning the text of the named groups for each match.
    pub fn find_all_named<'a>(&self, hay: &'a str, names: &[&str]) -> Vec<(Found<'a>, Vec<Option<&'a str>>)> {
        let sh = Shadow::new(hay, self.ignore_case);
        let mut out = Vec::new();
        let mut pos = 0;
        while pos <= sh.text.len() {
            let caps = match self.re.captures_from_pos(sh.text.as_ref(), pos) {
                Ok(Some(c)) => c,
                Ok(None) | Err(_) => break,
            };
            let Some(whole) = caps.get(0) else { break };
            let (start, end) = (sh.orig(whole.start()), sh.orig(whole.end()));
            let groups = names
                .iter()
                .map(|n| caps.name(n).map(|g| &hay[sh.orig(g.start())..sh.orig(g.end())]))
                .collect();
            out.push((Found { start, end, text: &hay[start..end] }, groups));
            pos = if whole.end() == whole.start() {
                whole.end() + sh.text[whole.end()..].chars().next().map_or(1, char::len_utf8)
            } else {
                whole.end()
            };
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_word_boundary_sees_zero_width_joiner_as_a_non_word_character() {
        let re = PyRe::icase(r"\bignore\b");
        assert!(re.is_match("ignore\u{200d} previous"));
        assert!(re.is_match("ignore\u{301} previous"));
        assert!(!re.is_match("ignorea previous"));
        // `²` is a word character in Python (isalnum) and not in Rust.
        assert!(!re.is_match("ignore\u{b2}"));
        assert!(re.is_match("ignore\u{200b}"));
    }

    #[test]
    fn dotless_i_is_a_case_variant_of_i_only_under_ignorecase() {
        assert!(PyRe::icase("ignore").is_match("\u{131}gnore"));
        assert!(PyRe::icase("ignore").is_match("\u{130}gnore"));
        assert!(!PyRe::plain("ignore").is_match("\u{131}gnore"));
    }

    #[test]
    fn python_whitespace_includes_the_information_separators() {
        assert!(PyRe::plain(r"a\sb").is_match("a\u{1c}b"));
        assert!(PyRe::plain(r"a\sb").is_match("a\u{1f}b"));
        assert!(!PyRe::plain(r"a\sb").is_match("a\u{b7}b"));
        // ...but a literal space in a pattern still means a space.
        assert!(!PyRe::plain("a b").is_match("a\u{1c}b"));
    }

    #[test]
    fn offsets_and_excerpts_come_from_the_original_text() {
        let re = PyRe::icase(r"\bignore\b");
        let text = "caf\u{e9} \u{131}gnore\u{200d} x";
        let m = re.search(text).expect("matches");
        assert_eq!(m.text, "\u{131}gnore");
        assert_eq!(&text[m.start..m.end], "\u{131}gnore");
        let all = PyRe::plain(r"x").find_all("\u{131}x\u{131}x");
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].start, "\u{131}x\u{131}".len());
    }

    #[test]
    fn replace_all_works_on_the_original() {
        let re = PyRe::icase(r"\bfoo\b");
        assert_eq!(re.replace_all("\u{131} foo, \u{e9} foo\u{301}", "X"), "\u{131} X, \u{e9} X\u{301}");
    }

    #[test]
    fn word_classification_agrees_with_the_regex_crate_for_every_code_point() {
        let re = regex::Regex::new(r"^\w$").expect("valid");
        let mut buf = [0u8; 4];
        for cp in 0u32..=0x10_ffff {
            let Some(c) = char::from_u32(cp) else { continue };
            let theirs = re.is_match(c.encode_utf8(&mut buf));
            assert_eq!(rust_is_word(c), theirs, "U+{cp:04X}");
        }
    }

    #[test]
    fn py_str_helpers() {
        assert_eq!(py_collapse_ws("  a \u{1c} b\u{a0}c\n"), "a b c");
        assert_eq!(py_strip("\u{3000} x \u{85}"), "x");
        assert_eq!(char_prefix("\u{e9}\u{e9}\u{e9}", 2), "\u{e9}\u{e9}");
        assert_eq!(char_len("\u{e9}a"), 2);
        assert!(py_isprintable(' ') && !py_isprintable('\u{200b}') && !py_isprintable('\u{a0}'));
    }
}
