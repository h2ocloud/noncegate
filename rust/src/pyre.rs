//! Small helpers for running Python-flavoured regular expressions on the `fancy-regex` engine.

use fancy_regex::{Captures, Regex, RegexBuilder};

/// Compile a pattern that is a program constant. A bad pattern is a programming error caught by the
/// unit tests (every table is compiled there), never by user input.
pub fn re(pattern: &str) -> Regex {
    RegexBuilder::new(pattern).backtrack_limit(50_000_000).build().unwrap_or_else(|e| panic!("invalid built-in pattern {pattern:?}: {e}"))
}

/// Python's `$` without MULTILINE: end of text, or just before a final `\n`.
pub const PY_EOL: &str = r"(?=\n?\z)";

/// `re.sub` with a closure. Stops (leaving the rest untouched) if the engine gives up on a match.
/// Returns the new text and how many matches were visited.
pub fn replace_all(regex: &Regex, text: &str, mut f: impl FnMut(&Captures<'_, str>) -> String) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let (mut last, mut n) = (0, 0);
    for caps in regex.captures_iter(text) {
        let Ok(caps) = caps else { break };
        let Some(m) = caps.get(0) else { continue };
        out.push_str(&text[last..m.start()]);
        out.push_str(&f(&caps));
        last = m.end();
        n += 1;
    }
    out.push_str(&text[last..]);
    (out, n)
}

/// `pattern.search(text) is not None`, treating an engine error as "no match".
pub fn is_match(regex: &Regex, text: &str) -> bool {
    regex.is_match(text).unwrap_or(false)
}

/// `re.match(...)`/`re.search(...)` span as owned strings, or `None`.
pub fn find_str<'t>(regex: &Regex, text: &'t str) -> Option<&'t str> {
    regex.find(text).ok().flatten().map(|m| m.as_str())
}
