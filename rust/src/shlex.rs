//! `shlex.split(s)` (POSIX mode, no comments) as CPython implements it, including its two errors.
//! `Err(ShlexError)` is Python's `ValueError` ("No closing quotation" / "No escaped character").

#[derive(Clone, Copy, PartialEq)]
enum State {
    /// Between words.
    Space,
    /// Inside an unquoted word.
    Word,
    /// After a backslash; remembers where to return (`'a'` = unquoted word, or the quote character).
    Escape(char),
    /// Inside a quoted string.
    Quote(char),
}

/// Unbalanced quote or trailing backslash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShlexError;

pub fn split(input: &str) -> Result<Vec<String>, ShlexError> {
    let mut out = Vec::new();
    let mut token = String::new();
    let mut quoted = false;
    let mut state = State::Space;
    let is_ws = |c: char| matches!(c, ' ' | '\t' | '\r' | '\n');
    for c in input.chars() {
        match state {
            State::Space | State::Word => {
                if is_ws(c) {
                    if !token.is_empty() || quoted {
                        out.push(std::mem::take(&mut token));
                        quoted = false;
                    }
                    state = State::Space;
                } else if c == '\\' {
                    state = State::Escape('a');
                } else if c == '\'' || c == '"' {
                    state = State::Quote(c);
                } else {
                    token.push(c);
                    state = State::Word;
                }
            }
            State::Quote(q) => {
                quoted = true;
                if c == q {
                    state = State::Word;
                } else if q == '"' && c == '\\' {
                    state = State::Escape(q);
                } else {
                    token.push(c);
                }
            }
            State::Escape(back) => {
                // Inside double quotes a backslash only escapes `"` and `\`; otherwise it stays.
                if back == '"' && c != '\\' && c != back {
                    token.push('\\');
                }
                token.push(c);
                state = if back == 'a' { State::Word } else { State::Quote(back) };
            }
        }
    }
    if matches!(state, State::Quote(_) | State::Escape(_)) {
        return Err(ShlexError);
    }
    if !token.is_empty() || quoted {
        out.push(token);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{split, ShlexError};

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn matches_cpython() {
        assert_eq!(split("rm -rf /"), Ok(s(&["rm", "-rf", "/"])));
        assert_eq!(split("a 'b c' \"d e\" f\\ g"), Ok(s(&["a", "b c", "d e", "f g"])));
        assert_eq!(split("a '' b"), Ok(s(&["a", "", "b"])));
        assert_eq!(split("x\"a\\$b\"y"), Ok(s(&["xa\\$by"])));
        assert_eq!(split("x\"a\\\"b\"y"), Ok(s(&["xa\"by"])));
        assert_eq!(split("echo 'it'\"'\"'s'"), Ok(s(&["echo", "it's"])));
        assert_eq!(split("  "), Ok(vec![]));
        assert_eq!(split("a'b"), Err(ShlexError));
        assert_eq!(split("a\\"), Err(ShlexError));
        assert_eq!(split("a # not a comment"), Ok(s(&["a", "#", "not", "a", "comment"])));
    }
}
