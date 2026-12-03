//! Tokenizer for `Gungnirfile` with `(line, column)` tracking.

use super::ConfigError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Word(String),
    Str(String),
    LBrace,
    RBrace,
    Newline,
    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub line: usize,
    pub col: usize,
}

impl Token {
    pub fn text(&self) -> Option<&str> {
        match &self.kind {
            TokenKind::Word(s) | TokenKind::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Tokenizes a configuration source. Comments (`#`) run to end of line.
pub fn lex(src: &str) -> Result<Vec<Token>, ConfigError> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut out = Vec::new();

    while i < bytes.len() {
        let c = bytes[i] as char;
        match c {
            '\n' => {
                out.push(Token {
                    kind: TokenKind::Newline,
                    line,
                    col,
                });
                i += 1;
                line += 1;
                col = 1;
            }
            ' ' | '\t' | '\r' => {
                i += 1;
                col += 1;
            }
            '#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                    col += 1;
                }
            }
            '"' | '\'' => {
                let quote = c;
                let start = (line, col);
                i += 1;
                col += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let ch = bytes[i] as char;
                    if ch == '\\' && i + 1 < bytes.len() {
                        let next = bytes[i + 1] as char;
                        s.push(match next {
                            'n' => '\n',
                            't' => '\t',
                            'r' => '\r',
                            other => other,
                        });
                        i += 2;
                        col += 2;
                        continue;
                    }
                    if ch == quote {
                        i += 1;
                        col += 1;
                        closed = true;
                        break;
                    }
                    if ch == '\n' {
                        break;
                    }
                    s.push(ch);
                    i += 1;
                    col += 1;
                }
                if !closed {
                    return Err(ConfigError::new(
                        start.0,
                        start.1,
                        "unterminated quoted string",
                    ));
                }
                out.push(Token {
                    kind: TokenKind::Str(s),
                    line: start.0,
                    col: start.1,
                });
            }
            '}' => {
                out.push(Token {
                    kind: TokenKind::RBrace,
                    line,
                    col,
                });
                i += 1;
                col += 1;
            }
            '{' => {
                // A `{placeholder}` such as `{path}` is a single word; a bare
                // `{` opens a block.
                let mut j = i + 1;
                let mut inner = String::new();
                while j < bytes.len() {
                    let ch = bytes[j] as char;
                    if ch == '}' {
                        break;
                    }
                    if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/') {
                        inner.push(ch);
                        j += 1;
                    } else {
                        inner.clear();
                        break;
                    }
                }
                if !inner.is_empty() && j < bytes.len() && bytes[j] == b'}' {
                    let token_col = col;
                    let mut word = format!("{{{inner}}}");
                    col += j - i + 1;
                    i = j + 1;
                    // `{path}/` and `{path}.html` are a single argument.
                    while i < bytes.len() {
                        let ch = bytes[i] as char;
                        if ch.is_whitespace() || matches!(ch, '#' | '{' | '}' | '"' | '\'') {
                            break;
                        }
                        word.push(ch);
                        i += 1;
                        col += 1;
                    }
                    out.push(Token {
                        kind: TokenKind::Word(word),
                        line,
                        col: token_col,
                    });
                } else {
                    out.push(Token {
                        kind: TokenKind::LBrace,
                        line,
                        col,
                    });
                    i += 1;
                    col += 1;
                }
            }
            _ => {
                let start = (line, col);
                let mut s = String::new();
                while i < bytes.len() {
                    let ch = bytes[i] as char;
                    if ch.is_whitespace() || matches!(ch, '#' | '{' | '}' | '"' | '\'') {
                        break;
                    }
                    s.push(ch);
                    i += 1;
                    col += 1;
                }
                if s.is_empty() {
                    return Err(ConfigError::new(
                        line,
                        col,
                        format!("unexpected character `{c}`"),
                    ));
                }
                out.push(Token {
                    kind: TokenKind::Word(s),
                    line: start.0,
                    col: start.1,
                });
            }
        }
    }

    out.push(Token {
        kind: TokenKind::Eof,
        line,
        col,
    });
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_positions_and_placeholders() {
        let tokens = lex("root /srv\n# comment\ntry_files {path} {path}/ /index.html\n").unwrap();
        assert_eq!(tokens[0].text(), Some("root"));
        assert_eq!(tokens[0].line, 1);
        let placeholder = tokens
            .iter()
            .find(|token| token.text() == Some("{path}/"))
            .expect("placeholder token");
        assert_eq!(placeholder.line, 3);
        assert_eq!(placeholder.col, 18);
    }

    #[test]
    fn quoted_strings_keep_spaces() {
        let tokens = lex("cache_control \"public, max-age=3600\"\n").unwrap();
        assert_eq!(tokens[1].text(), Some("public, max-age=3600"));
    }

    #[test]
    fn unterminated_string_reports_position() {
        let err = lex("cache_control \"oops\n").unwrap_err();
        assert_eq!(err.line, 1);
        assert_eq!(err.col, 15);
        assert!(err.message.contains("unterminated"));
    }
}
