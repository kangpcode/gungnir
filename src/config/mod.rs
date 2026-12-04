//! `Gungnirfile` front end: AST, lexer, parser, semantic validator and formatter.

pub mod ast;
pub mod format;
pub mod lexer;
pub mod parser;
pub mod validator;

pub use ast::*;
pub use format::format;
pub use parser::{parse, parse_directives};
pub use validator::validate;

use std::fmt;

/// A configuration error carrying a source position (1-based line and column).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub line: usize,
    pub col: usize,
    pub message: String,
}

impl ConfigError {
    pub fn new(line: usize, col: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            col,
            message: message.into(),
        }
    }

    /// An error that is not tied to a specific position.
    pub fn global(message: impl Into<String>) -> Self {
        Self::new(0, 0, message)
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            write!(f, "{}", self.message)
        } else {
            write!(
                f,
                "line {}, column {}: {}",
                self.line, self.col, self.message
            )
        }
    }
}

impl std::error::Error for ConfigError {}
