//! Synchronized wrapper around the bundled Postgres SQL parser and deparser.

use parking_lot::Mutex;
use std::fmt;

use pg_query::ParseResult;

// WHY: libpg_query keeps global parser state inside C; serializing parse and
// deparse calls guarantees concurrent callers never race or corrupt state.
static PARSER_LOCK: Mutex<()> = Mutex::new(());

/// Error returned when SQL cannot be parsed or deparsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

/// Parses a trivial statement to initialize parser state ahead of live traffic.
pub fn warm_parser() -> Result<(), ParseError> {
    parse_query("SELECT 1").map(|_| ())
}

pub(crate) fn parse_query(sql: &str) -> Result<ParseResult, ParseError> {
    let _guard = PARSER_LOCK.lock();
    pg_query::parse(sql).map_err(|err| ParseError(err.to_string()))
}

pub(crate) fn deparse_query(tree: &ParseResult) -> Result<String, ParseError> {
    let _guard = PARSER_LOCK.lock();
    tree.deparse().map_err(|err| ParseError(err.to_string()))
}
