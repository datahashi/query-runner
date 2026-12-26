//! Synchronized wrapper around the bundled Postgres SQL parser and deparser.

use parking_lot::Mutex;
use std::fmt;

use pg_query::ParseResult;
use pg_query::protobuf::Token;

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

/// The number of every `$n` in `sql`, `None` for one too large to read.
///
/// WHY: the lexer finds a placeholder wherever the parse tree puts it, so no node type can be
/// missed, and one written inside a literal or a comment is not one.
pub(crate) fn placeholders(sql: &str) -> Result<Vec<Option<usize>>, ParseError> {
    let _guard = PARSER_LOCK.lock();
    let scanned = pg_query::scan(sql).map_err(|err| ParseError(err.to_string()))?;
    Ok(scanned
        .tokens
        .iter()
        .filter(|token| token.token() == Token::Param)
        .map(|token| {
            let start = usize::try_from(token.start).ok()?;
            let end = usize::try_from(token.end).ok()?;
            sql.get(start..end)?.strip_prefix('$')?.parse().ok()
        })
        .collect())
}

pub(crate) fn deparse_query(tree: &ParseResult) -> Result<String, ParseError> {
    let _guard = PARSER_LOCK.lock();
    tree.deparse().map_err(|err| ParseError(err.to_string()))
}
