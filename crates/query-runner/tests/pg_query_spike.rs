//! `pg_query` builds, parses with the expected Postgres version and deparses a plain
//! select back to itself.

const SQL: &str = "SELECT a FROM t WHERE b = 1";

#[test]
fn parse_then_deparse_gives_the_statement_back() {
    let parsed = pg_query::parse(SQL).expect("valid select parses");
    assert_eq!(parsed.protobuf.version, 170_007);
    let deparsed = parsed.deparse().expect("parsed tree deparses");
    assert_eq!(deparsed, SQL);
}
