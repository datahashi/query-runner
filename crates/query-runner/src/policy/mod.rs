//! Physical access policy: compilation, statement gating, parse-tree inspection,
//! decision evaluation, and value-constraint query rewriting.

mod compile;
mod decide;
mod enforce;
mod extract;
mod functions;
mod gate;
mod parse;
mod rewrite;

use std::fmt;

use serde::{Deserialize, Serialize};

pub use compile::{
    CompileError, Document, Effect, EffectParseError, Predicate, ProjectedFields, Raw, RawFields,
    RawFunctions, RawPredicate, RawRule, RawTable, RawValues, ValueOp, compile,
};
pub use decide::{Allow, Input, decide};
pub use enforce::{Refusal, enforce};
pub use gate::gate;
pub use parse::{ParseError, warm_parser};

/// The highest `$n` written in `sql`, for a caller that has the statement but not its
/// arguments. Zero when there is none or the text cannot be read.
pub fn highest_placeholder(sql: &str) -> usize {
    parse::placeholders(sql)
        .ok()
        .and_then(|found| found.into_iter().flatten().max())
        .unwrap_or(0)
}

/// Enforcement grain at which a statement was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Grain {
    Table,
    Field,
    Value,
    UnresolvedRef,
    ForbiddenStatement,
}

impl Grain {
    /// Returns the wire-format name of this grain.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Table => "table",
            Self::Field => "field",
            Self::Value => "value",
            Self::UnresolvedRef => "unresolved_ref",
            Self::ForbiddenStatement => "forbidden_statement",
        }
    }
}

impl fmt::Display for Grain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed policy rejection explaining why a statement was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deny {
    pub grain: Grain,
    pub object: Option<String>,
    pub rule: Option<String>,
    pub message: String,
}

impl Deny {
    pub(crate) fn forbidden() -> Self {
        Self {
            grain: Grain::ForbiddenStatement,
            object: None,
            rule: None,
            message: "statement is not a single SELECT or WITH".into(),
        }
    }

    pub(crate) fn unresolved() -> Self {
        Self {
            grain: Grain::UnresolvedRef,
            object: None,
            rule: None,
            message: "unresolved or ambiguous name".into(),
        }
    }

    pub(crate) fn unenforceable() -> Self {
        Self {
            grain: Grain::Value,
            object: None,
            rule: None,
            message: "value constraints cannot be applied safely".into(),
        }
    }
}

impl fmt::Display for Deny {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Deny {}
