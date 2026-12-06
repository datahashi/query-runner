//! Parse-tree classification and reference extraction (tables, columns, stars, functions).

use std::collections::BTreeSet;

use pg_query::ParseResult;
use pg_query::protobuf::{
    ColumnRef, JsonAggConstructor, JsonBehavior, JsonKeyValue, JsonValueExpr, Node, RangeVar,
    SelectStmt, TypeName, WindowDef, node::Node as NodeEnum,
};

use super::functions::check_function_call;
use super::{Deny, Grain, parse};

#[derive(Debug, Clone)]
pub(crate) struct Relation {
    pub(crate) qualified: String,
    pub(crate) alias: String,
    pub(crate) physical: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ColumnAccess {
    pub(crate) table: String,
    pub(crate) name: String,
}

#[derive(Debug, Clone)]
pub(crate) struct StarAccess {
    pub(crate) table: String,
}

#[derive(Debug, Default)]
pub(crate) struct Extracted {
    pub(crate) tables: Vec<String>,
    pub(crate) columns: Vec<ColumnAccess>,
    pub(crate) stars: Vec<StarAccess>,
    pub(crate) functions: Vec<String>,
    /// A FROM item the runner cannot see into (a function call): the statement is denied
    /// once its function calls have been checked.
    pub(crate) unreadable_from: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct Scope {
    pub(crate) default_schema: String,
    pub(crate) ctes: BTreeSet<String>,
    /// The relations of the enclosing queries a subquery can still name, outermost first.
    pub(crate) outer: Vec<Vec<Relation>>,
}

impl Scope {
    pub(crate) fn new(default_schema: &str) -> Self {
        Self {
            default_schema: default_schema.to_owned(),
            ctes: BTreeSet::new(),
            outer: Vec::new(),
        }
    }

    /// The scope of a subquery that can see `rels` as well as what this scope sees.
    fn nested(&self, rels: &[Relation]) -> Self {
        let mut scope = self.clone();
        scope.outer.push(rels.to_vec());
        scope
    }
}

pub(crate) fn parse_single_statement(sql: &str) -> Result<ParseResult, String> {
    let tree = parse::parse_query(sql).map_err(|err| err.to_string())?;
    if tree.protobuf.stmts.len() != 1 {
        return Err("expected a single statement".into());
    }
    Ok(tree)
}

/// Rejects anything other than a single plain `SELECT` or `WITH`, including
/// `SELECT INTO` and data-modifying CTEs.
pub(crate) fn classify_tree(tree: &ParseResult) -> Result<(), Deny> {
    if tree.protobuf.stmts.len() != 1 {
        return Err(Deny::forbidden());
    }
    classify_node(tree.protobuf.stmts[0].stmt.as_deref())
}

fn classify_node(node: Option<&Node>) -> Result<(), Deny> {
    let Some(node) = node else {
        return Ok(());
    };
    match &node.node {
        Some(NodeEnum::RawStmt(raw)) => classify_node(raw.stmt.as_deref()),
        Some(NodeEnum::SelectStmt(select)) => classify_select(select),
        _ => Err(Deny::forbidden()),
    }
}

fn classify_select(select: &SelectStmt) -> Result<(), Deny> {
    if select.into_clause.is_some() {
        return Err(Deny::forbidden());
    }
    if let Some(with_clause) = &select.with_clause {
        for cte_node in &with_clause.ctes {
            if let Some(NodeEnum::CommonTableExpr(cte)) = &cte_node.node {
                classify_node(cte.ctequery.as_deref())?;
            }
        }
    }
    if let Some(larg) = &select.larg {
        classify_select(larg)?;
    }
    if let Some(rarg) = &select.rarg {
        classify_select(rarg)?;
    }
    Ok(())
}

pub(crate) fn extract_tree(tree: &ParseResult, default_schema: &str) -> Result<Extracted, Deny> {
    let mut extracted = Extracted::default();
    let scope = Scope::new(default_schema);
    extract_node(
        tree.protobuf.stmts[0].stmt.as_deref(),
        &scope,
        &mut extracted,
    )?;
    extracted.tables = dedup_preserving_order(extracted.tables);
    Ok(extracted)
}

fn extract_node(node: Option<&Node>, scope: &Scope, extracted: &mut Extracted) -> Result<(), Deny> {
    let Some(node) = node else {
        return Ok(());
    };
    match &node.node {
        Some(NodeEnum::SelectStmt(select)) => extract_select(select, scope, extracted),
        Some(NodeEnum::RawStmt(raw)) => extract_node(raw.stmt.as_deref(), scope, extracted),
        _ => Err(Deny::unresolved()),
    }
}

fn extract_select(
    select: &SelectStmt,
    scope: &Scope,
    extracted: &mut Extracted,
) -> Result<(), Deny> {
    if select.into_clause.is_some() {
        return Err(Deny::forbidden());
    }
    let mut child = scope.clone();
    if let Some(with_clause) = &select.with_clause {
        for cte_node in &with_clause.ctes {
            let Some(NodeEnum::CommonTableExpr(cte)) = &cte_node.node else {
                return Err(Deny::unresolved());
            };
            if cte.ctename.is_empty() {
                return Err(Deny::unresolved());
            }
            child.ctes.insert(cte.ctename.clone());
        }
        for cte_node in &with_clause.ctes {
            if let Some(NodeEnum::CommonTableExpr(cte)) = &cte_node.node {
                extract_node(cte.ctequery.as_deref(), &child, extracted)?;
            }
        }
    }
    if select.larg.is_some() || select.rarg.is_some() {
        if let Some(larg) = &select.larg {
            extract_select(larg, &child, extracted)?;
        }
        if let Some(rarg) = &select.rarg {
            extract_select(rarg, &child, extracted)?;
        }
        return Ok(());
    }
    let mut rels = Vec::new();
    for from_node in &select.from_clause {
        let more = collect_from(from_node, &child, &rels, extracted)?;
        rels.extend(more);
    }
    for part in expr_parts(select) {
        extract_expr(part, &child, &rels, extracted)?;
    }
    Ok(())
}

pub(crate) fn expr_parts(select: &SelectStmt) -> Vec<&Node> {
    let mut parts: Vec<&Node> = Vec::new();
    parts.extend(select.target_list.iter());
    if let Some(node) = select.where_clause.as_deref() {
        parts.push(node);
    }
    if let Some(node) = select.having_clause.as_deref() {
        parts.push(node);
    }
    if let Some(node) = select.limit_offset.as_deref() {
        parts.push(node);
    }
    if let Some(node) = select.limit_count.as_deref() {
        parts.push(node);
    }
    parts.extend(select.distinct_clause.iter());
    parts.extend(select.group_clause.iter());
    parts.extend(select.window_clause.iter());
    parts.extend(select.sort_clause.iter());
    parts.extend(select.locking_clause.iter());
    parts.extend(select.values_lists.iter());
    parts
}

/// The relations a FROM item adds. `prior` holds the items before it in the same FROM, which
/// a LATERAL subquery can name.
fn collect_from(
    node: &Node,
    scope: &Scope,
    prior: &[Relation],
    extracted: &mut Extracted,
) -> Result<Vec<Relation>, Deny> {
    match &node.node {
        Some(NodeEnum::RangeVar(rv)) => {
            let rel = resolve_range_var(rv, scope)?;
            if rel.physical {
                extracted.tables.push(rel.qualified.clone());
            }
            Ok(vec![rel])
        }
        Some(NodeEnum::JoinExpr(join)) => {
            let left_node = join.larg.as_deref().ok_or_else(Deny::unresolved)?;
            let right_node = join.rarg.as_deref().ok_or_else(Deny::unresolved)?;
            let mut rels = collect_from(left_node, scope, prior, extracted)?;
            let before_right = [prior, &rels].concat();
            rels.extend(collect_from(right_node, scope, &before_right, extracted)?);
            if let Some(quals) = join.quals.as_deref() {
                extract_expr(quals, scope, &rels, extracted)?;
            }
            Ok(rels)
        }
        Some(NodeEnum::RangeSubselect(sub)) => {
            if sub.lateral {
                extract_node(sub.subquery.as_deref(), &scope.nested(prior), extracted)?;
            } else {
                extract_node(sub.subquery.as_deref(), scope, extracted)?;
            }
            let alias = sub
                .alias
                .as_ref()
                .map(|a| a.aliasname.clone())
                .unwrap_or_default();
            Ok(vec![Relation {
                qualified: String::new(),
                alias,
                physical: false,
            }])
        }
        Some(NodeEnum::RangeTableSample(_)) => Err(Deny {
            grain: Grain::Value,
            object: None,
            rule: None,
            message: "a sampled table cannot be rewritten".into(),
        }),
        Some(NodeEnum::RangeFunction(range)) => {
            // WHY: the rows a function returns are beyond what the policy sees, so the
            // statement is denied; its calls are still checked so that a forbidden one is
            // named as such.
            for item in &range.functions {
                let Some(NodeEnum::List(list)) = &item.node else {
                    continue;
                };
                if let Some(NodeEnum::FuncCall(call)) =
                    list.items.first().and_then(|n| n.node.as_ref())
                    && let Some(name) = check_function_call(call)?
                {
                    extracted.functions.push(name);
                }
            }
            extracted.unreadable_from = true;
            Ok(Vec::new())
        }
        _ => Err(Deny::unresolved()),
    }
}

pub(crate) fn resolve_range_var(rv: &RangeVar, scope: &Scope) -> Result<Relation, Deny> {
    if rv.relname.is_empty() {
        return Err(Deny::unresolved());
    }
    let alias = rv
        .alias
        .as_ref()
        .filter(|a| !a.aliasname.is_empty())
        .map_or(&rv.relname, |a| &a.aliasname)
        .to_owned();
    if rv.schemaname.is_empty() {
        if scope.ctes.contains(&rv.relname) {
            return Ok(Relation {
                qualified: format!("cte:{}", rv.relname),
                alias,
                physical: false,
            });
        }
        if scope.default_schema.is_empty() {
            return Err(Deny::unresolved());
        }
        return Ok(Relation {
            qualified: format!("{}.{}", scope.default_schema, rv.relname),
            alias,
            physical: true,
        });
    }
    Ok(Relation {
        qualified: format!("{}.{}", rv.schemaname, rv.relname),
        alias,
        physical: true,
    })
}

fn extract_expr(
    node: &Node,
    scope: &Scope,
    rels: &[Relation],
    extracted: &mut Extracted,
) -> Result<(), Deny> {
    let Some(node_enum) = &node.node else {
        return Ok(());
    };
    // WHY: pg_query's built-in node iterator omits some expression subtrees (such
    // as AIndirection.arg). Walking raw-parser expression nodes explicitly and
    // failing closed on unknown variants ensures no column, function, or subquery
    // can hide inside an unvisited node.
    match node_enum {
        NodeEnum::SelectStmt(select) => extract_select(select, &scope.nested(rels), extracted),
        NodeEnum::RawStmt(raw) => extract_expr_opt(raw.stmt.as_deref(), scope, rels, extracted),
        NodeEnum::ColumnRef(col_ref) => add_column_ref(col_ref, scope, rels, extracted),
        NodeEnum::FuncCall(call) => {
            if let Some(name) = check_function_call(call)? {
                extracted.functions.push(name);
            }
            extract_expr_list(&call.args, scope, rels, extracted)?;
            extract_expr_list(&call.agg_order, scope, rels, extracted)?;
            extract_expr_opt(call.agg_filter.as_deref(), scope, rels, extracted)?;
            if let Some(over) = call.over.as_deref() {
                extract_window_def(over, scope, rels, extracted)?;
            }
            Ok(())
        }
        NodeEnum::ResTarget(target) => {
            extract_expr_opt(target.val.as_deref(), scope, rels, extracted)?;
            extract_expr_list(&target.indirection, scope, rels, extracted)
        }
        NodeEnum::AExpr(expr) => {
            extract_expr_opt(expr.lexpr.as_deref(), scope, rels, extracted)?;
            extract_expr_opt(expr.rexpr.as_deref(), scope, rels, extracted)
        }
        NodeEnum::BoolExpr(expr) => extract_expr_list(&expr.args, scope, rels, extracted),
        NodeEnum::SubLink(link) => {
            extract_expr_opt(link.testexpr.as_deref(), scope, rels, extracted)?;
            extract_expr_opt(link.subselect.as_deref(), scope, rels, extracted)
        }
        NodeEnum::TypeCast(cast) => {
            extract_expr_opt(cast.arg.as_deref(), scope, rels, extracted)?;
            if let Some(ty) = cast.type_name.as_ref() {
                extract_type_name(ty, scope, rels, extracted)?;
            }
            Ok(())
        }
        NodeEnum::TypeName(ty) => extract_type_name(ty, scope, rels, extracted),
        NodeEnum::CaseExpr(case) => {
            extract_expr_opt(case.arg.as_deref(), scope, rels, extracted)?;
            extract_expr_list(&case.args, scope, rels, extracted)?;
            extract_expr_opt(case.defresult.as_deref(), scope, rels, extracted)
        }
        NodeEnum::CaseWhen(when) => {
            extract_expr_opt(when.expr.as_deref(), scope, rels, extracted)?;
            extract_expr_opt(when.result.as_deref(), scope, rels, extracted)
        }
        NodeEnum::CoalesceExpr(expr) => extract_expr_list(&expr.args, scope, rels, extracted),
        NodeEnum::NullTest(test) => extract_expr_opt(test.arg.as_deref(), scope, rels, extracted),
        NodeEnum::BooleanTest(test) => {
            extract_expr_opt(test.arg.as_deref(), scope, rels, extracted)
        }
        NodeEnum::AIndirection(ind) => {
            extract_expr_opt(ind.arg.as_deref(), scope, rels, extracted)?;
            extract_expr_list(&ind.indirection, scope, rels, extracted)
        }
        NodeEnum::AIndices(idx) => {
            extract_expr_opt(idx.lidx.as_deref(), scope, rels, extracted)?;
            extract_expr_opt(idx.uidx.as_deref(), scope, rels, extracted)
        }
        NodeEnum::AArrayExpr(arr) => extract_expr_list(&arr.elements, scope, rels, extracted),
        NodeEnum::RowExpr(row) => extract_expr_list(&row.args, scope, rels, extracted),
        NodeEnum::RowCompareExpr(cmp) => {
            extract_expr_list(&cmp.largs, scope, rels, extracted)?;
            extract_expr_list(&cmp.rargs, scope, rels, extracted)
        }
        NodeEnum::MinMaxExpr(expr) => extract_expr_list(&expr.args, scope, rels, extracted),
        NodeEnum::NamedArgExpr(arg) => extract_expr_opt(arg.arg.as_deref(), scope, rels, extracted),
        NodeEnum::FieldSelect(field) => {
            extract_expr_opt(field.arg.as_deref(), scope, rels, extracted)
        }
        NodeEnum::SortBy(sort) => extract_expr_opt(sort.node.as_deref(), scope, rels, extracted),
        NodeEnum::WindowDef(window) => extract_window_def(window, scope, rels, extracted),
        NodeEnum::List(list) => extract_expr_list(&list.items, scope, rels, extracted),
        NodeEnum::GroupingSet(gs) => extract_expr_list(&gs.content, scope, rels, extracted),
        NodeEnum::GroupingFunc(gf) => extract_expr_list(&gf.args, scope, rels, extracted),
        NodeEnum::XmlExpr(xml) => {
            extract_expr_list(&xml.named_args, scope, rels, extracted)?;
            extract_expr_list(&xml.args, scope, rels, extracted)
        }
        NodeEnum::XmlSerialize(xml) => {
            extract_expr_opt(xml.expr.as_deref(), scope, rels, extracted)?;
            if let Some(ty) = xml.type_name.as_ref() {
                extract_type_name(ty, scope, rels, extracted)?;
            }
            Ok(())
        }
        NodeEnum::CollateClause(cc) => extract_expr_opt(cc.arg.as_deref(), scope, rels, extracted),
        NodeEnum::CommonTableExpr(cte) => {
            extract_expr_opt(cte.ctequery.as_deref(), scope, rels, extracted)
        }
        NodeEnum::RangeSubselect(sub) => {
            extract_expr_opt(sub.subquery.as_deref(), scope, rels, extracted)
        }
        NodeEnum::MultiAssignRef(mar) => {
            extract_expr_opt(mar.source.as_deref(), scope, rels, extracted)
        }
        NodeEnum::JsonObjectConstructor(obj) => {
            extract_expr_list(&obj.exprs, scope, rels, extracted)
        }
        NodeEnum::JsonArrayConstructor(arr) => {
            extract_expr_list(&arr.exprs, scope, rels, extracted)
        }
        NodeEnum::JsonArrayQueryConstructor(arr) => {
            extract_expr_opt(arr.query.as_deref(), scope, rels, extracted)
        }
        NodeEnum::JsonKeyValue(kv) => extract_json_key_value(kv, scope, rels, extracted),
        NodeEnum::JsonValueExpr(val) => extract_json_value_expr(val, scope, rels, extracted),
        NodeEnum::JsonIsPredicate(pred) => {
            extract_expr_opt(pred.expr.as_deref(), scope, rels, extracted)
        }
        NodeEnum::JsonObjectAgg(agg) => {
            if let Some(ctor) = agg.constructor.as_deref() {
                extract_json_agg_ctor(ctor, scope, rels, extracted)?;
            }
            if let Some(arg) = agg.arg.as_deref() {
                extract_json_key_value(arg, scope, rels, extracted)?;
            }
            Ok(())
        }
        NodeEnum::JsonArrayAgg(agg) => {
            if let Some(ctor) = agg.constructor.as_deref() {
                extract_json_agg_ctor(ctor, scope, rels, extracted)?;
            }
            if let Some(arg) = agg.arg.as_deref() {
                extract_json_value_expr(arg, scope, rels, extracted)?;
            }
            Ok(())
        }
        NodeEnum::JsonAggConstructor(ctor) => extract_json_agg_ctor(ctor, scope, rels, extracted),
        NodeEnum::JsonFuncExpr(func) => {
            if let Some(item) = func.context_item.as_deref() {
                extract_json_value_expr(item, scope, rels, extracted)?;
            }
            extract_expr_opt(func.pathspec.as_deref(), scope, rels, extracted)?;
            extract_expr_list(&func.passing, scope, rels, extracted)?;
            if let Some(b) = func.on_empty.as_deref() {
                extract_json_behavior(b, scope, rels, extracted)?;
            }
            if let Some(b) = func.on_error.as_deref() {
                extract_json_behavior(b, scope, rels, extracted)?;
            }
            Ok(())
        }
        NodeEnum::JsonArgument(arg) => {
            if let Some(val) = arg.val.as_deref() {
                extract_json_value_expr(val, scope, rels, extracted)?;
            }
            Ok(())
        }
        NodeEnum::JsonParseExpr(parse_expr) => {
            if let Some(val) = parse_expr.expr.as_deref() {
                extract_json_value_expr(val, scope, rels, extracted)?;
            }
            Ok(())
        }
        NodeEnum::JsonScalarExpr(scalar) => {
            extract_expr_opt(scalar.expr.as_deref(), scope, rels, extracted)
        }
        NodeEnum::JsonSerializeExpr(ser) => {
            if let Some(val) = ser.expr.as_deref() {
                extract_json_value_expr(val, scope, rels, extracted)?;
            }
            Ok(())
        }
        NodeEnum::JsonBehavior(b) => extract_json_behavior(b, scope, rels, extracted),
        NodeEnum::AConst(_)
        | NodeEnum::ParamRef(_)
        | NodeEnum::String(_)
        | NodeEnum::Integer(_)
        | NodeEnum::Float(_)
        | NodeEnum::Boolean(_)
        | NodeEnum::BitString(_)
        | NodeEnum::AStar(_)
        | NodeEnum::SqlvalueFunction(_)
        | NodeEnum::SetToDefault(_)
        | NodeEnum::LockingClause(_) => Ok(()),
        _ => Err(Deny::unresolved()),
    }
}

fn extract_expr_list(
    nodes: &[Node],
    scope: &Scope,
    rels: &[Relation],
    extracted: &mut Extracted,
) -> Result<(), Deny> {
    for node in nodes {
        extract_expr(node, scope, rels, extracted)?;
    }
    Ok(())
}

fn extract_expr_opt(
    node: Option<&Node>,
    scope: &Scope,
    rels: &[Relation],
    extracted: &mut Extracted,
) -> Result<(), Deny> {
    if let Some(node) = node {
        extract_expr(node, scope, rels, extracted)?;
    }
    Ok(())
}

fn extract_window_def(
    window: &WindowDef,
    scope: &Scope,
    rels: &[Relation],
    extracted: &mut Extracted,
) -> Result<(), Deny> {
    extract_expr_list(&window.partition_clause, scope, rels, extracted)?;
    extract_expr_list(&window.order_clause, scope, rels, extracted)?;
    extract_expr_opt(window.start_offset.as_deref(), scope, rels, extracted)?;
    extract_expr_opt(window.end_offset.as_deref(), scope, rels, extracted)
}

fn extract_type_name(
    ty: &TypeName,
    scope: &Scope,
    rels: &[Relation],
    extracted: &mut Extracted,
) -> Result<(), Deny> {
    extract_expr_list(&ty.typmods, scope, rels, extracted)
}

fn extract_json_value_expr(
    val: &JsonValueExpr,
    scope: &Scope,
    rels: &[Relation],
    extracted: &mut Extracted,
) -> Result<(), Deny> {
    extract_expr_opt(val.raw_expr.as_deref(), scope, rels, extracted)?;
    extract_expr_opt(val.formatted_expr.as_deref(), scope, rels, extracted)
}

fn extract_json_key_value(
    kv: &JsonKeyValue,
    scope: &Scope,
    rels: &[Relation],
    extracted: &mut Extracted,
) -> Result<(), Deny> {
    extract_expr_opt(kv.key.as_deref(), scope, rels, extracted)?;
    if let Some(val) = kv.value.as_deref() {
        extract_json_value_expr(val, scope, rels, extracted)?;
    }
    Ok(())
}

fn extract_json_agg_ctor(
    ctor: &JsonAggConstructor,
    scope: &Scope,
    rels: &[Relation],
    extracted: &mut Extracted,
) -> Result<(), Deny> {
    extract_expr_list(&ctor.agg_order, scope, rels, extracted)?;
    extract_expr_opt(ctor.agg_filter.as_deref(), scope, rels, extracted)?;
    if let Some(over) = ctor.over.as_deref() {
        extract_window_def(over, scope, rels, extracted)?;
    }
    Ok(())
}

fn extract_json_behavior(
    behavior: &JsonBehavior,
    scope: &Scope,
    rels: &[Relation],
    extracted: &mut Extracted,
) -> Result<(), Deny> {
    extract_expr_opt(behavior.expr.as_deref(), scope, rels, extracted)
}

fn add_column_ref(
    col_ref: &ColumnRef,
    scope: &Scope,
    rels: &[Relation],
    extracted: &mut Extracted,
) -> Result<(), Deny> {
    let mut parts: Vec<&str> = Vec::with_capacity(col_ref.fields.len());
    let mut star = false;
    for field in &col_ref.fields {
        match &field.node {
            Some(NodeEnum::AStar(_)) => star = true,
            Some(NodeEnum::String(s)) => parts.push(&s.sval),
            _ => return Err(Deny::unresolved()),
        }
    }
    if star {
        return add_star(&parts, scope, rels, extracted);
    }
    match parts.as_slice() {
        [name] => add_bare_name(name, scope, rels, extracted),
        [qualifier, col] => {
            let rel = find_in_scope(scope, rels, qualifier)?.ok_or_else(Deny::unresolved)?;
            add_column(rel, col, extracted);
            Ok(())
        }
        [schema, table, col] => {
            extracted.columns.push(ColumnAccess {
                table: format!("{schema}.{table}"),
                name: (*col).to_owned(),
            });
            Ok(())
        }
        _ => Err(Deny::unresolved()),
    }
}

/// A bare name. PostgreSQL reads it as a column of the innermost query level that has one,
/// and failing that as a whole-row reference to a relation of that name (`row_to_json(c)`,
/// `(c).ssn`), moving out a level when neither applies. The runner cannot see which columns
/// a table has, so it checks every reading that could apply, which can only deny more.
fn add_bare_name(
    name: &str,
    scope: &Scope,
    rels: &[Relation],
    extracted: &mut Extracted,
) -> Result<(), Deny> {
    if let Some(rel) = find_rel(rels, name)? {
        add_whole_row(rel, extracted);
        for other in rels.iter().filter(|other| !std::ptr::eq(*other, rel)) {
            add_column(other, name, extracted);
        }
        return Ok(());
    }
    match rels {
        [only] => add_column(only, name, extracted),
        [] if !scope.outer.is_empty() => {}
        _ => return Err(Deny::unresolved()),
    }
    for level in scope.outer.iter().rev() {
        if let Some(rel) = find_rel(level, name)? {
            add_whole_row(rel, extracted);
        }
        for rel in level {
            add_column(rel, name, extracted);
        }
    }
    Ok(())
}

fn add_column(rel: &Relation, name: &str, extracted: &mut Extracted) {
    if rel.physical {
        extracted.columns.push(ColumnAccess {
            table: rel.qualified.clone(),
            name: name.to_owned(),
        });
    }
}

fn add_whole_row(rel: &Relation, extracted: &mut Extracted) {
    if rel.physical {
        extracted.stars.push(StarAccess {
            table: rel.qualified.clone(),
        });
    }
}

fn add_star(
    parts: &[&str],
    scope: &Scope,
    rels: &[Relation],
    extracted: &mut Extracted,
) -> Result<(), Deny> {
    match parts {
        [] => {
            for rel in rels {
                add_whole_row(rel, extracted);
            }
            Ok(())
        }
        [qualifier] => {
            let rel = find_in_scope(scope, rels, qualifier)?.ok_or_else(Deny::unresolved)?;
            add_whole_row(rel, extracted);
            Ok(())
        }
        [schema, table] => {
            extracted.stars.push(StarAccess {
                table: format!("{schema}.{table}"),
            });
            Ok(())
        }
        _ => Err(Deny::unresolved()),
    }
}

/// The relation a qualifier names: the innermost query level that has one wins.
fn find_in_scope<'a>(
    scope: &'a Scope,
    rels: &'a [Relation],
    name: &str,
) -> Result<Option<&'a Relation>, Deny> {
    if let Some(rel) = find_rel(rels, name)? {
        return Ok(Some(rel));
    }
    for level in scope.outer.iter().rev() {
        if let Some(rel) = find_rel(level, name)? {
            return Ok(Some(rel));
        }
    }
    Ok(None)
}

/// The relation in one query level that `name` names; two of them is ambiguous.
fn find_rel<'a>(rels: &'a [Relation], name: &str) -> Result<Option<&'a Relation>, Deny> {
    let mut matched: Option<&Relation> = None;
    // WHY: an alias hides the table's own name, as in PostgreSQL; without one the alias is
    // the table name.
    for rel in rels.iter().filter(|rel| rel.alias == name) {
        if matched.is_some() {
            return Err(Deny::unresolved());
        }
        matched = Some(rel);
    }
    Ok(matched)
}

fn dedup_preserving_order(items: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}
