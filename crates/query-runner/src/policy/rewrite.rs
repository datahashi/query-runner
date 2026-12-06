//! Base-table subquery rewriting to enforce projected field lists and value predicates.

use pg_query::ParseResult;
use pg_query::protobuf::{
    Alias, JsonAggConstructor, JsonBehavior, JsonKeyValue, JsonValueExpr, Node, RangeSubselect,
    RangeVar, SelectStmt, TypeName, WindowDef, node::Node as NodeEnum,
};
use serde_json::Value;

use super::compile::TableRule;
use super::extract::{Scope, resolve_range_var};
use super::{Deny, Document, Grain, Predicate, ProjectedFields, ValueOp, parse};

struct RewriteContext<'a> {
    doc: &'a Document,
    args: Vec<Value>,
    next_param: usize,
}

/// Rewrites every base-table reference in `tree` that requires column projection
/// or value filtering into a constrained subquery, numbering policy parameters
/// after `caller_args`.
pub(crate) fn rewrite(
    tree: &mut ParseResult,
    doc: &Document,
    caller_args: &[Value],
    default_schema: &str,
) -> Result<(String, Vec<Value>), Deny> {
    let mut ctx = RewriteContext {
        doc,
        args: caller_args.to_vec(),
        next_param: caller_args.len() + 1,
    };
    let scope = Scope::new(default_schema);
    if let Some(raw) = tree.protobuf.stmts.first_mut() {
        rewrite_node(raw.stmt.as_deref_mut(), &scope, &mut ctx)?;
    }
    let sql = parse::deparse_query(tree).map_err(|err| Deny {
        grain: Grain::Value,
        object: None,
        rule: None,
        message: err.to_string(),
    })?;
    Ok((sql, ctx.args))
}

fn rewrite_node(
    node: Option<&mut Node>,
    scope: &Scope,
    ctx: &mut RewriteContext<'_>,
) -> Result<(), Deny> {
    let Some(node) = node else {
        return Ok(());
    };
    match &mut node.node {
        Some(NodeEnum::SelectStmt(select)) => rewrite_select(select, scope, ctx),
        Some(NodeEnum::RawStmt(raw)) => rewrite_node(raw.stmt.as_deref_mut(), scope, ctx),
        _ => Ok(()),
    }
}

fn rewrite_select(
    select: &mut SelectStmt,
    scope: &Scope,
    ctx: &mut RewriteContext<'_>,
) -> Result<(), Deny> {
    let mut child = scope.clone();
    if let Some(with_clause) = &mut select.with_clause {
        for cte_node in &with_clause.ctes {
            if let Some(NodeEnum::CommonTableExpr(cte)) = &cte_node.node {
                child.ctes.insert(cte.ctename.clone());
            }
        }
        for cte_node in &mut with_clause.ctes {
            if let Some(NodeEnum::CommonTableExpr(cte)) = &mut cte_node.node {
                rewrite_node(cte.ctequery.as_deref_mut(), &child, ctx)?;
            }
        }
    }
    if select.larg.is_some() || select.rarg.is_some() {
        if let Some(larg) = select.larg.as_deref_mut() {
            rewrite_select(larg, &child, ctx)?;
        }
        if let Some(rarg) = select.rarg.as_deref_mut() {
            rewrite_select(rarg, &child, ctx)?;
        }
        return Ok(());
    }
    for from_node in &mut select.from_clause {
        if let Some(replacement) = rewrite_from(from_node, &child, ctx)? {
            *from_node = replacement;
        }
    }
    rewrite_nested_selects(select, &child, ctx)
}

fn rewrite_nested_selects(
    select: &mut SelectStmt,
    scope: &Scope,
    ctx: &mut RewriteContext<'_>,
) -> Result<(), Deny> {
    rewrite_expr_list(&mut select.target_list, scope, ctx)?;
    rewrite_expr_opt(select.where_clause.as_deref_mut(), scope, ctx)?;
    rewrite_expr_opt(select.having_clause.as_deref_mut(), scope, ctx)?;
    rewrite_expr_opt(select.limit_offset.as_deref_mut(), scope, ctx)?;
    rewrite_expr_opt(select.limit_count.as_deref_mut(), scope, ctx)?;
    rewrite_expr_list(&mut select.distinct_clause, scope, ctx)?;
    rewrite_expr_list(&mut select.group_clause, scope, ctx)?;
    rewrite_expr_list(&mut select.window_clause, scope, ctx)?;
    rewrite_expr_list(&mut select.sort_clause, scope, ctx)?;
    rewrite_expr_list(&mut select.locking_clause, scope, ctx)?;
    rewrite_expr_list(&mut select.values_lists, scope, ctx)?;
    Ok(())
}

fn rewrite_expr_list(
    nodes: &mut [Node],
    scope: &Scope,
    ctx: &mut RewriteContext<'_>,
) -> Result<(), Deny> {
    for node in nodes {
        rewrite_expr(node, scope, ctx)?;
    }
    Ok(())
}

fn rewrite_expr_opt(
    node: Option<&mut Node>,
    scope: &Scope,
    ctx: &mut RewriteContext<'_>,
) -> Result<(), Deny> {
    if let Some(node) = node {
        rewrite_expr(node, scope, ctx)?;
    }
    Ok(())
}

fn rewrite_window_def(
    window: &mut WindowDef,
    scope: &Scope,
    ctx: &mut RewriteContext<'_>,
) -> Result<(), Deny> {
    rewrite_expr_list(&mut window.partition_clause, scope, ctx)?;
    rewrite_expr_list(&mut window.order_clause, scope, ctx)?;
    rewrite_expr_opt(window.start_offset.as_deref_mut(), scope, ctx)?;
    rewrite_expr_opt(window.end_offset.as_deref_mut(), scope, ctx)?;
    Ok(())
}

fn rewrite_expr(node: &mut Node, scope: &Scope, ctx: &mut RewriteContext<'_>) -> Result<(), Deny> {
    let Some(node_enum) = &mut node.node else {
        return Ok(());
    };
    match node_enum {
        NodeEnum::SelectStmt(select) => rewrite_select(select, scope, ctx),
        NodeEnum::RawStmt(raw) => rewrite_expr_opt(raw.stmt.as_deref_mut(), scope, ctx),
        NodeEnum::ResTarget(target) => {
            rewrite_expr_opt(target.val.as_deref_mut(), scope, ctx)?;
            rewrite_expr_list(&mut target.indirection, scope, ctx)
        }
        NodeEnum::AExpr(expr) => {
            rewrite_expr_opt(expr.lexpr.as_deref_mut(), scope, ctx)?;
            rewrite_expr_opt(expr.rexpr.as_deref_mut(), scope, ctx)
        }
        NodeEnum::BoolExpr(expr) => rewrite_expr_list(&mut expr.args, scope, ctx),
        NodeEnum::SubLink(link) => {
            rewrite_expr_opt(link.testexpr.as_deref_mut(), scope, ctx)?;
            rewrite_expr_opt(link.subselect.as_deref_mut(), scope, ctx)
        }
        NodeEnum::FuncCall(call) => {
            rewrite_expr_list(&mut call.args, scope, ctx)?;
            rewrite_expr_list(&mut call.agg_order, scope, ctx)?;
            rewrite_expr_opt(call.agg_filter.as_deref_mut(), scope, ctx)?;
            if let Some(over) = call.over.as_deref_mut() {
                rewrite_window_def(over, scope, ctx)?;
            }
            Ok(())
        }
        NodeEnum::TypeCast(cast) => {
            rewrite_expr_opt(cast.arg.as_deref_mut(), scope, ctx)?;
            if let Some(ty) = cast.type_name.as_mut() {
                rewrite_type_name(ty, scope, ctx)?;
            }
            Ok(())
        }
        NodeEnum::TypeName(ty) => rewrite_type_name(ty, scope, ctx),
        NodeEnum::CaseExpr(case) => {
            rewrite_expr_opt(case.arg.as_deref_mut(), scope, ctx)?;
            rewrite_expr_list(&mut case.args, scope, ctx)?;
            rewrite_expr_opt(case.defresult.as_deref_mut(), scope, ctx)
        }
        NodeEnum::CaseWhen(when) => {
            rewrite_expr_opt(when.expr.as_deref_mut(), scope, ctx)?;
            rewrite_expr_opt(when.result.as_deref_mut(), scope, ctx)
        }
        NodeEnum::CoalesceExpr(expr) => rewrite_expr_list(&mut expr.args, scope, ctx),
        NodeEnum::NullTest(test) => rewrite_expr_opt(test.arg.as_deref_mut(), scope, ctx),
        NodeEnum::BooleanTest(test) => rewrite_expr_opt(test.arg.as_deref_mut(), scope, ctx),
        NodeEnum::AIndirection(ind) => {
            rewrite_expr_opt(ind.arg.as_deref_mut(), scope, ctx)?;
            rewrite_expr_list(&mut ind.indirection, scope, ctx)
        }
        NodeEnum::AIndices(idx) => {
            rewrite_expr_opt(idx.lidx.as_deref_mut(), scope, ctx)?;
            rewrite_expr_opt(idx.uidx.as_deref_mut(), scope, ctx)
        }
        NodeEnum::AArrayExpr(arr) => rewrite_expr_list(&mut arr.elements, scope, ctx),
        NodeEnum::RowExpr(row) => rewrite_expr_list(&mut row.args, scope, ctx),
        NodeEnum::RowCompareExpr(cmp) => {
            rewrite_expr_list(&mut cmp.largs, scope, ctx)?;
            rewrite_expr_list(&mut cmp.rargs, scope, ctx)
        }
        NodeEnum::MinMaxExpr(expr) => rewrite_expr_list(&mut expr.args, scope, ctx),
        NodeEnum::NamedArgExpr(arg) => rewrite_expr_opt(arg.arg.as_deref_mut(), scope, ctx),
        NodeEnum::FieldSelect(field) => rewrite_expr_opt(field.arg.as_deref_mut(), scope, ctx),
        NodeEnum::SortBy(sort) => rewrite_expr_opt(sort.node.as_deref_mut(), scope, ctx),
        NodeEnum::WindowDef(window) => rewrite_window_def(window, scope, ctx),
        NodeEnum::List(list) => rewrite_expr_list(&mut list.items, scope, ctx),
        NodeEnum::GroupingSet(gs) => rewrite_expr_list(&mut gs.content, scope, ctx),
        NodeEnum::GroupingFunc(gf) => rewrite_expr_list(&mut gf.args, scope, ctx),
        NodeEnum::XmlExpr(xml) => {
            rewrite_expr_list(&mut xml.named_args, scope, ctx)?;
            rewrite_expr_list(&mut xml.args, scope, ctx)
        }
        NodeEnum::XmlSerialize(xml) => {
            rewrite_expr_opt(xml.expr.as_deref_mut(), scope, ctx)?;
            if let Some(ty) = xml.type_name.as_mut() {
                rewrite_type_name(ty, scope, ctx)?;
            }
            Ok(())
        }
        NodeEnum::CollateClause(cc) => rewrite_expr_opt(cc.arg.as_deref_mut(), scope, ctx),
        NodeEnum::CommonTableExpr(cte) => rewrite_expr_opt(cte.ctequery.as_deref_mut(), scope, ctx),
        NodeEnum::RangeSubselect(sub) => rewrite_expr_opt(sub.subquery.as_deref_mut(), scope, ctx),
        NodeEnum::MultiAssignRef(mar) => rewrite_expr_opt(mar.source.as_deref_mut(), scope, ctx),
        NodeEnum::JsonObjectConstructor(obj) => rewrite_expr_list(&mut obj.exprs, scope, ctx),
        NodeEnum::JsonArrayConstructor(arr) => rewrite_expr_list(&mut arr.exprs, scope, ctx),
        NodeEnum::JsonArrayQueryConstructor(arr) => {
            rewrite_expr_opt(arr.query.as_deref_mut(), scope, ctx)
        }
        NodeEnum::JsonKeyValue(kv) => rewrite_json_key_value(kv, scope, ctx),
        NodeEnum::JsonValueExpr(val) => rewrite_json_value_expr(val, scope, ctx),
        NodeEnum::JsonIsPredicate(pred) => rewrite_expr_opt(pred.expr.as_deref_mut(), scope, ctx),
        NodeEnum::JsonObjectAgg(agg) => {
            if let Some(ctor) = agg.constructor.as_deref_mut() {
                rewrite_json_agg_ctor(ctor, scope, ctx)?;
            }
            if let Some(arg) = agg.arg.as_deref_mut() {
                rewrite_json_key_value(arg, scope, ctx)?;
            }
            Ok(())
        }
        NodeEnum::JsonArrayAgg(agg) => {
            if let Some(ctor) = agg.constructor.as_deref_mut() {
                rewrite_json_agg_ctor(ctor, scope, ctx)?;
            }
            if let Some(arg) = agg.arg.as_deref_mut() {
                rewrite_json_value_expr(arg, scope, ctx)?;
            }
            Ok(())
        }
        NodeEnum::JsonAggConstructor(ctor) => rewrite_json_agg_ctor(ctor, scope, ctx),
        NodeEnum::JsonFuncExpr(func) => {
            if let Some(item) = func.context_item.as_deref_mut() {
                rewrite_json_value_expr(item, scope, ctx)?;
            }
            rewrite_expr_opt(func.pathspec.as_deref_mut(), scope, ctx)?;
            rewrite_expr_list(&mut func.passing, scope, ctx)?;
            if let Some(b) = func.on_empty.as_deref_mut() {
                rewrite_json_behavior(b, scope, ctx)?;
            }
            if let Some(b) = func.on_error.as_deref_mut() {
                rewrite_json_behavior(b, scope, ctx)?;
            }
            Ok(())
        }
        NodeEnum::JsonArgument(arg) => {
            if let Some(val) = arg.val.as_deref_mut() {
                rewrite_json_value_expr(val, scope, ctx)?;
            }
            Ok(())
        }
        NodeEnum::JsonParseExpr(parse_expr) => {
            if let Some(val) = parse_expr.expr.as_deref_mut() {
                rewrite_json_value_expr(val, scope, ctx)?;
            }
            Ok(())
        }
        NodeEnum::JsonScalarExpr(scalar) => {
            rewrite_expr_opt(scalar.expr.as_deref_mut(), scope, ctx)
        }
        NodeEnum::JsonSerializeExpr(ser) => {
            if let Some(val) = ser.expr.as_deref_mut() {
                rewrite_json_value_expr(val, scope, ctx)?;
            }
            Ok(())
        }
        NodeEnum::JsonBehavior(b) => rewrite_json_behavior(b, scope, ctx),
        NodeEnum::ColumnRef(_)
        | NodeEnum::AConst(_)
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
        _ => Err(Deny::unenforceable()),
    }
}

fn rewrite_type_name(
    ty: &mut TypeName,
    scope: &Scope,
    ctx: &mut RewriteContext<'_>,
) -> Result<(), Deny> {
    rewrite_expr_list(&mut ty.typmods, scope, ctx)
}

fn rewrite_json_value_expr(
    val: &mut JsonValueExpr,
    scope: &Scope,
    ctx: &mut RewriteContext<'_>,
) -> Result<(), Deny> {
    rewrite_expr_opt(val.raw_expr.as_deref_mut(), scope, ctx)?;
    rewrite_expr_opt(val.formatted_expr.as_deref_mut(), scope, ctx)
}

fn rewrite_json_key_value(
    kv: &mut JsonKeyValue,
    scope: &Scope,
    ctx: &mut RewriteContext<'_>,
) -> Result<(), Deny> {
    rewrite_expr_opt(kv.key.as_deref_mut(), scope, ctx)?;
    if let Some(val) = kv.value.as_deref_mut() {
        rewrite_json_value_expr(val, scope, ctx)?;
    }
    Ok(())
}

fn rewrite_json_agg_ctor(
    ctor: &mut JsonAggConstructor,
    scope: &Scope,
    ctx: &mut RewriteContext<'_>,
) -> Result<(), Deny> {
    rewrite_expr_list(&mut ctor.agg_order, scope, ctx)?;
    rewrite_expr_opt(ctor.agg_filter.as_deref_mut(), scope, ctx)?;
    if let Some(over) = ctor.over.as_deref_mut() {
        rewrite_window_def(over, scope, ctx)?;
    }
    Ok(())
}

fn rewrite_json_behavior(
    behavior: &mut JsonBehavior,
    scope: &Scope,
    ctx: &mut RewriteContext<'_>,
) -> Result<(), Deny> {
    rewrite_expr_opt(behavior.expr.as_deref_mut(), scope, ctx)
}

fn rewrite_from(
    node: &mut Node,
    scope: &Scope,
    ctx: &mut RewriteContext<'_>,
) -> Result<Option<Node>, Deny> {
    match &mut node.node {
        Some(NodeEnum::RangeVar(rv)) => wrap_range_var(rv, scope, ctx),
        Some(NodeEnum::JoinExpr(join)) => {
            let left = join.larg.as_deref_mut().ok_or_else(Deny::unenforceable)?;
            if let Some(repl) = rewrite_from(left, scope, ctx)? {
                *left = repl;
            }
            let right = join.rarg.as_deref_mut().ok_or_else(Deny::unenforceable)?;
            if let Some(repl) = rewrite_from(right, scope, ctx)? {
                *right = repl;
            }
            rewrite_expr_opt(join.quals.as_deref_mut(), scope, ctx)?;
            Ok(None)
        }
        Some(NodeEnum::RangeSubselect(sub)) => {
            rewrite_node(sub.subquery.as_deref_mut(), scope, ctx)?;
            Ok(None)
        }
        _ => Err(Deny::unenforceable()),
    }
}

fn wrap_range_var(
    rv: &RangeVar,
    scope: &Scope,
    ctx: &mut RewriteContext<'_>,
) -> Result<Option<Node>, Deny> {
    let rel = resolve_range_var(rv, scope)?;
    if !rel.physical {
        return Ok(None);
    }
    let Some(rule) = ctx.doc.covering_allow(&rel.qualified) else {
        return Ok(None);
    };
    if !needs_wrap(ctx.doc, &rel.qualified, rule) {
        return Ok(None);
    }
    let (sql, extra) = wrapper_sql(&rel.qualified, ctx.doc, rule, ctx.next_param)?;
    ctx.next_param += extra.len();
    ctx.args.extend(extra);

    let parsed = parse::parse_query(&sql).map_err(|_| Deny::unenforceable())?;
    if parsed.protobuf.stmts.len() != 1 {
        return Err(Deny::unenforceable());
    }
    let raw_stmt = parsed
        .protobuf
        .stmts
        .into_iter()
        .next()
        .ok_or_else(Deny::unenforceable)?;
    let stmt_node = raw_stmt.stmt.ok_or_else(Deny::unenforceable)?;
    let Some(NodeEnum::SelectStmt(sub_select)) = stmt_node.node else {
        return Err(Deny::unenforceable());
    };

    Ok(Some(Node {
        node: Some(NodeEnum::RangeSubselect(Box::new(RangeSubselect {
            lateral: false,
            subquery: Some(Box::new(Node {
                node: Some(NodeEnum::SelectStmt(sub_select)),
            })),
            alias: Some(Alias {
                aliasname: rel.alias,
                colnames: Vec::new(),
            }),
        }))),
    }))
}

fn needs_wrap(doc: &Document, qualified: &str, rule: &TableRule) -> bool {
    match doc.projected_fields(qualified) {
        ProjectedFields::Star => !rule.values_allow.is_empty() || !rule.values_deny.is_empty(),
        ProjectedFields::Columns(_) | ProjectedFields::None => true,
    }
}

fn wrapper_sql(
    qualified: &str,
    doc: &Document,
    rule: &TableRule,
    first_param: usize,
) -> Result<(String, Vec<Value>), Deny> {
    let Some((schema, name)) = qualified.split_once('.') else {
        return Err(Deny::unenforceable());
    };
    let projection = match doc.projected_fields(qualified) {
        ProjectedFields::Star => "*".to_owned(),
        ProjectedFields::Columns(fields) => {
            if fields.is_empty() {
                return Err(Deny::unenforceable());
            }
            fields
                .iter()
                .map(|field| quote_ident(field))
                .collect::<Vec<_>>()
                .join(", ")
        }
        ProjectedFields::None => return Err(Deny::unenforceable()),
    };
    let (where_clause, extra) = value_where(rule, first_param)?;
    let mut sql = format!(
        "SELECT {projection} FROM {}.{}",
        quote_ident(schema),
        quote_ident(name)
    );
    if !where_clause.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&where_clause);
    }
    Ok((sql, extra))
}

fn value_where(rule: &TableRule, first_param: usize) -> Result<(String, Vec<Value>), Deny> {
    let mut parts = Vec::with_capacity(rule.values_allow.len() + rule.values_deny.len());
    let mut extra = Vec::new();
    let mut param = first_param;

    for pred in &rule.values_allow {
        let (clause, arg) = predicate_sql(pred, param)?;
        parts.push(clause);
        if let Some(val) = arg {
            extra.push(val);
            param += 1;
        }
    }
    for pred in &rule.values_deny {
        let dual = deny_dual(pred);
        let (clause, arg) = predicate_sql(&dual, param)?;
        parts.push(clause);
        if let Some(val) = arg {
            extra.push(val);
            param += 1;
        }
    }
    Ok((parts.join(" AND "), extra))
}

fn deny_dual(pred: &Predicate) -> Predicate {
    let op = match pred.op {
        ValueOp::Eq => ValueOp::Ne,
        ValueOp::Ne => ValueOp::Eq,
        ValueOp::In => ValueOp::NotIn,
        ValueOp::NotIn => ValueOp::In,
        ValueOp::IsNull => ValueOp::IsNotNull,
        ValueOp::IsNotNull => ValueOp::IsNull,
    };
    Predicate {
        field: pred.field.clone(),
        op,
        value: pred.value.clone(),
    }
}

fn predicate_sql(pred: &Predicate, param: usize) -> Result<(String, Option<Value>), Deny> {
    let col = quote_ident(&pred.field);
    let placeholder = format!("${param}");
    match pred.op {
        ValueOp::Eq => Ok((format!("{col} = {placeholder}"), Some(pred.value.clone()))),
        ValueOp::Ne => Ok((format!("{col} <> {placeholder}"), Some(pred.value.clone()))),
        ValueOp::In => {
            if !pred.value.is_array() {
                return Err(Deny {
                    grain: Grain::Value,
                    object: None,
                    rule: None,
                    message: "in/not_in value is not a list".into(),
                });
            }
            Ok((
                format!("{col} = ANY({placeholder})"),
                Some(pred.value.clone()),
            ))
        }
        ValueOp::NotIn => {
            if !pred.value.is_array() {
                return Err(Deny {
                    grain: Grain::Value,
                    object: None,
                    rule: None,
                    message: "in/not_in value is not a list".into(),
                });
            }
            Ok((
                format!("NOT ({col} = ANY({placeholder}))"),
                Some(pred.value.clone()),
            ))
        }
        ValueOp::IsNull => Ok((format!("{col} IS NULL"), None)),
        ValueOp::IsNotNull => Ok((format!("{col} IS NOT NULL"), None)),
    }
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}
