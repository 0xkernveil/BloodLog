//! Translate an infallible, pure predicate from the upstream syntax tree.
//! No instructions are emitted unless the complete expression is supported.
//! The compiled VRL program is always retained for the per-event fallback.
use serde_json::{Value as Json, json};
use vrl::parser::{
    self,
    ast::{Container, Expr, Literal, Opcode, QueryTarget, RootExpr, Unary},
};
use vrl::path::{OwnedSegment, PathPrefix};

pub(super) fn lower(source: &str) -> Option<Json> {
    let program = parser::parse(source).ok()?;
    let [single] = program.0.as_slice() else {
        return None;
    };
    let RootExpr::Expr(expr) = single.inner() else {
        return None;
    };
    let mut ops = Vec::new();
    lower_expr(expr.inner(), &mut ops, 0)?;
    (ops.len() <= 256).then_some(Json::Array(ops))
}

fn path(expr: &Expr) -> Option<Json> {
    let Expr::Query(query) = expr else {
        return None;
    };
    if !matches!(
        query.target.inner(),
        QueryTarget::External(PathPrefix::Event)
    ) {
        return None;
    }
    let parts = &query.path.segments;
    if !(1..=64).contains(&parts.len()) {
        return None;
    }
    let mut keys = Vec::with_capacity(parts.len());
    for part in parts {
        let OwnedSegment::Field(key) = part else {
            return None;
        };
        keys.push(Json::String(key.to_string()));
    }
    Some(Json::Array(keys))
}

fn constant(expr: &Expr) -> Option<Json> {
    let Expr::Literal(lit) = expr else {
        return None;
    };
    match lit.inner() {
        Literal::String(s) => Some(json!(s.as_literal_string()?)),
        Literal::RawString(s) => Some(json!(s)),
        Literal::Boolean(b) => Some(json!(b)),
        // VRL compares integer operands via f64. Avoid literals outside
        // the range where adjacent integers have distinct representations.
        Literal::Integer(n) if n.unsigned_abs() < (1u64 << 53) => Some(json!(n)),
        Literal::Null => Some(Json::Null),
        _ => None,
    }
}

fn lower_expr(expr: &Expr, ops: &mut Vec<Json>, depth: usize) -> Option<()> {
    if depth > 64 || ops.len() >= 256 {
        return None;
    }
    match expr {
        Expr::Container(c) => {
            let Container::Group(group) = c.inner() else {
                return None;
            };
            lower_expr(group.0.inner(), ops, depth + 1)?;
        }
        Expr::Op(op) => {
            let lhs = op.0.inner();
            let rhs = op.2.inner();
            match op.1.inner() {
                Opcode::And | Opcode::Or => {
                    lower_expr(lhs, ops, depth + 1)?;
                    lower_expr(rhs, ops, depth + 1)?;
                    ops.push(json!([op.1.as_str()]));
                }
                Opcode::Eq | Opcode::Ne => {
                    ops.push(json!(["eq", path(lhs)?, constant(rhs)?]));
                    if *op.1.inner() == Opcode::Ne {
                        ops.push(json!(["!"]));
                    }
                }
                _ => return None,
            }
        }
        Expr::Unary(unary) => {
            let Unary::Not(not) = unary.inner();
            let (_, arg) = not.inner().clone().take();
            lower_expr(arg.inner(), ops, depth + 1)?;
            ops.push(json!(["!"]));
        }
        Expr::FunctionCall(call) if call.ident.as_deref() == "exists" => {
            let [arg] = call.arguments.as_slice() else {
                return None;
            };
            ops.push(json!(["exists", path(arg.expr.inner())?]));
        }
        _ => return None,
    }
    Some(())
}
