//! Read-only classification of HTTP rules whose result can depend on the current URL path.

use std::io;

use cedar_policy::{
    Authorizer, Context, Decision, Effect, Entities, PolicySet, RestrictedExpression as Expr,
};
use cedar_policy_core::ast::{BinaryOp, Expr as CedarExpr, ExprKind, Literal, UnaryOp};
use dogwood_language::{
    LoweredPolicySet, Value,
    temporal_ast::{AggExprKind, CmpOp, Condition, ConditionKind, NamedArg, Term},
};
use egress_gateway::HttpPathContext;

use crate::{PolicyError, Principal, schema};

#[derive(Debug, Default)]
pub(crate) struct HttpPathRules {
    policies: PolicySet,
    entities: Entities,
    temporal: std::collections::HashMap<String, Condition>,
}

/// Whose decision can read the path of the request being checked.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reader {
    /// This request's own, through `context`.
    Current,
    /// Any decision that finds this request's event in history, with a `context` of its own.
    History,
}

impl HttpPathRules {
    pub(crate) fn from_lowered(lowered: &LoweredPolicySet) -> Result<Self, PolicyError> {
        let entities = lowered
            .cedar_schema()
            .action_entities()
            .map_err(|e| PolicyError::Schema(e.to_string()))?;
        let temporal = lowered
            .temporal_fields()
            .map(|field| (field.id.clone(), field.condition.condition.clone()))
            .collect();
        Ok(Self {
            policies: lowered.as_cedar().clone(),
            entities,
            temporal,
        })
    }

    pub(crate) fn check(&self, principal: &Principal, http: HttpPathContext<'_>) -> io::Result<()> {
        const PATH: &str = "request_path";
        let depends_on_path = || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "HTTP access depends on the request path",
            )
        };
        // History keeps this path, so a rule on any action can read it later.
        let recorded = |condition| reads_path(condition, http, Reader::History);
        if self.temporal.values().any(recorded) {
            return Err(depends_on_path());
        }
        let input = schema::http_input(http, Expr::new_unknown(PATH)).map_err(io::Error::other)?;
        let input = Expr::new_record(input).map_err(io::Error::other)?;
        let fields = self
            .temporal
            .keys()
            .map(|name| (name.clone(), Expr::new_unknown(name)));
        let context = Context::from_pairs(fields.chain(std::iter::once(("input".into(), input))))
            .map_err(io::Error::other)?;
        let action = schema::ActionIdentity::Fixed {
            id: schema::http_action_id(http.websocket),
        };
        let request = cedar_policy::Request::new(
            schema::principal_uid(principal).map_err(io::Error::other)?,
            action.cedar_uid().map_err(io::Error::other)?,
            schema::resource_uid().map_err(io::Error::other)?,
            context,
            None,
        )
        .map_err(io::Error::other)?;
        // Never authorize here. Partial evaluation discards conditions that the known host, method,
        // and other request inputs settle. Dogwood alone issues the subsequent recorded decision.
        let result =
            Authorizer::new().is_authorized_partial(&request, &self.policies, &self.entities);
        // Denied for every path: let the normal gate record and enforce it.
        if result.decision() == Some(Decision::Deny) {
            return Ok(());
        }
        let residuals: Vec<_> = result.nontrivial_residuals().collect();
        // Once one permit applies to every path, only a forbid can change the decision.
        let permitted = result
            .definitely_satisfied()
            .any(|policy| policy.effect() == Effect::Permit)
            || residuals.iter().any(|residual| {
                let condition = residual.as_ref().condition();
                residual.effect() == Effect::Permit
                    && cannot_fail(&condition)
                    && !can_yield(&condition, false)
            });
        for residual in residuals {
            let condition = residual.as_ref().condition();
            let reads_request_path = condition.unknowns().any(|unknown| {
                unknown.name == PATH
                    || self
                        .temporal
                        .get(unknown.name.as_str())
                        .is_some_and(|condition| reads_path(condition, http, Reader::Current))
            });
            // A rule that fails to evaluate denies the request, whatever its effect.
            let settled = cannot_fail(&condition)
                && (!can_yield(&condition, true)
                    || (permitted && residual.effect() == Effect::Permit));
            if reads_request_path && !settled {
                return Err(depends_on_path());
            }
        }
        Ok(())
    }
}

// Whether some path can give the condition this value, judged by its Boolean structure alone.
fn can_yield(expr: &CedarExpr, value: bool) -> bool {
    match expr.expr_kind() {
        ExprKind::Lit(Literal::Bool(b)) => *b == value,
        ExprKind::UnaryApp {
            op: UnaryOp::Not,
            arg,
        } => can_yield(arg, !value),
        ExprKind::And { left, right } if value => can_yield(left, true) && can_yield(right, true),
        ExprKind::Or { left, right } if !value => can_yield(left, false) && can_yield(right, false),
        ExprKind::And { left, right } | ExprKind::Or { left, right } => {
            can_yield(left, value) || can_yield(right, value)
        }
        ExprKind::If {
            test_expr,
            then_expr,
            else_expr,
        } => {
            (can_yield(test_expr, true) && can_yield(then_expr, value))
                || (can_yield(test_expr, false) && can_yield(else_expr, value))
        }
        _ => true,
    }
}

// Every operator here evaluates for each path. Others, such as arithmetic, can fail.
fn cannot_fail(expr: &CedarExpr) -> bool {
    expr.subexpressions().all(|part| {
        matches!(
            part.expr_kind(),
            ExprKind::Lit(_)
                | ExprKind::Unknown(_)
                | ExprKind::Set(_)
                | ExprKind::If { .. }
                | ExprKind::And { .. }
                | ExprKind::Or { .. }
                | ExprKind::Like { .. }
                | ExprKind::UnaryApp {
                    op: UnaryOp::Not,
                    ..
                }
                | ExprKind::BinaryApp {
                    op: BinaryOp::Eq | BinaryOp::Contains,
                    ..
                }
        )
    })
}

// A comparison of known request inputs is fixed even while scanning history. Leave variables,
// aggregates and event fields to Dogwood. They can vary by timepoint or bound assignment.
fn fixed_guard(condition: &Condition, http: HttpPathContext<'_>) -> Option<bool> {
    match &condition.kind {
        ConditionKind::Not { inner } => Some(!fixed_guard(inner, http)?),
        ConditionKind::And { left, right } | ConditionKind::Or { left, right } => {
            let decisive = matches!(condition.kind, ConditionKind::Or { .. });
            let a = fixed_guard(left, http);
            let b = fixed_guard(right, http);
            if a == Some(decisive) || b == Some(decisive) {
                Some(decisive)
            } else {
                Some(a? && b?)
            }
        }
        ConditionKind::Comparison { left, right, op } => {
            let left = known_value(left, http)?;
            let right = known_value(right, http)?;
            Some(match op {
                CmpOp::Eq => left.dom_eq(&right),
                CmpOp::NotEq => !left.dom_eq(&right),
                CmpOp::Lt => left.as_int()? < right.as_int()?,
                CmpOp::Le => left.as_int()? <= right.as_int()?,
                CmpOp::Gt => left.as_int()? > right.as_int()?,
                CmpOp::Ge => left.as_int()? >= right.as_int()?,
            })
        }
        _ => None,
    }
}

fn known_value(term: &Term, http: HttpPathContext<'_>) -> Option<Value> {
    match term {
        Term::String(s) => Some(Value::String(s.clone())),
        Term::Bool(b) => Some(Value::Bool(*b)),
        Term::Integer(n) => Some(Value::Int(*n)),
        Term::ContextField(fields) if fields.len() == 2 && fields[0] == "input" => {
            request_value(&fields[1], http)
        }
        _ => None,
    }
}

fn request_value(field: &str, http: HttpPathContext<'_>) -> Option<Value> {
    Some(match field {
        "host" => Value::String(http.host.to_owned()),
        "method" => Value::String(http.method.to_owned()),
        "port" => Value::Int(http.port.into()),
        "intercepted" => Value::Bool(http.intercepted),
        "body_bytes" if !http.websocket => Value::Int(http.body_bytes.try_into().ok()?),
        _ => return None,
    })
}

// Context references use the deciding request, even inside history operators.
fn reads_path(condition: &Condition, http: HttpPathContext<'_>, reader: Reader) -> bool {
    match &condition.kind {
        ConditionKind::And { left, right }
            if reader == Reader::Current
                && (fixed_guard(left, http) == Some(false)
                    || fixed_guard(right, http) == Some(false)) =>
        {
            false
        }
        ConditionKind::And { left, right }
        | ConditionKind::Or { left, right }
        | ConditionKind::Since { left, right, .. } => {
            reads_path(left, http, reader) || reads_path(right, http, reader)
        }
        ConditionKind::Not { inner: body }
        | ConditionKind::Exists { body, .. }
        | ConditionKind::Formerly { body, .. }
        | ConditionKind::Previous { body, .. } => reads_path(body, http, reader),
        ConditionKind::Predicate(p) => match reader {
            Reader::Current => p
                .args
                .iter()
                .any(|arg| term_reads_path(&arg.value, http, reader)),
            Reader::History => {
                p.namespace == ["Box", "Action"]
                    && p.action == schema::http_action_id(http.websocket)
                    && p.args.iter().any(|arg| {
                        matches!(arg.name.as_str(), "input.path" | "input")
                            && !matches!(arg.value, Term::Wildcard)
                    })
                    && p.args.iter().all(|arg| can_match(arg, http))
            }
        },
        ConditionKind::Comparison { left, right, .. } => {
            term_reads_path(left, http, reader) || term_reads_path(right, http, reader)
        }
        ConditionKind::Tp { .. } => false,
        // These nodes are eliminated by macro expansion before installation.
        ConditionKind::Call(_) | ConditionKind::SigilRef { .. } | ConditionKind::Refine { .. } => {
            true
        }
    }
}

// Only a literal rules this request's event out: the deciding request's context is unknown here.
fn can_match(arg: &NamedArg, http: HttpPathContext<'_>) -> bool {
    let recorded = arg
        .name
        .strip_prefix("input.")
        .and_then(|name| request_value(name, http));
    let expected = match &arg.value {
        Term::ContextField(_) => None,
        value => known_value(value, http),
    };
    recorded
        .zip(expected)
        .is_none_or(|(recorded, expected)| recorded.dom_eq(&expected))
}

fn term_reads_path(term: &Term, http: HttpPathContext<'_>, reader: Reader) -> bool {
    match term {
        Term::ContextField(fields) => {
            reader == Reader::Current && (fields == &["input", "path"] || fields == &["input"])
        }
        Term::Array(terms) => terms.iter().any(|t| term_reads_path(t, http, reader)),
        Term::Arith { left, right, .. } => {
            term_reads_path(left, http, reader) || term_reads_path(right, http, reader)
        }
        Term::Agg(agg) => match &agg.kind {
            AggExprKind::Count { body, .. } | AggExprKind::Sum { body, .. } => {
                reads_path(body, http, reader)
            }
            AggExprKind::Call(_) => true,
        },
        _ => false,
    }
}
