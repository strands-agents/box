//! Read-only classification of HTTP rules whose result can depend on the current URL path or method.

use std::collections::BTreeSet;
use std::io;

use cedar_policy::{
    Authorizer, Context, Decision, Effect, Entities, PartialResponse, PolicySet,
    RestrictedExpression as Expr,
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

/// The request input whose value a check leaves open.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Open {
    /// The URL path, which servers can read in more than one way.
    Path,
    /// The method, which a server can take from a header.
    Method,
}

impl Open {
    fn field(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Method => "method",
        }
    }
}

/// What partial evaluation settles for one method, with every history clause left open.
#[derive(PartialEq, Eq)]
struct MethodOutcome {
    decision: Option<Decision>,
    /// Whether a permit applies whatever the history clauses hold.
    permitted: bool,
    /// The rules that fail to evaluate.
    errored: BTreeSet<String>,
    /// The effect and the remaining condition of each rule that a history clause still decides.
    residuals: BTreeSet<(bool, String)>,
    /// The history clauses those conditions read.
    temporal: BTreeSet<String>,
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
        let recorded = |condition| reads_path(condition, http, Reader::History, Open::Path);
        if self.temporal.values().any(recorded) {
            return Err(depends_on_path());
        }
        let result = self.partial(principal, http, Expr::new_unknown(PATH))?;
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
                        .is_some_and(|condition| {
                            reads_path(condition, http, Reader::Current, Open::Path)
                        })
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

    /// Refuse when the decision for `http` at `path` could differ if its method were `named`.
    pub(crate) fn check_method(
        &self,
        principal: &Principal,
        http: HttpPathContext<'_>,
        path: &str,
        named: &str,
    ) -> io::Result<()> {
        let depends_on_method = || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "HTTP access depends on the request method",
            )
        };
        let line = self.method_outcome(principal, http, path)?;
        // Denied as written, whatever a header names: let the normal gate record and enforce it.
        if line.decision == Some(Decision::Deny) {
            return Ok(());
        }
        // A handshake is decided as a connection, and a server that acts on the header runs a
        // request, which the rules for a connection do not decide.
        if http.websocket {
            return Err(depends_on_method());
        }
        // History keeps the method of the request line, so a rule on any action can read it later.
        let recorded = |condition| reads_path(condition, http, Reader::History, Open::Method);
        if self.temporal.values().any(recorded) {
            return Err(depends_on_method());
        }
        let other = HttpPathContext {
            method: named,
            ..http
        };
        let other = self.method_outcome(principal, other, path)?;
        if line.errored != other.errored {
            return Err(depends_on_method());
        }
        // Settled alike for both methods: the normal gate records and enforces that decision.
        if line.decision.is_some() && line.decision == other.decision {
            return Ok(());
        }
        // A history clause decides the rest. It must be the same clause for both methods, and it
        // must not compare an earlier event with the method of this request.
        let compares_method = |name: &String| {
            self.temporal
                .get(name)
                .is_some_and(|condition| reads_path(condition, http, Reader::Current, Open::Method))
        };
        if line != other || line.temporal.iter().any(compares_method) {
            return Err(depends_on_method());
        }
        Ok(())
    }

    fn method_outcome(
        &self,
        principal: &Principal,
        http: HttpPathContext<'_>,
        path: &str,
    ) -> io::Result<MethodOutcome> {
        let result = self.partial(principal, http, Expr::new_string(path.to_string()))?;
        let mut residuals = BTreeSet::new();
        let mut temporal = BTreeSet::new();
        for residual in result.nontrivial_residuals() {
            let condition = residual.as_ref().condition();
            temporal.extend(condition.unknowns().map(|unknown| unknown.name.to_string()));
            residuals.insert((residual.effect() == Effect::Permit, condition.to_string()));
        }
        Ok(MethodOutcome {
            decision: result.decision(),
            permitted: result
                .definitely_satisfied()
                .any(|policy| policy.effect() == Effect::Permit),
            errored: result
                .definitely_errored()
                .map(ToString::to_string)
                .collect(),
            residuals,
            temporal,
        })
    }

    /// Partially evaluate the request rules for `http` with `path`, leaving each history clause open.
    fn partial(
        &self,
        principal: &Principal,
        http: HttpPathContext<'_>,
        path: Expr,
    ) -> io::Result<PartialResponse> {
        let input = schema::http_input(http, path).map_err(io::Error::other)?;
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
        Ok(Authorizer::new().is_authorized_partial(&request, &self.policies, &self.entities))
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
fn fixed_guard(condition: &Condition, http: HttpPathContext<'_>, open: Open) -> Option<bool> {
    match &condition.kind {
        ConditionKind::Not { inner } => Some(!fixed_guard(inner, http, open)?),
        ConditionKind::And { left, right } | ConditionKind::Or { left, right } => {
            let decisive = matches!(condition.kind, ConditionKind::Or { .. });
            let a = fixed_guard(left, http, open);
            let b = fixed_guard(right, http, open);
            if a == Some(decisive) || b == Some(decisive) {
                Some(decisive)
            } else {
                Some(a? && b?)
            }
        }
        ConditionKind::Comparison { left, right, op } => {
            let left = known_value(left, http, open)?;
            let right = known_value(right, http, open)?;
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

fn known_value(term: &Term, http: HttpPathContext<'_>, open: Open) -> Option<Value> {
    match term {
        Term::String(s) => Some(Value::String(s.clone())),
        Term::Bool(b) => Some(Value::Bool(*b)),
        Term::Integer(n) => Some(Value::Int(*n)),
        Term::ContextField(fields) if fields.len() == 2 && fields[0] == "input" => {
            request_value(&fields[1], http, open)
        }
        _ => None,
    }
}

// The open input has no known value: a server can read another one than the request holds.
fn request_value(field: &str, http: HttpPathContext<'_>, open: Open) -> Option<Value> {
    if field == open.field() {
        return None;
    }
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
fn reads_path(
    condition: &Condition,
    http: HttpPathContext<'_>,
    reader: Reader,
    open: Open,
) -> bool {
    match &condition.kind {
        ConditionKind::And { left, right }
            if reader == Reader::Current
                && (fixed_guard(left, http, open) == Some(false)
                    || fixed_guard(right, http, open) == Some(false)) =>
        {
            false
        }
        ConditionKind::And { left, right }
        | ConditionKind::Or { left, right }
        | ConditionKind::Since { left, right, .. } => {
            reads_path(left, http, reader, open) || reads_path(right, http, reader, open)
        }
        ConditionKind::Not { inner: body }
        | ConditionKind::Exists { body, .. }
        | ConditionKind::Formerly { body, .. }
        | ConditionKind::Previous { body, .. } => reads_path(body, http, reader, open),
        ConditionKind::Predicate(p) => match reader {
            Reader::Current => p
                .args
                .iter()
                .any(|arg| term_reads_path(&arg.value, http, reader, open)),
            Reader::History => {
                p.namespace == ["Box", "Action"]
                    && p.action == schema::http_action_id(http.websocket)
                    && p.args.iter().any(|arg| {
                        (arg.name == "input"
                            || arg.name.strip_prefix("input.") == Some(open.field()))
                            && !matches!(arg.value, Term::Wildcard)
                    })
                    && p.args.iter().all(|arg| can_match(arg, http, open))
            }
        },
        ConditionKind::Comparison { left, right, .. } => {
            term_reads_path(left, http, reader, open) || term_reads_path(right, http, reader, open)
        }
        ConditionKind::Tp { .. } => false,
        // These nodes are eliminated by macro expansion before installation.
        ConditionKind::Call(_) | ConditionKind::SigilRef { .. } | ConditionKind::Refine { .. } => {
            true
        }
    }
}

// Only a literal rules this request's event out: the deciding request's context is unknown here.
fn can_match(arg: &NamedArg, http: HttpPathContext<'_>, open: Open) -> bool {
    let recorded = arg
        .name
        .strip_prefix("input.")
        .and_then(|name| request_value(name, http, open));
    let expected = match &arg.value {
        Term::ContextField(_) => None,
        value => known_value(value, http, open),
    };
    recorded
        .zip(expected)
        .is_none_or(|(recorded, expected)| recorded.dom_eq(&expected))
}

fn term_reads_path(term: &Term, http: HttpPathContext<'_>, reader: Reader, open: Open) -> bool {
    match term {
        Term::ContextField(fields) => {
            reader == Reader::Current
                && (fields == &["input", open.field()] || fields == &["input"])
        }
        Term::Array(terms) => terms.iter().any(|t| term_reads_path(t, http, reader, open)),
        Term::Arith { left, right, .. } => {
            term_reads_path(left, http, reader, open) || term_reads_path(right, http, reader, open)
        }
        Term::Agg(agg) => match &agg.kind {
            AggExprKind::Count { body, .. } | AggExprKind::Sum { body, .. } => {
                reads_path(body, http, reader, open)
            }
            AggExprKind::Call(_) => true,
        },
        _ => false,
    }
}
