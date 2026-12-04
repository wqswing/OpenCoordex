//! Minimal expression language for workflow edges.
//!
//! The spec deliberately forbids arbitrary code (see `workflow-v1.md` §3):
//! an expression must be statically analysable, readable by an auditor, and
//! replayable. So this module implements exactly the documented subset:
//!
//! ```text
//! expr    := or
//! or      := and ("or" and)*
//! and     := not ("and" not)*
//! not     := "not" not | cmp
//! cmp     := operand (op operand)?          // bare operand = truthiness
//! op      := "==" | "!=" | ">" | ">=" | "<" | "<=" | "in"
//! operand := path | number | string | bool | list
//! path    := ident ("." ident)+
//! list    := "[" (operand ("," operand)*)? "]"
//! ```
//!
//! No function calls, no parentheses, no arithmetic. Anything a workflow needs
//! beyond this belongs in a preceding node, where it is auditable.

use serde_json::Value;

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    List(Vec<Val>),
}

impl Val {
    pub fn from_json(v: &Value) -> Val {
        match v {
            Value::Null => Val::Null,
            Value::Bool(b) => Val::Bool(*b),
            Value::Number(n) => Val::Num(n.as_f64().unwrap_or(0.0)),
            Value::String(s) => Val::Str(s.clone()),
            Value::Array(items) => Val::List(items.iter().map(Val::from_json).collect()),
            Value::Object(_) => Val::Str(v.to_string()),
        }
    }

    fn truthy(&self) -> bool {
        match self {
            Val::Bool(b) => *b,
            Val::Null => false,
            Val::Num(n) => *n != 0.0,
            Val::Str(s) => !s.is_empty(),
            Val::List(l) => !l.is_empty(),
        }
    }

    fn as_num(&self) -> Option<f64> {
        match self {
            Val::Num(n) => Some(*n),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Op {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    In,
}

#[derive(Debug, Clone, PartialEq)]
enum Operand {
    Path(Vec<String>),
    Lit(Val),
    List(Vec<Operand>),
}

#[derive(Debug, Clone, PartialEq)]
enum Ast {
    Or(Box<Ast>, Box<Ast>),
    And(Box<Ast>, Box<Ast>),
    Not(Box<Ast>),
    Cmp(Operand, Op, Operand),
    Bare(Operand),
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Path(Vec<String>),
    Num(f64),
    Str(String),
    Ident(String),
    Op(Op),
    LBracket,
    RBracket,
    Comma,
}

fn lex(src: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();

    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '[' => {
                out.push(Tok::LBracket);
                i += 1;
            }
            ']' => {
                out.push(Tok::RBracket);
                i += 1;
            }
            ',' => {
                out.push(Tok::Comma);
                i += 1;
            }
            '\'' | '"' => {
                let quote = c;
                i += 1;
                let start = i;
                while i < chars.len() && chars[i] != quote {
                    i += 1;
                }
                if i >= chars.len() {
                    return Err("unterminated string literal".into());
                }
                out.push(Tok::Str(chars[start..i].iter().collect()));
                i += 1;
            }
            '=' | '!' | '>' | '<' => {
                let next = chars.get(i + 1).copied();
                let (op, len) = match (c, next) {
                    ('=', Some('=')) => (Op::Eq, 2),
                    ('!', Some('=')) => (Op::Ne, 2),
                    ('>', Some('=')) => (Op::Ge, 2),
                    ('<', Some('=')) => (Op::Le, 2),
                    ('>', _) => (Op::Gt, 1),
                    ('<', _) => (Op::Lt, 1),
                    _ => return Err(format!("unexpected character {c:?}")),
                };
                out.push(Tok::Op(op));
                i += len;
            }
            _ if c.is_ascii_digit()
                || (c == '-' && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit())) =>
            {
                let start = i;
                if c == '-' {
                    i += 1;
                }
                while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                    i += 1;
                }
                let text: String = chars[start..i].iter().collect();
                let n = text
                    .parse::<f64>()
                    .map_err(|_| format!("bad number {text:?}"))?;
                out.push(Tok::Num(n));
            }
            _ if c.is_alphabetic() || c == '_' => {
                let start = i;
                while i < chars.len()
                    && (chars[i].is_alphanumeric() || chars[i] == '_' || chars[i] == '.')
                {
                    i += 1;
                }
                let text: String = chars[start..i].iter().collect();
                let parts: Vec<String> = text.split('.').map(str::to_string).collect();
                if parts.len() > 1 {
                    if parts.iter().any(|p| p.is_empty()) {
                        return Err(format!("bad path {text:?}"));
                    }
                    out.push(Tok::Path(parts));
                } else {
                    out.push(Tok::Ident(text));
                }
            }
            _ => return Err(format!("unexpected character {c:?}")),
        }
    }
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }
    fn eat_ident(&mut self, word: &str) -> bool {
        if let Some(Tok::Ident(s)) = self.peek() {
            if s == word {
                self.pos += 1;
                return true;
            }
        }
        false
    }

    fn parse_or(&mut self) -> Result<Ast, String> {
        let mut left = self.parse_and()?;
        while self.eat_ident("or") {
            let right = self.parse_and()?;
            left = Ast::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Ast, String> {
        let mut left = self.parse_not()?;
        while self.eat_ident("and") {
            let right = self.parse_not()?;
            left = Ast::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Ast, String> {
        if self.eat_ident("not") {
            return Ok(Ast::Not(Box::new(self.parse_not()?)));
        }
        self.parse_cmp()
    }

    fn parse_cmp(&mut self) -> Result<Ast, String> {
        let left = self.parse_operand()?;
        let op = match self.peek() {
            Some(Tok::Op(o)) => Some(o.clone()),
            Some(Tok::Ident(s)) if s == "in" => Some(Op::In),
            _ => None,
        };
        match op {
            None => Ok(Ast::Bare(left)),
            Some(op) => {
                self.next();
                let right = self.parse_operand()?;
                Ok(Ast::Cmp(left, op, right))
            }
        }
    }

    fn parse_operand(&mut self) -> Result<Operand, String> {
        match self.next() {
            Some(Tok::Num(n)) => Ok(Operand::Lit(Val::Num(n))),
            Some(Tok::Str(s)) => Ok(Operand::Lit(Val::Str(s))),
            Some(Tok::Path(p)) => Ok(Operand::Path(p)),
            Some(Tok::Ident(s)) => match s.as_str() {
                "true" => Ok(Operand::Lit(Val::Bool(true))),
                "false" => Ok(Operand::Lit(Val::Bool(false))),
                "null" => Ok(Operand::Lit(Val::Null)),
                // A bare identifier is a one-segment path. That is what makes
                // loop bindings (`item`, `index`) usable without dots; any
                // other unknown name resolves to null, exactly like a missing
                // `nodes.x` path. Static validation still rejects unknown
                // `nodes.*` references, which is where typos matter.
                other => Ok(Operand::Path(vec![other.to_string()])),
            },
            Some(Tok::LBracket) => {
                let mut items = Vec::new();
                if matches!(self.peek(), Some(Tok::RBracket)) {
                    self.next();
                    return Ok(Operand::List(items));
                }
                loop {
                    items.push(self.parse_operand()?);
                    match self.next() {
                        Some(Tok::Comma) => continue,
                        Some(Tok::RBracket) => break,
                        other => return Err(format!("expected , or ] , got {other:?}")),
                    }
                }
                Ok(Operand::List(items))
            }
            other => Err(format!("expected operand, got {other:?}")),
        }
    }
}

fn parse(src: &str) -> Result<Ast, String> {
    let toks = lex(src)?;
    let mut p = Parser { toks, pos: 0 };
    let ast = p.parse_or()?;
    if p.pos != p.toks.len() {
        return Err(format!("trailing tokens at {:?}", p.peek()));
    }
    Ok(ast)
}

fn resolve<F>(operand: &Operand, ctx: &F) -> Result<Val, String>
where
    F: Fn(&[String]) -> Option<Value>,
{
    match operand {
        Operand::Lit(v) => Ok(v.clone()),
        Operand::Path(parts) => match ctx(parts) {
            Some(v) => Ok(Val::from_json(&v)),
            None => Ok(Val::Null),
        },
        Operand::List(items) => {
            let mut out = Vec::new();
            for it in items {
                out.push(resolve(it, ctx)?);
            }
            Ok(Val::List(out))
        }
    }
}

fn compare(l: &Val, op: &Op, r: &Val) -> Result<bool, String> {
    Ok(match op {
        Op::Eq => l == r,
        Op::Ne => l != r,
        Op::In => match r {
            Val::List(items) => items.iter().any(|i| i == l),
            _ => return Err("right side of `in` must be a list".into()),
        },
        _ => {
            if let (Some(a), Some(b)) = (l.as_num(), r.as_num()) {
                match op {
                    Op::Gt => a > b,
                    Op::Ge => a >= b,
                    Op::Lt => a < b,
                    Op::Le => a <= b,
                    _ => unreachable!(),
                }
            } else if let (Val::Str(a), Val::Str(b)) = (l, r) {
                match op {
                    Op::Gt => a > b,
                    Op::Ge => a >= b,
                    Op::Lt => a < b,
                    Op::Le => a <= b,
                    _ => unreachable!(),
                }
            } else {
                return Err(format!("cannot compare {l:?} with {r:?}"));
            }
        }
    })
}

fn eval_ast<F>(ast: &Ast, ctx: &F) -> Result<bool, String>
where
    F: Fn(&[String]) -> Option<Value>,
{
    match ast {
        Ast::Or(a, b) => Ok(eval_ast(a, ctx)? || eval_ast(b, ctx)?),
        Ast::And(a, b) => Ok(eval_ast(a, ctx)? && eval_ast(b, ctx)?),
        Ast::Not(a) => Ok(!eval_ast(a, ctx)?),
        Ast::Cmp(l, op, r) => {
            let lv = resolve(l, ctx)?;
            let rv = resolve(r, ctx)?;
            compare(&lv, op, &rv)
        }
        Ast::Bare(o) => Ok(resolve(o, ctx)?.truthy()),
    }
}

/// Evaluate a condition against a resolver that maps a path (`["nodes", id, …]`)
/// to a JSON value.
pub fn eval_condition<F>(expr: &str, ctx: &F) -> Result<bool, String>
where
    F: Fn(&[String]) -> Option<Value>,
{
    let ast = parse(expr)?;
    eval_ast(&ast, ctx)
}

fn val_to_json(v: &Val) -> Value {
    match v {
        Val::Null => Value::Null,
        Val::Bool(b) => Value::Bool(*b),
        Val::Num(n) => serde_json::Number::from_f64(*n)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        Val::Str(s) => Value::String(s.clone()),
        Val::List(items) => Value::Array(items.iter().map(val_to_json).collect()),
    }
}

fn operand_value<F>(operand: &Operand, ctx: &F) -> Result<Value, String>
where
    F: Fn(&[String]) -> Option<Value>,
{
    match operand {
        Operand::Lit(v) => Ok(val_to_json(v)),
        // A missing path is JSON null, not an error: the caller decides
        // whether "no such value" is acceptable. `loop.over` treats it as a
        // hard failure, but that policy belongs to the executor.
        Operand::Path(parts) => Ok(ctx(parts).unwrap_or(Value::Null)),
        Operand::List(items) => {
            let mut out = Vec::new();
            for item in items {
                out.push(operand_value(item, ctx)?);
            }
            Ok(Value::Array(out))
        }
    }
}

/// Evaluate an expression that must *name a value*, not a predicate.
///
/// `loop.over` is the only caller today: it needs the actual JSON value the
/// path resolves to (normally an array). Anything that is not a bare operand
/// — a comparison, an `and`, a function-shaped expression — is rejected here
/// rather than being coerced through truthiness, because a loop over `true`
/// would be a silently wrong iteration count.
pub fn eval_value<F>(expr: &str, ctx: &F) -> Result<Value, String>
where
    F: Fn(&[String]) -> Option<Value>,
{
    let ast = parse(expr)?;
    match &ast {
        Ast::Bare(operand) => operand_value(operand, ctx),
        _ => Err(format!(
            "expression {expr:?} evaluates to a predicate, not a value"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    fn ctx() -> BTreeMap<String, Value> {
        let mut m = BTreeMap::new();
        m.insert("nodes.assess.outputs.risk".to_string(), json!(0.2));
        m.insert("nodes.extract.outputs.amount".to_string(), json!(12000));
        m.insert("nodes.validate.outputs.matched".to_string(), json!(true));
        m.insert("nodes.g.decision".to_string(), json!("approved"));
        m
    }

    fn run(expr: &str) -> bool {
        let m = ctx();
        eval_condition(expr, &|path: &[String]| m.get(&path.join(".")).cloned())
            .unwrap_or_else(|e| panic!("{expr}: {e}"))
    }

    #[test]
    fn numeric_comparisons() {
        assert!(run("nodes.assess.outputs.risk <= 0.3"));
        assert!(!run("nodes.assess.outputs.risk > 0.3"));
        assert!(run("nodes.extract.outputs.amount > 10000"));
    }

    #[test]
    fn boolean_and_string_logic() {
        assert!(!run(
            "nodes.validate.outputs.matched == true and nodes.extract.outputs.amount <= 10000"
        ));
        assert!(run("nodes.g.decision == 'approved'"));
        assert!(!run("nodes.g.decision == 'rejected'"));
    }

    #[test]
    fn and_or_not_precedence() {
        assert!(run(
            "nodes.g.decision == 'approved' or nodes.g.decision == 'rejected'"
        ));
        // `and` binds tighter than `or`
        assert!(run(
            "nodes.validate.outputs.matched and nodes.extract.outputs.amount > 10000 \
             or nodes.g.decision == 'rejected'"
        ));
        assert!(!run("not nodes.validate.outputs.matched"));
    }

    #[test]
    fn membership() {
        assert!(run("nodes.g.decision in ['approved', 'pending']"));
        assert!(!run("nodes.g.decision in ['rejected']"));
    }

    #[test]
    fn missing_path_is_null_not_error() {
        let m = ctx();
        let r = eval_condition("nodes.unknown.outputs.x == null", &|p: &[String]| {
            m.get(&p.join(".")).cloned()
        });
        assert_eq!(r, Ok(true));
    }
}
