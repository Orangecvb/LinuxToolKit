//! Pure-Rust, zero-`unsafe`, resource-bounded Lua subset sandbox.
//!
//! Host escape surfaces (`os`, `io`, `package`, `debug`, `require`, `dofile`,
//! `loadfile`, `load`, `loadstring`, `getmetatable`, `setmetatable`,
//! `collectgarbage`, `_G`) are intentionally absent and rejected explicitly.

use crate::error::{AutomationError, Result};
use crate::permissions::Capability;
use ltk_core::{redact_text, CancellationToken};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::{Duration, Instant};

const MAX_PARSE_DEPTH: usize = 64;

/// Blocked identifiers that indicate sandbox escape attempts.
pub const BLOCKED_GLOBALS: &[&str] = &[
    "os",
    "io",
    "package",
    "debug",
    "require",
    "dofile",
    "loadfile",
    "load",
    "loadstring",
    "getfenv",
    "setfenv",
    "getmetatable",
    "setmetatable",
    "collectgarbage",
    "rawget",
    "rawset",
    "rawequal",
    "_G",
];

/// Hard resource limits enforced on every sandbox execution.
#[derive(Debug, Clone)]
pub struct SandboxLimits {
    /// Maximum AST evaluation steps.
    pub max_steps: u64,
    /// Maximum recursion / call-frame depth.
    pub max_call_depth: usize,
    /// Maximum single string length in bytes.
    pub max_string_bytes: usize,
    /// Maximum entries in any single Lua table.
    pub max_table_entries: usize,
    /// Approximate cumulative memory budget in bytes.
    pub max_memory_bytes: usize,
    /// Maximum source length in bytes.
    pub max_source_bytes: usize,
    /// Wall-clock timeout.
    pub timeout: Duration,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            max_steps: 50_000,
            max_call_depth: 32,
            max_string_bytes: 64 * 1024,
            max_table_entries: 1_024,
            max_memory_bytes: 2 * 1024 * 1024,
            max_source_bytes: 64 * 1024,
            timeout: Duration::from_secs(5),
        }
    }
}

/// Result returned from a sandboxed Lua run.
#[derive(Debug, Clone, PartialEq)]
pub struct SandboxOutput {
    /// Return value converted to string (`""` if `nil`).
    pub return_value: String,
    /// Updated workflow variables written via `ctx.set`.
    pub variables: BTreeMap<String, String>,
    /// Redacted log entries emitted via `ctx.log`.
    pub logs: Vec<String>,
    /// Steps consumed.
    pub steps: u64,
}

/// Static scan returning warnings for blocked sandbox identifiers found in source.
pub fn scan_blocked_identifiers(source: &str) -> Vec<String> {
    let tokens = tokenize(source).unwrap_or_default();
    let mut found = Vec::new();
    for tok in tokens {
        if let TokenKind::Ident(name) = tok {
            if BLOCKED_GLOBALS.contains(&name.as_str()) && !found.contains(&name) {
                found.push(name);
            }
        }
    }
    found
}

/// Evaluates `source` inside the bounded Lua subset sandbox.
///
/// `granted_caps` controls only whether optional capability calls are recognized;
/// actual privileged side effects remain forbidden inside the pure evaluator
/// (workflows execute authorized side effects through explicit typed DAG nodes).
pub fn eval_sandbox(
    source: &str,
    initial_vars: &BTreeMap<String, String>,
    granted_caps: &[Capability],
    limits: &SandboxLimits,
    cancel: &CancellationToken,
) -> Result<SandboxOutput> {
    if source.len() > limits.max_source_bytes {
        return Err(AutomationError::Sandbox(format!(
            "script exceeds max source size ({} > {} bytes)",
            source.len(),
            limits.max_source_bytes
        )));
    }
    let tokens = tokenize(source)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    let block = parser.parse_block(&[])?;
    if parser.pos < parser.tokens.len() {
        return Err(AutomationError::Sandbox(format!(
            "unexpected token: {:?}",
            parser.tokens.get(parser.pos)
        )));
    }

    let mut vm = Vm {
        limits: limits.clone(),
        cancel: cancel.clone(),
        deadline: Instant::now() + limits.timeout,
        steps: 0,
        mem_used: 0,
        table_entries_total: 0,
        max_table_entries_total: limits.max_table_entries.saturating_mul(16).max(64),
        depth: 0,
        scopes: vec![BTreeMap::new()],
        vars: initial_vars.clone(),
        logs: Vec::new(),
        granted_caps: granted_caps.to_vec(),
    };
    vm.mem_used = vm
        .vars
        .iter()
        .map(|(k, v)| k.len() + v.len())
        .sum::<usize>();

    match vm.exec_block(&block)? {
        Flow::Return(val) => Ok(SandboxOutput {
            return_value: val_to_output(&val),
            variables: vm.vars,
            logs: vm.logs,
            steps: vm.steps,
        }),
        Flow::Break => Err(AutomationError::Sandbox(
            "unexpected break outside loop".into(),
        )),
        Flow::None => Ok(SandboxOutput {
            return_value: String::new(),
            variables: vm.vars,
            logs: vm.logs,
            steps: vm.steps,
        }),
    }
}

#[derive(Debug, Clone, PartialEq)]
enum TokenKind {
    Ident(String),
    Number(f64),
    Str(String),
    // Keywords
    And,
    Break,
    Do,
    Else,
    ElseIf,
    End,
    False,
    For,
    Function,
    If,
    In,
    Local,
    Nil,
    Not,
    Or,
    Repeat,
    Return,
    Then,
    True,
    Until,
    While,
    // Operators & punctuation
    Plus,
    Minus,
    Star,
    Slash,
    FloorDiv,
    Percent,
    Caret,
    Hash,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Assign,
    Concat,
    Dot,
    Comma,
    Semi,
    Colon,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
}

fn tokenize(src: &str) -> Result<Vec<TokenKind>> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    let max_tokens = 20_000usize;

    while i < bytes.len() {
        if out.len() >= max_tokens {
            return Err(AutomationError::Sandbox("token limit exceeded".into()));
        }
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Comments
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            if bytes.get(i) == Some(&b'[') && bytes.get(i + 1) == Some(&b'[') {
                i += 2;
                let rest = &src[i..];
                if let Some(end) = rest.find("]]") {
                    i += end + 2;
                    continue;
                }
                return Err(AutomationError::Sandbox(
                    "unterminated block comment".into(),
                ));
            }
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Long string [[...]]
        if b == b'[' && bytes.get(i + 1) == Some(&b'[') {
            i += 2;
            let rest = &src[i..];
            let Some(end) = rest.find("]]") else {
                return Err(AutomationError::Sandbox("unterminated long string".into()));
            };
            out.push(TokenKind::Str(rest[..end].to_string()));
            i += end + 2;
            continue;
        }
        // Quoted string
        if b == b'"' || b == b'\'' {
            let quote = b;
            i += 1;
            let mut s = String::new();
            while i < bytes.len() && bytes[i] != quote {
                if bytes[i] == b'\\' {
                    i += 1;
                    let esc = *bytes
                        .get(i)
                        .ok_or_else(|| AutomationError::Sandbox("unterminated escape".into()))?;
                    let ch = match esc {
                        b'n' => '\n',
                        b't' => '\t',
                        b'r' => '\r',
                        b'\\' => '\\',
                        b'"' => '"',
                        b'\'' => '\'',
                        b'0' => '\0',
                        other => other as char,
                    };
                    s.push(ch);
                    i += 1;
                } else {
                    let ch = src[i..]
                        .chars()
                        .next()
                        .ok_or_else(|| AutomationError::Sandbox("invalid utf-8".into()))?;
                    s.push(ch);
                    i += ch.len_utf8();
                }
                if s.len() > 64 * 1024 {
                    return Err(AutomationError::Sandbox("string literal too large".into()));
                }
            }
            if i >= bytes.len() {
                return Err(AutomationError::Sandbox("unterminated string".into()));
            }
            i += 1;
            out.push(TokenKind::Str(s));
            continue;
        }
        // Number
        if b.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let num = src[start..i].parse::<f64>().map_err(|_| {
                AutomationError::Sandbox(format!("invalid number: {}", &src[start..i]))
            })?;
            out.push(TokenKind::Number(num));
            continue;
        }
        // Identifier / keyword
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &src[start..i];
            let tok = match word {
                "and" => TokenKind::And,
                "break" => TokenKind::Break,
                "do" => TokenKind::Do,
                "else" => TokenKind::Else,
                "elseif" => TokenKind::ElseIf,
                "end" => TokenKind::End,
                "false" => TokenKind::False,
                "for" => TokenKind::For,
                "function" => TokenKind::Function,
                "if" => TokenKind::If,
                "in" => TokenKind::In,
                "local" => TokenKind::Local,
                "nil" => TokenKind::Nil,
                "not" => TokenKind::Not,
                "or" => TokenKind::Or,
                "repeat" => TokenKind::Repeat,
                "return" => TokenKind::Return,
                "then" => TokenKind::Then,
                "true" => TokenKind::True,
                "until" => TokenKind::Until,
                "while" => TokenKind::While,
                other => TokenKind::Ident(other.to_string()),
            };
            out.push(tok);
            continue;
        }
        // Two-char ops
        let next = bytes.get(i + 1).copied();
        let two = match (b, next) {
            (b'=', Some(b'=')) => Some(TokenKind::Eq),
            (b'~', Some(b'=')) => Some(TokenKind::Ne),
            (b'<', Some(b'=')) => Some(TokenKind::Le),
            (b'>', Some(b'=')) => Some(TokenKind::Ge),
            (b'.', Some(b'.')) => Some(TokenKind::Concat),
            (b'/', Some(b'/')) => Some(TokenKind::FloorDiv),
            _ => None,
        };
        if let Some(tok) = two {
            out.push(tok);
            i += 2;
            continue;
        }
        let single = match b {
            b'+' => TokenKind::Plus,
            b'-' => TokenKind::Minus,
            b'*' => TokenKind::Star,
            b'/' => TokenKind::Slash,
            b'%' => TokenKind::Percent,
            b'^' => TokenKind::Caret,
            b'#' => TokenKind::Hash,
            b'<' => TokenKind::Lt,
            b'>' => TokenKind::Gt,
            b'=' => TokenKind::Assign,
            b'.' => TokenKind::Dot,
            b',' => TokenKind::Comma,
            b';' => TokenKind::Semi,
            b':' => TokenKind::Colon,
            b'(' => TokenKind::LParen,
            b')' => TokenKind::RParen,
            b'{' => TokenKind::LBrace,
            b'}' => TokenKind::RBrace,
            b'[' => TokenKind::LBracket,
            b']' => TokenKind::RBracket,
            other => {
                return Err(AutomationError::Sandbox(format!(
                    "unexpected character '{}'",
                    other as char
                )));
            }
        };
        out.push(single);
        i += 1;
    }
    Ok(out)
}

#[derive(Debug, Clone)]
enum Stmt {
    Local(String, Expr),
    Assign(Target, Expr),
    Expr(Expr),
    If {
        branches: Vec<(Expr, Vec<Stmt>)>,
        else_branch: Vec<Stmt>,
    },
    While {
        cond: Expr,
        body: Vec<Stmt>,
    },
    Repeat {
        body: Vec<Stmt>,
        until: Expr,
    },
    ForNum {
        var: String,
        start: Expr,
        stop: Expr,
        step: Option<Expr>,
        body: Vec<Stmt>,
    },
    ForIn {
        key: String,
        val: String,
        iter_fn: String,
        table: Expr,
        body: Vec<Stmt>,
    },
    FuncDef {
        is_local: bool,
        name: String,
        params: Vec<String>,
        body: Vec<Stmt>,
    },
    Return(Option<Expr>),
    Break,
    Do(Vec<Stmt>),
}

#[derive(Debug, Clone)]
enum Target {
    Var(String),
    Index(Expr, Expr),
}

#[derive(Debug, Clone)]
enum Expr {
    Nil,
    Bool(bool),
    Num(f64),
    Str(String),
    Var(String),
    Table(Vec<(Option<Expr>, Expr)>),
    Func {
        params: Vec<String>,
        body: Vec<Stmt>,
    },
    Unary(UnaryOp, Box<Expr>),
    Binary(BinaryOp, Box<Expr>, Box<Expr>),
    Index(Box<Expr>, Box<Expr>),
    Call(Box<Expr>, Vec<Expr>),
}

#[derive(Debug, Clone, Copy)]
enum UnaryOp {
    Neg,
    Not,
    Len,
}

#[derive(Debug, Clone, Copy)]
enum BinaryOp {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Concat,
    Add,
    Sub,
    Mul,
    Div,
    FloorDiv,
    Mod,
    Pow,
}

struct Parser {
    tokens: Vec<TokenKind>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn enter_depth(&mut self) -> Result<()> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > MAX_PARSE_DEPTH {
            return Err(AutomationError::Sandbox(format!(
                "syntax nesting depth limit exceeded ({MAX_PARSE_DEPTH})"
            )));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn peek(&self) -> Option<&TokenKind> {
        self.tokens.get(self.pos)
    }

    fn bump(&mut self) -> Option<TokenKind> {
        let tok = self.tokens.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: TokenKind) -> Result<()> {
        match self.bump() {
            Some(tok) if tok == expected => Ok(()),
            other => Err(AutomationError::Sandbox(format!(
                "expected {expected:?}, got {other:?}"
            ))),
        }
    }

    fn expect_ident(&mut self) -> Result<String> {
        match self.bump() {
            Some(TokenKind::Ident(s)) => Ok(s),
            other => Err(AutomationError::Sandbox(format!(
                "expected identifier, got {other:?}"
            ))),
        }
    }

    fn parse_block(&mut self, stops: &[TokenKind]) -> Result<Vec<Stmt>> {
        self.enter_depth()?;
        let res = (|| -> Result<Vec<Stmt>> {
            let mut stmts = Vec::new();
            while let Some(tok) = self.peek() {
                if matches!(tok, TokenKind::Semi) {
                    self.bump();
                    continue;
                }
                if stops.contains(tok) {
                    break;
                }
                stmts.push(self.parse_stmt()?);
            }
            Ok(stmts)
        })();
        self.leave_depth();
        res
    }

    fn parse_stmt(&mut self) -> Result<Stmt> {
        match self.peek().cloned() {
            Some(TokenKind::Local) => {
                self.bump();
                if matches!(self.peek(), Some(TokenKind::Function)) {
                    self.bump();
                    let name = self.expect_ident()?;
                    let (params, body) = self.parse_func_body()?;
                    return Ok(Stmt::FuncDef {
                        is_local: true,
                        name,
                        params,
                        body,
                    });
                }
                let name = self.expect_ident()?;
                let expr = if matches!(self.peek(), Some(TokenKind::Assign)) {
                    self.bump();
                    self.parse_expr()?
                } else {
                    Expr::Nil
                };
                Ok(Stmt::Local(name, expr))
            }
            Some(TokenKind::Function) => {
                self.bump();
                let name = self.expect_ident()?;
                let (params, body) = self.parse_func_body()?;
                Ok(Stmt::FuncDef {
                    is_local: false,
                    name,
                    params,
                    body,
                })
            }
            Some(TokenKind::If) => {
                self.bump();
                let mut branches = Vec::new();
                let cond = self.parse_expr()?;
                self.expect(TokenKind::Then)?;
                let body =
                    self.parse_block(&[TokenKind::ElseIf, TokenKind::Else, TokenKind::End])?;
                branches.push((cond, body));
                while matches!(self.peek(), Some(TokenKind::ElseIf)) {
                    self.bump();
                    let c = self.parse_expr()?;
                    self.expect(TokenKind::Then)?;
                    let b =
                        self.parse_block(&[TokenKind::ElseIf, TokenKind::Else, TokenKind::End])?;
                    branches.push((c, b));
                }
                let else_branch = if matches!(self.peek(), Some(TokenKind::Else)) {
                    self.bump();
                    self.parse_block(&[TokenKind::End])?
                } else {
                    Vec::new()
                };
                self.expect(TokenKind::End)?;
                Ok(Stmt::If {
                    branches,
                    else_branch,
                })
            }
            Some(TokenKind::While) => {
                self.bump();
                let cond = self.parse_expr()?;
                self.expect(TokenKind::Do)?;
                let body = self.parse_block(&[TokenKind::End])?;
                self.expect(TokenKind::End)?;
                Ok(Stmt::While { cond, body })
            }
            Some(TokenKind::Repeat) => {
                self.bump();
                let body = self.parse_block(&[TokenKind::Until])?;
                self.expect(TokenKind::Until)?;
                let until = self.parse_expr()?;
                Ok(Stmt::Repeat { body, until })
            }
            Some(TokenKind::Do) => {
                self.bump();
                let body = self.parse_block(&[TokenKind::End])?;
                self.expect(TokenKind::End)?;
                Ok(Stmt::Do(body))
            }
            Some(TokenKind::For) => {
                self.bump();
                let first = self.expect_ident()?;
                if matches!(self.peek(), Some(TokenKind::Assign)) {
                    self.bump();
                    let start = self.parse_expr()?;
                    self.expect(TokenKind::Comma)?;
                    let stop = self.parse_expr()?;
                    let step = if matches!(self.peek(), Some(TokenKind::Comma)) {
                        self.bump();
                        Some(self.parse_expr()?)
                    } else {
                        None
                    };
                    self.expect(TokenKind::Do)?;
                    let body = self.parse_block(&[TokenKind::End])?;
                    self.expect(TokenKind::End)?;
                    Ok(Stmt::ForNum {
                        var: first,
                        start,
                        stop,
                        step,
                        body,
                    })
                } else {
                    self.expect(TokenKind::Comma)?;
                    let second = self.expect_ident()?;
                    self.expect(TokenKind::In)?;
                    let iter_fn = self.expect_ident()?;
                    self.expect(TokenKind::LParen)?;
                    let table = self.parse_expr()?;
                    self.expect(TokenKind::RParen)?;
                    self.expect(TokenKind::Do)?;
                    let body = self.parse_block(&[TokenKind::End])?;
                    self.expect(TokenKind::End)?;
                    Ok(Stmt::ForIn {
                        key: first,
                        val: second,
                        iter_fn,
                        table,
                        body,
                    })
                }
            }
            Some(TokenKind::Return) => {
                self.bump();
                let expr = match self.peek() {
                    None
                    | Some(
                        TokenKind::End
                        | TokenKind::Else
                        | TokenKind::ElseIf
                        | TokenKind::Until
                        | TokenKind::Semi,
                    ) => None,
                    _ => Some(self.parse_expr()?),
                };
                Ok(Stmt::Return(expr))
            }
            Some(TokenKind::Break) => {
                self.bump();
                Ok(Stmt::Break)
            }
            _ => {
                let lhs = self.parse_postfix()?;
                if matches!(self.peek(), Some(TokenKind::Assign)) {
                    self.bump();
                    let rhs = self.parse_expr()?;
                    let target = match lhs {
                        Expr::Var(name) => Target::Var(name),
                        Expr::Index(obj, key) => Target::Index(*obj, *key),
                        _ => {
                            return Err(AutomationError::Sandbox(
                                "invalid assignment target".into(),
                            ));
                        }
                    };
                    Ok(Stmt::Assign(target, rhs))
                } else {
                    Ok(Stmt::Expr(lhs))
                }
            }
        }
    }

    fn parse_func_body(&mut self) -> Result<(Vec<String>, Vec<Stmt>)> {
        self.expect(TokenKind::LParen)?;
        let mut params = Vec::new();
        while !matches!(self.peek(), Some(TokenKind::RParen)) {
            params.push(self.expect_ident()?);
            if matches!(self.peek(), Some(TokenKind::Comma)) {
                self.bump();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen)?;
        let body = self.parse_block(&[TokenKind::End])?;
        self.expect(TokenKind::End)?;
        Ok((params, body))
    }

    fn parse_expr(&mut self) -> Result<Expr> {
        self.enter_depth()?;
        let res = self.parse_or();
        self.leave_depth();
        res
    }

    fn parse_or(&mut self) -> Result<Expr> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(TokenKind::Or)) {
            self.bump();
            left = Expr::Binary(BinaryOp::Or, Box::new(left), Box::new(self.parse_and()?));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr> {
        let mut left = self.parse_cmp()?;
        while matches!(self.peek(), Some(TokenKind::And)) {
            self.bump();
            left = Expr::Binary(BinaryOp::And, Box::new(left), Box::new(self.parse_cmp()?));
        }
        Ok(left)
    }

    fn parse_cmp(&mut self) -> Result<Expr> {
        let mut left = self.parse_concat()?;
        loop {
            let op = match self.peek() {
                Some(TokenKind::Eq) => BinaryOp::Eq,
                Some(TokenKind::Ne) => BinaryOp::Ne,
                Some(TokenKind::Lt) => BinaryOp::Lt,
                Some(TokenKind::Le) => BinaryOp::Le,
                Some(TokenKind::Gt) => BinaryOp::Gt,
                Some(TokenKind::Ge) => BinaryOp::Ge,
                _ => break,
            };
            self.bump();
            left = Expr::Binary(op, Box::new(left), Box::new(self.parse_concat()?));
        }
        Ok(left)
    }

    fn parse_concat(&mut self) -> Result<Expr> {
        let left = self.parse_add()?;
        if matches!(self.peek(), Some(TokenKind::Concat)) {
            self.bump();
            self.enter_depth()?;
            let right = self.parse_concat();
            self.leave_depth();
            return Ok(Expr::Binary(
                BinaryOp::Concat,
                Box::new(left),
                Box::new(right?),
            ));
        }
        Ok(left)
    }

    fn parse_add(&mut self) -> Result<Expr> {
        let mut left = self.parse_mul()?;
        loop {
            let op = match self.peek() {
                Some(TokenKind::Plus) => BinaryOp::Add,
                Some(TokenKind::Minus) => BinaryOp::Sub,
                _ => break,
            };
            self.bump();
            left = Expr::Binary(op, Box::new(left), Box::new(self.parse_mul()?));
        }
        Ok(left)
    }

    fn parse_mul(&mut self) -> Result<Expr> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                Some(TokenKind::Star) => BinaryOp::Mul,
                Some(TokenKind::Slash) => BinaryOp::Div,
                Some(TokenKind::FloorDiv) => BinaryOp::FloorDiv,
                Some(TokenKind::Percent) => BinaryOp::Mod,
                _ => break,
            };
            self.bump();
            left = Expr::Binary(op, Box::new(left), Box::new(self.parse_unary()?));
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr> {
        match self.peek() {
            Some(TokenKind::Minus) => {
                self.bump();
                self.enter_depth()?;
                let inner = self.parse_unary();
                self.leave_depth();
                Ok(Expr::Unary(UnaryOp::Neg, Box::new(inner?)))
            }
            Some(TokenKind::Not) => {
                self.bump();
                self.enter_depth()?;
                let inner = self.parse_unary();
                self.leave_depth();
                Ok(Expr::Unary(UnaryOp::Not, Box::new(inner?)))
            }
            Some(TokenKind::Hash) => {
                self.bump();
                self.enter_depth()?;
                let inner = self.parse_unary();
                self.leave_depth();
                Ok(Expr::Unary(UnaryOp::Len, Box::new(inner?)))
            }
            _ => self.parse_pow(),
        }
    }

    fn parse_pow(&mut self) -> Result<Expr> {
        let base = self.parse_postfix()?;
        if matches!(self.peek(), Some(TokenKind::Caret)) {
            self.bump();
            let exp = self.parse_unary()?;
            return Ok(Expr::Binary(BinaryOp::Pow, Box::new(base), Box::new(exp)));
        }
        Ok(base)
    }

    fn parse_postfix(&mut self) -> Result<Expr> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek() {
                Some(TokenKind::Dot) => {
                    self.bump();
                    let field = self.expect_ident()?;
                    expr = Expr::Index(Box::new(expr), Box::new(Expr::Str(field)));
                }
                Some(TokenKind::LBracket) => {
                    self.bump();
                    let key = self.parse_expr()?;
                    self.expect(TokenKind::RBracket)?;
                    expr = Expr::Index(Box::new(expr), Box::new(key));
                }
                Some(TokenKind::LParen) => {
                    self.bump();
                    let mut args = Vec::new();
                    while !matches!(self.peek(), Some(TokenKind::RParen)) {
                        args.push(self.parse_expr()?);
                        if matches!(self.peek(), Some(TokenKind::Comma)) {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::RParen)?;
                    expr = Expr::Call(Box::new(expr), args);
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr> {
        match self.bump() {
            Some(TokenKind::Nil) => Ok(Expr::Nil),
            Some(TokenKind::True) => Ok(Expr::Bool(true)),
            Some(TokenKind::False) => Ok(Expr::Bool(false)),
            Some(TokenKind::Number(n)) => Ok(Expr::Num(n)),
            Some(TokenKind::Str(s)) => Ok(Expr::Str(s)),
            Some(TokenKind::Ident(s)) => Ok(Expr::Var(s)),
            Some(TokenKind::LParen) => {
                let inner = self.parse_expr()?;
                self.expect(TokenKind::RParen)?;
                Ok(inner)
            }
            Some(TokenKind::Function) => {
                let (params, body) = self.parse_func_body()?;
                Ok(Expr::Func { params, body })
            }
            Some(TokenKind::LBrace) => {
                let mut entries = Vec::new();
                while !matches!(self.peek(), Some(TokenKind::RBrace)) {
                    if matches!(self.peek(), Some(TokenKind::LBracket)) {
                        self.bump();
                        let k = self.parse_expr()?;
                        self.expect(TokenKind::RBracket)?;
                        self.expect(TokenKind::Assign)?;
                        let v = self.parse_expr()?;
                        entries.push((Some(k), v));
                    } else if matches!(self.peek(), Some(TokenKind::Ident(_)))
                        && matches!(self.tokens.get(self.pos + 1), Some(TokenKind::Assign))
                    {
                        let k = self.expect_ident()?;
                        self.bump();
                        let v = self.parse_expr()?;
                        entries.push((Some(Expr::Str(k)), v));
                    } else {
                        let v = self.parse_expr()?;
                        entries.push((None, v));
                    }
                    if matches!(self.peek(), Some(TokenKind::Comma | TokenKind::Semi)) {
                        self.bump();
                    } else {
                        break;
                    }
                }
                self.expect(TokenKind::RBrace)?;
                Ok(Expr::Table(entries))
            }
            other => Err(AutomationError::Sandbox(format!(
                "unexpected expression token: {other:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
enum Val {
    Nil,
    Bool(bool),
    Num(f64),
    Str(Rc<str>),
    Table(Rc<RefCell<BTreeMap<String, Val>>>),
    Func {
        params: Vec<String>,
        body: Vec<Stmt>,
    },
    Builtin(String),
}

enum Flow {
    None,
    Break,
    Return(Val),
}

struct Vm {
    limits: SandboxLimits,
    cancel: CancellationToken,
    deadline: Instant,
    steps: u64,
    mem_used: usize,
    table_entries_total: usize,
    max_table_entries_total: usize,
    depth: usize,
    scopes: Vec<BTreeMap<String, Val>>,
    vars: BTreeMap<String, String>,
    logs: Vec<String>,
    granted_caps: Vec<Capability>,
}

impl Vm {
    fn tick(&mut self) -> Result<()> {
        if self.cancel.is_cancelled() {
            return Err(AutomationError::Cancelled("lua script cancelled".into()));
        }
        if Instant::now() > self.deadline {
            return Err(AutomationError::Timeout("lua script timed out".into()));
        }
        self.steps = self.steps.saturating_add(1);
        if self.steps > self.limits.max_steps {
            return Err(AutomationError::Sandbox(format!(
                "step limit exceeded ({})",
                self.limits.max_steps
            )));
        }
        Ok(())
    }

    fn charge_mem(&mut self, bytes: usize) -> Result<()> {
        self.mem_used = self.mem_used.saturating_add(bytes);
        if self.mem_used > self.limits.max_memory_bytes {
            return Err(AutomationError::Sandbox(format!(
                "memory limit exceeded ({} bytes)",
                self.limits.max_memory_bytes
            )));
        }
        Ok(())
    }

    fn charge_table_entry(&mut self) -> Result<()> {
        self.table_entries_total = self.table_entries_total.saturating_add(1);
        if self.table_entries_total > self.max_table_entries_total {
            return Err(AutomationError::Sandbox(format!(
                "total table entry limit exceeded ({})",
                self.max_table_entries_total
            )));
        }
        Ok(())
    }

    fn get_var(&self, name: &str) -> Result<Val> {
        if BLOCKED_GLOBALS.contains(&name) {
            return Err(AutomationError::PermissionDenied(format!(
                "sandbox blocks global '{name}'"
            )));
        }
        for scope in self.scopes.iter().rev() {
            if let Some(val) = scope.get(name) {
                return Ok(val.clone());
            }
        }
        if matches!(
            name,
            "type"
                | "tostring"
                | "tonumber"
                | "assert"
                | "error"
                | "ctx"
                | "string"
                | "math"
                | "table"
        ) {
            return Ok(Val::Builtin(format!("global.{name}")));
        }
        Ok(Val::Nil)
    }

    fn set_var(&mut self, name: &str, val: Val) -> Result<()> {
        if BLOCKED_GLOBALS.contains(&name) {
            return Err(AutomationError::PermissionDenied(format!(
                "sandbox blocks global '{name}'"
            )));
        }
        for scope in self.scopes.iter_mut().rev() {
            if scope.contains_key(name) {
                scope.insert(name.to_string(), val);
                return Ok(());
            }
        }
        if let Some(root) = self.scopes.first_mut() {
            root.insert(name.to_string(), val);
        }
        Ok(())
    }

    fn exec_block(&mut self, stmts: &[Stmt]) -> Result<Flow> {
        for stmt in stmts {
            self.tick()?;
            match self.exec_stmt(stmt)? {
                Flow::None => {}
                other => return Ok(other),
            }
        }
        Ok(Flow::None)
    }

    fn exec_stmt(&mut self, stmt: &Stmt) -> Result<Flow> {
        match stmt {
            Stmt::Local(name, expr) => {
                let val = self.eval_expr(expr)?;
                self.charge_mem(
                    name.len()
                        .saturating_add(32)
                        .saturating_add(val_mem_cost(&val)),
                )?;
                if let Some(scope) = self.scopes.last_mut() {
                    scope.insert(name.clone(), val);
                }
                Ok(Flow::None)
            }
            Stmt::Assign(Target::Var(name), expr) => {
                let val = self.eval_expr(expr)?;
                self.set_var(name, val)?;
                Ok(Flow::None)
            }
            Stmt::Assign(Target::Index(obj_expr, key_expr), val_expr) => {
                let key = val_to_key(&self.eval_expr(key_expr)?);
                let val = self.eval_expr(val_expr)?;
                let target = self.eval_expr(obj_expr)?;
                if let Val::Table(rc) = target {
                    let mut map = rc.borrow_mut();
                    let is_new = !map.contains_key(&key);
                    if is_new && map.len() >= self.limits.max_table_entries {
                        return Err(AutomationError::Sandbox(
                            "table entry limit exceeded".into(),
                        ));
                    }
                    if matches!(val, Val::Nil) {
                        map.remove(&key);
                    } else {
                        if is_new {
                            self.charge_table_entry()?;
                        }
                        self.charge_mem(
                            key.len()
                                .saturating_add(val_mem_cost(&val))
                                .saturating_add(32),
                        )?;
                        map.insert(key, val);
                    }
                    return Ok(Flow::None);
                }
                Err(AutomationError::Sandbox(
                    "table assignment target is not a mutable table".into(),
                ))
            }
            Stmt::Expr(expr) => {
                let _ = self.eval_expr(expr)?;
                Ok(Flow::None)
            }
            Stmt::If {
                branches,
                else_branch,
            } => {
                for (cond, body) in branches {
                    if is_truthy(&self.eval_expr(cond)?) {
                        self.scopes.push(BTreeMap::new());
                        let res = self.exec_block(body);
                        self.scopes.pop();
                        return res;
                    }
                }
                self.scopes.push(BTreeMap::new());
                let res = self.exec_block(else_branch);
                self.scopes.pop();
                res
            }
            Stmt::While { cond, body } => {
                while is_truthy(&self.eval_expr(cond)?) {
                    self.tick()?;
                    self.scopes.push(BTreeMap::new());
                    let flow = self.exec_block(body);
                    self.scopes.pop();
                    match flow? {
                        Flow::None => {}
                        Flow::Break => break,
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                    }
                }
                Ok(Flow::None)
            }
            Stmt::Repeat { body, until } => {
                loop {
                    self.tick()?;
                    self.scopes.push(BTreeMap::new());
                    let flow = self.exec_block(body);
                    let done = flow.and_then(|f| match f {
                        Flow::None => self.eval_expr(until).map(|v| (Flow::None, is_truthy(&v))),
                        other => Ok((other, true)),
                    });
                    self.scopes.pop();
                    match done? {
                        (Flow::Return(v), _) => return Ok(Flow::Return(v)),
                        (Flow::Break, _) | (_, true) => break,
                        _ => {}
                    }
                }
                Ok(Flow::None)
            }
            Stmt::ForNum {
                var,
                start,
                stop,
                step,
                body,
            } => {
                let mut cur = as_num(&self.eval_expr(start)?)?;
                let end = as_num(&self.eval_expr(stop)?)?;
                let inc = match step {
                    Some(e) => as_num(&self.eval_expr(e)?)?,
                    None => 1.0,
                };
                if inc == 0.0 {
                    return Err(AutomationError::Sandbox(
                        "for loop step cannot be zero".into(),
                    ));
                }
                while (inc > 0.0 && cur <= end) || (inc < 0.0 && cur >= end) {
                    self.tick()?;
                    let mut scope = BTreeMap::new();
                    scope.insert(var.clone(), Val::Num(cur));
                    self.scopes.push(scope);
                    let flow = self.exec_block(body);
                    self.scopes.pop();
                    match flow? {
                        Flow::None => {}
                        Flow::Break => break,
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                    }
                    cur += inc;
                }
                Ok(Flow::None)
            }
            Stmt::ForIn {
                key,
                val,
                iter_fn,
                table,
                body,
            } => {
                let Val::Table(rc) = self.eval_expr(table)? else {
                    return Err(AutomationError::Sandbox("for-in expects a table".into()));
                };
                let pairs: Vec<(Val, Val)> = {
                    let map = rc.borrow();
                    match iter_fn.as_str() {
                        "ipairs" => {
                            let mut v = Vec::new();
                            let mut idx = 1usize;
                            while let Some(item) = map.get(&idx.to_string()) {
                                self.tick()?;
                                self.charge_mem(32usize.saturating_add(val_mem_cost(item)))?;
                                v.push((Val::Num(idx as f64), item.clone()));
                                idx += 1;
                            }
                            v
                        }
                        "pairs" => {
                            let mut v = Vec::with_capacity(map.len());
                            for (k, item) in map.iter() {
                                self.tick()?;
                                self.charge_mem(
                                    k.len()
                                        .saturating_add(32)
                                        .saturating_add(val_mem_cost(item)),
                                )?;
                                v.push((Val::Str(Rc::from(k.as_str())), item.clone()));
                            }
                            v
                        }
                        other => {
                            return Err(AutomationError::Sandbox(format!(
                                "unsupported iterator '{other}'"
                            )));
                        }
                    }
                };
                for (k, v) in pairs {
                    self.tick()?;
                    let mut scope = BTreeMap::new();
                    scope.insert(key.clone(), k);
                    scope.insert(val.clone(), v);
                    self.scopes.push(scope);
                    let flow = self.exec_block(body);
                    self.scopes.pop();
                    match flow? {
                        Flow::None => {}
                        Flow::Break => break,
                        Flow::Return(r) => return Ok(Flow::Return(r)),
                    }
                }
                Ok(Flow::None)
            }
            Stmt::FuncDef {
                is_local,
                name,
                params,
                body,
            } => {
                let func = Val::Func {
                    params: params.clone(),
                    body: body.clone(),
                };
                if *is_local {
                    if let Some(scope) = self.scopes.last_mut() {
                        scope.insert(name.clone(), func);
                    }
                } else {
                    self.set_var(name, func)?;
                }
                Ok(Flow::None)
            }
            Stmt::Do(body) => {
                self.scopes.push(BTreeMap::new());
                let res = self.exec_block(body);
                self.scopes.pop();
                res
            }
            Stmt::Return(expr) => {
                let val = match expr {
                    Some(e) => self.eval_expr(e)?,
                    None => Val::Nil,
                };
                Ok(Flow::Return(val))
            }
            Stmt::Break => Ok(Flow::Break),
        }
    }

    fn eval_expr(&mut self, expr: &Expr) -> Result<Val> {
        self.tick()?;
        match expr {
            Expr::Nil => Ok(Val::Nil),
            Expr::Bool(b) => Ok(Val::Bool(*b)),
            Expr::Num(n) => Ok(Val::Num(*n)),
            Expr::Str(s) => {
                if s.len() > self.limits.max_string_bytes {
                    return Err(AutomationError::Sandbox("string limit exceeded".into()));
                }
                self.charge_mem(s.len())?;
                Ok(Val::Str(Rc::from(s.as_str())))
            }
            Expr::Var(name) => self.get_var(name),
            Expr::Func { params, body } => Ok(Val::Func {
                params: params.clone(),
                body: body.clone(),
            }),
            Expr::Table(entries) => {
                if entries.len() > self.limits.max_table_entries {
                    return Err(AutomationError::Sandbox(
                        "table entry limit exceeded".into(),
                    ));
                }
                let mut map = BTreeMap::new();
                let mut array_idx = 1usize;
                for (k_opt, v_expr) in entries {
                    let key = match k_opt {
                        Some(k) => val_to_key(&self.eval_expr(k)?),
                        None => {
                            let k = array_idx.to_string();
                            array_idx += 1;
                            k
                        }
                    };
                    let val = self.eval_expr(v_expr)?;
                    self.charge_table_entry()?;
                    self.charge_mem(
                        key.len()
                            .saturating_add(val_mem_cost(&val))
                            .saturating_add(32),
                    )?;
                    map.insert(key, val);
                }
                self.charge_mem(64)?;
                Ok(Val::Table(Rc::new(RefCell::new(map))))
            }
            Expr::Unary(op, inner) => {
                let v = self.eval_expr(inner)?;
                match op {
                    UnaryOp::Neg => Ok(Val::Num(-as_num(&v)?)),
                    UnaryOp::Not => Ok(Val::Bool(!is_truthy(&v))),
                    UnaryOp::Len => match v {
                        Val::Str(s) => Ok(Val::Num(s.len() as f64)),
                        Val::Table(rc) => {
                            let t = rc.borrow();
                            let mut n = 0usize;
                            while t.contains_key(&(n + 1).to_string()) {
                                n += 1;
                            }
                            Ok(Val::Num(n as f64))
                        }
                        _ => Err(AutomationError::Sandbox(
                            "length operator requires string or table".into(),
                        )),
                    },
                }
            }
            Expr::Binary(op, l_expr, r_expr) => {
                if matches!(op, BinaryOp::And) {
                    let l = self.eval_expr(l_expr)?;
                    return if is_truthy(&l) {
                        self.eval_expr(r_expr)
                    } else {
                        Ok(l)
                    };
                }
                if matches!(op, BinaryOp::Or) {
                    let l = self.eval_expr(l_expr)?;
                    return if is_truthy(&l) {
                        Ok(l)
                    } else {
                        self.eval_expr(r_expr)
                    };
                }
                let l = self.eval_expr(l_expr)?;
                let r = self.eval_expr(r_expr)?;
                match op {
                    BinaryOp::Add => Ok(Val::Num(as_num(&l)? + as_num(&r)?)),
                    BinaryOp::Sub => Ok(Val::Num(as_num(&l)? - as_num(&r)?)),
                    BinaryOp::Mul => Ok(Val::Num(as_num(&l)? * as_num(&r)?)),
                    BinaryOp::Div => Ok(Val::Num(as_num(&l)? / as_num(&r)?)),
                    BinaryOp::FloorDiv => Ok(Val::Num((as_num(&l)? / as_num(&r)?).floor())),
                    BinaryOp::Mod => Ok(Val::Num(as_num(&l)? % as_num(&r)?)),
                    BinaryOp::Pow => Ok(Val::Num(as_num(&l)?.powf(as_num(&r)?))),
                    BinaryOp::Concat => {
                        let out = format!("{}{}", val_to_output(&l), val_to_output(&r));
                        if out.len() > self.limits.max_string_bytes {
                            return Err(AutomationError::Sandbox("string limit exceeded".into()));
                        }
                        self.charge_mem(out.len())?;
                        Ok(Val::Str(Rc::from(out)))
                    }
                    BinaryOp::Eq => Ok(Val::Bool(val_eq(&l, &r))),
                    BinaryOp::Ne => Ok(Val::Bool(!val_eq(&l, &r))),
                    BinaryOp::Lt => Ok(Val::Bool(val_cmp(&l, &r)? < 0)),
                    BinaryOp::Le => Ok(Val::Bool(val_cmp(&l, &r)? <= 0)),
                    BinaryOp::Gt => Ok(Val::Bool(val_cmp(&l, &r)? > 0)),
                    BinaryOp::Ge => Ok(Val::Bool(val_cmp(&l, &r)? >= 0)),
                    BinaryOp::And | BinaryOp::Or => Ok(Val::Nil),
                }
            }
            Expr::Index(obj_expr, key_expr) => {
                let obj = self.eval_expr(obj_expr)?;
                let key = val_to_key(&self.eval_expr(key_expr)?);
                match obj {
                    Val::Table(rc) => Ok(rc.borrow().get(&key).cloned().unwrap_or(Val::Nil)),
                    Val::Builtin(prefix) => {
                        if prefix == "global.math" && key == "pi" {
                            return Ok(Val::Num(std::f64::consts::PI));
                        }
                        if prefix == "global.math" && key == "huge" {
                            return Ok(Val::Num(f64::INFINITY));
                        }
                        Ok(Val::Builtin(format!("{prefix}.{key}")))
                    }
                    _ => Err(AutomationError::Sandbox(
                        "attempt to index non-table value".into(),
                    )),
                }
            }
            Expr::Call(callee_expr, arg_exprs) => {
                let callee = self.eval_expr(callee_expr)?;
                let mut args = Vec::with_capacity(arg_exprs.len());
                for a in arg_exprs {
                    args.push(self.eval_expr(a)?);
                }
                match callee {
                    Val::Func { params, body } => {
                        if self.depth >= self.limits.max_call_depth {
                            return Err(AutomationError::Sandbox(format!(
                                "call depth limit exceeded ({})",
                                self.limits.max_call_depth
                            )));
                        }
                        self.depth += 1;
                        let mut frame = BTreeMap::new();
                        for (i, p) in params.iter().enumerate() {
                            frame.insert(p.clone(), args.get(i).cloned().unwrap_or(Val::Nil));
                        }
                        self.scopes.push(frame);
                        let res = self.exec_block(&body);
                        self.scopes.pop();
                        self.depth -= 1;
                        match res? {
                            Flow::Return(v) => Ok(v),
                            _ => Ok(Val::Nil),
                        }
                    }
                    Val::Builtin(name) => self.call_builtin(&name, &args),
                    _ => Err(AutomationError::Sandbox(
                        "attempt to call non-function".into(),
                    )),
                }
            }
        }
    }

    fn call_builtin(&mut self, name: &str, args: &[Val]) -> Result<Val> {
        let first = args.first().cloned().unwrap_or(Val::Nil);
        match name {
            "global.type" => Ok(Val::Str(Rc::from(match first {
                Val::Nil => "nil",
                Val::Bool(_) => "boolean",
                Val::Num(_) => "number",
                Val::Str(_) => "string",
                Val::Table(_) => "table",
                Val::Func { .. } | Val::Builtin(_) => "function",
            }))),
            "global.tostring" => Ok(Val::Str(Rc::from(val_to_output(&first)))),
            "global.tonumber" => match first {
                Val::Num(n) => Ok(Val::Num(n)),
                Val::Str(s) => Ok(s.trim().parse::<f64>().map(Val::Num).unwrap_or(Val::Nil)),
                _ => Ok(Val::Nil),
            },
            "global.assert" => {
                if is_truthy(&first) {
                    Ok(first)
                } else {
                    let msg = args
                        .get(1)
                        .map(val_to_output)
                        .unwrap_or_else(|| "assertion failed".into());
                    Err(AutomationError::Sandbox(msg))
                }
            }
            "global.error" => Err(AutomationError::Sandbox(val_to_output(&first))),
            // Context bridge
            "global.ctx.get" => {
                let k = val_to_output(&first);
                Ok(self
                    .vars
                    .get(&k)
                    .map(|s| Val::Str(Rc::from(s.as_str())))
                    .unwrap_or(Val::Nil))
            }
            "global.ctx.set" => {
                let k = val_to_output(&first);
                let v = args.get(1).map(val_to_output).unwrap_or_default();
                if k.len() > 128 || v.len() > self.limits.max_string_bytes {
                    return Err(AutomationError::Sandbox(
                        "ctx variable size limit exceeded".into(),
                    ));
                }
                self.charge_mem(k.len() + v.len())?;
                self.vars.insert(k, v);
                Ok(Val::Nil)
            }
            "global.ctx.log" => {
                if self.logs.len() >= 128 {
                    return Err(AutomationError::Sandbox("log entry limit exceeded".into()));
                }
                self.logs.push(redact_text(&val_to_output(&first)));
                Ok(Val::Nil)
            }
            // Dangerous capabilities explicitly denied inside pure sandbox evaluator
            "global.ctx.http_get" | "global.ctx.http_post" => {
                let _ = self.granted_caps.contains(&Capability::Network);
                Err(AutomationError::PermissionDenied(
                    "network calls are disabled inside Lua sandbox; use an authorized http_request workflow node".into(),
                ))
            }
            "global.ctx.file_write" => {
                let _ = self.granted_caps.contains(&Capability::FileWrite);
                Err(AutomationError::PermissionDenied(
                    "file writes are disabled inside Lua sandbox; use an authorized file_write workflow node".into(),
                ))
            }
            "global.ctx.exec" => {
                let _ = self.granted_caps.contains(&Capability::CommandExec);
                Err(AutomationError::PermissionDenied(
                    "command execution is disabled inside Lua sandbox; use an authorized command_exec workflow node".into(),
                ))
            }
            // Safe string stdlib
            "global.string.len" => Ok(Val::Num(val_to_output(&first).len() as f64)),
            "global.string.upper" => {
                let out = val_to_output(&first).to_uppercase();
                if out.len() > self.limits.max_string_bytes {
                    return Err(AutomationError::Sandbox(
                        "string.upper limit exceeded".into(),
                    ));
                }
                self.charge_mem(out.len())?;
                Ok(Val::Str(Rc::from(out)))
            }
            "global.string.lower" => {
                let out = val_to_output(&first).to_lowercase();
                if out.len() > self.limits.max_string_bytes {
                    return Err(AutomationError::Sandbox(
                        "string.lower limit exceeded".into(),
                    ));
                }
                self.charge_mem(out.len())?;
                Ok(Val::Str(Rc::from(out)))
            }
            "global.string.trim" => Ok(Val::Str(Rc::from(val_to_output(&first).trim()))),
            "global.string.sub" => {
                let s = val_to_output(&first);
                let chars: Vec<char> = s.chars().collect();
                let len = chars.len() as i128;
                let parse_idx = |arg: Option<&Val>, default: i128| -> Result<i128> {
                    match arg {
                        None => Ok(default),
                        Some(v) => {
                            let n = as_num(v)?;
                            if !n.is_finite() {
                                return Err(AutomationError::Sandbox(
                                    "string.sub index must be finite".into(),
                                ));
                            }
                            Ok(n.trunc().clamp(i128::MIN as f64, i128::MAX as f64) as i128)
                        }
                    }
                };
                let start_i = parse_idx(args.get(1), 1)?;
                let end_i = parse_idx(args.get(2), len)?;
                let start_pos = if start_i < 0 {
                    len.saturating_add(start_i)
                } else {
                    start_i.saturating_sub(1)
                }
                .max(0);
                let end_excl = if end_i < 0 {
                    len.saturating_add(end_i).saturating_add(1)
                } else {
                    end_i
                }
                .clamp(0, len);
                if start_pos >= end_excl {
                    return Ok(Val::Str(Rc::from("")));
                }
                let s_idx = start_pos.min(len) as usize;
                let e_idx = end_excl as usize;
                Ok(Val::Str(Rc::from(
                    chars[s_idx..e_idx].iter().collect::<String>(),
                )))
            }
            "global.string.rep" => {
                let s = val_to_output(&first);
                let n = args
                    .get(1)
                    .and_then(|v| as_num(v).ok())
                    .unwrap_or(0.0)
                    .max(0.0) as usize;
                if s.len().saturating_mul(n) > self.limits.max_string_bytes {
                    return Err(AutomationError::Sandbox("string.rep limit exceeded".into()));
                }
                self.charge_mem(s.len().saturating_mul(n))?;
                Ok(Val::Str(Rc::from(s.repeat(n))))
            }
            "global.string.find" => {
                let hay = val_to_output(&first);
                let needle = args.get(1).map(val_to_output).unwrap_or_default();
                Ok(hay
                    .find(&needle)
                    .map(|idx| Val::Num((idx + 1) as f64))
                    .unwrap_or(Val::Nil))
            }
            "global.string.gsub" => {
                let hay = val_to_output(&first);
                let from = args.get(1).map(val_to_output).unwrap_or_default();
                let to = args.get(2).map(val_to_output).unwrap_or_default();
                if from.is_empty() {
                    return Err(AutomationError::Sandbox(
                        "string.gsub pattern cannot be empty".into(),
                    ));
                }
                let mut out = String::new();
                let mut rest = hay.as_str();
                while let Some(pos) = rest.find(&from) {
                    self.tick()?;
                    let prefix = &rest[..pos];
                    let projected = out
                        .len()
                        .saturating_add(prefix.len())
                        .saturating_add(to.len());
                    if projected > self.limits.max_string_bytes {
                        return Err(AutomationError::Sandbox(
                            "string.gsub limit exceeded".into(),
                        ));
                    }
                    out.push_str(prefix);
                    out.push_str(&to);
                    rest = &rest[pos + from.len()..];
                }
                if out.len().saturating_add(rest.len()) > self.limits.max_string_bytes {
                    return Err(AutomationError::Sandbox(
                        "string.gsub limit exceeded".into(),
                    ));
                }
                out.push_str(rest);
                self.charge_mem(out.len())?;
                Ok(Val::Str(Rc::from(out)))
            }
            // Safe math stdlib
            "global.math.abs" => Ok(Val::Num(as_num(&first)?.abs())),
            "global.math.floor" => Ok(Val::Num(as_num(&first)?.floor())),
            "global.math.ceil" => Ok(Val::Num(as_num(&first)?.ceil())),
            "global.math.round" => Ok(Val::Num(as_num(&first)?.round())),
            "global.math.sqrt" => Ok(Val::Num(as_num(&first)?.sqrt())),
            "global.math.min" => {
                let mut m = as_num(&first)?;
                for a in args.iter().skip(1) {
                    m = m.min(as_num(a)?);
                }
                Ok(Val::Num(m))
            }
            "global.math.max" => {
                let mut m = as_num(&first)?;
                for a in args.iter().skip(1) {
                    m = m.max(as_num(a)?);
                }
                Ok(Val::Num(m))
            }
            // Safe table stdlib
            "global.table.concat" => {
                let Val::Table(rc) = first else {
                    return Err(AutomationError::Sandbox(
                        "table.concat expects table".into(),
                    ));
                };
                let map = rc.borrow();
                let sep = args.get(1).map(val_to_output).unwrap_or_default();
                let mut parts = Vec::new();
                let mut total = 0usize;
                let mut idx = 1usize;
                while let Some(v) = map.get(&idx.to_string()) {
                    let s = val_to_output(v);
                    total = total.saturating_add(s.len()).saturating_add(sep.len());
                    if total > self.limits.max_string_bytes {
                        return Err(AutomationError::Sandbox(
                            "table.concat limit exceeded".into(),
                        ));
                    }
                    parts.push(s);
                    idx += 1;
                }
                self.charge_mem(total)?;
                Ok(Val::Str(Rc::from(parts.join(&sep))))
            }
            other => Err(AutomationError::PermissionDenied(format!(
                "function '{other}' is not permitted in Lua sandbox"
            ))),
        }
    }
}

fn is_truthy(val: &Val) -> bool {
    !matches!(val, Val::Nil | Val::Bool(false))
}

fn as_num(val: &Val) -> Result<f64> {
    match val {
        Val::Num(n) => Ok(*n),
        Val::Str(s) => s
            .trim()
            .parse::<f64>()
            .map_err(|_| AutomationError::Sandbox(format!("expected number, got '{s}'"))),
        _ => Err(AutomationError::Sandbox("expected number".into())),
    }
}

fn val_mem_cost(val: &Val) -> usize {
    match val {
        Val::Str(s) => s.len(),
        Val::Table(_) => 64,
        Val::Func { .. } => 64,
        Val::Builtin(_) => 32,
        _ => 16,
    }
}

fn val_to_output(val: &Val) -> String {
    match val {
        Val::Nil => String::new(),
        Val::Bool(b) => b.to_string(),
        Val::Num(n) => {
            if n.fract() == 0.0 && n.abs() < 1e15 {
                format!("{}", *n as i64)
            } else {
                n.to_string()
            }
        }
        Val::Str(s) => s.to_string(),
        Val::Table(_) => "<table>".into(),
        Val::Func { .. } | Val::Builtin(_) => "<function>".into(),
    }
}

fn val_to_key(val: &Val) -> String {
    val_to_output(val)
}

fn val_eq(a: &Val, b: &Val) -> bool {
    match (a, b) {
        (Val::Nil, Val::Nil) => true,
        (Val::Bool(x), Val::Bool(y)) => x == y,
        (Val::Num(x), Val::Num(y)) => x == y,
        (Val::Str(x), Val::Str(y)) => x == y,
        (Val::Table(x), Val::Table(y)) => Rc::ptr_eq(x, y),
        _ => false,
    }
}

fn val_cmp(a: &Val, b: &Val) -> Result<i32> {
    match (a, b) {
        (Val::Num(x), Val::Num(y)) => x
            .partial_cmp(y)
            .map(|o| o as i32)
            .ok_or_else(|| AutomationError::Sandbox("NaN comparison".into())),
        (Val::Str(x), Val::Str(y)) => Ok(x.cmp(y) as i32),
        _ => Err(AutomationError::Sandbox(
            "incompatible comparison operands".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ltk_core::CancellationSource;

    #[test]
    fn literal_loop_and_cyclic_table_allocation_hit_budget() {
        let vars = BTreeMap::new();
        let (_src, cancel) = CancellationSource::new();
        let limits = SandboxLimits::default();

        // Repeatedly evaluating a 64 KiB string literal in a loop must hit max_memory_bytes.
        let big = "x".repeat(60 * 1024);
        let script = format!("for i = 1, 100 do local s = '{big}' end");
        let res = eval_sandbox(&script, &vars, &[], &limits, &cancel);
        assert!(
            matches!(res, Err(AutomationError::Sandbox(ref m)) if m.contains("memory limit")),
            "expected memory limit error, got {res:?}"
        );

        // Creating cyclic tables in a loop must hit total table entry or memory limit cleanly.
        let tight = SandboxLimits {
            max_table_entries: 16,
            ..SandboxLimits::default()
        };
        let cycle_script =
            "for i = 1, 5000 do local a = {}; a.self = a; local b = {prev = a}; a.next = b end";
        let res2 = eval_sandbox(cycle_script, &vars, &[], &tight, &cancel);
        assert!(
            matches!(
                res2,
                Err(AutomationError::Sandbox(ref m))
                    if m.contains("total table entry limit") || m.contains("memory limit")
            ),
            "expected table/memory limit error, got {res2:?}"
        );

        // string.gsub must tick steps per replacement iteration.
        let step_tight = SandboxLimits {
            max_steps: 50,
            ..SandboxLimits::default()
        };
        let gsub_script = "local s = string.rep('a', 200); return string.gsub(s, 'a', 'b')";
        let res3 = eval_sandbox(gsub_script, &vars, &[], &step_tight, &cancel);
        assert!(
            matches!(res3, Err(AutomationError::Sandbox(ref m)) if m.contains("step limit")),
            "expected step limit error from gsub, got {res3:?}"
        );
    }
}
