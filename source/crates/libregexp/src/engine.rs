use alloc::{collections::BTreeSet, rc::Rc, vec, vec::Vec};
use core::{iter::Peekable, str::Chars};

use crate::{Match, RegexError};

const UNSET: usize = usize::MAX;

#[derive(Debug, Clone)]
enum ClassItem {
    Range(char, char),
    Shorthand(char),
}

impl ClassItem {
    fn matches(&self, ch: char) -> bool {
        match *self {
            Self::Range(start, end) => (start..=end).contains(&ch),
            Self::Shorthand(kind) => {
                let member = match kind.to_ascii_lowercase() {
                    'd' => ch.is_ascii_digit(),
                    's' => matches!(ch, ' ' | '\t' | '\n' | '\r'),
                    'w' => ch.is_ascii_alphanumeric() || ch == '_',
                    _ => unreachable!(),
                };
                member != kind.is_ascii_uppercase()
            }
        }
    }
}

#[derive(Debug, Clone)]
enum Atom {
    Any,
    LineStart,
    LineEnd,
    Boundary(bool),
    Literal(char),
    Class(Vec<ClassItem>, bool),
    Shorthand(ClassItem),
    Backref(usize),
}

enum Expr {
    Atom(Atom),
    Sequence(Vec<Expr>),
    Alternative(Vec<Expr>),
    Capture(usize, alloc::boxed::Box<Expr>),
    Repeat(char, bool, alloc::boxed::Box<Expr>),
}

struct Parser<'a> {
    input: Peekable<Chars<'a>>,
    captures: usize,
    max_backref: usize,
    ordered: bool,
}

impl Parser<'_> {
    fn alternatives(&mut self, depth: usize) -> Result<Expr, RegexError> {
        if depth > 128 {
            return Err(RegexError::NestingLimit);
        }
        let mut branches = Vec::new();
        loop {
            let mut sequence = Vec::new();
            while let Some(&token) = self.input.peek() {
                if matches!(token, '|' | ')') {
                    break;
                }
                self.input.next();
                let mut expr = self.atom(token, depth)?;
                if let Some(&quantifier @ ('*' | '+' | '?')) = self.input.peek() {
                    self.input.next();
                    let lazy = self.input.next_if_eq(&'?').is_some();
                    self.ordered |= lazy;
                    expr = Expr::Repeat(quantifier, lazy, expr.into());
                }
                sequence.push(expr);
            }
            branches.push(Expr::Sequence(sequence));
            if self.input.next_if_eq(&'|').is_none() {
                return Ok(Expr::Alternative(branches));
            }
        }
    }

    fn atom(&mut self, token: char, depth: usize) -> Result<Expr, RegexError> {
        let atom = match token {
            '.' => Atom::Any,
            '^' => Atom::LineStart,
            '$' => Atom::LineEnd,
            '*' | '+' | '?' => return Err(RegexError::InvalidRepeat),
            '(' => {
                let capture = if self.input.next_if_eq(&'?').is_some() {
                    if self.input.next_if_eq(&':').is_none() {
                        return Err(RegexError::UnmatchedParen);
                    }
                    None
                } else {
                    let index = self.captures;
                    self.captures += 1;
                    Some(index)
                };
                let expr = self.alternatives(depth + 1)?;
                if self.input.next_if_eq(&')').is_none() {
                    return Err(RegexError::UnmatchedParen);
                }
                return Ok(if let Some(index) = capture {
                    Expr::Capture(index, expr.into())
                } else {
                    expr
                });
            }
            '[' => self.class()?,
            '\\' => match self.input.next().ok_or(RegexError::InvalidEscape)? {
                'b' => Atom::Boundary(true),
                'B' => Atom::Boundary(false),
                digit @ '1'..='9' => {
                    let group = (digit as u8 - b'0') as usize;
                    self.max_backref = self.max_backref.max(group);
                    Atom::Backref(group - 1)
                }
                '0' => return Err(RegexError::InvalidEscape),
                escaped => match Self::escaped(escaped) {
                    ClassItem::Range(ch, _) => Atom::Literal(ch),
                    shorthand => Atom::Shorthand(shorthand),
                },
            },
            literal => Atom::Literal(literal),
        };
        Ok(Expr::Atom(atom))
    }

    fn escaped(ch: char) -> ClassItem {
        match ch {
            'd' | 'D' | 's' | 'S' | 'w' | 'W' => ClassItem::Shorthand(ch),
            'n' => ClassItem::Range('\n', '\n'),
            'r' => ClassItem::Range('\r', '\r'),
            't' => ClassItem::Range('\t', '\t'),
            literal => ClassItem::Range(literal, literal),
        }
    }

    fn class_item(&mut self) -> Result<ClassItem, RegexError> {
        match self.input.next().ok_or(RegexError::UnclosedClass)? {
            '\\' => Ok(Self::escaped(
                self.input.next().ok_or(RegexError::InvalidEscape)?,
            )),
            ch => Ok(ClassItem::Range(ch, ch)),
        }
    }

    fn class(&mut self) -> Result<Atom, RegexError> {
        let negated = self.input.next_if_eq(&'^').is_some();
        let mut items = Vec::new();
        if self.input.next_if_eq(&']').is_some() {
            items.push(ClassItem::Range(']', ']'));
        }
        while self.input.next_if_eq(&']').is_none() {
            let start = self.class_item()?;
            if self.input.next_if_eq(&'-').is_some() {
                if self.input.peek() == Some(&']') {
                    items.push(start);
                    items.push(ClassItem::Range('-', '-'));
                    continue;
                }
                let end = self.class_item()?;
                match (start, end) {
                    (ClassItem::Range(lo, _), ClassItem::Range(hi, _)) if lo <= hi => {
                        items.push(ClassItem::Range(lo, hi));
                    }
                    _ => return Err(RegexError::InvalidRange),
                }
            } else {
                items.push(start);
            }
        }
        Ok(Atom::Class(items, negated))
    }
}

#[derive(Debug, Clone)]
enum Inst {
    Accept,
    Atom(Atom, usize),
    Split(usize, usize),
    Save(usize, bool, usize),
}

fn emit(code: &mut Vec<Inst>, inst: Inst) -> usize {
    let index = code.len();
    code.push(inst);
    index
}

impl Expr {
    fn compile(self, code: &mut Vec<Inst>, next: usize) -> usize {
        match self {
            Self::Atom(atom) => emit(code, Inst::Atom(atom, next)),
            Self::Sequence(items) => items
                .into_iter()
                .rev()
                .fold(next, |next, item| item.compile(code, next)),
            Self::Alternative(items) => {
                let mut branches = items.into_iter().rev();
                let mut entry = branches
                    .next()
                    .expect("at least one branch")
                    .compile(code, next);
                for branch in branches {
                    let first = branch.compile(code, next);
                    entry = emit(code, Inst::Split(first, entry));
                }
                entry
            }
            Self::Capture(index, inner) => {
                let end = emit(code, Inst::Save(index, true, next));
                let entry = inner.compile(code, end);
                emit(code, Inst::Save(index, false, entry))
            }
            Self::Repeat(kind, lazy, inner) => {
                let split = emit(code, Inst::Accept);
                let again = if kind == '?' { next } else { split };
                let body = inner.compile(code, again);
                code[split] = if lazy {
                    Inst::Split(next, body)
                } else {
                    Inst::Split(body, next)
                };
                if kind == '+' {
                    body
                } else {
                    split
                }
            }
        }
    }
}

type Captures = Rc<Vec<(usize, usize)>>;

#[derive(Clone)]
struct Thread {
    pc: usize,
    pos: usize,
    captures: Captures,
}

#[derive(Debug, Clone)]
pub struct Regexp {
    code: Vec<Inst>,
    entry: usize,
    capture_count: usize,
    has_backrefs: bool,
    ordered: bool,
}

impl Regexp {
    /// Compile a Plan 9 regular expression with the supported escape extensions.
    pub fn compile(pattern: &str) -> Result<Self, RegexError> {
        let mut parser = Parser {
            input: pattern.chars().peekable(),
            captures: 0,
            max_backref: 0,
            ordered: false,
        };
        let expression = parser.alternatives(0)?;
        if parser.input.next().is_some() {
            return Err(RegexError::UnmatchedParen);
        }
        if parser.max_backref > parser.captures {
            return Err(RegexError::InvalidEscape);
        }
        let mut code = vec![Inst::Accept];
        let entry = expression.compile(&mut code, 0);
        Ok(Self {
            code,
            entry,
            capture_count: parser.captures,
            has_backrefs: parser.max_backref != 0,
            ordered: parser.ordered,
        })
    }

    /// Find the leftmost match. Patterns without lazy repeats prefer the longest match.
    pub fn execute(&self, text: &str) -> Option<Match> {
        self.find_from(text, 0)
    }

    pub fn execute_from(&self, text: &str, offset: usize) -> Option<Match> {
        if !text.is_char_boundary(offset) {
            return None;
        }
        self.find_from(text, offset)
    }

    /// Find all non-overlapping, nonempty matches.
    pub fn find_all(&self, text: &str) -> Vec<Match> {
        let mut matches = Vec::new();
        let mut start = 0;
        while let Some(found) = self.find_from(text, start) {
            if found.start < found.end {
                start = found.end;
                matches.push(found);
            } else if let Some(ch) = text[found.end..].chars().next() {
                start = found.end + ch.len_utf8();
            } else {
                break;
            }
        }
        matches
    }

    fn find_from(&self, text: &str, offset: usize) -> Option<Match> {
        let initial = Rc::new(vec![(UNSET, UNSET); self.capture_count]);
        let mut visited = BTreeSet::new();
        let mut pending = Vec::new();
        for start in text[offset..]
            .char_indices()
            .map(|(index, _)| offset + index)
            .chain(core::iter::once(text.len()))
        {
            pending.push(Thread {
                pc: self.entry,
                pos: start,
                captures: initial.clone(),
            });
            let mut best: Option<Thread> = None;
            while let Some(mut thread) = pending.pop() {
                loop {
                    let captures = self.has_backrefs.then(|| thread.captures.clone());
                    if !visited.insert((thread.pc, thread.pos, captures)) {
                        break;
                    }
                    match &self.code[thread.pc] {
                        Inst::Accept => {
                            if best
                                .as_ref()
                                .is_none_or(|previous| previous.pos < thread.pos)
                            {
                                best = Some(thread);
                            }
                            if self.ordered {
                                pending.clear();
                            }
                            break;
                        }
                        Inst::Atom(atom, next) => {
                            let Some(end) = atom.advance(text, &thread) else {
                                break;
                            };
                            thread.pos = end;
                            thread.pc = *next;
                        }
                        Inst::Split(first, second) => {
                            pending.push(Thread {
                                pc: *second,
                                ..thread.clone()
                            });
                            thread.pc = *first;
                        }
                        Inst::Save(index, end, next) => {
                            let capture = &mut Rc::make_mut(&mut thread.captures)[*index];
                            if *end {
                                capture.1 = thread.pos;
                            } else {
                                *capture = (thread.pos, UNSET);
                            }
                            thread.pc = *next;
                        }
                    }
                }
            }
            if let Some(best) = best {
                return Some(Match {
                    start,
                    end: best.pos,
                    submatches: best.captures.as_ref().clone(),
                });
            }
        }
        None
    }
}

impl Atom {
    fn advance(&self, text: &str, thread: &Thread) -> Option<usize> {
        let pos = thread.pos;
        let rest = &text[pos..];
        let rune = rest.chars().next();
        match self {
            Self::LineStart => (pos == 0 || text.as_bytes()[pos - 1] == b'\n').then_some(pos),
            Self::LineEnd => (rune.is_none() || rune == Some('\n')).then_some(pos),
            Self::Boundary(boundary) => {
                let word = |ch: char| ch.is_alphanumeric() || ch == '_';
                let before = text[..pos].chars().next_back().is_some_and(word);
                let after = rune.is_some_and(word);
                ((before != after) == *boundary).then_some(pos)
            }
            Self::Backref(index) => {
                let (start, end) = thread.captures[*index];
                let captured = text.get(start..end)?;
                rest.starts_with(captured).then_some(pos + captured.len())
            }
            _ => {
                let ch = rune?;
                let matched = match self {
                    Self::Any => ch != '\n',
                    Self::Literal(want) => ch == *want,
                    Self::Class(items, negate) => {
                        (!negate || ch != '\n')
                            && (items.iter().any(|item| item.matches(ch)) != *negate)
                    }
                    Self::Shorthand(item) => item.matches(ch),
                    _ => unreachable!(),
                };
                matched.then_some(pos + ch.len_utf8())
            }
        }
    }
}
