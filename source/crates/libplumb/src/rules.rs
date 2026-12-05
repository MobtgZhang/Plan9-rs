//! Parse the Plan 9 plumber rules language.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use plan9_libregexp::Regexp;

use crate::PlumbError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleObject {
    Arg, Attr, Data, Dst, Plumb, Src, Type, Wdir,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleVerb {
    Add, Client, Delete, Is, IsDir, IsFile, Matches, Set, Start, To,
}

#[derive(Debug, Clone)]
pub enum RuleAction {
    To(String),
    Start { command: String, hold: bool },
    Set { name: String, value: String },
    Add { name: String, value: String },
    Delete(String),
}

#[derive(Debug, Clone)]
pub struct RuleCondition {
    pub object: RuleObject,
    pub verb: RuleVerb,
    pub arg: String,
    pub is_quoted: bool,
    pub(crate) template: String,
    pub(crate) regex: Option<Arc<Regexp>>,
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub src: Option<String>,
    pub dst: Option<String>,
    pub conditions: Vec<RuleCondition>,
    pub actions: Vec<RuleAction>,
    pub line_number: usize,
    pub(crate) variables: Arc<BTreeMap<String, String>>,
}

impl Rule {
    pub fn new(line_number: usize) -> Self {
        Self {
            src: None,
            dst: None,
            conditions: Vec::new(),
            actions: Vec::new(),
            line_number,
            variables: Arc::default(),
        }
    }
}

#[derive(Default)]
pub struct RulesParser {
    rules: Vec<Rule>,
}

impl RulesParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn parse_str(&mut self, source: &str) -> Result<&[Rule], PlumbError> {
        let mut rules = Vec::new();
        let mut current = None;
        let mut variables = BTreeMap::new();
        for (index, line) in source.lines().enumerate() {
            let number = index + 1;
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                finish(&mut current, &mut rules)?;
                continue;
            }
            if let Some((name, value)) = line.split_once('=') {
                let name = name.trim_end();
                if name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                    && name.bytes().all(|byte| byte.is_ascii_alphanumeric())
                {
                    finish(&mut current, &mut rules)?;
                    let (value, _) = expand_word(value.trim_start(), |key| variables.get(key).cloned())
                        .ok_or_else(|| invalid(number))?;
                    variables.insert(name.to_string(), value);
                    continue;
                }
            }
            let (object, rest) = line.split_once(char::is_whitespace).ok_or_else(|| invalid(number))?;
            let (verb, arg) = rest.trim_start().split_once(char::is_whitespace).ok_or_else(|| invalid(number))?;
            let template = arg.trim();
            let rule = current.get_or_insert_with(|| Rule::new(number));
            if object == "plumb" && matches!(verb, "start" | "client") {
                let mut command = template;
                while !command.is_empty() && !command.starts_with('#') {
                    let (_, rest) = expand_word(command, |_| None).ok_or_else(|| invalid(number))?;
                    command = rest.trim_start();
                }
                if command.len() == template.len()
                    || rule.actions.iter().any(|action| matches!(action, RuleAction::Start { .. }))
                {
                    return Err(invalid(number));
                }
                rule.actions.push(RuleAction::Start {
                    command: template[..template.len() - command.len()].trim_end().into(),
                    hold: verb == "client",
                });
                continue;
            }
            let (arg, remaining) = expand_word(template, |key| variables.get(key).cloned())
                .ok_or_else(|| invalid(number))?;
            let remaining = remaining.trim_start();
            if template.is_empty() || (!remaining.is_empty() && !remaining.starts_with('#')) {
                return Err(invalid(number));
            }
            if (object, verb) == ("plumb", "to") {
                if arg.is_empty() || arg.contains('/') || arg.chars().any(char::is_whitespace)
                    || matches!(arg.as_str(), "." | ".." | "rules" | "send")
                    || arg.len() > 128
                {
                    return Err(invalid(number));
                }
                rule.actions.push(RuleAction::To(arg));
                continue;
            }
            let object = match object {
                "arg" => RuleObject::Arg,
                "data" => RuleObject::Data,
                "dst" => RuleObject::Dst,
                "src" => RuleObject::Src,
                "type" | "kind" => RuleObject::Type,
                "wdir" => RuleObject::Wdir,
                "attr" => RuleObject::Attr,
                _ => return Err(invalid(number)),
            };
            let (verb, regex) = match (object, verb) {
                (RuleObject::Attr, "add") => (RuleVerb::Add, None),
                (RuleObject::Attr, "delete") => (RuleVerb::Delete, None),
                (RuleObject::Arg | RuleObject::Data | RuleObject::Wdir, "isfile") => (RuleVerb::IsFile, None),
                (RuleObject::Arg | RuleObject::Data | RuleObject::Wdir, "isdir") => (RuleVerb::IsDir, None),
                (RuleObject::Attr, _) | (RuleObject::Arg, "set") => return Err(invalid(number)),
                (_, "is") => (RuleVerb::Is, None),
                (_, "matches") => (RuleVerb::Matches, Some(Arc::new(Regexp::compile(&arg).map_err(|_| invalid(number))?))),
                (_, "set") => (RuleVerb::Set, None),
                _ => return Err(invalid(number)),
            };
            rule.conditions.push(RuleCondition {
                object,
                verb,
                arg,
                is_quoted: template.starts_with('\''),
                template: template.to_string(),
                regex,
            });
        }
        finish(&mut current, &mut rules)?;
        let variables = Arc::new(variables);
        for rule in &mut rules {
            rule.variables = Arc::clone(&variables);
        }
        self.rules = rules;
        Ok(&self.rules)
    }
}

fn finish(current: &mut Option<Rule>, rules: &mut Vec<Rule>) -> Result<(), PlumbError> {
    if let Some(rule) = current.take() {
        let ports = rule.actions.iter().filter(|action| matches!(action, RuleAction::To(_))).count();
        if rule.actions.is_empty()
            || (rule.conditions.is_empty() && ports != rule.actions.len())
            || (!rule.conditions.is_empty() && ports > 1)
        {
            return Err(invalid(rule.line_number));
        }
        rules.push(rule);
    }
    Ok(())
}

fn invalid(line: usize) -> PlumbError {
    PlumbError::InvalidFormat(alloc::format!("invalid or unsupported plumber rule at line {line}"))
}

pub(crate) fn expand_word(source: &str, mut lookup: impl FnMut(&str) -> Option<String>) -> Option<(String, &str)> {
    let mut output = String::new();
    let mut quoted = false;
    let mut chars = source.char_indices().peekable();
    while let Some((offset, ch)) = chars.next() {
        match ch {
            '\'' if quoted && chars.peek().is_some_and(|(_, next)| *next == '\'') => {
                chars.next();
                output.push('\'');
            }
            '\'' => quoted = !quoted,
            ' ' | '\t' if !quoted => return Some((output, &source[offset..])),
            '$' if !quoted => {
                let tail = &source[offset + 1..];
                let length = if tail.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                    1
                } else {
                    tail.bytes().take_while(u8::is_ascii_alphanumeric).count()
                };
                if let Some(value) = lookup(&tail[..length]) {
                    output.push_str(&value);
                    for _ in 0..length {
                        chars.next();
                    }
                } else {
                    output.push('$');
                }
            }
            _ => output.push(ch),
        }
        if output.len() > crate::MAX_MESSAGE_SIZE {
            return None;
        }
    }
    (!quoted).then_some((output, ""))
}

pub const DEFAULT_RULES: &str = "type is text\ndata matches '^/[^ ]+$'\nplumb to edit\n";
