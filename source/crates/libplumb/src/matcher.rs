//! Evaluate plumber routing rules.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use plan9_libregexp::Regexp;

use crate::rules::{expand_word, Rule, RuleAction, RuleCondition, RuleObject, RuleVerb};
use crate::{PlumbError, Plumbmsg};

#[derive(Debug, Clone)]
pub struct MatchResult {
    pub rule: Rule,
    pub substitutions: Vec<String>,
    pub modified_msg: Option<Plumbmsg>,
    file: Option<String>,
    directory: Option<String>,
}

impl MatchResult {
    pub(crate) fn startup(&self, msg: &Plumbmsg) -> Result<Option<(Vec<String>, bool)>, PlumbError> {
        let Some((command, hold)) = self.rule.actions.iter().find_map(|action| match action {
            RuleAction::Start { command, hold } => Some((command.as_str(), *hold)),
            _ => None,
        }) else {
            return Ok(None);
        };
        let mut command = command;
        let mut argv = Vec::new();
        let mut bytes = 0;
        while !command.is_empty() {
            let (word, rest) = expand_word(command, |key| {
                lookup(key, &self.rule, msg, &self.substitutions, &self.file, &self.directory)
            }).ok_or(PlumbError::PackError)?;
            bytes += word.len() + 1;
            if argv.len() == 100 || bytes > crate::MAX_MESSAGE_SIZE {
                return Err(PlumbError::PackError);
            }
            argv.push(word);
            command = rest.trim_start();
        }
        if argv.first().is_none_or(String::is_empty) || (hold && msg.dst.is_empty()) {
            return Err(PlumbError::InvalidFormat("startup requires a command and client requires a port".into()));
        }
        Ok(Some((argv, hold)))
    }
}

pub struct Matcher {
    rules: Vec<Rule>,
}

impl Matcher {
    pub fn new(rules: Vec<Rule>) -> Self {
        Self { rules }
    }

    pub fn match_message(&self, msg: &Plumbmsg) -> Result<Option<MatchResult>, PlumbError> {
        for rule in &self.rules {
            if (rule.conditions.is_empty() && rule.src.is_none() && rule.dst.is_none())
                || rule.src.as_ref().is_some_and(|src| src != &msg.src)
                || rule.dst.as_ref().is_some_and(|dst| dst != &msg.dst)
                || (!msg.dst.is_empty() && rule.actions.iter().any(|action| {
                    matches!(action, RuleAction::To(port) if port != &msg.dst)
                }))
            {
                continue;
            }
            if let Some((modified_msg, context)) = match_conditions(rule, msg)? {
                return Ok(Some(MatchResult {
                    rule: rule.clone(),
                    substitutions: context.captures,
                    modified_msg: Some(modified_msg),
                    file: context.file,
                    directory: context.directory,
                }));
            }
        }
        Ok(None)
    }

    pub fn execute_actions(&self, rule: &Rule, msg: &Plumbmsg, subs: &[String]) -> Result<Plumbmsg, PlumbError> {
        let mut result = msg.clone();
        for action in &rule.actions {
            match action {
                RuleAction::To(port) if result.dst.is_empty() => result.dst = port.clone(),
                RuleAction::To(_) => {}
                RuleAction::Set { name, value } => {
                    delete_attr(&mut result, name);
                    result.add_attr(name, &expand(value, subs));
                }
                RuleAction::Add { name, value } => result.add_attr(name, &expand(value, subs)),
                RuleAction::Delete(name) => delete_attr(&mut result, name),
                RuleAction::Start { .. } => {}
            }
        }
        Ok(result)
    }
}

#[derive(Default)]
struct MatchContext {
    captures: Vec<String>,
    file: Option<String>,
    directory: Option<String>,
    selection: Option<(usize, usize)>,
    clear_click: bool,
}

fn match_conditions(rule: &Rule, msg: &Plumbmsg) -> Result<Option<(Plumbmsg, MatchContext)>, PlumbError> {
    let mut message = msg.clone();
    let mut context = MatchContext::default();
    for condition in &rule.conditions {
        if !context.evaluate(condition, rule, &mut message)? {
            return Ok(None);
        }
    }
    if context.clear_click {
        delete_attr(&mut message, "click");
    }
    if let Some((start, end)) = context.selection {
        message.data = message.data[start..end].to_vec();
        message.ndata = message.data.len();
    }
    Ok(Some((message, context)))
}

impl MatchContext {
    fn evaluate(&mut self, condition: &RuleCondition, rule: &Rule, msg: &mut Plumbmsg) -> Result<bool, PlumbError> {
        let value = match condition.object {
            RuleObject::Arg => msg.data_as_str().and_then(|data| data.split_whitespace().next()),
            RuleObject::Data => msg.data_as_str(),
            RuleObject::Dst => Some(msg.dst.as_str()),
            RuleObject::Src => Some(msg.src.as_str()),
            RuleObject::Type => Some(msg.mtype.as_str()),
            RuleObject::Wdir => Some(msg.wdir.as_deref().unwrap_or_default()),
            _ => None,
        };
        match condition.verb {
            RuleVerb::Is => Ok(value == Some(condition.arg.as_str())),
            RuleVerb::Matches => {
                let Some(value) = value else { return Ok(false) };
                let regex = condition.regex.as_deref().ok_or(PlumbError::UnpackError)?;
                let click = (condition.object == RuleObject::Data).then(|| msg.get_attr("click")).flatten();
                Ok(self.matches(regex, value, click))
            }
            RuleVerb::IsFile | RuleVerb::IsDir => {
                let argument;
                let path = if condition.object == RuleObject::Arg {
                    argument = self.expand(&condition.template, rule, msg)?;
                    argument.as_str()
                } else if let Some(value) = value {
                    value
                } else {
                    return Ok(false);
                };
                if path.is_empty() {
                    return Ok(false);
                }
                let path = file_path(path, msg.wdir.as_deref().unwrap_or_default());
                let directory = condition.verb == RuleVerb::IsDir;
                if !file_exists(&path, directory)? {
                    return Ok(false);
                }
                *if directory { &mut self.directory } else { &mut self.file } = Some(path);
                Ok(true)
            }
            RuleVerb::Set => {
                let replacement = self.expand(&condition.template, rule, msg)?;
                match condition.object {
                    RuleObject::Data => {
                        msg.set_data(replacement.as_bytes());
                        self.selection = None;
                    }
                    RuleObject::Dst => msg.dst = replacement,
                    RuleObject::Src => msg.src = replacement,
                    RuleObject::Type => msg.mtype = replacement,
                    RuleObject::Wdir => msg.wdir = Some(replacement),
                    _ => return Err(PlumbError::Unsupported),
                }
                Ok(true)
            }
            RuleVerb::Add => {
                let attr = self.expand(&condition.template, rule, msg)?;
                let mut additions = crate::unpack::unpack_attr(&attr)?;
                while let Some(mut item) = additions {
                    msg.add_attr(&item.name, &item.value);
                    additions = item.next.take();
                }
                Ok(true)
            }
            RuleVerb::Delete => {
                let name = self.expand(&condition.template, rule, msg)?;
                if msg.get_attr(&name).is_none() {
                    return Ok(false);
                }
                delete_attr(msg, &name);
                Ok(true)
            }
            _ => Err(PlumbError::Unsupported),
        }
    }

    fn matches(&mut self, regex: &Regexp, text: &str, click: Option<&str>) -> bool {
        let found = if let Some(click) = click {
            let Some(position) = click.parse::<usize>().ok().and_then(|index| {
                text.char_indices().map(|(offset, _)| offset).chain(core::iter::once(text.len())).nth(index)
            }) else { return false };
            let mut offset = 0;
            loop {
                let Some(found) = regex.execute_from(text, offset) else { return false };
                if found.start > position {
                    return false;
                }
                if found.end >= position {
                    let selection = (found.start, found.end);
                    if self.selection.is_some_and(|previous| previous != selection) {
                        return false;
                    }
                    self.selection = Some(selection);
                    self.clear_click = true;
                    break found;
                }
                let Some(ch) = text[found.start..].chars().next() else { return false };
                offset = found.start + ch.len_utf8();
            }
        } else {
            let Some(found) = regex.execute(text).filter(|found| found.start == 0 && found.end == text.len()) else {
                return false;
            };
            found
        };
        self.captures = core::iter::once(found.text(text).to_string())
            .chain((0..found.submatches.len()).map(|index| found.subtext(index, text).unwrap_or_default().to_string()))
            .collect();
        true
    }

    fn expand(&self, template: &str, rule: &Rule, msg: &Plumbmsg) -> Result<String, PlumbError> {
        expand_word(template, |key| {
            lookup(key, rule, msg, &self.captures, &self.file, &self.directory)
        }).map(|(value, _)| value).ok_or(PlumbError::PackError)
    }
}

fn lookup(key: &str, rule: &Rule, msg: &Plumbmsg, captures: &[String], file: &Option<String>, directory: &Option<String>) -> Option<String> {
    match key.as_bytes() {
        [digit @ b'0'..=b'9'] => Some(captures.get(usize::from(*digit - b'0')).cloned().unwrap_or_default()),
        _ => match key {
            "src" => Some(msg.src.clone()),
            "dst" => Some(msg.dst.clone()),
            "type" => Some(msg.mtype.clone()),
            "wdir" => Some(msg.wdir.clone().unwrap_or_default()),
            "data" => msg.data_as_str().map(ToString::to_string),
            "attr" => crate::pack::pack_attr(&msg.attr).ok(),
            "file" | "dir" => {
                let resolved = if key == "file" { file } else { directory };
                resolved.clone().or_else(|| Some(file_path(msg.data_as_str()?, msg.wdir.as_deref().unwrap_or_default())))
            }
            _ => rule.variables.get(key).cloned(),
        },
    }
}

fn file_path(path: &str, wdir: &str) -> String {
    let full = if path.starts_with('/') || wdir.is_empty() {
        path.to_string()
    } else {
        alloc::format!("{wdir}/{path}")
    };
    let absolute = full.starts_with('/');
    let mut components = Vec::new();
    for part in full.split('/') {
        match part {
            "" | "." => {}
            ".." if components.last().is_some_and(|previous| *previous != "..") => { components.pop(); }
            ".." if absolute => {}
            _ => components.push(part),
        }
    }
    let path = components.join("/");
    if absolute {
        alloc::format!("/{path}")
    } else if path.is_empty() {
        ".".into()
    } else {
        path
    }
}

#[cfg(feature = "std")]
fn file_exists(path: &str, directory: bool) -> Result<bool, PlumbError> {
    Ok(std::fs::metadata(path).is_ok_and(|metadata| metadata.is_dir() == directory))
}

#[cfg(not(feature = "std"))]
fn file_exists(_path: &str, _directory: bool) -> Result<bool, PlumbError> {
    Err(PlumbError::Unsupported)
}

fn delete_attr(msg: &mut Plumbmsg, name: &str) {
    let mut link = &mut msg.attr;
    while let Some(attr) = link {
        if attr.name == name {
            *link = attr.next.take();
        } else {
            link = &mut link.as_mut().expect("current attribute exists").next;
        }
    }
}

fn expand(value: &str, subs: &[String]) -> String {
    let mut output = String::new();
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        match (ch, chars.peek().copied()) {
            ('$', Some('$')) => {
                chars.next();
                output.push('$');
            }
            ('$', Some(digit @ '0'..='9')) => {
                chars.next();
                if let Some(capture) = subs.get(digit as usize - '0' as usize) {
                    output.push_str(capture);
                }
            }
            _ => output.push(ch),
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RulesParser;

    fn matcher(text: &str) -> Matcher {
        Matcher::new(RulesParser::new().parse_str(text).unwrap().to_vec())
    }

    #[test]
    fn rewrites_clicked_text_using_variables_and_captures() {
        let matcher = matcher(concat!(
            "extension=rs\n",
            "kind is text\n",
            "data matches '([a-z]+)\\.'$extension\n",
            "data set 'file '$1\n",
            "attr delete obsolete\n",
            "attr add 'title=''file choice'''\n",
            "plumb to edit\n",
        ));
        let mut message = Plumbmsg::new_text("test", "", "字字 first.rs and second.rs!");
        assert!(matcher.match_message(&message).unwrap().is_none());
        message.add_attr("click", "19");
        message.add_attr("obsolete", "old");
        let result = matcher.match_message(&message).unwrap().unwrap();
        let output = result.modified_msg.unwrap();
        assert_eq!(output.data_as_str(), Some("file second"));
        assert_eq!(output.get_attr("title"), Some("file choice"));
        assert_eq!(output.get_attr("obsolete"), None);
        assert_eq!(output.get_attr("click"), None);
        assert_eq!(message.get_attr("obsolete"), Some("old"));
    }

    #[cfg(feature = "std")]
    #[test]
    fn resolves_file_and_directory_in_working_directory() {
        let matcher = matcher(concat!(
            "data isfile ''\n",
            "arg isdir src\n",
            "attr add directory=$dir\n",
            "data set $file\n",
            "plumb to edit\n",
        ));
        let directory = env!("CARGO_MANIFEST_DIR");
        let mut message = Plumbmsg::new_text("test", "", "src/../Cargo.toml");
        message.set_wdir(directory);
        let result = matcher.match_message(&message).unwrap().unwrap();
        let output = result.modified_msg.unwrap();
        assert_eq!(output.data_as_str().unwrap(), alloc::format!("{directory}/Cargo.toml"));
        assert_eq!(output.get_attr("directory").unwrap(), alloc::format!("{directory}/src"));
    }
}
