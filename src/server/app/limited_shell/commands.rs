//! What one line typed at a target means: a built-in, a command from the
//! granted sets, or a refusal. No I/O here, so every decision is testable.

use crate::command::{
    Approved, LexError, MAX_LINE_LEN, Rejection, kind::normalize, lex::{self, Op},
};
use crate::i18n::Strings;
use crate::server::CompiledCommandSet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// The built-ins, with the usage line help shows for each.
const BUILTINS: [(&str, &str); 6] = [
    ("help", "help [COMMAND]"),
    ("cd", "cd [DIR]"),
    ("pwd", "pwd"),
    ("rjobs", "rjobs"),
    ("rkill", "rkill [JOB_ID]"),
    ("exit", "exit"),
];

/// The usage line help shows for the built-in `name`.
fn builtin_usage(name: &str) -> &'static str {
    let (_, usage) = BUILTINS.iter().find(|(n, _)| *n == name).unwrap();
    usage
}

/// The set's own refusal, with the alias it names when it names one.
fn rejected(alias: Option<&str>, rejection: Rejection) -> Refusal {
    Refusal::Rejected {
        alias: alias.map(str::to_owned),
        rejection,
    }
}

/// The command sets a user holds on one binding, merged.
pub(crate) struct Commands {
    sets: Vec<Arc<CompiledCommandSet>>,
    /// Alias -> index into `sets` of the one set defining it.
    owner: BTreeMap<String, usize>,
    /// Aliases two or more sets define -> those sets' names. They run nowhere.
    duplicates: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Cd {
    Home,
    /// `cd -`
    Back,
    /// The directory as typed, quotes removed.
    Dir(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Line {
    Empty,
    Help(Option<String>),
    Cd(Cd),
    Pwd,
    /// `rjobs`
    Jobs,
    /// `rkill [JOB_ID]`
    Kill(u64),
    Exit,
    /// One command, or a chain of them joined by `|`, `&&` or `||`, ready
    /// to run.
    Run(Chain),
}

/// One command of a pipeline: the alias as typed, the set it came from, and
/// what the set makes of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Segment {
    pub alias: String,
    /// The set the alias came from.
    pub set: String,
    pub approved: Approved,
}

/// A line to run as one `exec`: one command, or several joined by `|`, `&&`
/// or `||`, each checked as if typed alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Chain {
    /// Each command with the operator before it, `None` for the first.
    commands: Vec<(Option<Op>, Segment)>,
}

impl Chain {
    /// The first command, whose `pty` and `stdin` the line runs with.
    pub(crate) fn first(&self) -> &Segment {
        &self.commands[0].1
    }

    /// What runs on the target: the commands' command lines, each as the
    /// set's `exec` renders it, joined by the operators as typed. Never
    /// shown to the user.
    pub(crate) fn command_line(&self) -> String {
        let mut line = String::new();
        for (op, s) in &self.commands {
            if let Some(op) = op {
                line.push(' ');
                line.push_str(op.as_str());
                line.push(' ');
            }
            line.push_str(&s.approved.command_line);
        }
        line
    }

    /// The commands' sets, each named once, in order of first appearance.
    pub(crate) fn set(&self) -> String {
        let mut names: Vec<&str> = Vec::new();
        for (_, s) in &self.commands {
            if !names.contains(&s.set.as_str()) {
                names.push(&s.set);
            }
        }
        names.join("|")
    }

    /// A chain runs with the first command's pty and stdin: it is what
    /// reads the terminal. A command with a pty never gets a pipe flag and
    /// never stands but first, so a chain of two or more has one only when
    /// the first command does.
    pub(crate) fn pty(&self) -> bool {
        self.first().approved.pty
    }

    pub(crate) fn stdin(&self) -> bool {
        self.first().approved.stdin
    }
}

/// Why a line was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    Rejected {
        alias: Option<String>,
        rejection: Rejection,
    },
    /// The alias is defined by more than one granted set.
    Duplicate(String),
    /// A built-in typed with arguments it does not take: its usage line.
    Usage(&'static str),
}

/// The exit codes a refusal leaves in the prompt, on the scale a shell
/// already uses: 127 a name that is no command, 126 a command that may
/// not run, 2 a line that cannot be read as a command, 1 anything else
/// that failed.
pub(crate) const EXIT_NOT_FOUND: u32 = 127;
pub(crate) const EXIT_NOT_ALLOWED: u32 = 126;
pub(crate) const EXIT_BAD_LINE: u32 = 2;
pub(crate) const EXIT_FAILURE: u32 = 1;

/// A refusal as the audit trail stores it: in no language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DenyReason {
    UnknownCommand,
    NotAllowed,
    BreaksQuoting,
    UnbalancedQuote,
    TooLong,
    DuplicateAlias,
    CdNotAllowed,
    BadUsage,
    EmptyCommand,
    NotInPipeline,
    PtyNotFirst,
}

impl DenyReason {
    pub(crate) fn text(self, tr: &Strings) -> &'static str {
        match self {
            DenyReason::UnknownCommand => tr.r_unknown_command,
            DenyReason::NotAllowed => tr.r_not_allowed,
            DenyReason::BreaksQuoting => tr.r_breaks_quoting,
            DenyReason::UnbalancedQuote => tr.r_unbalanced_quote,
            DenyReason::TooLong => tr.r_too_long,
            DenyReason::DuplicateAlias => tr.r_duplicate_alias,
            DenyReason::CdNotAllowed => tr.r_cd_not_allowed,
            DenyReason::BadUsage => tr.r_bad_usage,
            DenyReason::EmptyCommand => tr.r_empty_command,
            DenyReason::NotInPipeline => tr.r_not_in_pipeline,
            DenyReason::PtyNotFirst => tr.r_pty_not_first,
        }
    }
}

impl Refusal {
    pub(crate) fn reason(&self) -> DenyReason {
        match self {
            Refusal::Rejected { rejection, .. } => match rejection {
                Rejection::Lex(_) => DenyReason::UnbalancedQuote,
                Rejection::Empty | Rejection::UnknownCommand(_) => DenyReason::UnknownCommand,
                Rejection::TooLong(_) => DenyReason::TooLong,
                Rejection::NotAllowed => DenyReason::NotAllowed,
                Rejection::BreaksQuoting => DenyReason::BreaksQuoting,
                Rejection::EmptyAfter(_) | Rejection::EmptyBefore(_) => DenyReason::EmptyCommand,
                Rejection::NotInPipeline => DenyReason::NotInPipeline,
                Rejection::PtyNotFirst => DenyReason::PtyNotFirst,
            },
            Refusal::Duplicate(_) => DenyReason::DuplicateAlias,
            Refusal::Usage(_) => DenyReason::BadUsage,
        }
    }

    /// The code this refusal leaves in the prompt.
    pub(crate) fn code(&self) -> u32 {
        match self {
            Refusal::Rejected { rejection, .. } => match rejection {
                Rejection::Empty | Rejection::UnknownCommand(_) => EXIT_NOT_FOUND,
                // A line that cannot be read as a command, an empty command
                // in a chain included.
                Rejection::Lex(_) | Rejection::EmptyAfter(_) | Rejection::EmptyBefore(_) => {
                    EXIT_BAD_LINE
                }
                _ => EXIT_NOT_ALLOWED,
            },
            Refusal::Duplicate(_) => EXIT_NOT_ALLOWED,
            Refusal::Usage(_) => EXIT_BAD_LINE,
        }
    }

    /// What the user is told. Never names `exec`.
    pub(crate) fn message(&self, tr: &Strings) -> String {
        use crate::fill;
        match self {
            Refusal::Rejected {
                alias: Some(alias),
                rejection: Rejection::UnknownCommand(_),
            } => fill!(tr.ls_unknown_command, name = alias),
            Refusal::Rejected {
                alias: Some(alias),
                rejection: Rejection::NotAllowed,
            } => fill!(tr.ls_not_allowed, name = alias),
            Refusal::Rejected {
                alias: Some(alias),
                rejection: Rejection::NotInPipeline,
            } => fill!(tr.ls_not_in_pipeline, name = alias),
            Refusal::Rejected {
                alias: Some(alias),
                rejection: Rejection::PtyNotFirst,
            } => fill!(tr.ls_pty_not_first, name = alias),
            // The stored reason is the same for both; the operator named is
            // what the user needs to fix the line.
            Refusal::Rejected {
                rejection: Rejection::EmptyAfter(op),
                ..
            } => fill!(
                tr.ls_refused,
                reason = fill!(tr.r_empty_after, op = op.as_str())
            ),
            Refusal::Rejected {
                rejection: Rejection::EmptyBefore(op),
                ..
            } => fill!(
                tr.ls_refused,
                reason = fill!(tr.r_empty_before, op = op.as_str())
            ),
            Refusal::Rejected { .. } => fill!(tr.ls_refused, reason = self.reason().text(tr)),
            Refusal::Duplicate(alias) => fill!(tr.ls_duplicate_alias, name = alias),
            Refusal::Usage(usage) => fill!(tr.ls_usage_is, usage = usage),
        }
    }
}

impl Commands {
    /// `sets` as `command_sets_for` returns them, by name.
    pub(crate) fn new(sets: Vec<Arc<CompiledCommandSet>>) -> Self {
        let mut defined: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, set) in sets.iter().enumerate() {
            for alias in set.policy.aliases() {
                defined.entry(alias.to_owned()).or_default().push(i);
            }
        }
        let mut owner = BTreeMap::new();
        let mut duplicates = BTreeMap::new();
        for (alias, at) in defined {
            if let [one] = at[..] {
                owner.insert(alias, one);
            } else {
                let names = at.iter().map(|&i| sets[i].name.clone()).collect();
                duplicates.insert(alias, names);
            }
        }
        Self {
            sets,
            owner,
            duplicates,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }

    /// Aliases defined by more than one set, with the sets defining them.
    pub(crate) fn duplicates(&self) -> &BTreeMap<String, Vec<String>> {
        &self.duplicates
    }

    /// What tab completes: the aliases that run, then the built-ins.
    pub(crate) fn completions(&self) -> Vec<String> {
        self.owner
            .keys()
            .cloned()
            .chain(BUILTINS.iter().map(|(name, _)| name.to_string()))
            .collect()
    }

    /// Whether `cd` may enter the absolute, normalised `dir`. Home is always
    /// allowed, so `cd` alone works whatever the sets say.
    pub(crate) fn cd_allows(&self, dir: &str, home: &str) -> bool {
        dir == home || self.sets.iter().any(|s| s.policy.cd_allows(dir))
    }

    /// Read one line typed at a target whose working directory is `pwd`.
    pub(crate) fn parse(&self, line: &str, pwd: &str) -> Result<Line, Refusal> {
        // The bound is on the whole line, whatever its commands.
        if line.len() > MAX_LINE_LEN {
            return Err(rejected(None, Rejection::TooLong(MAX_LINE_LEN)));
        }
        let pieces =
            lex::split_chain(line).map_err(|e| rejected(None, Rejection::Lex(e)))?;
        let [one] = pieces[..] else {
            return self.parse_chain(&pieces, pwd);
        };
        self.parse_one(one.1, pwd)
    }

    /// A line with no operator outside quotes: a built-in, or one command.
    fn parse_one(&self, line: &str, pwd: &str) -> Result<Line, Refusal> {
        let words = lex::split_words(line).map_err(|e| rejected(None, Rejection::Lex(e)))?;
        let Some((&first, args)) = words.split_first() else {
            return Ok(Line::Empty);
        };
        let usage = |name: &str| Refusal::Usage(builtin_usage(name));
        match first {
            "help" => match args {
                [] => return Ok(Line::Help(None)),
                [alias] => return Ok(Line::Help(Some((*alias).to_owned()))),
                _ => return Err(usage("help")),
            },
            "cd" => {
                return match args {
                    [] => Ok(Line::Cd(Cd::Home)),
                    ["-"] => Ok(Line::Cd(Cd::Back)),
                    [dir] => unquote(dir).map(|d| Line::Cd(Cd::Dir(d))).ok_or_else(|| {
                        rejected(Some("cd"), Rejection::Lex(LexError { offset: 0 }))
                    }),
                    _ => Err(usage("cd")),
                };
            }
            "pwd" if args.is_empty() => return Ok(Line::Pwd),
            "pwd" => return Err(usage("pwd")),
            "exit" if args.is_empty() => return Ok(Line::Exit),
            "exit" => return Err(usage("exit")),
            "rjobs" if args.is_empty() => return Ok(Line::Jobs),
            "rjobs" => return Err(usage("rjobs")),
            "rkill" => {
                return match args {
                    [] => Err(usage("rkill")),
                    [n] => job_number(n)
                        .map_or_else(|| Err(usage("rkill")), |number| Ok(Line::Kill(number))),
                    _ => Err(usage("rkill")),
                };
            }
            _ => {}
        }
        self.granted(first, line, pwd)
            .map(|s| Line::Run(Chain { commands: vec![(None, s)] }))
    }

    /// A line of two or more commands joined by `|`, `&&` or `||`. Each goes
    /// through the sets as if typed alone — built-ins run nowhere here.
    /// Around a `|` the command before must hold `pipeout` and the one after
    /// `pipein`, the first lacking it reported; a `pty` command must come
    /// first, for want of a terminal elsewhere. The first command that fails
    /// is the one reported.
    fn parse_chain(&self, pieces: &[(Option<Op>, &str)], pwd: &str) -> Result<Line, Refusal> {
        let mut commands: Vec<(Option<Op>, Segment)> = Vec::with_capacity(pieces.len());
        for (i, (op, piece)) in pieces.iter().enumerate() {
            let words =
                lex::split_words(piece).map_err(|e| rejected(None, Rejection::Lex(e)))?;
            let Some((&first, _)) = words.split_first() else {
                return Err(rejected(None, match op {
                    Some(op) => Rejection::EmptyAfter(*op),
                    // Only the first command has no operator before it; it
                    // has one after, or the line would not be a chain.
                    None => Rejection::EmptyBefore(pieces[i + 1].0.expect("operator after")),
                }));
            };
            let granted = self.granted(first, piece, pwd)?;
            if *op == Some(Op::Pipe) {
                let before = &commands[i - 1].1;
                if !before.approved.pipeout {
                    return Err(rejected(Some(before.alias.as_str()), Rejection::NotInPipeline));
                }
                if !granted.approved.pipein {
                    return Err(rejected(Some(first), Rejection::NotInPipeline));
                }
            }
            if i > 0 && granted.approved.pty {
                return Err(rejected(Some(first), Rejection::PtyNotFirst));
            }
            commands.push((*op, granted));
        }
        Ok(Line::Run(Chain { commands }))
    }

    /// The alias `alias`, the first word of `segment`, checked through its
    /// set against the whole segment: what a typed-alone line goes through.
    fn granted(&self, alias: &str, segment: &str, pwd: &str) -> Result<Segment, Refusal> {
        if self.duplicates.contains_key(alias) {
            return Err(Refusal::Duplicate(alias.to_owned()));
        }
        let Some(&i) = self.owner.get(alias) else {
            return Err(rejected(
                Some(alias),
                Rejection::UnknownCommand(alias.to_owned()),
            ));
        };
        let set = &self.sets[i];
        let approved = set
            .policy
            .check(segment, pwd)
            .map_err(|r| rejected(Some(alias), r))?;
        Ok(Segment {
            alias: alias.to_owned(),
            set: set.name.clone(),
            approved,
        })
    }

    /// The directory `cd DIR` names, from `pwd`.
    pub(crate) fn resolve(pwd: &str, dir: &str) -> String {
        normalize(pwd, dir)
    }

    /// `help` alone: the commands with their descriptions, the built-ins, and
    /// where `cd` may go.
    pub(crate) fn help(&self, tr: &Strings) -> Vec<String> {
        let mut rows: Vec<(String, String)> = self
            .owner
            .iter()
            .map(|(alias, &i)| {
                let description = self.sets[i].policy.description(alias).unwrap_or_default();
                (alias.clone(), description.to_owned())
            })
            .collect();
        let builtins: Vec<(String, String)> = BUILTINS
            .iter()
            .map(|(name, usage)| {
                let description = match *name {
                    "help" => tr.ls_help_help,
                    "cd" => tr.ls_help_cd,
                    "pwd" => tr.ls_help_pwd,
                    "rjobs" => tr.ls_help_rjobs,
                    "rkill" => tr.ls_help_rkill,
                    _ => tr.ls_help_exit,
                };
                (usage.to_string(), description.to_owned())
            })
            .collect();
        let width = rows
            .iter()
            .chain(&builtins)
            .map(|(name, _)| unicode_width::UnicodeWidthStr::width(name.as_str()))
            .max()
            .unwrap_or(0);
        let row = |(name, description): &(String, String)| {
            if description.is_empty() {
                format!("  {name}")
            } else {
                let pad = width - unicode_width::UnicodeWidthStr::width(name.as_str());
                format!("  {name}{}  {description}", " ".repeat(pad))
            }
        };

        let mut out = Vec::new();
        out.push(tr.ls_commands.to_owned());
        if rows.is_empty() {
            out.push(format!("  {}", tr.ls_none));
        }
        out.extend(rows.iter_mut().map(|r| row(r)));
        out.push(String::new());
        out.push(tr.ls_builtins.to_owned());
        out.extend(builtins.iter().map(row));
        let mut cd: Vec<&str> = self
            .sets
            .iter()
            .flat_map(|s| s.policy.cd_patterns())
            .map(String::as_str)
            .collect();
        cd.sort_unstable();
        cd.dedup();
        out.push(String::new());
        out.push(tr.ls_cd_allowed.to_owned());
        out.push(format!("  {}", tr.ls_cd_home));
        out.extend(cd.iter().map(|p| format!("  {p}")));
        out.push(String::new());
        out.push(tr.ls_pipe_hint.to_owned());
        out
    }

    /// `help ALIAS`, in the layout of `--help`: name, description, usage
    /// lines, options. `None` for an alias that does not run here. The
    /// built-ins show their usage alone, except `rjobs` and `rkill`, which
    /// add what their one line in the listing leaves out.
    pub(crate) fn help_for(&self, alias: &str, tr: &Strings) -> Option<Vec<String>> {
        if let Some((_, usage)) = BUILTINS.iter().find(|(n, _)| *n == alias) {
            let detail = match alias {
                "rjobs" => tr.ls_help_rjobs_detail,
                "rkill" => tr.ls_help_rkill_detail,
                _ => return Some(vec![usage.to_string()]),
            };
            let mut out = vec![usage.to_string(), String::new()];
            out.extend(detail.split('\n').map(str::to_owned));
            return Some(out);
        }
        let &i = self.owner.get(alias)?;
        let help = self.sets[i].policy.help(alias)?;
        let mut out = vec![help.alias];
        if !help.description.is_empty() {
            out.push(String::new());
            out.push(help.description);
        }
        out.push(String::new());
        out.push(tr.ls_usage.to_owned());
        out.extend(help.usage.iter().map(|u| format!("  {u}")));
        if !help.options.is_empty() {
            out.push(String::new());
            out.push(tr.ls_options.to_owned());
            out.push(format!("  {}", help.options.join(", ")));
        }
        Some(out)
    }
}

/// `rkill`'s argument: a plain run of ASCII digits, no sign, no
/// punctuation. `None` for anything else, and for a number too large for
/// a job to have.
fn job_number(word: &str) -> Option<u64> {
    if !word.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    word.parse().ok()
}

/// One line typed at the `>` prompt, where there are no command sets:
/// only the job built-ins mean anything there, and anything else is a
/// target name. `Ok(None)` for a target name, a lex error included.
pub(crate) fn job_builtin(line: &str) -> Result<Option<Line>, &'static str> {
    let Ok(words) = lex::split_words(line) else {
        return Ok(None);
    };
    match words.as_slice() {
        ["rjobs"] => Ok(Some(Line::Jobs)),
        ["rjobs", ..] => Err(builtin_usage("rjobs")),
        ["rkill", n] => job_number(n).map_or_else(
            || Err(builtin_usage("rkill")),
            |number| Ok(Some(Line::Kill(number))),
        ),
        ["rkill", ..] => Err(builtin_usage("rkill")),
        _ => Ok(None),
    }
}

/// `cd`'s argument with one level of quotes removed: `'my dir'`, `"my dir"`
/// or `plain`. `None` for anything else, such as quotes in the middle of a
/// word, or a control character. The result is quoted again before it is
/// sent, so no character in it reaches the target's shell as syntax.
fn unquote(word: &str) -> Option<String> {
    let inner = match word.chars().next() {
        Some(q @ ('\'' | '"')) if word.len() >= 2 && word.ends_with(q) => {
            let inner = &word[1..word.len() - 1];
            (!inner.contains(q)).then_some(inner)?
        }
        _ if word.contains(['\'', '"']) => return None,
        _ => word,
    };
    (!inner.is_empty() && !inner.chars().any(char::is_control)).then(|| inner.to_owned())
}

/// The directory `cd DIR` names with `~` read as the home directory: `~`
/// alone and a leading `~/` are the home directory, and nothing else
/// changes. A shell expands `~` textually and leaves `..` for the file
/// system to resolve, so this does too: `~/log/..` reaches the target as
/// written and fails there when `log` does not exist. `~user` stays as
/// written, another user's home on the target being not the bastion's to
/// know, so the allowlist denies it like any other path.
pub(crate) fn expand_tilde(dir: &str, home: &str) -> String {
    if dir == "~" {
        return home.to_owned();
    }
    dir.strip_prefix("~/")
        .map_or_else(|| dir.to_owned(), |rest| format!("{home}/{rest}"))
}

/// `s` as one single-quoted sh word: any byte but `'` stands for itself
/// inside single quotes, and `'` is closed, escaped and reopened.
pub(crate) fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::Uuid;
    use crate::i18n::Lang;
    use serde_json::json;

    fn set(name: &str, config: serde_json::Value) -> Arc<CompiledCommandSet> {
        Arc::new(CompiledCommandSet {
            id: Uuid::now_v7(),
            name: name.into(),
            policy: crate::command::Policy::from_json(&config.to_string()).unwrap(),
        })
    }

    fn ops() -> Arc<CompiledCommandSet> {
        set(
            "ops",
            json!({
                "commands": [
                    { "alias": "sort", "exec": "/usr/bin/sort {{args}}", "argsList": [""],
                      "options": ["-h", "-n", "-i", "-rn"], "pipein": true,
                      "description": "sort lines of text files" },
                    { "alias": "systemctl", "exec": "/usr/bin/systemctl {{args}}", "argsList": [
                        "start {{name:NAME}}", "status {{name:NAME:o}}",
                      ], "description": "Control the systemd system and service manager" },
                    { "alias": "cat", "exec": "/usr/bin/cat {{args}}",
                      "argsList": ["", "{{anypath:FILE}}"], "pipein": true, "pipeout": true, "stdin": true },
                    { "alias": "grep", "exec": "/usr/bin/grep {{args}}",
                      "argsList": ["{{name:PATTERN}}", "{{text:PATTERN}}"],
                      "pipein": true, "pipeout": true },
                    { "alias": "sdu", "exec": "/usr/bin/du -d1 -h {{args}} | /usr/bin/sort -h",
                      "argsList": ["{{anypath:DIR:m}}"], "pipeout": true },
                    { "alias": "htop", "exec": "/usr/bin/htop", "pty": true, "stdin": true },
                ],
                "cd": ["/var/log(/.*)?"],
            }),
        )
    }

    fn tr() -> &'static Strings {
        Lang::En.strings()
    }

    fn run(commands: &Commands, line: &str, pwd: &str) -> Chain {
        match commands.parse(line, pwd) {
            Ok(Line::Run(run)) => run,
            other => panic!("{line}: {other:?}"),
        }
    }

    #[test]
    fn refusals_carry_shell_style_exit_codes() {
        let c = Commands::new(vec![ops()]);
        // 127 a name that is no command; 2 a built-in misused or a line
        // that cannot be read as one.
        assert_eq!(c.parse("nope", "/").unwrap_err().code(), EXIT_NOT_FOUND);
        assert_eq!(c.parse("pwd x", "/").unwrap_err().code(), EXIT_BAD_LINE);
        assert_eq!(c.parse("cd a'b'", "/").unwrap_err().code(), EXIT_BAD_LINE);
    }

    #[test]
    fn builtins_are_read_before_the_sets() {
        let c = Commands::new(vec![ops()]);
        assert_eq!(c.parse("", "/"), Ok(Line::Empty));
        assert_eq!(c.parse("  ", "/"), Ok(Line::Empty));
        assert_eq!(c.parse("help", "/"), Ok(Line::Help(None)));
        assert_eq!(
            c.parse("help sort", "/"),
            Ok(Line::Help(Some("sort".into())))
        );
        assert_eq!(c.parse("pwd", "/"), Ok(Line::Pwd));
        assert_eq!(c.parse("exit", "/"), Ok(Line::Exit));
        assert_eq!(c.parse("cd", "/"), Ok(Line::Cd(Cd::Home)));
        assert_eq!(c.parse("cd -", "/"), Ok(Line::Cd(Cd::Back)));
        assert_eq!(
            c.parse("cd 'my dir'", "/"),
            Ok(Line::Cd(Cd::Dir("my dir".into())))
        );
        assert_eq!(
            c.parse("cd /var/log", "/"),
            Ok(Line::Cd(Cd::Dir("/var/log".into())))
        );
        assert_eq!(c.parse("rjobs", "/"), Ok(Line::Jobs));
        assert_eq!(c.parse("rkill 3", "/"), Ok(Line::Kill(3)));
        assert_eq!(c.parse("rkill 03", "/"), Ok(Line::Kill(3)));
        for bad in ["rjobs 1", "rkill", "rkill x", "rkill +1", "rkill 1 2"] {
            assert!(c.parse(bad, "/").is_err(), "{bad}");
        }
        assert_eq!(c.parse("pwd x", "/"), Err(Refusal::Usage("pwd")));
        assert_eq!(c.parse("cd a b", "/"), Err(Refusal::Usage("cd [DIR]")));
        // Quotes in the middle of a word are not a directory name.
        assert!(c.parse("cd a'b'", "/").is_err());
    }

    /// The `>` prompt has no command sets to ask: only the job built-ins
    /// mean anything there, and anything else is a target name.
    #[test]
    fn the_job_builtins_work_at_the_top_prompt() {
        assert_eq!(job_builtin("rjobs"), Ok(Some(Line::Jobs)));
        assert_eq!(job_builtin("rkill 2"), Ok(Some(Line::Kill(2))));
        assert_eq!(job_builtin("rjobs 1"), Err("rjobs"));
        assert_eq!(job_builtin("df"), Ok(None));
        assert_eq!(job_builtin(""), Ok(None));
        // A line that cannot be read as words is a target name, not an error.
        assert_eq!(job_builtin("'x"), Ok(None));
        assert_eq!(job_builtin("rkill"), Err("rkill [JOB_ID]"));
        assert_eq!(job_builtin("rkill x"), Err("rkill [JOB_ID]"));
    }

    #[test]
    fn a_command_runs_as_its_set_says() {
        let c = Commands::new(vec![ops()]);
        let ok = run(&c, "systemctl status nginx", "/");
        assert_eq!(ok.command_line(), "/usr/bin/systemctl status nginx");
        assert!(!ok.pty() && !ok.stdin());
        assert_eq!(
            run(&c, "systemctl status", "/").command_line(),
            "/usr/bin/systemctl status"
        );
        let htop = run(&c, "htop", "/");
        assert!(htop.pty() && htop.stdin());
        match c.parse("sort -n", "/") {
            Ok(Line::Run(run)) => {
                let first = run.first();
                assert_eq!((first.alias.as_str(), first.set.as_str()), ("sort", "ops"));
            }
            other => panic!("{other:?}"),
        }
    }

    /// Every way to reach the target's shell through a line is refused before
    /// anything is sent.
    #[test]
    fn shell_syntax_never_reaches_the_target() {
        let c = Commands::new(vec![ops()]);
        for line in [
            "systemctl status nginx; sh",
            "systemctl status nginx && sh",
            "systemctl status nginx | sh",
            "systemctl status $(sh)",
            "systemctl status `sh`",
            "systemctl status nginx > /etc/passwd",
            "systemctl stop nginx",
            "cat /etc/shadow; id",
            "cat '/etc/$(id)'",
            "cat /etc/*",
            "sh",
            "/bin/sh",
            "htop -d 1",
            "sort -n -n",
            "systemctl status 'nginx",
        ] {
            assert!(c.parse(line, "/").is_err(), "{line}");
        }
    }

    #[test]
    fn a_pipeline_checks_each_command_and_joins_what_they_mean() {
        let c = Commands::new(vec![ops()]);
        let pipe = run(&c, "cat /etc/passwd | grep home | sort -n", "/");
        assert_eq!(
            pipe.command_line(),
            "/usr/bin/cat /etc/passwd | /usr/bin/grep home | /usr/bin/sort -n"
        );
        assert_eq!(pipe.set(), "ops");
        // A quoted pipe is one command's argument, not a split.
        assert_eq!(run(&c, "grep 'a|b'", "/").command_line(), "/usr/bin/grep 'a|b'");
        // An alias whose exec already holds a pipe joins as a shell reads it.
        assert_eq!(
            run(&c, "sdu /var | grep home", "/").command_line(),
            "/usr/bin/du -d1 -h /var | /usr/bin/sort -h | /usr/bin/grep home"
        );
    }

    #[test]
    fn a_pipeline_takes_its_stdin_from_its_first_command_and_never_a_pty() {
        let c = Commands::new(vec![ops()]);
        let run = |line| run(&c, line, "/");
        // `cat` reads the terminal; `grep` downstream does not make it.
        assert!(run("cat | grep home").stdin());
        // A `stdin` command downstream opens nothing: stdin follows the first.
        assert!(!run("grep home | cat /etc/passwd").stdin());
        assert!(!run("cat | grep home").pty());
    }

    #[test]
    fn a_chain_refuses_what_a_typed_alone_line_refuses() {
        let c = Commands::new(vec![ops()]);
        let rejected = |alias: &str, r| Refusal::Rejected {
            alias: Some(alias.into()),
            rejection: r,
        };
        let err = |line| c.parse(line, "/").unwrap_err();
        let msg = |line| err(line).message(tr());
        // Each command checked as if typed alone; the first failing one is reported.
        assert_eq!(err("cat /etc/passwd | sh"), rejected("sh", Rejection::UnknownCommand("sh".into())));
        assert_eq!(err("cat /etc/passwd | grep"), rejected("grep", Rejection::NotAllowed));
        assert_eq!(err("rjobs | grep home"), rejected("rjobs", Rejection::UnknownCommand("rjobs".into())));
        assert_eq!(err("rjobs && grep home"), rejected("rjobs", Rejection::UnknownCommand("rjobs".into())));
        // A command stands in a pipeline only where its flags say.
        assert_eq!(msg("systemctl status nginx | grep home"), "systemctl: not allowed in a pipeline");
        assert_eq!(msg("cat /etc/passwd | systemctl status nginx"), "systemctl: not allowed in a pipeline");
        assert_eq!(err("systemctl status nginx | grep home").code(), EXIT_NOT_ALLOWED);
        assert_eq!(err("systemctl status nginx | grep home").reason(), DenyReason::NotInPipeline);
        // An empty command names the operator before it, or the one after when
        // there is none before.
        for (line, want) in [
            ("cat |", "Refused: empty command after |"),
            ("cat | | grep home", "Refused: empty command after |"),
            ("cat | && grep home", "Refused: empty command after |"),
            ("cat &&", "Refused: empty command after &&"),
            ("| grep home", "Refused: empty command before |"),
            ("&& grep home", "Refused: empty command before &&"),
            ("|| grep home", "Refused: empty command before ||"),
        ] {
            assert_eq!(msg(line), want, "{line}");
            assert_eq!(err(line).code(), EXIT_BAD_LINE, "{line}");
            assert_eq!(err(line).reason(), DenyReason::EmptyCommand, "{line}");
        }
        // What would be an operator's companions are refused as the words they are.
        for line in [
            "cat |& grep home",
            "cat | grep home; sh",
            "cat | grep home > /etc/passwd",
            "cat | grep home && sh",
            "cat 'x | grep home",
        ] {
            assert!(c.parse(line, "/").is_err(), "{line}");
        }
    }

    #[test]
    fn a_chain_checks_each_command_and_joins_what_they_mean() {
        let c = Commands::new(vec![ops()]);
        assert_eq!(
            run(&c, "cat /etc/passwd | grep home && sort -n || cat /etc/hosts", "/")
                .command_line(),
            "/usr/bin/cat /etc/passwd | /usr/bin/grep home && /usr/bin/sort -n || /usr/bin/cat /etc/hosts"
        );
        // No flag is needed around && and ||: the commands share no stream.
        assert_eq!(
            run(&c, "systemctl status nginx && sort -n", "/").command_line(),
            "/usr/bin/systemctl status nginx && /usr/bin/sort -n"
        );
        // A lone sort, no pipe flag, after a pipe it is no part of.
        assert_eq!(
            run(&c, "cat | grep home && sort -n", "/").command_line(),
            "/usr/bin/cat | /usr/bin/grep home && /usr/bin/sort -n"
        );
        // Glued operators split as a shell reads them.
        assert_eq!(
            run(&c, "cat&&sort -n", "/").command_line(),
            "/usr/bin/cat && /usr/bin/sort -n"
        );
    }

    #[test]
    fn a_lone_ampersand_is_a_word() {
        let c = Commands::new(vec![ops()]);
        let err = |line| c.parse(line, "/").unwrap_err();
        // `|&` is a pipe, then a word starting with `&`.
        assert_eq!(
            err("cat |& grep home"),
            Refusal::Rejected {
                alias: Some("&".into()),
                rejection: Rejection::UnknownCommand("&".into()),
            }
        );
        // Alone, `&` is neither a split nor a lex error: the set refuses it.
        assert_eq!(
            err("cat & grep home"),
            Refusal::Rejected {
                alias: Some("cat".into()),
                rejection: Rejection::NotAllowed,
            }
        );
    }

    #[test]
    fn a_pty_command_must_come_first() {
        let c = Commands::new(vec![ops()]);
        let err = |line| c.parse(line, "/").unwrap_err();
        for line in ["cat && htop", "sort -n || htop"] {
            assert_eq!(err(line).message(tr()), "htop: needs a terminal and must come first", "{line}");
            assert_eq!(err(line).code(), EXIT_NOT_ALLOWED, "{line}");
            assert_eq!(err(line).reason(), DenyReason::PtyNotFirst, "{line}");
        }
        // After a pipe it is not allowed in a pipeline, as before.
        assert_eq!(err("cat | htop").message(tr()), "htop: not allowed in a pipeline");
        // First, it runs, and the line takes its pty and stdin.
        let first = run(&c, "htop && cat /etc/passwd", "/");
        assert!(first.pty() && first.stdin());
    }

    #[test]
    fn a_line_is_bounded_whole_whatever_its_segments() {
        let c = Commands::new(vec![ops()]);
        let (a, b) = ("a".repeat(3000), "b".repeat(3000));
        // Each side fits the bound; together they do not.
        assert_eq!(
            c.parse(&format!("cat /{a} | cat /{b}"), "/").unwrap_err(),
            Refusal::Rejected {
                alias: None,
                rejection: Rejection::TooLong(MAX_LINE_LEN),
            }
        );
    }

    #[test]
    fn the_audit_names_each_set_once() {
        let net = set("net", json!({ "commands": [
            { "alias": "wc", "exec": "/usr/bin/wc -l", "pipein": true, "pipeout": true },
        ] }));
        let c = Commands::new(vec![ops(), net]);
        let pipe = run(&c, "cat /etc/passwd | wc | grep home", "/");
        assert_eq!(pipe.set(), "ops|net");
        assert_eq!(
            pipe.command_line(),
            "/usr/bin/cat /etc/passwd | /usr/bin/wc -l | /usr/bin/grep home"
        );
        assert_eq!(run(&c, "cat | grep home", "/").set(), "ops");
        let chain = run(&c, "cat /etc/passwd | wc && grep home", "/");
        assert_eq!(chain.set(), "ops|net");
        assert_eq!(
            chain.command_line(),
            "/usr/bin/cat /etc/passwd | /usr/bin/wc -l && /usr/bin/grep home"
        );
    }

    #[test]
    fn relative_paths_resolve_against_the_working_directory() {
        let c = Commands::new(vec![ops()]);
        assert_eq!(
            run(&c, "cat syslog", "/var/log").command_line(),
            "/usr/bin/cat syslog"
        );
        assert_eq!(Commands::resolve("/var/log", "nginx/.."), "/var/log");
        assert_eq!(Commands::resolve("/var/log", "../../etc"), "/etc");
        assert_eq!(Commands::resolve("/var/log", "/tmp"), "/tmp");
    }

    #[test]
    fn cd_goes_home_and_where_the_sets_allow() {
        let base = set("base", json!({ "commands": [], "cd": ["/srv/app"] }));
        let c = Commands::new(vec![ops(), base]);
        assert!(c.cd_allows("/home/u", "/home/u"));
        assert!(c.cd_allows("/var/log/nginx", "/home/u"));
        assert!(c.cd_allows("/srv/app", "/home/u"));
        assert!(!c.cd_allows("/srv/app/x", "/home/u"));
        assert!(!c.cd_allows("/etc", "/home/u"));
        let none = Commands::new(vec![set("x", json!({ "commands": [] }))]);
        assert!(!none.cd_allows("/tmp", "/home/u"));
        assert!(none.cd_allows("/home/u", "/home/u"));
    }

    #[test]
    fn tilde_names_the_home_directory() {
        // Textual, as a shell reads it: `..` is left for the target.
        assert_eq!(expand_tilde("~", "/home/u"), "/home/u");
        assert_eq!(expand_tilde("~/log/..", "/home/u"), "/home/u/log/..");
        assert_eq!(expand_tilde("~root", "/home/u"), "~root");
        assert_eq!(expand_tilde("a~/b", "/home/u"), "a~/b");
        // The lexical form of what was typed is what the allowlist reads.
        let named = expand_tilde("~/log/..", "/home/u");
        assert_eq!(Commands::resolve("/var", &named), "/home/u");
        // And it goes through the same checks: home is always allowed, and
        // anything else still needs a pattern.
        let c = Commands::new(vec![ops()]);
        assert!(c.cd_allows(&expand_tilde("~", "/home/u"), "/home/u"));
        assert!(!c.cd_allows(&expand_tilde("~/etc", "/home/u"), "/home/u"));
    }

    /// An alias two sets define runs nowhere, and is left out of help and
    /// completion. The rest of both sets still runs.
    #[test]
    fn an_alias_from_two_sets_runs_nowhere() {
        let other = set(
            "other",
            json!({ "commands": [
                { "alias": "sort", "exec": "/opt/sort {{args}}", "argsList": [""] },
                { "alias": "df", "exec": "/usr/bin/df -h" },
            ] }),
        );
        let c = Commands::new(vec![ops(), other]);
        assert_eq!(c.parse("sort", "/"), Err(Refusal::Duplicate("sort".into())));
        assert_eq!(
            c.duplicates().get("sort").map(Vec::as_slice),
            Some(&["ops".to_string(), "other".to_string()][..])
        );
        assert_eq!(run(&c, "df", "/").command_line(), "/usr/bin/df -h");
        assert_eq!(run(&c, "htop", "/").command_line(), "/usr/bin/htop");
        // As a segment too: `grep` stands first on its `pipeout`, and `sort`
        // is refused exactly as it is alone.
        assert_eq!(
            c.parse("grep home | sort", "/"),
            Err(Refusal::Duplicate("sort".into()))
        );
        assert!(!c.completions().contains(&"sort".to_string()));
        assert!(!c.help(tr()).iter().any(|l| l.contains("sort")));
        assert_eq!(c.help_for("sort", tr()), None);
    }

    #[test]
    fn help_for_a_command_follows_its_config() {
        let c = Commands::new(vec![ops()]);
        assert_eq!(
            c.help_for("sort", tr()).unwrap().join("\n"),
            "sort\n\nsort lines of text files\n\nUSAGE:\n  sort\n\nOPTIONS:\n  -h, -n, -i, -rn"
        );
        assert_eq!(
            c.help_for("systemctl", tr()).unwrap().join("\n"),
            "systemctl\n\nControl the systemd system and service manager\n\nUSAGE:\n  \
             systemctl start NAME\n  systemctl status [NAME]"
        );
        assert_eq!(
            c.help_for("htop", tr()).unwrap().join("\n"),
            "htop\n\nUSAGE:\n  htop"
        );
        assert_eq!(c.help_for("cd", tr()).unwrap(), ["cd [DIR]"]);
        assert_eq!(c.help_for("rm", tr()), None);
    }

    /// `help rjobs` and `help rkill` say more than the listing's one line:
    /// what a row means, when to reach for `rkill`, and what `rkill` does
    /// not do — it stops the session, not the command on the target. No
    /// bookkeeping behind the list, no restating what the command answers.
    /// One line per element, as `help_for` promises its callers.
    #[test]
    fn help_for_the_job_builtins_explains_them() {
        let c = Commands::new(vec![ops()]);
        for (name, usage) in [("rjobs", "rjobs"), ("rkill", "rkill [JOB_ID]")] {
            let lines = c.help_for(name, tr()).unwrap();
            assert_eq!(lines[0], usage, "{name}");
            assert_eq!(lines[1], "", "{name}");
            assert!(lines.len() > 3, "{name}: {lines:?}");
            assert!(lines.iter().all(|l| !l.contains('\n')), "{lines:?}");
        }
        let rjobs = c.help_for("rjobs", tr()).unwrap().join("\n");
        for want in ["still running", "job id"] {
            assert!(rjobs.contains(want), "{want:?} not in\n{rjobs}");
        }
        for gone in ["never reused", "restart"] {
            assert!(!rjobs.contains(gone), "{gone:?} still in\n{rjobs}");
        }
        let rkill = c.help_for("rkill", tr()).unwrap().join("\n");
        for want in [
            "Ctrl-C",
            "rjobs",
            "does not really kill",
            "client session",
            "may keep running",
        ] {
            assert!(rkill.contains(want), "{want:?} not in\n{rkill}");
        }
        assert!(!rkill.contains("No such job"), "{rkill}");
        // The other built-ins keep their one line.
        assert_eq!(c.help_for("pwd", tr()).unwrap(), ["pwd"]);
        assert_eq!(c.help_for("exit", tr()).unwrap(), ["exit"]);
    }

    /// Help names aliases only: nothing of `exec` or hidden text shows.
    #[test]
    fn help_never_shows_exec() {
        let hidden = set(
            "deploy",
            json!({ "commands": [
                { "alias": "deploy", "exec": "/usr/bin/ansible-playbook {{args}}",
                  "argsList": ["{{{/opt/playbooks/}}}{{name:PLAYBOOK}}"], "description": "Run a playbook" },
            ] }),
        );
        let c = Commands::new(vec![hidden]);
        let text = [c.help(tr()), c.help_for("deploy", tr()).unwrap()]
            .concat()
            .join("\n");
        assert!(text.contains("deploy PLAYBOOK"), "{text}");
        assert!(
            !text.contains("ansible") && !text.contains("/opt/"),
            "{text}"
        );
    }

    #[test]
    fn help_lists_commands_builtins_and_cd() {
        let text = Commands::new(vec![ops()]).help(tr()).join("\n");
        for want in [
            "Commands:",
            "  sort            sort lines of text files",
            "  cat",
            "Built-in:",
            "  help [COMMAND]  List the commands",
            "  rjobs           List your running commands, from any session",
            "  rkill [JOB_ID]",
            "cd may enter:",
            "  your home directory",
            "  /var/log(/.*)?",
        ] {
            assert!(text.contains(want), "{want:?} not in\n{text}");
        }
        // Last, after `cd`: how commands may be joined.
        assert!(
            text.ends_with("Commands may be joined with |, && or ||: each must be allowed."),
            "{text}"
        );
    }

    #[test]
    fn refusals_say_why_without_exec() {
        let c = Commands::new(vec![ops()]);
        let msg = |line: &str| c.parse(line, "/").unwrap_err().message(tr());
        assert_eq!(
            msg("rm -rf /"),
            "rm: command not found; type help to list commands"
        );
        assert_eq!(
            msg("systemctl stop x"),
            "systemctl: arguments not allowed; see help systemctl"
        );
        assert_eq!(msg("cat 'x"), "Refused: unbalanced quote");
        assert_eq!(
            c.parse("rm", "/").unwrap_err().reason(),
            DenyReason::UnknownCommand
        );
    }

    /// What `sh_quote` makes, `sh` reads back as the same one word.
    #[test]
    fn sh_quote_is_one_word_for_sh() {
        for s in [
            "/home/u", "a b", "it's", "'", "$(id)", "`id`", "a\nb", "\\", "--", "*", "~",
        ] {
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("printf %s {}", sh_quote(s)))
                .output()
                .expect("run sh");
            assert_eq!(String::from_utf8(out.stdout).unwrap(), s, "{s:?}");
        }
    }
}
