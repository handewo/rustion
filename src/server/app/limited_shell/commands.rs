//! What one line typed at a target means: a built-in, a command from the
//! granted sets, or a refusal. No I/O here, so every decision is testable.

use crate::command::{
    Approved, LexError, MAX_LINE_LEN, Rejection,
    kind::normalize,
    lex::{self, Op},
    policy::is_valid_user,
};
use crate::database::models::BecomeMethod;
use crate::i18n::Strings;
use crate::server::CompiledCommandSet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// The built-ins, with the usage line help shows for each.
/// The built-ins only a host has: they work on a directory, or by switching
/// to a user through `su`/`sudo`. A target running a network operating
/// system has the rest — `help`, `rjobs`, `rkill`, `exit`.
const HOST_ONLY_BUILTINS: [&str; 3] = ["cd", "pwd", "become"];

fn is_host_only_builtin(usage: &str) -> bool {
    let name = usage.split(' ').next().unwrap_or("");
    HOST_ONLY_BUILTINS.contains(&name)
}

const BUILTINS: [(&str, &str); 7] = [
    ("help", "help [COMMAND]"),
    ("cd", "cd [DIR]"),
    ("pwd", "pwd"),
    ("rjobs", "rjobs"),
    ("rkill", "rkill [JOB_ID]"),
    ("become", "become [USER]"),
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

/// The command sets a user holds on one binding, merged, and read as that
/// binding's user.
pub(crate) struct Commands {
    sets: Vec<Arc<CompiledCommandSet>>,
    /// Alias -> index into `sets` of the one set defining it.
    owner: BTreeMap<String, usize>,
    /// Aliases two or more sets define -> those sets' names. They run nowhere.
    duplicates: BTreeMap<String, Vec<String>>,
    /// The binding's own user, the current one at the plain prompt.
    binding_user: String,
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
    /// `become [USER]`: alone, who is at the prompt; with a user, the
    /// mode every line then runs in.
    Become(Option<String>),
    /// `exit`: the visit, or the become mode when one is on.
    Exit,
    /// One command, or a chain of them joined by `|`, `&&` or `||`, ready
    /// to run.
    Run(Chain),
}

/// Who is at the prompt: the user the line would run as when a become mode
/// is on, and the binding's own user. The binding user is named at both
/// prompts: it is the current user at the plain one — a list naming it runs
/// there — and it words the refusal of a command that has no list in a mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Identity<'a> {
    /// The become mode's user; `None` at the binding prompt.
    as_user: Option<&'a str>,
    binding_user: &'a str,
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
    /// Typed on a target running a network operating system, which has
    /// neither the directory, the users nor the shell the line needs: what
    /// was typed — `cd`, `become`, `|`, or the alias whose command needs a
    /// pty, a pipe, `stdin` or another user.
    NotOnSwitch(String),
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
    NotAsUser,
    BecomeNotAllowed,
    BecomeBlocked,
    NotOnSwitch,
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
            DenyReason::NotAsUser => tr.r_not_as_user,
            DenyReason::BecomeNotAllowed => tr.r_become_not_allowed,
            DenyReason::BecomeBlocked => tr.r_become_blocked,
            DenyReason::NotOnSwitch => tr.r_not_on_switch,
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
                Rejection::NotAsUser { .. } => DenyReason::NotAsUser,
            },
            Refusal::Duplicate(_) => DenyReason::DuplicateAlias,
            Refusal::Usage(_) => DenyReason::BadUsage,
            Refusal::NotOnSwitch(_) => DenyReason::NotOnSwitch,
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
            Refusal::Usage(_) | Refusal::NotOnSwitch(_) => EXIT_BAD_LINE,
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
            Refusal::Rejected {
                rejection: Rejection::NotAsUser { alias, users },
                ..
            } => fill!(
                tr.ls_not_as_user,
                name = alias,
                users = users.join(tr.list_separator)
            ),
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
            Refusal::NotOnSwitch(what) => fill!(tr.ls_not_on_switch, what = what),
        }
    }
}

/// Why a target running a network operating system refuses a line that
/// parsed: what was typed and does not apply there, or `None` when the
/// line runs as it is.
///
/// `cd`, `pwd` and `become` need a directory or a POSIX user. A chain
/// needs `|`, `&&` or `||` to be shell operators, which a switch's CLI
/// reads as its own words. A command with a `pty`, `stdin`, a pipe flag or
/// a `become` list was written for a host's shell: it is refused by its
/// alias, since it is the set's entry — not the line — that does not fit.
pub(crate) fn switch_refusal(line: &Line) -> Option<String> {
    match line {
        Line::Cd(_) => Some("cd".to_owned()),
        Line::Pwd => Some("pwd".to_owned()),
        Line::Become(_) => Some("become".to_owned()),
        Line::Help(alias) if alias.as_deref() == Some("become") => Some("become".to_owned()),
        Line::Run(chain) => {
            if let Some(op) = chain.commands.iter().find_map(|(op, _)| *op) {
                return Some(op.as_str().to_owned());
            }
            let approved = &chain.first().approved;
            let unfit = approved.pty
                || approved.stdin
                || approved.pipein
                || approved.pipeout
                || !approved.becomes.is_empty();
            unfit.then(|| chain.first().alias.clone())
        }
        Line::Empty | Line::Help(_) | Line::Jobs | Line::Kill(_) | Line::Exit => None,
    }
}

impl Commands {
    /// `sets` as `command_sets_for` returns them, by name, held by the
    /// binding's `binding_user`.
    pub(crate) fn new(sets: Vec<Arc<CompiledCommandSet>>, binding_user: &str) -> Self {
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
            binding_user: binding_user.to_owned(),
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

    /// [`Self::completions`] without the built-ins a switch does not have.
    pub(crate) fn completions_on_switch(&self) -> Vec<String> {
        self.completions()
            .into_iter()
            .filter(|name| !is_host_only_builtin(name))
            .collect()
    }

    /// Whether `cd` may enter the absolute, normalised `dir`. Home is always
    /// allowed, so `cd` alone works whatever the sets say.
    pub(crate) fn cd_allows(&self, dir: &str, home: &str) -> bool {
        dir == home || self.sets.iter().any(|s| s.policy.cd_allows(dir))
    }

    /// Read one line typed at a target whose working directory is `pwd`, as
    /// `as_user` when a become mode is on and as the binding user when
    /// `None`.
    pub(crate) fn parse(
        &self,
        line: &str,
        pwd: &str,
        as_user: Option<&str>,
    ) -> Result<Line, Refusal> {
        let who = Identity {
            as_user,
            binding_user: &self.binding_user,
        };
        // The bound is on the whole line, whatever its commands.
        if line.len() > MAX_LINE_LEN {
            return Err(rejected(None, Rejection::TooLong(MAX_LINE_LEN)));
        }
        let pieces = lex::split_chain(line).map_err(|e| rejected(None, Rejection::Lex(e)))?;
        let [one] = pieces[..] else {
            return self.parse_chain(&pieces, pwd, who);
        };
        self.parse_one(one.1, pwd, who)
    }

    /// A line with no operator outside quotes: a built-in, or one command.
    fn parse_one(&self, line: &str, pwd: &str, who: Identity<'_>) -> Result<Line, Refusal> {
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
            // Read before the sets, so a set's alias named `become` is
            // shadowed, like the other built-ins.
            "become" => match args {
                [] => return Ok(Line::Become(None)),
                [user] => match unquote(user) {
                    // Validated like an alias, so `su` and `sudo` can never read
                    // the name as an option; anything else is the usage.
                    Some(u) if is_valid_user(&u) => return Ok(Line::Become(Some(u))),
                    _ => return Err(usage("become")),
                },
                _ => return Err(usage("become")),
            },
            _ => {}
        }
        self.granted(first, line, pwd, who).map(|s| {
            Line::Run(Chain {
                commands: vec![(None, s)],
            })
        })
    }

    /// A line of two or more commands joined by `|`, `&&` or `||`. Each goes
    /// through the sets as if typed alone — built-ins run nowhere here.
    /// Around a `|` the command before must hold `pipeout` and the one after
    /// `pipein`, the first lacking it reported; a `pty` command must come
    /// first, for want of a terminal elsewhere. The first command that fails
    /// is the one reported.
    fn parse_chain(
        &self,
        pieces: &[(Option<Op>, &str)],
        pwd: &str,
        who: Identity<'_>,
    ) -> Result<Line, Refusal> {
        let mut commands: Vec<(Option<Op>, Segment)> = Vec::with_capacity(pieces.len());
        for (i, (op, piece)) in pieces.iter().enumerate() {
            let words = lex::split_words(piece).map_err(|e| rejected(None, Rejection::Lex(e)))?;
            let Some((&first, _)) = words.split_first() else {
                return Err(rejected(
                    None,
                    match op {
                        Some(op) => Rejection::EmptyAfter(*op),
                        // Only the first command has no operator before it; it
                        // has one after, or the line would not be a chain.
                        None => Rejection::EmptyBefore(pieces[i + 1].0.expect("operator after")),
                    },
                ));
            };
            let granted = self.granted(first, piece, pwd, who)?;
            if *op == Some(Op::Pipe) {
                let before = &commands[i - 1].1;
                if !before.approved.pipeout {
                    return Err(rejected(
                        Some(before.alias.as_str()),
                        Rejection::NotInPipeline,
                    ));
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
    fn granted(
        &self,
        alias: &str,
        segment: &str,
        pwd: &str,
        who: Identity<'_>,
    ) -> Result<Segment, Refusal> {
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
        // An empty list runs only in the binding user's mode; a non-empty one
        // only when it names the current user. The binding user is not
        // implicit: the hand-wrapped su ran the second half of a line as root.
        let users = set.policy.becomes(alias);
        let current = who.as_user.unwrap_or(who.binding_user);
        let runs = if users.is_empty() {
            who.as_user.is_none()
        } else {
            users.iter().any(|u| u == current)
        };
        if !runs {
            return Err(rejected(
                Some(alias),
                Rejection::NotAsUser {
                    alias: alias.to_owned(),
                    users: if users.is_empty() {
                        vec![who.binding_user.to_owned()]
                    } else {
                        users.to_vec()
                    },
                },
            ));
        }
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
    /// where `cd` may go. `exit_row` is what the `exit` built-in does here:
    /// the visit's own text at the plain prompt, `Back to USER` in a mode.
    pub(crate) fn help(&self, tr: &Strings, exit_row: &str) -> Vec<String> {
        self.help_rows(tr, exit_row, false)
    }

    /// `help` on a target running a network operating system: the commands,
    /// then only the built-ins a switch has — no `cd`, `pwd` or `become`, no
    /// directory allowlist, no pipeline hint; none of them apply there.
    pub(crate) fn help_on_switch(&self, tr: &Strings) -> Vec<String> {
        self.help_rows(tr, tr.ls_help_exit, true)
    }

    fn help_rows(&self, tr: &Strings, exit_row: &str, on_switch: bool) -> Vec<String> {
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
                // Every built-in is worded: a new one must say what it does.
                let description = match *name {
                    "help" => tr.ls_help_help,
                    "cd" => tr.ls_help_cd,
                    "pwd" => tr.ls_help_pwd,
                    "rjobs" => tr.ls_help_rjobs,
                    "rkill" => tr.ls_help_rkill,
                    "become" => tr.ls_help_become,
                    "exit" => exit_row,
                    // `&str` cannot be matched exhaustively; the arms above
                    // name every entry of `BUILTINS`.
                    _ => unreachable!("BUILTINS names {name}: its help text is missing"),
                };
                (usage.to_string(), description.to_owned())
            })
            .filter(|(usage, _)| !on_switch || !is_host_only_builtin(usage))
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
        if on_switch {
            return out;
        }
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
        use crate::fill;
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
        let users = self.sets[i].policy.becomes(alias);
        if !users.is_empty() {
            out.push(String::new());
            out.push(fill!(tr.ls_runs_as, users = users.join(tr.list_separator)));
        }
        Some(out)
    }

    /// The users some granted command runs as: every `become` entry of every
    /// alias in the listing, each once, sorted.
    pub(crate) fn become_users(&self) -> Vec<String> {
        let mut users: Vec<String> = self
            .owner
            .iter()
            .flat_map(|(alias, &i)| self.sets[i].policy.becomes(alias))
            .cloned()
            .collect();
        users.sort();
        users.dedup();
        users
    }

    /// `help become`: its usage, then who may be become here — the users the
    /// granted commands name, or why none.
    pub(crate) fn become_help(&self, tr: &Strings, method: Option<BecomeMethod>) -> Vec<String> {
        use crate::fill;
        let detail = match method {
            None => tr.ls_become_blocked.to_owned(),
            Some(_) => {
                let users = self.become_users();
                if users.is_empty() {
                    tr.ls_become_none_detail.to_owned()
                } else {
                    fill!(
                        tr.ls_help_become_detail,
                        users = users.join(tr.list_separator)
                    )
                }
            }
        };
        vec![builtin_usage("become").to_owned(), String::new(), detail]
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

/// The exit code a run reports when it could not enter its working
/// directory: its exec is `cd -- '<pwd>' || exit 125; <line>`. A directory
/// deleted or unmounted under the visit would otherwise fail every line
/// after it with the target's bare `cd:` error, so on this code the shell
/// asks the target whether the directory is still there and, when it is
/// gone, says so. A command that itself exits 125 keeps its own code,
/// which the check tells apart.
pub(crate) const PWD_GONE: u32 = 125;

/// `command` run as `user` through `method`, as one sh word sequence:
/// `su USER -c '/bin/sh -c …'` or `sudo -n -u USER -- /bin/sh -c '…'`. With
/// no user or no method, `command` unchanged.
pub(crate) fn in_become(command: &str, user: Option<&str>, method: Option<BecomeMethod>) -> String {
    match (user, method) {
        (Some(user), Some(BecomeMethod::Su)) => {
            // `su` hands `-c` to the account's login shell, which may be
            // anything: the inner sh gives the line its POSIX meaning back.
            // No `-`: a login shell would cd to the home.
            format!(
                "su {user} -c {}",
                sh_quote(&format!("/bin/sh -c {}", sh_quote(command)))
            )
        }
        (Some(user), Some(BecomeMethod::Sudo)) => {
            // `-n` never prompts; `--` ends sudo's options before the command.
            format!("sudo -n -u {user} -- /bin/sh -c {}", sh_quote(command))
        }
        _ => command.to_owned(),
    }
}

/// The whole exec string of a run or a query: the working directory entered
/// first, then the command — wrapped in the become when there is one.
pub(crate) fn exec_string(
    pwd: &str,
    command: &str,
    user: Option<&str>,
    method: Option<BecomeMethod>,
) -> String {
    // The cd runs outside the become: the binding user enters the directory
    // first, so 125 keeps meaning *gone* in both modes.
    format!(
        "cd -- {} || exit {PWD_GONE}; {}",
        sh_quote(pwd),
        in_become(command, user, method)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::Uuid;
    use crate::database::models::BecomeMethod;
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
        match commands.parse(line, pwd, None) {
            Ok(Line::Run(run)) => run,
            other => panic!("{line}: {other:?}"),
        }
    }

    #[test]
    fn refusals_carry_shell_style_exit_codes() {
        let c = Commands::new(vec![ops()], "root");
        // 127 a name that is no command; 2 a built-in misused or a line
        // that cannot be read as one.
        assert_eq!(
            c.parse("nope", "/", None).unwrap_err().code(),
            EXIT_NOT_FOUND
        );
        assert_eq!(
            c.parse("pwd x", "/", None).unwrap_err().code(),
            EXIT_BAD_LINE
        );
        assert_eq!(
            c.parse("cd a'b'", "/", None).unwrap_err().code(),
            EXIT_BAD_LINE
        );
    }

    #[test]
    fn builtins_are_read_before_the_sets() {
        let c = Commands::new(vec![ops()], "root");
        assert_eq!(c.parse("", "/", None), Ok(Line::Empty));
        assert_eq!(c.parse("  ", "/", None), Ok(Line::Empty));
        assert_eq!(c.parse("help", "/", None), Ok(Line::Help(None)));
        assert_eq!(
            c.parse("help sort", "/", None),
            Ok(Line::Help(Some("sort".into())))
        );
        assert_eq!(c.parse("pwd", "/", None), Ok(Line::Pwd));
        assert_eq!(c.parse("exit", "/", None), Ok(Line::Exit));
        assert_eq!(c.parse("cd", "/", None), Ok(Line::Cd(Cd::Home)));
        assert_eq!(c.parse("cd -", "/", None), Ok(Line::Cd(Cd::Back)));
        assert_eq!(
            c.parse("cd 'my dir'", "/", None),
            Ok(Line::Cd(Cd::Dir("my dir".into())))
        );
        assert_eq!(
            c.parse("cd /var/log", "/", None),
            Ok(Line::Cd(Cd::Dir("/var/log".into())))
        );
        assert_eq!(c.parse("rjobs", "/", None), Ok(Line::Jobs));
        assert_eq!(c.parse("rkill 3", "/", None), Ok(Line::Kill(3)));
        assert_eq!(c.parse("rkill 03", "/", None), Ok(Line::Kill(3)));
        for bad in ["rjobs 1", "rkill", "rkill x", "rkill +1", "rkill 1 2"] {
            assert!(c.parse(bad, "/", None).is_err(), "{bad}");
        }
        assert_eq!(c.parse("pwd x", "/", None), Err(Refusal::Usage("pwd")));
        assert_eq!(
            c.parse("cd a b", "/", None),
            Err(Refusal::Usage("cd [DIR]"))
        );
        // Quotes in the middle of a word are not a directory name.
        assert!(c.parse("cd a'b'", "/", None).is_err());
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
        let c = Commands::new(vec![ops()], "root");
        let ok = run(&c, "systemctl status nginx", "/");
        assert_eq!(ok.command_line(), "/usr/bin/systemctl status nginx");
        assert!(!ok.pty() && !ok.stdin());
        assert_eq!(
            run(&c, "systemctl status", "/").command_line(),
            "/usr/bin/systemctl status"
        );
        let htop = run(&c, "htop", "/");
        assert!(htop.pty() && htop.stdin());
        match c.parse("sort -n", "/", None) {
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
        let c = Commands::new(vec![ops()], "root");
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
            assert!(c.parse(line, "/", None).is_err(), "{line}");
        }
    }

    #[test]
    fn a_pipeline_checks_each_command_and_joins_what_they_mean() {
        let c = Commands::new(vec![ops()], "root");
        let pipe = run(&c, "cat /etc/passwd | grep home | sort -n", "/");
        assert_eq!(
            pipe.command_line(),
            "/usr/bin/cat /etc/passwd | /usr/bin/grep home | /usr/bin/sort -n"
        );
        assert_eq!(pipe.set(), "ops");
        // A quoted pipe is one command's argument, not a split.
        assert_eq!(
            run(&c, "grep 'a|b'", "/").command_line(),
            "/usr/bin/grep 'a|b'"
        );
        // An alias whose exec already holds a pipe joins as a shell reads it.
        assert_eq!(
            run(&c, "sdu /var | grep home", "/").command_line(),
            "/usr/bin/du -d1 -h /var | /usr/bin/sort -h | /usr/bin/grep home"
        );
    }

    #[test]
    fn a_pipeline_takes_its_stdin_from_its_first_command_and_never_a_pty() {
        let c = Commands::new(vec![ops()], "root");
        let run = |line| run(&c, line, "/");
        // `cat` reads the terminal; `grep` downstream does not make it.
        assert!(run("cat | grep home").stdin());
        // A `stdin` command downstream opens nothing: stdin follows the first.
        assert!(!run("grep home | cat /etc/passwd").stdin());
        assert!(!run("cat | grep home").pty());
    }

    #[test]
    fn a_chain_refuses_what_a_typed_alone_line_refuses() {
        let c = Commands::new(vec![ops()], "root");
        let rejected = |alias: &str, r| Refusal::Rejected {
            alias: Some(alias.into()),
            rejection: r,
        };
        let err = |line| c.parse(line, "/", None).unwrap_err();
        let msg = |line| err(line).message(tr());
        // Each command checked as if typed alone; the first failing one is reported.
        assert_eq!(
            err("cat /etc/passwd | sh"),
            rejected("sh", Rejection::UnknownCommand("sh".into()))
        );
        assert_eq!(
            err("cat /etc/passwd | grep"),
            rejected("grep", Rejection::NotAllowed)
        );
        assert_eq!(
            err("rjobs | grep home"),
            rejected("rjobs", Rejection::UnknownCommand("rjobs".into()))
        );
        assert_eq!(
            err("rjobs && grep home"),
            rejected("rjobs", Rejection::UnknownCommand("rjobs".into()))
        );
        // A command stands in a pipeline only where its flags say.
        assert_eq!(
            msg("systemctl status nginx | grep home"),
            "systemctl: not allowed in a pipeline"
        );
        assert_eq!(
            msg("cat /etc/passwd | systemctl status nginx"),
            "systemctl: not allowed in a pipeline"
        );
        assert_eq!(
            err("systemctl status nginx | grep home").code(),
            EXIT_NOT_ALLOWED
        );
        assert_eq!(
            err("systemctl status nginx | grep home").reason(),
            DenyReason::NotInPipeline
        );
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
            assert!(c.parse(line, "/", None).is_err(), "{line}");
        }
    }

    #[test]
    fn a_chain_checks_each_command_and_joins_what_they_mean() {
        let c = Commands::new(vec![ops()], "root");
        assert_eq!(
            run(
                &c,
                "cat /etc/passwd | grep home && sort -n || cat /etc/hosts",
                "/"
            )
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
        let c = Commands::new(vec![ops()], "root");
        let err = |line| c.parse(line, "/", None).unwrap_err();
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
        let c = Commands::new(vec![ops()], "root");
        let err = |line| c.parse(line, "/", None).unwrap_err();
        for line in ["cat && htop", "sort -n || htop"] {
            assert_eq!(
                err(line).message(tr()),
                "htop: needs a terminal and must come first",
                "{line}"
            );
            assert_eq!(err(line).code(), EXIT_NOT_ALLOWED, "{line}");
            assert_eq!(err(line).reason(), DenyReason::PtyNotFirst, "{line}");
        }
        // After a pipe it is not allowed in a pipeline, as before.
        assert_eq!(
            err("cat | htop").message(tr()),
            "htop: not allowed in a pipeline"
        );
        // First, it runs, and the line takes its pty and stdin.
        let first = run(&c, "htop && cat /etc/passwd", "/");
        assert!(first.pty() && first.stdin());
    }

    #[test]
    fn a_line_is_bounded_whole_whatever_its_segments() {
        let c = Commands::new(vec![ops()], "root");
        let (a, b) = ("a".repeat(3000), "b".repeat(3000));
        // Each side fits the bound; together they do not.
        assert_eq!(
            c.parse(&format!("cat /{a} | cat /{b}"), "/", None)
                .unwrap_err(),
            Refusal::Rejected {
                alias: None,
                rejection: Rejection::TooLong(MAX_LINE_LEN),
            }
        );
    }

    #[test]
    fn the_audit_names_each_set_once() {
        let net = set(
            "net",
            json!({ "commands": [
            { "alias": "wc", "exec": "/usr/bin/wc -l", "pipein": true, "pipeout": true },
        ] }),
        );
        let c = Commands::new(vec![ops(), net], "root");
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
        let c = Commands::new(vec![ops()], "root");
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
        let c = Commands::new(vec![ops(), base], "root");
        assert!(c.cd_allows("/home/u", "/home/u"));
        assert!(c.cd_allows("/var/log/nginx", "/home/u"));
        assert!(c.cd_allows("/srv/app", "/home/u"));
        assert!(!c.cd_allows("/srv/app/x", "/home/u"));
        assert!(!c.cd_allows("/etc", "/home/u"));
        let none = Commands::new(vec![set("x", json!({ "commands": [] }))], "root");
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
        let c = Commands::new(vec![ops()], "root");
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
        let c = Commands::new(vec![ops(), other], "root");
        assert_eq!(
            c.parse("sort", "/", None),
            Err(Refusal::Duplicate("sort".into()))
        );
        assert_eq!(
            c.duplicates().get("sort").map(Vec::as_slice),
            Some(&["ops".to_string(), "other".to_string()][..])
        );
        assert_eq!(run(&c, "df", "/").command_line(), "/usr/bin/df -h");
        assert_eq!(run(&c, "htop", "/").command_line(), "/usr/bin/htop");
        // As a segment too: `grep` stands first on its `pipeout`, and `sort`
        // is refused exactly as it is alone.
        assert_eq!(
            c.parse("grep home | sort", "/", None),
            Err(Refusal::Duplicate("sort".into()))
        );
        assert!(!c.completions().contains(&"sort".to_string()));
        assert!(
            !c.help(tr(), tr().ls_help_exit)
                .iter()
                .any(|l| l.contains("sort"))
        );
        assert_eq!(c.help_for("sort", tr()), None);
    }

    #[test]
    fn help_for_a_command_follows_its_config() {
        let c = Commands::new(vec![ops()], "root");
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
        let c = Commands::new(vec![ops()], "root");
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
        let c = Commands::new(vec![hidden], "root");
        let text = [
            c.help(tr(), tr().ls_help_exit),
            c.help_for("deploy", tr()).unwrap(),
        ]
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
        let text = Commands::new(vec![ops()], "root")
            .help(tr(), tr().ls_help_exit)
            .join("\n");
        for want in [
            "Commands:",
            "  sort            sort lines of text files",
            "  cat",
            "Built-in:",
            "  help [COMMAND]  List the commands",
            "  rjobs           List your running commands, from any session",
            "  rkill [JOB_ID]",
            "  become [USER]   Switch to USER; alone, show who you are",
            "  exit            Leave this target",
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
        let c = Commands::new(vec![ops()], "root");
        let msg = |line: &str| c.parse(line, "/", None).unwrap_err().message(tr());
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
            c.parse("rm", "/", None).unwrap_err().reason(),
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

    #[test]
    fn exec_string_has_three_shapes() {
        let line = "echo '$HOME' | grep $";
        let pwd = "/srv/my dir";
        assert_eq!(
            exec_string(pwd, line, None, Some(BecomeMethod::Su)),
            "cd -- '/srv/my dir' || exit 125; echo '$HOME' | grep $"
        );
        assert_eq!(
            exec_string(pwd, line, Some("oper"), None),
            "cd -- '/srv/my dir' || exit 125; echo '$HOME' | grep $"
        );
        assert_eq!(
            exec_string(pwd, line, Some("oper"), Some(BecomeMethod::Sudo)),
            "cd -- '/srv/my dir' || exit 125; sudo -n -u oper -- /bin/sh -c 'echo '\\''$HOME'\\'' | grep $'"
        );
        assert_eq!(
            exec_string(pwd, line, Some("oper"), Some(BecomeMethod::Su)),
            "cd -- '/srv/my dir' || exit 125; su oper -c '/bin/sh -c '\\''echo '\\''\\'\\'''\\''$HOME'\\''\\'\\'''\\'' | grep $'\\'''"
        );
    }

    #[test]
    fn in_become_wraps_without_the_cd() {
        assert_eq!(
            in_become("pwd -P", Some("oper"), Some(BecomeMethod::Sudo)),
            "sudo -n -u oper -- /bin/sh -c 'pwd -P'"
        );
        assert_eq!(
            in_become("cd && pwd -P", Some("oper"), Some(BecomeMethod::Su)),
            "su oper -c '/bin/sh -c '\\''cd && pwd -P'\\'''"
        );
        assert_eq!(in_become("pwd -P", None, Some(BecomeMethod::Su)), "pwd -P");
        assert_eq!(in_become("pwd -P", Some("oper"), None), "pwd -P");
    }

    #[test]
    fn the_become_strings_run_under_a_real_sh() {
        // `su` as a function that evals its -c argument, as the real one hands
        // it to a login shell; `sudo` as one that runs what follows `--`.
        let defs = "su() { while [ \"$#\" -gt 1 ]; do shift; done; eval \"$1\"; }\n\
                    sudo() { while [ \"$1\" != -- ]; do shift; done; shift; \"$@\"; }\n";
        let line = "printf '[%s]\\n' \"$1\" \"$*\"";
        for (exec, status) in [
            (
                exec_string("/tmp", line, Some("oper"), Some(BecomeMethod::Su)),
                0,
            ),
            (
                exec_string("/tmp", line, Some("oper"), Some(BecomeMethod::Sudo)),
                0,
            ),
            (
                exec_string(
                    "/nonexistent/rustion",
                    line,
                    Some("oper"),
                    Some(BecomeMethod::Su),
                ),
                125,
            ),
        ] {
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("{defs}{exec}"))
                .arg("sh")
                .arg("outer1")
                .arg("outer2")
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(status),
                "{exec}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            if status == 0 {
                // The outer arguments never reach the inner shell.
                assert_eq!(String::from_utf8_lossy(&out.stdout), "[]\n[]\n");
            } else {
                assert!(
                    String::from_utf8_lossy(&out.stderr)
                        .contains("/nonexistent/rustion: No such file or directory")
                );
            }
        }
    }

    /// Three commands with the three kinds of `become` list, held by the
    /// binding user `root`.
    fn shared() -> Commands {
        Commands::new(
            vec![set(
                "shared",
                json!({
                    "commands": [
                        { "alias": "share", "exec": "/usr/bin/create_share_dir {{args}}", "argsList": ["{{anypath:DIR}}"],
                          "become": ["oper", "dev"], "description": "Make a shared directory" },
                        { "alias": "whoami", "exec": "/usr/bin/whoami", "become": ["root", "oper"] },
                        { "alias": "df", "exec": "/usr/bin/df -h" },
                    ]
                }),
            )],
            "root",
        )
    }

    fn as_(
        commands: &Commands,
        line: &str,
        pwd: &str,
        user: Option<&str>,
    ) -> Result<Line, Refusal> {
        commands.parse(line, pwd, user)
    }

    #[test]
    fn an_empty_list_runs_only_as_the_binding_user() {
        let commands = shared();
        assert!(matches!(run(&commands, "df", "/"), Chain { .. }));
        let err = as_(&commands, "df", "/", Some("oper")).unwrap_err();
        assert_eq!(
            err,
            Refusal::Rejected {
                alias: Some("df".into()),
                rejection: Rejection::NotAsUser {
                    alias: "df".into(),
                    users: vec!["root".into()]
                },
            }
        );
        assert_eq!(err.message(tr()), "df: runs as root");
    }

    #[test]
    fn a_list_runs_only_as_its_users() {
        let commands = shared();
        // The binding user is not implicit: `share` never runs at `root@`.
        let err = commands.parse("share /srv/x", "/", None).unwrap_err();
        assert_eq!(err.reason(), DenyReason::NotAsUser);
        // A list naming the binding user runs at the binding prompt.
        assert!(matches!(run(&commands, "whoami", "/"), Chain { .. }));
        // And the mode: each list lets its own users through and no others.
        assert!(matches!(
            as_(&commands, "whoami", "/", Some("oper")),
            Ok(Line::Run(_))
        ));
        assert!(matches!(
            as_(&commands, "share /srv/x", "/", Some("dev")),
            Ok(Line::Run(_))
        ));
        let err = as_(&commands, "whoami", "/", Some("dev")).unwrap_err();
        assert_eq!(err.message(tr()), "whoami: runs as root, oper");
        let err = as_(&commands, "share /srv/x", "/", Some("root")).unwrap_err();
        assert_eq!(err.message(tr()), "share: runs as oper, dev");
    }

    #[test]
    fn a_chain_reports_the_first_command_not_running_as_the_user() {
        let commands = shared();
        // In the mode `df` runs nowhere, whatever joins it: the first command
        // through `granted` is the one reported, before any pipe flag is read.
        for line in [
            "df | whoami",
            "df && whoami",
            "df || whoami",
            "whoami && df",
        ] {
            let err = as_(&commands, line, "/", Some("oper")).unwrap_err();
            assert_eq!(err.message(tr()), "df: runs as root", "{line}");
        }
        // At the binding prompt `share` is the one: `whoami` runs there.
        let err = commands
            .parse("whoami && share /srv/x", "/", None)
            .unwrap_err();
        assert_eq!(err.message(tr()), "share: runs as oper, dev");
    }

    #[test]
    fn not_as_user_is_worded_and_coded_126() {
        let err = shared().parse("share /srv/x", "/", None).unwrap_err();
        assert_eq!(err.message(tr()), "share: runs as oper, dev");
        assert_eq!(err.reason(), DenyReason::NotAsUser);
        assert_eq!(
            err.reason().text(tr()),
            "does not run as the user at the prompt"
        );
        assert_eq!(err.code(), 126);
    }

    #[test]
    fn help_for_a_command_shows_who_it_runs_as() {
        let commands = shared();
        let lines = commands.help_for("share", tr()).unwrap();
        assert!(
            lines.contains(&"Runs as: oper, dev".to_owned()),
            "{lines:?}"
        );
        assert!(
            !commands
                .help_for("df", tr())
                .unwrap()
                .iter()
                .any(|l| l.starts_with("Runs as"))
        );
    }

    #[test]
    fn become_reads_no_argument_a_user_or_the_usage() {
        let commands = Commands::new(vec![ops()], "root");
        for (line, user) in [
            ("become", None),
            ("become root", Some("root")),
            ("become 'oper'", Some("oper")),
        ] {
            assert_eq!(
                commands.parse(line, "/", None),
                Ok(Line::Become(user.map(str::to_owned))),
                "{line}"
            );
        }
        for line in [
            "become -root",
            "become 'oper; id'",
            "become oper dev",
            "become ''",
        ] {
            let err = commands.parse(line, "/", None).unwrap_err();
            assert_eq!(err, Refusal::Usage("become [USER]"), "{line}");
            assert_eq!(err.code(), 2, "{line}");
        }
    }

    #[test]
    fn help_lists_become() {
        let lines = Commands::new(vec![ops()], "root").help(tr(), tr().ls_help_exit);
        let row = lines
            .iter()
            .find(|l| l.starts_with("  become [USER]"))
            .expect("{lines:?}");
        assert!(
            row.ends_with("Switch to USER; alone, show who you are"),
            "{row}"
        );
    }

    #[test]
    fn a_set_alias_named_become_is_shadowed() {
        let config = json!({"commands":[{"alias":"become","exec":"/bin/false","description":"Set"},{"alias":"df","exec":"/usr/bin/df -h"}]});
        let commands = Commands::new(vec![set("ops", config)], "root");
        assert_eq!(
            commands.parse("become oper", "/", None),
            Ok(Line::Become(Some("oper".into())))
        );
        // The built-in's usage, not the set's.
        assert_eq!(
            commands.help_for("become", tr()),
            Some(vec!["become [USER]".to_owned()])
        );
        assert!(commands.help_for("df", tr()).is_some());
    }

    #[test]
    fn the_exit_row_says_back_in_a_mode() {
        let commands = Commands::new(vec![ops()], "root");
        let lines = commands.help(tr(), "Back to root");
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("  exit") && l.ends_with("Back to root")),
            "{lines:?}"
        );
    }

    #[test]
    fn become_help_names_the_users_says_none_or_says_blocked() {
        assert_eq!(shared().become_users(), ["dev", "oper", "root"]);
        assert_eq!(
            shared().become_help(tr(), Some(BecomeMethod::Sudo)),
            ["become [USER]", "", "Available here: dev, oper, root"]
        );
        assert_eq!(
            shared().become_help(tr(), None),
            ["become [USER]", "", "Become is not enabled here"]
        );
        let plain = Commands::new(vec![ops()], "root");
        assert!(plain.become_users().is_empty());
        assert_eq!(
            plain.become_help(tr(), Some(BecomeMethod::Sudo)),
            ["become [USER]", "", "No command here runs as another user"]
        );
    }

    /// What a target running a network operating system turns down: the
    /// built-ins that need a directory or a POSIX user, chains, and the
    /// commands written for a host's shell — by the alias, since it is the
    /// set's entry that does not fit. Everything else runs as it is.
    #[test]
    fn a_switch_refuses_what_needs_a_host() {
        let c = Commands::new(vec![ops()], "root");
        let refused = |line| switch_refusal(&c.parse(line, "/", None).unwrap());
        assert_eq!(refused("cd"), Some("cd".to_owned()));
        assert_eq!(refused("cd /var/log"), Some("cd".to_owned()));
        assert_eq!(refused("pwd"), Some("pwd".to_owned()));
        assert_eq!(refused("become"), Some("become".to_owned()));
        assert_eq!(refused("help become"), Some("become".to_owned()));
        assert_eq!(refused("cat x | sort -n"), Some("|".to_owned()));
        assert_eq!(refused("htop && cat /etc/passwd"), Some("&&".to_owned()));
        assert_eq!(refused("htop || cat /etc/passwd"), Some("||".to_owned()));
        // A `pipeout` flag, a pty, `stdin`, a become list. (`pipein` alone is
        // already refused by the reading, before any of this.)
        assert_eq!(refused("htop"), Some("htop".to_owned()));
        assert_eq!(refused("sdu /tmp"), Some("sdu".to_owned()));
        for line in ["", "help", "help sort", "rjobs", "rkill 1", "exit"] {
            assert_eq!(refused(line), None, "{line}");
        }
        // The refusal: code 2, its own stored reason, and what was typed.
        let refusal = Refusal::NotOnSwitch("|".to_owned());
        assert_eq!(refusal.code(), EXIT_BAD_LINE);
        assert_eq!(refusal.reason(), DenyReason::NotOnSwitch);
        assert_eq!(
            refusal.message(tr()),
            crate::fill!(tr().ls_not_on_switch, what = "|")
        );
    }

    /// `help` and completion on a switch leave out `cd`, `pwd` and `become`,
    /// the directory allowlist and the pipeline hint.
    #[test]
    fn help_on_a_switch_lists_only_what_it_has() {
        let c = Commands::new(vec![ops()], "root");
        let lines = c.help_on_switch(tr()).join("\n");
        for absent in [
            "cd ",
            "pwd ",
            "become ",
            tr().ls_cd_allowed,
            tr().ls_pipe_hint,
        ] {
            assert!(!lines.contains(absent), "{absent:?} listed: {lines}");
        }
        for present in ["help ", "rjobs", "rkill", "exit ", "sort"] {
            assert!(lines.contains(present), "{present:?} missing: {lines}");
        }
        let words = c.completions_on_switch();
        for absent in ["cd", "pwd", "become"] {
            assert!(!words.contains(&absent.to_string()), "{absent:?} completed");
        }
        for present in ["help", "rjobs", "rkill", "exit", "sort"] {
            assert!(
                words.contains(&present.to_string()),
                "{present:?} not completed"
            );
        }
        // A host's help still has all of it.
        let host = c.help(tr(), tr().ls_help_exit).join("\n");
        assert!(host.contains("cd ") && host.contains(tr().ls_pipe_hint));
    }
}
