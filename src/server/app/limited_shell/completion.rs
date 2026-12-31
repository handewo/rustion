//! What Tab offers at a target prompt: the next word of the command being
//! typed, an option, a built-in's own words, or what the target lists for a
//! placeholder — a `complete` the admin wrote, or the directory.

use crate::command::kind::{Kind, normalize};
use crate::database::Uuid;
use crate::database::entity::target::TargetKind;
use crate::database::models::{BecomeMethod, Target};
use crate::server::app::limited_shell::commands::{
    Candidate, Commands, exec_string, sh_quote, unquote,
};
use crate::server::app::limited_shell::{run, switch_exec};
use log::debug;
use reedline::{Completer, CompletionResult, CompletionStatus, Span, Suggestion};
use russh::client as ru_client;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// How long a completion query may take. A target slower than this answers
/// nothing, and that nothing is kept: one slow Tab costs no more.
pub(crate) const COMPLETION_TIMEOUT: Duration = if cfg!(test) {
    Duration::from_millis(300)
} else {
    Duration::from_secs(2)
};

/// At most this many names from one listing.
const MAX_CANDIDATES: usize = 200;

/// How a completion query reaches the target: over the visit's pooled
/// connection, or — when the visit has none yet — through a new one.
pub(crate) enum Remote<B: 'static, H: ru_client::Handler + 'static> {
    Pooled(Arc<ru_client::Handle<H>>),
    Fresh {
        backend: Arc<B>,
        target: Target,
        binding_id: Uuid,
    },
}

impl<B, H> Clone for Remote<B, H>
where
    B: 'static,
    H: ru_client::Handler + 'static,
{
    fn clone(&self) -> Self {
        match self {
            Self::Pooled(handle) => Self::Pooled(handle.clone()),
            Self::Fresh {
                backend,
                target,
                binding_id,
            } => Self::Fresh {
                backend: backend.clone(),
                target: target.clone(),
                binding_id: *binding_id,
            },
        }
    }
}

impl<B, H> Remote<B, H>
where
    B: crate::server::HandlerBackend + Send + Sync + 'static,
    H: ru_client::Handler + Send + Sync + 'static,
{
    /// Run `exec` on a session channel of its own and collect its lines of
    /// stdout. Whatever goes wrong is nothing, said at `debug!`: a
    /// completion is a courtesy, and its failure is no event.
    async fn answer(&self, handler_id: Uuid, exec: &str) -> Vec<String> {
        match self {
            Self::Pooled(handle) => ask(handle.as_ref(), handler_id, exec).await,
            Self::Fresh {
                backend,
                target,
                binding_id,
            } => match backend
                .connect_to_target(target.clone(), *binding_id, false)
                .await
            {
                Ok(Some(handle)) => ask(handle.as_ref(), handler_id, exec).await,
                Ok(None) => {
                    debug!("[{}] completion: no connection to the target", handler_id);
                    vec![]
                }
                Err(e) => {
                    debug!("[{}] completion: cannot connect: {}", handler_id, e);
                    vec![]
                }
            },
        }
    }
}

async fn ask<H>(handle: &ru_client::Handle<H>, handler_id: Uuid, exec: &str) -> Vec<String>
where
    H: ru_client::Handler,
{
    let Ok(channel) = handle.channel_open_session().await else {
        debug!("[{}] completion: cannot open a channel", handler_id);
        return vec![];
    };
    match run::query_within(channel, exec, COMPLETION_TIMEOUT).await {
        Ok((outcome, stdout, _)) => {
            let lines = listing(&stdout);
            debug!(
                "[{}] completion asked {exec:?}: {:?}, {} names",
                handler_id,
                outcome,
                lines.len()
            );
            lines
        }
        Err(e) => {
            debug!("[{}] completion asked {exec:?}: {}", handler_id, e);
            vec![]
        }
    }
}

/// What a query wrote, as names: one per line, the `\r` off, nothing empty
/// and nothing with a control character in it, at most [`MAX_CANDIDATES`],
/// in the target's order.
pub(crate) fn listing(stdout: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(stdout)
        .split('\n')
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| !line.is_empty() && !line.chars().any(char::is_control))
        .take(MAX_CANDIDATES)
        .map(str::to_owned)
        .collect()
}

/// The answers of one prompt, by the exec string that asked: what came
/// back, what is in flight, and whether one arrived since the engine last
/// looked.
#[derive(Default)]
pub(crate) struct Cache {
    answers: Mutex<HashMap<String, Arc<OnceLock<Vec<String>>>>>,
    in_flight: Mutex<HashSet<String>>,
    /// Whether the sets are being read again (`ShellCompleter::reread`).
    rereading: Mutex<bool>,
    ready: Mutex<bool>,
}

/// How the completer reads the command sets again: under whom, on which
/// binding, for which request, and the user the sets are spelled for.
pub(crate) struct Refresh<B: 'static> {
    backend: Arc<B>,
    sub: Uuid,
    binding: Uuid,
    ip: Option<std::net::IpAddr>,
    binding_user: String,
}

impl<B: 'static> Clone for Refresh<B> {
    fn clone(&self) -> Self {
        Self {
            backend: self.backend.clone(),
            sub: self.sub,
            binding: self.binding,
            ip: self.ip,
            binding_user: self.binding_user.clone(),
        }
    }
}

impl<B: 'static> Refresh<B> {
    pub(crate) fn new(
        backend: Arc<B>,
        sub: Uuid,
        binding: Uuid,
        ip: Option<std::net::IpAddr>,
        binding_user: &str,
    ) -> Self {
        Self {
            backend,
            sub,
            binding,
            ip,
            binding_user: binding_user.to_owned(),
        }
    }
}

impl<B> Refresh<B>
where
    B: crate::server::HandlerBackend + Send + Sync + 'static,
{
    /// The sets granted now, as the visit reads them on entering.
    async fn read(&self) -> Result<Commands, crate::server::error::ServerError> {
        let sets = self
            .backend
            .command_sets_for(self.sub, self.binding, self.request())
            .await?;
        Ok(Commands::new(sets, &self.binding_user))
    }

    fn request(&self) -> crate::server::extend_policy::ExtendPolicyReq {
        crate::server::extend_policy::ExtendPolicyReq::of(
            self.ip,
            crate::server::extend_policy::RequestKind::Other,
        )
    }
}

/// The completer of a target prompt. The words it can answer from the sets
/// it returns at once; a name the target has to list is asked in the
/// background, and `complete` says `Pending` until the engine is told the
/// answer is in.
pub(crate) struct ShellCompleter<B: 'static, H: ru_client::Handler + 'static> {
    handler_id: Uuid,
    /// The sets, and the policy snapshot they were read under: read again
    /// under a newer one, by `reread`, while the prompt sits open.
    sets: Arc<Mutex<(Arc<Commands>, u64)>>,
    refresh: Option<Refresh<B>>,
    pwd: String,
    as_user: Option<String>,
    method: Option<BecomeMethod>,
    kind: TargetKind,
    remote: Remote<B, H>,
    cache: Arc<Cache>,
}

impl<B, H> ShellCompleter<B, H>
where
    B: crate::server::HandlerBackend + Send + Sync + 'static,
    H: ru_client::Handler + Send + Sync + 'static,
{
    /// The completer of one prompt, sharing `cache` with the visit's other
    /// prompts.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_cache(
        handler_id: Uuid,
        commands: Arc<Commands>,
        policies_id: u64,
        refresh: Option<Refresh<B>>,
        remote: Remote<B, H>,
        pwd: &str,
        as_user: Option<&str>,
        method: Option<BecomeMethod>,
        kind: TargetKind,
        cache: Arc<Cache>,
    ) -> Self {
        Self {
            handler_id,
            sets: Arc::new(Mutex::new((commands, policies_id))),
            refresh,
            pwd: pwd.to_owned(),
            as_user: as_user.map(str::to_owned),
            method,
            kind,
            remote,
            cache,
        }
    }

    /// The sets to answer from.
    fn commands(&self) -> Arc<Commands> {
        self.sets.lock().unwrap().0.clone()
    }

    /// Whether the sets are being read again. They were read under one
    /// policy snapshot; a Tab that finds it swapped since — a set saved
    /// while this prompt sat open — asks for them in the background and is
    /// answered once they are in (`poll_completion` says `Ready` then). A
    /// failure keeps the old sets and is logged; the next Tab asks again.
    fn reread(&self) -> bool {
        let Some(refresh) = &self.refresh else {
            return false;
        };
        let id = refresh.backend.policies_id();
        if id == self.sets.lock().unwrap().1 {
            return false;
        }
        let mut rereading = self.cache.rereading.lock().unwrap();
        if !*rereading {
            *rereading = true;
            drop(rereading);
            let (sets, refresh, cache) = (self.sets.clone(), refresh.clone(), self.cache.clone());
            let handler_id = self.handler_id;
            tokio::spawn(async move {
                match refresh.read().await {
                    Ok(commands) => *sets.lock().unwrap() = (Arc::new(commands), id),
                    Err(e) => debug!("[{}] Command sets not re-read: {}", handler_id, e),
                }
                *cache.rereading.lock().unwrap() = false;
                *cache.ready.lock().unwrap() = true;
            });
        }
        true
    }

    #[cfg(test)]
    fn new(
        handler_id: Uuid,
        commands: Arc<Commands>,
        remote: Remote<B, H>,
        pwd: &str,
        as_user: Option<&str>,
        method: Option<BecomeMethod>,
        kind: TargetKind,
    ) -> Self {
        Self::with_cache(
            handler_id,
            commands,
            0,
            None,
            remote,
            pwd,
            as_user,
            method,
            kind,
            Arc::default(),
        )
    }

    /// The exec a query runs as: the line's own shape on a host, bare with
    /// Junos's `| no-more` on a switch.
    fn exec(&self, command: &str) -> String {
        if self.kind.is_network_os() {
            switch_exec(self.kind, command)
        } else {
            exec_string(&self.pwd, command, self.as_user.as_deref(), self.method)
        }
    }

    /// The cell holding `exec`'s answer, asking it in the background when
    /// nobody has yet. A second Tab on the same word finds the cell and
    /// either its answer or the query already in flight.
    fn cell(&self, exec: &str) -> Arc<OnceLock<Vec<String>>> {
        let mut answers = self.cache.answers.lock().unwrap();
        let cell = answers
            .entry(exec.to_owned())
            .or_insert_with(|| Arc::new(OnceLock::new()))
            .clone();
        drop(answers);
        if cell.get().is_none() && self.cache.in_flight.lock().unwrap().insert(exec.to_owned()) {
            let remote = self.remote.clone();
            let cache = self.cache.clone();
            let cell_task = cell.clone();
            let handler_id = self.handler_id;
            let exec = exec.to_owned();
            tokio::spawn(async move {
                let answer = remote.answer(handler_id, &exec).await;
                let _ = cell_task.set(answer);
                cache.in_flight.lock().unwrap().remove(&exec);
                *cache.ready.lock().unwrap() = true;
            });
        }
        cell
    }

    /// The suggestions for `text`, which ends at the cursor: `start` is
    /// where the word being typed begins, and `pending` says whether the
    /// target is still being asked.
    fn suggestions(&self, text: &str, start: usize) -> (Vec<Suggestion>, bool) {
        let on_switch = self.kind.is_network_os();
        let candidates =
            self.commands()
                .complete(text, &self.pwd, self.as_user.as_deref(), on_switch);
        let end = text.len();
        // (value, span start, whether a space follows the word: a finished
        // word gets one, as bash gives it; a directory to be entered does
        // not, nor does a literal that stops at a slot still to fill
        // (`MemoryHigh=`)
        let mut values: Vec<(String, usize, bool)> = Vec::new();
        let mut pending = false;
        for candidate in candidates {
            // After a word typed whole: the span is empty at the line's end
            // and the value is led by a space, so the word stays.
            let (candidate, from) = match candidate {
                Candidate::After(inner) => (*inner, end),
                candidate => (candidate, start),
            };
            // A name with a slot still to come is not a whole word.
            let tail = matches!(&candidate, Candidate::Query { tail: true, .. });
            let mut values_of = |value: String| {
                let space = !value.ends_with('/') && !tail;
                let value = if from == end && start < end {
                    format!(" {value}")
                } else {
                    value
                };
                values.push((value, from, space));
            };
            match candidate {
                Candidate::Word(word) => values_of(word),
                // The literal stops at a slot still to fill: no space.
                Candidate::Head(head) => values.push((head, from, false)),
                Candidate::After(_) => unreachable!("nested"),
                Candidate::Query {
                    command,
                    kind,
                    prefix,
                    before,
                    after,
                    tail: _,
                } => {
                    let Some(names) = self.cell(&self.exec(&command)).get().cloned() else {
                        pending = true;
                        continue;
                    };
                    for name in names {
                        // A `{{text}}` slot takes a quoted word; the others a
                        // name that is what the line would need: a path inside
                        // the admin's regex, shell-safe, of its type.
                        let value = if matches!(kind, Kind::Text) {
                            sh_quote(&name)
                        } else {
                            name.clone()
                        };
                        // A name with a space in it is not one word, as
                        // the line would need it — a `{{text}}` quotes it.
                        // A path the typed directory precedes is checked
                        // whole — `/home/`, not `home/` — quote off.
                        let whole = (before.ends_with('/') && !before.contains('='))
                            .then(|| unquote(&format!("{before}{value}")))
                            .flatten();
                        // A `{{path}}` directory on the way to one the admin
                        // allows is offered too, to reach it.
                        let word = whole.as_deref().unwrap_or(&value);
                        let on_the_way = matches!(kind, Kind::Path(_))
                            && kind.leads_to(&normalize(&self.pwd, word));
                        if (name.contains(char::is_whitespace) && !matches!(kind, Kind::Text))
                            || !(kind.matches(word, &self.pwd) || on_the_way)
                        {
                            continue;
                        }
                        // A quote typed by hand is not part of the name.
                        let typed = prefix.trim_matches(['\'', '"']);
                        if !name.starts_with(typed) {
                            continue;
                        }
                        values_of(format!("{before}{value}{after}"));
                    }
                }
            }
        }
        values.sort();
        values.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
        let suggestions = values
            .into_iter()
            .map(|(value, start, append_whitespace)| Suggestion {
                value,
                span: Span::new(start, end),
                append_whitespace,
                ..Default::default()
            })
            .collect();
        (suggestions, pending)
    }
}

impl<B, H> Completer for ShellCompleter<B, H>
where
    B: crate::server::HandlerBackend + Send + Sync + 'static,
    H: ru_client::Handler + Send + Sync + 'static,
{
    fn complete(&mut self, line: &str, pos: usize) -> CompletionResult {
        if self.reread() {
            return CompletionResult::Pending;
        }
        let line = if line.len() > pos { &line[..pos] } else { line };
        // The word being typed is the lexer's last one, quoted or not; a
        // line that ends in whitespace is between words.
        let start = if line.ends_with(char::is_whitespace) {
            line.len()
        } else {
            match crate::command::lex::split_words(line) {
                // A closing quote is no part of the word's slice, so the
                // slice is found where it is, not from its length.
                Ok(words) => words.last().map_or(line.len(), |w| {
                    line.rfind(w).unwrap_or(line.len() - w.len())
                }),
                Err(_) => line.len(),
            }
        };
        let (suggestions, pending) = self.suggestions(line, start);
        if pending {
            CompletionResult::Pending
        } else {
            CompletionResult::fresh(suggestions)
        }
    }

    fn poll_completion(&mut self) -> CompletionStatus {
        if std::mem::take(&mut *self.cache.ready.lock().unwrap()) {
            return CompletionStatus::Ready;
        }
        // In flight: the engine keeps polling, and will be told.
        if self.cache.in_flight.lock().unwrap().is_empty() && !*self.cache.rereading.lock().unwrap()
        {
            CompletionStatus::Idle
        } else {
            CompletionStatus::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::CompiledCommandSet;
    use crate::server::app::limited_shell::test::{AnyHostKey, Ev, Target as Fake, connect_to};

    const SET: &str = r#"{"types":{"paths":{"home":"/home/u(/.*)?"}},"commands":[
        {"alias":"systemctl","exec":"/usr/bin/systemctl {{args}}","argsList":[
            "show {{name:unit::unit}}", "restart {{name:unit::unit}}",
            "status {{name:unit::unit}}"], "options":["--user"], "become":["root","oper"],
            "complete":{"unit":"/bin/units"}},
        {"alias":"cat","exec":"/usr/bin/cat {{args}}","argsList":["{{path:FILE}}"],
            "pipein":true},
        {"alias":"rm","exec":"/bin/rm {{args}}","argsList":["{{anypath:DIR}}"]},
        {"alias":"slow","exec":"/bin/slow {{args}}","argsList":["{{name:X::x}}"],
            "complete":{"x":"/bin/slow"}},
        {"alias":"nope","exec":"/bin/nope {{args}}","argsList":["{{name:X::x}}"],
            "complete":{"x":"/bin/nope"}},
        {"alias":"touch","exec":"/bin/touch {{args}}","argsList":["{{text:NOTE::t}}"],
            "complete":{"t":"/bin/notes"}},
        {"alias":"chown","exec":"/bin/chown {{args}}","argsList":["--user={{name:U::u}}"],
            "complete":{"u":"/bin/users"}},
        {"alias":"ln","exec":"/bin/ln {{args}}","argsList":["--force={{name:SIZE}}"]},
        {"alias":"set_memory","exec":"/bin/systemctl {{args}}",
            "argsList":["set-property user-{{digit:UID::uid}}.slice MemoryHigh={{name:SIZE}}"],
            "complete":{"uid":"/bin/uids"}},
        {"alias":"probe","exec":"/bin/probe {{args}}","argsList":["{{ipv4:IP::h}}:{{port:P::p}}"],
            "complete":{"p":"/bin/ports","h":"/bin/hosts"}}
    ]}"#;

    fn commands() -> Arc<Commands> {
        Arc::new(Commands::new(
            vec![Arc::new(CompiledCommandSet {
                id: Uuid::now_v7(),
                name: "set".into(),
                policy: crate::command::Policy::from_json(SET).unwrap(),
            })],
            "root",
        ))
    }

    /// A completer over a fake target whose directory listing and `complete`
    /// programs answer as given, in a become mode when `as_user` is set.
    async fn completer(
        listing: &[&str],
        complete: &[(&str, &str)],
        as_user: Option<&str>,
        kind: TargetKind,
    ) -> (C, Fake) {
        let target = Fake::default();
        *target.listing.lock().unwrap() = listing.iter().map(|s| s.to_string()).collect();
        *target.complete.lock().unwrap() = complete
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        *target.kind.lock().unwrap() = Some(kind);
        let (handle, target) = connect_to(target.clone()).await;
        let completer = ShellCompleter::new(
            Uuid::now_v7(),
            commands(),
            Remote::Pooled(Arc::new(handle)),
            "/home/u",
            as_user,
            Some(BecomeMethod::Su),
            kind,
        );
        (completer, target)
    }

    type C = ShellCompleter<crate::server::BastionServer, AnyHostKey>;

    /// The units query in a `su` become as `oper`: each layer quoted by
    /// `sh_quote`, as the fake's own unwrapping reads it back.
    const BECOME_QUERY: &str = concat!(
        "cd -- '/home/u' || exit 125; su oper -c '/bin/sh -c ",
        "'\\''",
        "/bin/units'",
        "\\''",
        "'"
    );

    /// What `complete` returned: `start..end value` per suggestion, or
    /// `pending`.
    fn offered(c: &mut C, line: &str) -> Vec<String> {
        match c.complete(line, line.len()) {
            CompletionResult::Fresh { suggestions, .. } => suggestions
                .iter()
                .map(|s| format!("{}..{} {}", s.span.start, s.span.end, s.value))
                .collect(),
            _ => vec!["pending".into()],
        }
    }

    /// Wait until the fake has seen `n` execs; the query runs in a task of
    /// its own, after `complete` returned `Pending`.
    async fn awaited(target: &Fake, n: usize) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while execs(target).len() < n {
            assert!(tokio::time::Instant::now() < deadline, "never asked");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// Wait for the in-flight query to land, which `poll_completion` then
    /// reports once.
    async fn settled(c: &mut C) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !*c.cache.ready.lock().unwrap() {
            assert!(tokio::time::Instant::now() < deadline, "never answered");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(matches!(c.poll_completion(), CompletionStatus::Ready));
        assert!(matches!(c.poll_completion(), CompletionStatus::Idle));
    }

    fn execs(target: &Fake) -> Vec<String> {
        target
            .seen()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Exec(cmd) => Some(cmd),
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn the_words_the_shell_knows() {
        let (mut c, target) = completer(&[], &[], None, TargetKind::Linux).await;
        assert_eq!(
            offered(&mut c, "s"),
            vec!["0..1 set_memory", "0..1 slow", "0..1 systemctl"]
        );
        assert_eq!(
            offered(&mut c, "systemctl "),
            vec![
                "10..10 --user",
                "10..10 restart",
                "10..10 show",
                "10..10 status"
            ]
        );
        assert_eq!(offered(&mut c, "systemctl status --"), vec!["pending"]);
        // An option beside a slot the target has to name waits for it: the
        // menu takes no final answer until every candidate is in.
        assert!(matches!(c.poll_completion(), CompletionStatus::Pending));
        // The built-ins: `help` offers the aliases, `become` the users a
        // granted command names.
        assert!(offered(&mut c, "help s").contains(&"5..6 systemctl".to_owned()));
        assert_eq!(offered(&mut c, "become "), vec!["7..7 oper", "7..7 root"]);
        assert!(offered(&mut c, "| ").is_empty());
        assert!(offered(&mut c, "'systemctl ").is_empty());
        // One query went out, for the slot after `status`: nothing else
        // reached the target.
        awaited(&target, 1).await;
        assert_eq!(execs(&target).len(), 1);
    }

    #[tokio::test]
    async fn the_directory_is_the_targets_to_list() {
        let (mut c, target) = completer(
            &["bin/", "notes.txt", "a b", "x\x01y", "\r"],
            &[],
            None,
            TargetKind::Linux,
        )
        .await;
        assert_eq!(offered(&mut c, "cat "), vec!["pending"]);
        awaited(&target, 1).await;
        assert_eq!(execs(&target), vec!["cd -- '/home/u' || exit 125; ls -1Ap"]);
        settled(&mut c).await;
        // The names that could be typed: a name with a space or a control
        // character is no path, and an empty line is nothing.
        assert_eq!(offered(&mut c, "cat "), vec!["4..4 bin/", "4..4 notes.txt"]);
        assert_eq!(offered(&mut c, "cat n"), vec!["4..5 notes.txt"]);
        // `cd` and `{{anypath}}` ask the same question and find it answered.
        assert_eq!(
            offered(&mut c, "cd b"),
            vec!["3..4 bin/"],
            "answered from the cache"
        );
        assert_eq!(offered(&mut c, "rm "), vec!["3..3 bin/", "3..3 notes.txt"]);
        assert_eq!(execs(&target).len(), 1, "one exec, however many Tabs");
    }

    /// A path with a slash lists the directory it names, and the typed
    /// directory is kept before what follows the slash.
    #[tokio::test]
    async fn a_typed_directory_is_the_one_listed() {
        let (mut c, target) = completer(&["bin/"], &[], None, TargetKind::Linux).await;
        target.dir_listings.lock().unwrap().extend(
            [("/", "etc/\nhome/\n"), ("../", "log/\n")].map(|(k, v)| (k.to_owned(), v.to_owned())),
        );
        // `/et` → `/etc/`: the slash typed is the listing's directory, and
        // the suggestion is the whole path.
        assert_eq!(offered(&mut c, "rm /et"), vec!["pending"]);
        awaited(&target, 1).await;
        assert_eq!(
            execs(&target),
            vec!["cd -- '/home/u' || exit 125; ls -1Ap -- '/'"]
        );
        settled(&mut c).await;
        assert_eq!(offered(&mut c, "rm /et"), vec!["3..6 /etc/"]);
        assert_eq!(offered(&mut c, "rm /e"), vec!["3..5 /etc/"]);
        // `/` alone names the root too, and each directory is asked once.
        assert_eq!(offered(&mut c, "rm /"), vec!["3..4 /etc/", "3..4 /home/"]);
        assert_eq!(offered(&mut c, "cd ../l"), vec!["pending"]);
        awaited(&target, 2).await;
        settled(&mut c).await;
        assert_eq!(
            execs(&target)[1],
            "cd -- '/home/u' || exit 125; ls -1Ap -- '../'"
        );
        assert_eq!(offered(&mut c, "cd ../l"), vec!["3..7 ../log/"]);
        // A quoted path is too, and the quote stays on the suggestion.
        assert_eq!(offered(&mut c, "rm '/et'"), vec!["3..8 '/etc/"]);
        assert!(offered(&mut c, "rm '/et").is_empty(), "an open quote");
        assert_eq!(execs(&target).len(), 2, "the same directory, asked once");
        // A `~` is the shell's, not a directory's: nothing is asked.
        assert!(offered(&mut c, "rm ~/e").is_empty());
        assert_eq!(execs(&target).len(), 2);
        // A `{{path}}` takes what the admin's regex lets through, and the
        // directories on the way to it: `/home/` leads to `/home/u(/.*)?`,
        // `/etc/` leads nowhere allowed.
        assert_eq!(offered(&mut c, "cat /"), vec!["4..5 /home/"]);
        assert!(offered(&mut c, "cat /e").is_empty());
        // Inside, what the regex takes and no more.
        target
            .dir_listings
            .lock()
            .unwrap()
            .insert("/home/".into(), "u/\nx\n".into());
        target
            .dir_listings
            .lock()
            .unwrap()
            .insert("/home/u/".into(), "x\n".into());
        assert_eq!(offered(&mut c, "cat /home/"), vec!["pending"]);
        settled(&mut c).await;
        assert_eq!(offered(&mut c, "cat /home/"), vec!["4..10 /home/u/"]);
        assert_eq!(offered(&mut c, "cat /home/u/"), vec!["pending"]);
        settled(&mut c).await;
        assert_eq!(offered(&mut c, "cat /home/u/"), vec!["4..12 /home/u/x"]);
        // The directory with nothing typed after its slash is listed too.
        assert_eq!(offered(&mut c, "cd ../"), vec!["3..6 ../log/"]);
    }

    /// A mixed word half typed — `10.0.0.1:` for `{{ipv4}}:{{port}}` — has
    /// its next slot asked for, with what is typed kept before the answer.
    /// The user's `grep {{name}} {{path}}` with `/etc/passwd`,
    /// `/var/log/.*` and `(/etc/group|/opt/group)` allowed: a home
    /// directory's listing offers none of its files, and the group's
    /// alternatives spell out `/etc/` and `/opt/`.
    #[tokio::test]
    async fn a_group_of_alternatives_leads_to_its_own_directories() {
        let policy = crate::command::Policy::from_json(
            r#"{"types":{"paths":{"a":"/etc/passwd","b":"/var/log/.*","c":"(/etc/group|/opt/group)"}},
            "commands":[{"alias":"grep","exec":"/usr/bin/grep {{args}}",
            "argsList":["{{name:PATTERNS}} {{path}}",""],"options":["-i","-w","-v"]}]}"#,
        )
        .unwrap();
        let commands = Arc::new(Commands::new(
            vec![Arc::new(CompiledCommandSet {
                id: Uuid::now_v7(),
                name: "dd".into(),
                policy,
            })],
            "root",
        ));
        let target = Fake::default();
        *target.listing.lock().unwrap() = [".bash_history", ".ssh/", "daf/", "etc/", "opt/group"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        *target.kind.lock().unwrap() = Some(TargetKind::Linux);
        let (handle, _target) = connect_to(target.clone()).await;
        let mut c = ShellCompleter::new(
            Uuid::now_v7(),
            commands,
            Remote::Pooled(Arc::new(handle)),
            "/home/u",
            None,
            Some(BecomeMethod::Su),
            TargetKind::Linux,
        );
        assert_eq!(offered(&mut c, "grep adsf "), vec!["pending"]);
        settled(&mut c).await;
        assert_eq!(
            offered(&mut c, "grep adsf "),
            vec!["10..10 -i", "10..10 -v", "10..10 -w"]
        );
        // At `/`, the listing names the way to each alternative.
        target
            .dir_listings
            .lock()
            .unwrap()
            .insert("/".into(), "etc/\nopt/\nroot/\nusr/\n".into());
        assert_eq!(offered(&mut c, "grep adsf /"), vec!["pending"]);
        settled(&mut c).await;
        let shown = offered(&mut c, "grep adsf /");
        assert_eq!(shown, vec!["10..11 /etc/", "10..11 /opt/"]);
        // Inside `/opt/`, the file the pattern allows, and nothing else.
        target
            .dir_listings
            .lock()
            .unwrap()
            .insert("/opt/".into(), "group\nother\n".into());
        assert_eq!(offered(&mut c, "grep adsf /opt/"), vec!["pending"]);
        settled(&mut c).await;
        assert_eq!(
            offered(&mut c, "grep adsf /opt/"),
            vec!["10..15 /opt/group"]
        );
        // Inside `/etc/`, no file matches: the group's alternatives do not
        // reach `/etc/passwd`'s neighbour unless it is named.
        target
            .dir_listings
            .lock()
            .unwrap()
            .insert("/etc/".into(), "passwd\nshadow\n".into());
        assert_eq!(offered(&mut c, "grep adsf /etc/"), vec!["pending"]);
        settled(&mut c).await;
        assert_eq!(
            offered(&mut c, "grep adsf /etc/"),
            vec!["10..15 /etc/passwd"]
        );
    }

    /// A word Tab finishes is followed by a space, as bash does — `systemctl sh`
    /// gives `show ` — and so is a slot's answer and a word placed after a
    /// whole one. A literal stopping at a slot still to fill does not:
    /// `MemoryHi` becomes `MemoryHigh=` with the cursor on the value, and
    /// `MemoryHigh=32G` typed whole goes back to `MemoryHigh=` the same way.
    #[tokio::test]
    async fn a_finished_word_is_followed_by_a_space() {
        let (mut c, target) = with_complete(&[("/bin/units", "nginx\nsshd\n")]).await;
        let flag = |c: &mut C, line: &str| match c.complete(line, line.len()) {
            CompletionResult::Fresh { suggestions, .. } => suggestions
                .iter()
                .map(|s| (s.value.clone(), s.append_whitespace))
                .collect::<Vec<_>>(),
            _ => vec![("pending".into(), false)],
        };
        assert_eq!(flag(&mut c, "systemctl sh"), [("show".into(), true)]);
        assert_eq!(flag(&mut c, "ln "), [("--force=".into(), false)]);
        assert_eq!(flag(&mut c, "ln --f"), [("--force=".into(), false)]);
        assert_eq!(
            flag(&mut c, "set_memory set-property user-1.slice MemoryHi"),
            [("MemoryHigh=".into(), false)]
        );
        assert_eq!(
            flag(
                &mut c,
                "set_memory set-property user-1.slice MemoryHigh=32G"
            ),
            []
        );
        assert_eq!(
            flag(&mut c, "systemctl show "),
            vec![("pending".into(), false)]
        );
        awaited(&target, 1).await;
        settled(&mut c).await;
        // The set's `--user` option stands at the boundary after the unit.
        assert_eq!(
            flag(&mut c, "systemctl show "),
            [
                ("--user".into(), true),
                ("nginx".into(), true),
                ("sshd".into(), true)
            ]
        );
    }

    /// A candidate glued to a literal that a slot still follows is not a
    /// whole word: `probe 127.0` + Tab gives `127.0.0.1:` with the cursor on
    /// `:`, the port still to type.
    #[tokio::test]
    async fn a_candidate_with_a_slot_to_follow_gets_no_space() {
        let (mut c, target) =
            with_complete(&[("/bin/hosts", "127.0.0.1\n"), ("/bin/ports", "8080\n")]).await;
        assert_eq!(offered(&mut c, "probe 127.0"), vec!["pending"]);
        awaited(&target, 1).await;
        settled(&mut c).await;
        let line = "probe 127.0";
        match c.complete(line, line.len()) {
            CompletionResult::Fresh { suggestions, .. } => {
                assert_eq!(suggestions.len(), 1);
                assert_eq!(suggestions[0].value, "127.0.0.1:");
                assert!(!suggestions[0].append_whitespace);
            }
            _ => panic!("fresh"),
        }
        // The port typed after it makes the word whole.
        assert_eq!(offered(&mut c, "probe 127.0.0.1:80"), vec!["pending"]);
        awaited(&target, 1).await;
        settled(&mut c).await;
        let line = "probe 127.0.0.1:80";
        match c.complete(line, line.len()) {
            CompletionResult::Fresh { suggestions, .. } => {
                assert_eq!(suggestions[0].value, "127.0.0.1:8080");
                assert!(suggestions[0].append_whitespace);
            }
            _ => panic!("fresh"),
        }
    }

    /// What follows a word typed whole goes after it: `systemctl show` + Tab
    /// asks the units and offers each placed after `show`, the whole word
    /// kept — the span is empty at the line's end, the value led by a space.
    #[tokio::test]
    async fn a_word_after_one_typed_whole_is_placed_after_it() {
        let (mut c, target) = with_complete(&[("/bin/units", "nginx\nsshd\n")]).await;
        assert_eq!(offered(&mut c, "systemctl show"), vec!["pending"]);
        awaited(&target, 1).await;
        settled(&mut c).await;
        assert_eq!(
            offered(&mut c, "systemctl show"),
            vec!["14..14  nginx", "14..14  sshd"]
        );
    }

    /// A mixed word offered at a boundary — `chown ` for `--user={{name}}` —
    /// has its literal still to type: the suggestion is the whole word, placed
    /// after the space, not over the end of the one before (`set-prop` +
    /// `user-1.slice` for `set_memory set-property `).
    #[tokio::test]
    async fn an_inline_word_at_a_boundary_replaces_nothing_typed() {
        let (mut c, target) = with_complete(&[("/bin/users", "root\noper\n")]).await;
        assert_eq!(offered(&mut c, "chown "), vec!["pending"]);
        awaited(&target, 1).await;
        settled(&mut c).await;
        assert_eq!(
            offered(&mut c, "chown "),
            vec!["6..6 --user=oper", "6..6 --user=root"]
        );
        // Once begun, the word typed is the one replaced.
        assert_eq!(
            offered(&mut c, "chown --user="),
            vec!["6..13 --user=oper", "6..13 --user=root"]
        );
    }

    #[tokio::test]
    async fn a_half_typed_inline_word_offers_its_next_slot() {
        let (mut c, target) = with_complete(&[
            ("/bin/ports", "80\n8080\n"),
            ("/bin/hosts", "10.0.0.1\n10.0.0.2\n"),
        ])
        .await;
        assert_eq!(offered(&mut c, "probe 10.0.0.1:"), vec!["pending"]);
        // The host slot is offered beside the port, for a user who means to
        // change it; none of its answers match what is typed.
        awaited(&target, 2).await;
        let asked = execs(&target);
        assert_eq!(asked.len(), 2);
        assert!(asked.iter().any(|e| e.ends_with("/bin/ports")), "{asked:?}");
        assert!(asked.iter().any(|e| e.ends_with("/bin/hosts")), "{asked:?}");
        settled(&mut c).await;
        assert_eq!(
            offered(&mut c, "probe 10.0.0.1:"),
            vec!["6..15 10.0.0.1:80", "6..15 10.0.0.1:8080"]
        );
        // The literal typed so far is a prefix of itself: the first slot.
        assert_eq!(
            offered(&mut c, "probe 10.0"),
            vec!["6..10 10.0.0.1:", "6..10 10.0.0.2:"]
        );
        // Typed into the port: its candidates under what was typed of it,
        // the host's beside them let through nothing of the word.
        assert_eq!(
            offered(&mut c, "probe 10.0.0.1:80"),
            vec!["6..17 10.0.0.1:80", "6..17 10.0.0.1:8080"]
        );
    }

    /// A completer over a Linux host whose `complete` programs answer as
    /// given and whose directory is empty.
    async fn with_complete(complete: &[(&str, &str)]) -> (C, Fake) {
        completer(&[], complete, None, TargetKind::Linux).await
    }

    #[tokio::test]
    async fn a_complete_finds_its_placeholder_by_id() {
        let (mut c, target) =
            with_complete(&[("/bin/units", "sshd.service\nnginx.service\n")]).await;
        assert_eq!(offered(&mut c, "systemctl show "), vec!["pending"]);
        awaited(&target, 1).await;
        assert_eq!(
            execs(&target),
            vec!["cd -- '/home/u' || exit 125; /bin/units"]
        );
        settled(&mut c).await;
        assert_eq!(
            offered(&mut c, "systemctl show "),
            vec![
                "15..15 --user",
                "15..15 nginx.service",
                "15..15 sshd.service"
            ]
        );
        assert_eq!(
            offered(&mut c, "systemctl restart n"),
            vec!["18..19 nginx.service"]
        );
        // The option is offered beside the slot, from the same Tab.
        assert_eq!(
            offered(&mut c, "systemctl restart --"),
            vec!["18..20 --user"]
        );
        assert_eq!(execs(&target).len(), 1);
    }

    #[tokio::test]
    async fn an_inline_slot_takes_its_literal_along() {
        let (mut c, target) = with_complete(&[("/bin/users", "alice\nbob\n")]).await;
        assert_eq!(offered(&mut c, "chown --user="), vec!["pending"]);
        awaited(&target, 1).await;
        settled(&mut c).await;
        assert_eq!(
            offered(&mut c, "chown --user="),
            vec!["6..13 --user=alice", "6..13 --user=bob"]
        );
        assert_eq!(
            offered(&mut c, "chown --user=a"),
            vec!["6..14 --user=alice"]
        );
    }

    #[tokio::test]
    async fn a_text_slot_offers_its_names_quoted() {
        let (mut c, target) = with_complete(&[("/bin/notes", "a b.txt\nplain\nbench;rm\n")]).await;
        assert_eq!(offered(&mut c, "touch "), vec!["pending"]);
        awaited(&target, 1).await;
        settled(&mut c).await;
        assert_eq!(
            offered(&mut c, "touch "),
            vec!["6..6 'a b.txt'", "6..6 'bench;rm'", "6..6 'plain'"]
        );
        // The quote typed by hand is not part of the name compared.
        // An unterminated quote is no word yet, and offers nothing.
        assert!(offered(&mut c, "touch 'a").is_empty());
        assert_eq!(offered(&mut c, "touch 'a b.txt'"), vec!["6..15 'a b.txt'"]);
    }

    #[tokio::test]
    async fn nothing_back_is_kept() {
        let (mut c, target) = with_complete(&[("/bin/units", "a\n")]).await;
        // Slow past the timeout: nothing, and a second Tab does not ask again.
        assert_eq!(offered(&mut c, "slow "), vec!["pending"]);
        awaited(&target, 1).await;
        assert_eq!(
            execs(&target),
            vec!["cd -- '/home/u' || exit 125; /bin/slow"]
        );
        settled(&mut c).await;
        assert!(offered(&mut c, "slow ").is_empty());
        assert_eq!(execs(&target).len(), 1);
        // Refused by the target: nothing, kept.
        assert_eq!(offered(&mut c, "nope "), vec!["pending"]);
        settled(&mut c).await;
        assert!(offered(&mut c, "nope ").is_empty());
        assert_eq!(execs(&target).len(), 2);
        assert!(matches!(c.poll_completion(), CompletionStatus::Idle));
    }

    #[tokio::test]
    async fn in_a_become_the_query_runs_as_the_user() {
        let (mut c, target) = completer(
            &[],
            &[("/bin/units", "a\n")],
            Some("oper"),
            TargetKind::Linux,
        )
        .await;
        assert_eq!(offered(&mut c, "systemctl show "), vec!["pending"]);
        awaited(&target, 1).await;
        assert_eq!(
            execs(&target),
            // `sh_quote` all the way down.
            vec![BECOME_QUERY.to_owned()]
        );
    }

    #[tokio::test]
    async fn a_switch_asks_bare_and_keeps_no_directory() {
        // The fake answers a switch's exec with its own words, which only a
        // `{{text}}` slot could take — so what is checked is the exec.
        let (mut c, target) = completer(&[], &[], None, TargetKind::JuniperJunos).await;
        assert_eq!(offered(&mut c, "systemctl show "), vec!["pending"]);
        awaited(&target, 1).await;
        assert_eq!(execs(&target), vec!["/bin/units | no-more"]);
        settled(&mut c).await;
        // The echo is no name; the option still is one.
        assert_eq!(offered(&mut c, "systemctl show "), vec!["15..15 --user"]);
        assert!(
            offered(&mut c, "cat ").is_empty(),
            "no directory on a switch"
        );
        assert_eq!(execs(&target).len(), 1);
    }

    #[test]
    fn a_listing_is_its_names() {
        let names = listing(b"one\r\ntwo\n\n\x1b[0m\nthree\n");
        assert_eq!(names, vec!["one", "two", "three"]);
        let many = (0..500).map(|i| format!("f{i}\n")).collect::<String>();
        assert_eq!(listing(many.as_bytes()).len(), 200);
    }
}
