//! The limited shell (`ssh user@cmd@bastion`): a prompt on the bastion that
//! runs only the commands an admin listed in a command set, on the targets
//! the user holds such a set on.
//!
//! Nothing typed reaches a target until it has been checked. A line is read
//! by reedline here, matched against the user's command sets
//! (`crate::command`), and only then sent: as one `exec` on a fresh channel
//! of the target connection, holding exactly the string that was checked,
//! behind a `cd` to the working directory. There is no shell on the target to
//! talk to, so aliases, history expansion, globs and `$(...)` are text.
//!
//! Every line is checked against the policy snapshot as it is now: a set
//! revoked, a time window closed or a binding turned off applies to the next
//! line.

mod commands;
mod run;
#[cfg(test)]
mod test;

pub(crate) use run::{CommandInput, ShellInput, Terminal};

use super::PtyParams;
use super::recording::{Recording, SharedRecording, no_recording};
use crate::database::Uuid;
use crate::database::models::{HistoryScope, Target, TargetSecretName, session_recording};
use crate::fill;
use crate::i18n::Strings;
use crate::server::app::error::AppError;
use crate::server::error::ServerError;
use crate::server::event_log::{Audit, EventKind, EventLogger, labelled};
use crate::server::extend_policy::{ExtendPolicyReq, RequestKind};
use crate::server::{CompiledCommandSet, HandlerBackend};
use bytes::Bytes;
use commands::{
    Cd, Commands, EXIT_FAILURE, EXIT_NOT_FOUND, Line, expand_tilde, job_builtin, sh_quote,
};
use crossterm::event::SenderWriter;
use log::{debug, warn};
use reedline::{
    ColumnarMenu, Emacs, ExampleHighlighter, KeyCode, KeyModifiers, Keybindings, MenuBuilder,
    Reedline, ReedlineEvent, ReedlineMenu, Signal, default_emacs_keybindings,
};
use run::{Job, Outcome};
use russh::client as ru_client;
use russh::server as ru_server;
use russh::{Channel, ChannelId};
use std::sync::Arc;
use tokio::sync::mpsc;

pub(crate) use commands::DenyReason;

/// The exit code a run reports when it could not enter its working
/// directory: its exec is `cd -- '<pwd>' || exit 125; <line>`. A directory
/// deleted or unmounted under the visit would otherwise fail every line
/// after it with the target's bare `cd:` error, so on this code the shell
/// asks the target whether the directory is still there and, when it is
/// gone, says so. A command that itself exits 125 keeps its own code,
/// which the check tells apart.
const PWD_GONE: u32 = 125;

/// Start the shell on `channel`. Returns once it runs; it reports the
/// shell's exit code to the client — 0 when the user leaves, 1 when it
/// fails — and closes the channel.
pub(crate) async fn shell_request<B>(
    params: PtyParams<B>,
    terminal: Terminal,
    input: Arc<ShellInput>,
    from_user: CommandInput,
    channel: ChannelId,
    session: &mut ru_server::Session,
) -> Result<(), AppError>
where
    B: 'static + HandlerBackend + Send + Sync,
{
    let tr = params.lang.strings();
    let PtyParams {
        handler_id,
        user_id,
        client_ip,
        backend,
        tty,
        mut recv_from_tty,
        log,
        ..
    } = params;

    let (send_to_session, mut recv_from_prompt) = mpsc::channel::<Bytes>(16);
    let (done, mut is_done) = mpsc::channel::<u32>(1);
    let recording = no_recording();

    // Everything the user sees goes through here, so a visit's recording
    // holds the prompt, the commands and their output.
    let handle = session.handle();
    let record = recording.clone();
    tokio::spawn(async move {
        let send = async |d: Bytes| {
            if let Some(r) = record.lock().await.as_mut() {
                r.session.handle_output(&d).await;
            }
            handle.data(channel, d).await.is_ok()
        };
        // How the shell ended: 0 when the user left, 1 when it failed.
        // Sent before the close, as every application does — a channel
        // closed without a status reads to the client as failure.
        let mut status = 0;
        loop {
            tokio::select! {
                data = recv_from_prompt.recv() => match data {
                    Some(d) => if !send(d).await {
                        warn!("[{}] Fail to send data to session from limited shell", handler_id);
                        break;
                    },
                    None => break,
                },
                code = is_done.recv() => {
                    let Some(code) = code else {
                        break;
                    };
                    status = code;
                    // What the shell wrote last is still queued: deliver it
                    // before the channel closes.
                    while let Ok(d) = recv_from_prompt.try_recv() {
                        if !send(d).await {
                            break;
                        }
                    }
                    break;
                }
            }
        }
        let _ = handle.exit_status_request(channel, status).await;
        if handle.close(channel).await.is_err() {
            warn!("[{}] Fail to close channel", handler_id);
        }
    });

    let to_session = send_to_session.clone();
    tokio::spawn(async move {
        while let Some(data) = recv_from_tty.recv().await {
            if to_session.send(data).await.is_err() {
                break;
            }
        }
    });

    let (tty, _) = tty.split();
    tokio::spawn(async move {
        let history =
            super::history::history(&backend, user_id, HistoryScope::Limited).await;
        let mut keybindings = default_emacs_keybindings();
        add_menu_keybindings(&mut keybindings);
        let editor = Reedline::create(tty, SenderWriter::new(send_to_session.clone()))
            .with_quick_completions(true)
            .with_partial_completions(true)
            .with_menu(ReedlineMenu::EngineCompleter(Box::new(
                ColumnarMenu::default().with_name("completion_menu"),
            )))
            .with_history(history)
            .with_edit_mode(Box::new(Emacs::new(keybindings)));

        let mut shell = Shell {
            handler_id,
            user_id,
            client_ip,
            backend,
            log: log.scoped(EventKind::Command),
            tr,
            out: send_to_session,
            input,
            from_user,
            terminal,
            recording,
        };
        let mut editor = Editor {
            handler_id,
            reedline: Some(editor),
        };
        let code = match shell.top(&mut editor).await {
            Ok(()) => 0,
            Err(e) => {
                warn!("[{}] Limited shell ended: {}", handler_id, e);
                1
            }
        };
        let _ = done.send(code).await;
    });
    Ok(())
}

struct Shell<B: 'static + HandlerBackend + Send + Sync> {
    handler_id: Uuid,
    user_id: Uuid,
    client_ip: Option<std::net::IpAddr>,
    backend: Arc<B>,
    log: EventLogger<B>,
    tr: &'static Strings,
    out: mpsc::Sender<Bytes>,
    input: Arc<ShellInput>,
    from_user: CommandInput,
    terminal: Terminal,
    recording: SharedRecording,
}

/// The line editor. Apart from [`Shell`], which is shared across awaits and
/// so must be `Sync`, as reedline is not.
struct Editor {
    handler_id: Uuid,
    /// Always `Some` between calls: taken to swap its completer in.
    reedline: Option<Reedline>,
}

impl Editor {
    async fn read_line(&mut self, prompt: String, words: Vec<String>) -> Option<String> {
        let mut completer = Box::new(
            crate::terminal::BastionCompleter::with_inclusions(&['-', '_', '@', '.'])
                .set_min_word_len(0),
        );
        completer.insert(words.clone());
        // What the completer offers is what turns green: the highlighter
        // shares its word list, so a granted word settles green as it
        // completes and a line matching nothing shows red — the same
        // typing feedback as the admin and selector prompts.
        let reedline = self
            .reedline
            .take()?
            .with_completer(completer)
            .with_highlighter(Box::new(ExampleHighlighter::new(words)));
        let reedline = self.reedline.insert(reedline);
        loop {
            match reedline
                .read_line(&crate::terminal::PlainPrompt::new(prompt.clone()))
                .await
            {
                Ok(Signal::Success(line)) => return Some(line),
                Ok(Signal::CtrlC(_buf)) => continue,
                Ok(Signal::CtrlD) => return None,
                Ok(_) => continue,
                Err(e) => {
                    warn!("[{}] Fail to read a line: {}", self.handler_id, e);
                    return None;
                }
            }
        }
    }
}

/// One target visit: the binding, its connection and where the user is.
struct Visit {
    binding: TargetSecretName,
    target: Target,
    /// `user@target(<binding id>)`, for the log and the audit rows.
    label: String,
    handle: Option<Arc<ru_client::Handle<Target>>>,
    home: String,
    pwd: String,
    oldpwd: String,
    /// The exit code of the last command, kept for the prompt.
    last_status: u32,
}

enum Next {
    Stay,
    Leave,
}

impl<B: 'static + HandlerBackend + Send + Sync> Shell<B> {
    async fn say(&self, text: &str) -> Result<(), AppError> {
        let mut text = text.replace('\n', "\r\n");
        text.push_str("\r\n");
        self.out
            .send(text.into())
            .await
            .map_err(|_| ServerError::ChannelNotExist)?;
        Ok(())
    }

    async fn say_lines(&self, lines: &[String]) -> Result<(), AppError> {
        self.say(&lines.join("\n")).await
    }

    /// The user's running commands, as `rjobs` shows them: the number, the
    /// age, the binding as the `>` menu shows it, and the line as typed.
    fn rjobs_lines(&self) -> Vec<String> {
        self.backend
            .jobs()
            .list(self.user_id)
            .iter()
            .map(|j| {
                format!(
                    "[{}]  {}  {}  {}",
                    j.number,
                    j.age(),
                    j.target,
                    j.line
                )
            })
            .collect()
    }

    /// `rkill [JOB_ID]`: `true` when a stop went out, `false` when no such job
    /// runs. The stopped command's own session says how it ended.
    fn rkill(&self, number: u64) -> bool {
        self.backend.jobs().kill(self.user_id, number)
    }

    fn request(&self) -> ExtendPolicyReq {
        ExtendPolicyReq::of(self.client_ip, RequestKind::Other)
    }

    async fn sets(&self, binding: Uuid) -> Result<Vec<Arc<CompiledCommandSet>>, AppError> {
        Ok(self
            .backend
            .command_sets_for(self.user_id, binding, self.request())
            .await?)
    }

    /// The bindings the user holds a command set on.
    async fn targets(&self) -> Result<Vec<TargetSecretName>, AppError> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for t in self
            .backend
            .list_targets_for_user(&self.user_id, true)
            .await?
        {
            if seen.insert(t.id) && !self.sets(t.id).await?.is_empty() {
                out.push(t);
            }
        }
        out.sort_by(|a, b| (&a.target_name, &a.secret_user).cmp(&(&b.target_name, &b.secret_user)));
        Ok(out)
    }

    /// The `>` prompt: pick a target.
    async fn top(&mut self, editor: &mut Editor) -> Result<(), AppError> {
        self.say(self.tr.ls_welcome).await?;
        loop {
            // TODO: Refresh targets every time after press enter? It's too expensive
            // Keep it: the rate is human — once per line at this prompt, never per
            // keystroke or per command inside a visit — and the menu should follow the
            // snapshot, so a revoked binding leaves it without a re-login. `visit`
            // re-checks everything live, so staleness was only ever a UX question.
            // The cost is not the frequency but the re-asking: the per-binding
            // `check_object_active` in `command_sets_for` repeats the active-only
            // filter `list_targets_for_user(_, true)` already applied. Trust the
            // listing and a refresh is a few indexed queries however long the menu is.
            let targets = self.targets().await?;
            let names = target_names(&targets);
            // No text of its own: the `> ` is the mode indicator, as in the
            // admin and selector prompts.
            let Some(line) = editor.read_line(String::new(), names.clone()).await else {
                return Ok(());
            };
            // The job built-ins run here too: the stuck command this
            // prompt cannot reach — it runs in another session — is
            // listed here and stopped here.
            match job_builtin(line.trim()) {
                Ok(Some(Line::Jobs)) => {
                    let lines = self.rjobs_lines();
                    if !lines.is_empty() {
                        self.say_lines(&lines).await?;
                    }
                    continue;
                }
                Ok(Some(Line::Kill(number))) => {
                    if !self.rkill(number) {
                        self.say(&fill!(self.tr.ls_no_such_job, number = number))
                            .await?;
                    }
                    continue;
                }
                // `job_builtin` names only the two above; the type says
                // `Line`, so let the rest mean nothing here.
                Ok(Some(_)) => {}
                Err(usage) => {
                    self.say(&fill!(self.tr.ls_usage_is, usage = usage)).await?;
                    continue;
                }
                Ok(None) => {}
            }
            match line.trim() {
                "" => {}
                "exit" => return Ok(()),
                "help" => {
                    if targets.is_empty() {
                        self.say(self.tr.ls_no_targets).await?;
                    } else {
                        let mut lines = vec![self.tr.ls_targets.to_owned()];
                        lines.extend(
                            targets
                                .iter()
                                .map(|t| format!("  {}@{}", t.secret_user, t.target_name)),
                        );
                        self.say_lines(&lines).await?;
                    }
                }
                name => match pick(&targets, name) {
                    Pick::One(t) => {
                        let t = t.clone();
                        self.visit(editor, t).await?;
                    }
                    Pick::None => {
                        self.say(&fill!(self.tr.ls_no_such_target, name = name))
                            .await?
                    }
                    Pick::Many(choices) => {
                        self.say(&fill!(
                            self.tr.ls_ambiguous_target,
                            name = name,
                            choices = choices.join(self.tr.list_separator)
                        ))
                        .await?
                    }
                },
            }
        }
    }

    /// `user@target>`: run commands there until `exit`.
    async fn visit(
        &mut self,
        editor: &mut Editor,
        binding: TargetSecretName,
    ) -> Result<(), AppError> {
        let tr = self.tr;
        let label = labelled(
            &session_recording::compose_label(&binding.secret_user, &binding.target_name),
            binding.id,
        );
        let commands = Commands::new(self.sets(binding.id).await?);
        if commands.is_empty() {
            return self
                .say(&fill!(tr.ls_no_commands, target = binding.target_name))
                .await;
        }
        let Some(target) = self
            .backend
            .db_repository()
            .get_target_by_id(binding.target_id, true)
            .await?
        else {
            return self
                .say(&fill!(tr.ls_connect_failed, target = binding.target_name))
                .await;
        };
        let mut visit = Visit {
            binding,
            target,
            label,
            handle: None,
            home: String::new(),
            pwd: String::new(),
            oldpwd: String::new(),
            last_status: 0,
        };
        let home = match self.query(&mut visit, "pwd -P").await {
            Ok(Answer::Path(home)) => home,
            other => {
                if let Err(e) = other {
                    warn!(
                        "[{}] Limited shell cannot reach {}: {}",
                        self.handler_id, visit.label, e
                    );
                }
                return self
                    .say(&fill!(
                        tr.ls_connect_failed,
                        target = visit.binding.target_name
                    ))
                    .await;
            }
        };
        visit.home = home.clone();
        visit.pwd = home.clone();
        visit.oldpwd = home;
        warn_duplicates(self.handler_id, &visit.label, &commands);
        self.log
            .record(Audit::CommandShell {
                target: visit.label.clone(),
            })
            .await;
        self.start_recording(&visit).await?;
        self.say(tr.ls_entered).await?;

        let result = self.visit_loop(editor, &mut visit, commands).await;
        self.finish_recording().await;
        result
    }

    async fn visit_loop(
        &mut self,
        editor: &mut Editor,
        visit: &mut Visit,
        mut commands: Commands,
    ) -> Result<(), AppError> {
        loop {
            // The prompt carries the last command's exit code when it
            // failed, until the next command runs. The `> ` is the mode
            // indicator, painted after the text in its own colour.
            let prompt = if visit.last_status == 0 {
                format!(
                    "{}@{}",
                    visit.binding.secret_user, visit.binding.target_name
                )
            } else {
                // The code in light red; the indicator's colour, painted
                // after the text, takes over on its own.
                format!(
                    "{}@{} \x1b[91m[{}]",
                    visit.binding.secret_user, visit.binding.target_name, visit.last_status
                )
            };
            let Some(line) = editor.read_line(prompt, commands.completions()).await else {
                return Ok(());
            };
            commands = Commands::new(self.sets(visit.binding.id).await?);
            if commands.is_empty() {
                return self.say(self.tr.ls_revoked).await;
            }
            let line = line.trim();
            match commands.parse(line, &visit.pwd) {
                Ok(parsed) => {
                    // An empty line keeps the last code, as a shell keeps
                    // `$?`; every other line starts clean, and what fails
                    // on it sets its own.
                    if !matches!(parsed, Line::Empty) {
                        visit.last_status = 0;
                    }
                    if let Next::Leave = self.act(visit, &commands, line, parsed).await? {
                        return Ok(());
                    }
                }
                Err(refusal) => {
                    visit.last_status = refusal.code();
                    self.say(&refusal.message(self.tr)).await?;
                    self.log
                        .record(Audit::CommandDenied {
                            target: visit.label.clone(),
                            line: line.to_owned(),
                            reason: refusal.reason(),
                        })
                        .await;
                }
            }
        }
    }

    async fn act(
        &mut self,
        visit: &mut Visit,
        commands: &Commands,
        line: &str,
        parsed: Line,
    ) -> Result<Next, AppError> {
        let tr = self.tr;
        match parsed {
            Line::Empty => {}
            Line::Exit => return Ok(Next::Leave),
            Line::Pwd => self.say(&visit.pwd).await?,
            // `rjobs`: the user's commands running in any session. An
            // empty table says nothing, as fish's `jobs` does.
            Line::Jobs => {
                let lines = self.rjobs_lines();
                if !lines.is_empty() {
                    self.say_lines(&lines).await?;
                }
            }
            Line::Kill(number) => {
                if !self.rkill(number) {
                    visit.last_status = EXIT_FAILURE;
                    self.say(&fill!(tr.ls_no_such_job, number = number)).await?
                }
            }
            Line::Help(None) => self.say_lines(&commands.help(tr)).await?,
            Line::Help(Some(alias)) => match commands.help_for(&alias, tr) {
                Some(lines) => self.say_lines(&lines).await?,
                None => {
                    visit.last_status = EXIT_NOT_FOUND;
                    self.say(&fill!(tr.ls_unknown_command, name = alias))
                        .await?
                }
            },
            Line::Cd(cd) => self.cd(visit, commands, line, cd).await?,
            Line::Run(run) => {
                // One command or a chain: one exec, the commands joined by
                // the operators as typed.
                let command_line = run.command_line();
                // The `|| exit 125` makes a working directory that no
                // longer exists tell its own story, instead of failing the
                // command with a bare 1.
                let command = format!(
                    "cd -- {} || exit {PWD_GONE}; {}",
                    sh_quote(&visit.pwd),
                    command_line
                );
                let channel = match self.open(visit).await {
                    Ok(ch) => ch,
                    Err(e) => {
                        warn!(
                            "[{}] Cannot open a channel on {}: {}",
                            self.handler_id, visit.label, e
                        );
                        // The command never ran, but this attempt failed.
                        visit.last_status = EXIT_FAILURE;
                        self.say(&fill!(
                            tr.ls_connect_failed,
                            target = visit.binding.target_name
                        ))
                        .await?;
                        return Ok(Next::Stay);
                    }
                };
                let job = Job {
                    command: &command,
                    // The first command's: it is what reads the terminal.
                    pty: run.pty().then_some(&self.terminal),
                    stdin: run.stdin(),
                    timeout: self.backend.command_timeout(),
                };
                debug!(
                    "[{}] Limited shell runs on {}: {}",
                    self.handler_id, visit.label, command
                );
                // On the jobs table, for `rjobs` and `rkill` from any of
                // the user's sessions. `registered` dropping — every
                // return path from here included — takes the job off it.
                let (registered, mut kill_rx) = self.backend.jobs().register(
                    self.user_id,
                    &format!(
                        "{}@{}",
                        visit.binding.secret_user, visit.binding.target_name
                    ),
                    line,
                );
                let job_number = registered.number();
                let (outcome, at_line_start) = run::run(
                    channel,
                    job,
                    &self.input,
                    &mut self.from_user,
                    &mut kill_rx,
                    &self.out,
                )
                .await?;
                // The run over: the job leaves the table here, or on any
                // earlier return from this scope.
                drop(registered);
                if !at_line_start {
                    self.out.send(Bytes::from_static(b"\r\n")).await.ok();
                }
                // A failed command's exit code rides in the prompt until
                // the next line runs; anything but an exit leaves the
                // prompt clean, its own message having said what happened.
                match &outcome {
                    // The working directory could not be entered: it may
                    // have been deleted or unmounted under the visit. When
                    // the target confirms it is gone, say so — the visit
                    // stays there, and every line fails the same way until
                    // the user `cd`s out of it; a command's own 125 keeps
                    // its own code, which the check tells apart. Either
                    // way the audit row keeps the code the target reported.
                    Outcome::Exited(n) if *n == PWD_GONE => {
                        match self.query(visit, &cd_check(&visit.pwd)).await? {
                            // The target confirmed it: say so, and the
                            // prompt carries the shell's own failure.
                            Answer::Failed(_) => {
                                self.pwd_gone(visit).await?;
                                visit.last_status = EXIT_FAILURE;
                            }
                            // The directory is alive — or the target never
                            // answered, which is not a word against it.
                            // Either way the code is the command's own.
                            Answer::Path(_) | Answer::Silence => {
                                visit.last_status = PWD_GONE;
                            }
                        }
                    }
                    Outcome::Exited(n) => visit.last_status = *n,
                    Outcome::Signalled(sig) => {
                        self.say(&fill!(tr.ls_signalled, signal = sig)).await?
                    }
                    Outcome::TimedOut => {
                        let limit = humantime::format_duration(self.backend.command_timeout());
                        self.say(&fill!(tr.ls_timed_out, limit = limit)).await?
                    }
                    Outcome::Closed | Outcome::Killed => self.say(tr.ls_stopped).await?,
                    Outcome::Refused => self.say(tr.ls_not_started).await?,
                }
                if let Some(r) = self.recording.lock().await.as_mut()
                    && let Outcome::Exited(n) = outcome
                {
                    r.session.handle_marker(format!("exit {n}")).await;
                }
                self.log
                    .record(Audit::CommandRan {
                        target: visit.label.clone(),
                        line: line.to_owned(),
                        command: command_line,
                        set: run.set(),
                        status: match outcome {
                            Outcome::Exited(n) => Some(n),
                            _ => None,
                        },
                        timed_out: outcome == Outcome::TimedOut,
                        killed: outcome == Outcome::Killed,
                        job: Some(job_number),
                    })
                    .await;
            }
        }
        Ok(Next::Stay)
    }

    /// `cd`: checked by the path the user named, then by the path the target
    /// resolves it to, so a symlink cannot lead outside the allowlist.
    async fn cd(
        &mut self,
        visit: &mut Visit,
        commands: &Commands,
        line: &str,
        cd: Cd,
    ) -> Result<(), AppError> {
        // The path as typed, with `~` read, and what it names lexically.
        // The allowlist reads the lexical one; the target is handed the one
        // as typed and resolves it itself, so `cd a/..` with no `a` fails
        // there as it would in a shell, instead of quietly meaning the
        // current directory.
        let (named, dir) = match cd {
            Cd::Home => (visit.home.clone(), visit.home.clone()),
            Cd::Back => (visit.oldpwd.clone(), visit.oldpwd.clone()),
            Cd::Dir(d) => {
                let named = expand_tilde(&d, &visit.home);
                let dir = Commands::resolve(&visit.pwd, &named);
                (named, dir)
            }
        };
        if !commands.cd_allows(&dir, &visit.home) {
            visit.last_status = EXIT_FAILURE;
            return self.cd_denied(visit, line, &dir).await;
        }
        let query = format!(
            "cd -- {} && cd -- {} && pwd -P",
            sh_quote(&visit.pwd),
            sh_quote(&named)
        );
        match self.query(visit, &query).await? {
            answer @ Answer::Path(_) => {
                self.cd_answer(visit, commands, line, &dir, answer).await
            }
            // The target said nothing in time: it has not refused the cd,
            // and it has not said the directory is gone. Claim neither —
            // the failed prompt alone says the line did not go through.
            Answer::Silence => {
                visit.last_status = EXIT_FAILURE;
                Ok(())
            }
            Answer::Failed(stderr) => {
                visit.last_status = EXIT_FAILURE;
                // A `cd` fails the same way whatever the user named when
                // the working directory itself is gone, and the visit is
                // not moved without the user. Their own `cd` is their way
                // out, and it says so only when it is news: an absolute
                // path — bare `cd` and `cd -` included, both absolute by
                // nature — resolves from any start, so it is asked of the
                // target once more on its own, with no anchor: the visit's
                // only anchor is the dead directory, and a live one could
                // only fail the chain. When it goes through it says
                // nothing — the hint would tell the user to do what they
                // just did. A relative path cannot be resolved without
                // the directory that held it; the hint is all there is
                // to say for it.
                match self.query(visit, &cd_check(&visit.pwd)).await? {
                    Answer::Failed(_) => {
                        if !named.starts_with('/') {
                            return self.pwd_gone(visit).await;
                        }
                        let retry = format!("cd -- {} && pwd -P", sh_quote(&named));
                        let answer = self.query(visit, &retry).await?;
                        return self.cd_answer(visit, commands, line, &dir, answer).await;
                    }
                    // The anchor is alive — or the probe went unanswered,
                    // which is not a word against it: the cd's own failure
                    // is shown, as it would be with no probe at all.
                    Answer::Path(_) | Answer::Silence => {
                        self.cd_answer(visit, commands, line, &dir, Answer::Failed(stderr))
                            .await
                    }
                }
            }
        }
    }

    async fn cd_denied(&self, visit: &Visit, line: &str, dir: &str) -> Result<(), AppError> {
        self.say(&fill!(self.tr.ls_cd_not_allowed, dir = dir))
            .await?;
        self.log
            .record(Audit::CommandDenied {
                target: visit.label.clone(),
                line: line.to_owned(),
                reason: DenyReason::CdNotAllowed,
            })
            .await;
        Ok(())
    }

    /// The working directory stopped existing on the target. Say so and
    /// change nothing: the visit stays in the deleted directory, as a shell
    /// does, and the user chooses where to go next.
    async fn pwd_gone(&self, visit: &Visit) -> Result<(), AppError> {
        self.say(&fill!(
            self.tr.ls_pwd_gone,
            dir = visit.pwd,
            home = visit.home
        ))
        .await
    }

    /// What a `cd` query's answer does: move when the target resolved it to
    /// an allowed directory, deny it when it did not, and show the target's
    /// own words when it failed. No answer does none of these: the visit
    /// stays where it was, and only the failed prompt speaks.
    async fn cd_answer(
        &mut self,
        visit: &mut Visit,
        commands: &Commands,
        line: &str,
        dir: &str,
        answer: Answer,
    ) -> Result<(), AppError> {
        match answer {
            Answer::Path(physical) if commands.cd_allows(&physical, &visit.home) => {
                visit.oldpwd = std::mem::replace(&mut visit.pwd, physical);
                visit.last_status = 0;
                Ok(())
            }
            Answer::Path(_) => {
                visit.last_status = EXIT_FAILURE;
                self.cd_denied(visit, line, dir).await
            }
            Answer::Silence => {
                visit.last_status = EXIT_FAILURE;
                Ok(())
            }
            Answer::Failed(stderr) => {
                visit.last_status = EXIT_FAILURE;
                // The target's own words when it said any: a missing
                // directory, no permission. The generic message only when
                // it said nothing.
                let text = String::from_utf8_lossy(&stderr);
                let text = text.trim();
                if text.is_empty() {
                    self.say(&fill!(self.tr.ls_cd_failed, dir = dir)).await
                } else {
                    self.say(text).await
                }
            }
        }
    }

    /// A session channel on the target, over the pooled connection.
    async fn open(&self, visit: &mut Visit) -> Result<Channel<ru_client::Msg>, AppError> {
        for force in [false, true] {
            if force || visit.handle.is_none() {
                visit.handle = self
                    .backend
                    .connect_to_target(visit.target.clone(), visit.binding.id, force)
                    .await?;
            }
            let Some(handle) = visit.handle.as_ref() else {
                continue;
            };
            match handle.channel_open_session().await {
                Ok(ch) => return Ok(ch),
                // A pooled connection that went away: build a new one.
                Err(
                    russh::Error::ChannelOpenFailure(
                        russh::ChannelOpenFailure::AdministrativelyProhibited,
                    )
                    | russh::Error::SendError,
                ) if !force => continue,
                Err(e) => return Err(AppError::Server(e.into())),
            }
        }
        Err(AppError::NoTargetAvailable)
    }

    /// Run one of the bastion's own commands and collect what the target
    /// answered: its first line of output, its stderr when it failed, or
    /// [`Answer::Silence`] when it said neither in time. A timeout is not
    /// a failure: reading it as one would tell the user a slow target's
    /// directories no longer exist.
    async fn query(&self, visit: &mut Visit, command: &str) -> Result<Answer, AppError> {
        let channel = self.open(visit).await?;
        let (outcome, stdout, stderr) = run::query(channel, command).await?;
        if !matches!(outcome, Outcome::Exited(_)) {
            return Ok(Answer::Silence);
        }
        let text = String::from_utf8_lossy(&stdout);
        let line = text.strip_suffix('\n').unwrap_or(&text);
        // A path with a newline in it cannot be told from two lines.
        if outcome == Outcome::Exited(0) && line.starts_with('/') && !line.contains('\n') {
            Ok(Answer::Path(line.to_owned()))
        } else {
            Ok(Answer::Failed(stderr))
        }
    }

    /// Start the visit's recording. A failure ends the visit: a session
    /// that cannot be recorded must not run unrecorded.
    async fn start_recording(&self, visit: &Visit) -> Result<(), AppError> {
        if !self.backend.enable_record() {
            return Ok(());
        }
        let (cols, rows, _, _) = self.input.size();
        let recording = Recording::start(
            self.backend.as_ref(),
            self.handler_id,
            self.user_id,
            &visit.binding,
            Some(self.terminal.term.clone()),
            (cols as u16, rows as u16),
        )
        .await?;
        *self.recording.lock().await = Some(recording);
        Ok(())
    }

    async fn finish_recording(&self) {
        if let Some(r) = self.recording.lock().await.take() {
            r.finish(self.backend.as_ref(), self.handler_id).await;
        }
    }
}

/// What one of the bastion's own queries learned from the target: the path
/// it answered with, the words it failed with, or nothing at all. A target
/// slower than the query timeout is [`Answer::Silence`] — it has not said
/// the directory is gone, and must not be read as if it had.
enum Answer {
    Path(String),
    Failed(Vec<u8>),
    Silence,
}

/// `cd -- '<dir>' && pwd -P`: how the shell asks the target whether a
/// directory still exists.
fn cd_check(dir: &str) -> String {
    format!("cd -- {} && pwd -P", sh_quote(dir))
}

fn warn_duplicates(handler_id: Uuid, label: &str, commands: &Commands) {
    for (alias, sets) in commands.duplicates() {
        warn!(
            "[{}] Command '{}' on {} is defined by more than one set ({}); it runs nowhere",
            handler_id,
            alias,
            label,
            sets.join(", ")
        );
    }
}

/// What the `>` prompt completes: `user@target` for every binding, and the
/// bare target name where it has one user.
fn target_names(targets: &[TargetSecretName]) -> Vec<String> {
    let mut names: Vec<String> = targets
        .iter()
        .map(|t| format!("{}@{}", t.secret_user, t.target_name))
        .collect();
    for t in targets {
        if targets
            .iter()
            .filter(|o| o.target_name == t.target_name)
            .count()
            == 1
        {
            names.push(t.target_name.clone());
        }
    }
    names.push("help".into());
    names.push("rjobs".into());
    names.push("rkill".into());
    names.push("exit".into());
    names
}

enum Pick<'a> {
    One(&'a TargetSecretName),
    None,
    /// `user@target` for each binding the bare name could mean.
    Many(Vec<String>),
}

/// The binding `name` means: `user@target`, or a target with one user.
fn pick<'a>(targets: &'a [TargetSecretName], name: &str) -> Pick<'a> {
    if let Some((user, target)) = name.split_once('@') {
        return match targets
            .iter()
            .find(|t| t.secret_user == user && t.target_name == target)
        {
            Some(t) => Pick::One(t),
            None => Pick::None,
        };
    }
    let matching: Vec<_> = targets.iter().filter(|t| t.target_name == name).collect();
    match matching[..] {
        [] => Pick::None,
        [one] => Pick::One(one),
        _ => Pick::Many(
            matching
                .iter()
                .map(|t| format!("{}@{}", t.secret_user, t.target_name))
                .collect(),
        ),
    }
}

fn add_menu_keybindings(keybindings: &mut Keybindings) {
    keybindings.add_binding(
        KeyModifiers::NONE,
        KeyCode::Tab,
        ReedlineEvent::UntilFound(vec![
            ReedlineEvent::Menu("completion_menu".to_string()),
            ReedlineEvent::MenuNext,
        ]),
    );
    keybindings.add_binding(
        KeyModifiers::SHIFT,
        KeyCode::BackTab,
        ReedlineEvent::MenuPrevious,
    );
}
