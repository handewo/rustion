//! The runner end to end: a russh client channel to a fake target over
//! `tokio::io::duplex`. The target records what reaches it, so the tests can
//! assert on the exact exec string, the pty request, the input and EOF.

use super::commands::{in_become, sh_quote};
use super::run::{self, CommandInput, Job, Outcome, ShellInput, Terminal};
use super::{PROBE, SWITCH};
use crate::database::entity::target::TargetKind;
use crate::database::models::BecomeMethod;
use bytes::Bytes;
use russh::keys::{Algorithm, PrivateKey, PublicKeyOrCertificate};
use russh::server::{self as ru_server, Auth, Msg, Session};
use russh::{Channel, ChannelId, Pty, Sig, client as ru_client};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Ev {
    Pty(String, u32, u32),
    Exec(String),
    Data(Vec<u8>),
    Eof,
    Signal(String),
    Window(u32, u32),
}

#[derive(Clone, Default)]
pub(super) struct Target {
    seen: Arc<Mutex<Vec<Ev>>>,
    /// The program of the last exec, by the part after `&&`.
    program: Arc<Mutex<String>>,
    /// The directories that exist: a path, and what `pwd -P` says there.
    /// `/bin/rmdir /var/log/gone` removes one, so a test can delete the visit's
    /// working directory under it.
    dirs: Arc<Mutex<std::collections::HashMap<String, String>>>,
    /// Whether the shell's own queries (`cd -- ... && pwd -P`) are answered
    /// more slowly than their timeout: to the shell, not answered at all.
    slow_queries: Arc<std::sync::atomic::AtomicBool>,
    /// The users the fake can be become into, and the home each switch
    /// probe ([`SWITCH`] inside the become) answers. A user not here
    /// gets the program's own refusal.
    become_homes: Arc<Mutex<std::collections::HashMap<String, String>>>,
    /// What the switch probe answers for a user's `$SHELL`; a user not
    /// here is `/bin/bash`.
    become_shells: Arc<Mutex<std::collections::HashMap<String, String>>>,
    /// What the entry probe answers for `$SHELL`; `None` is `/bin/bash`.
    /// `$HOME`, `$LANG` and `$PATH` it always answers as `/home/u`,
    /// `en_US.UTF-8` and `/usr/bin:/bin`.
    shell: Arc<Mutex<Option<String>>>,
    /// When set, the entry probe fails with this on stderr instead of
    /// answering: the words a login left behind.
    entry_failure: Arc<Mutex<Option<String>>>,
    /// What the target is; `None` is a Linux host. A target running a
    /// network operating system answers every exec with its own words and
    /// exit 0, the pager commands with silence, and hangs on `hang`.
    pub(super) kind: Arc<Mutex<Option<TargetKind>>>,
    /// What `ls -1Ap`, the directory listing a Tab asks for, answers; the
    /// default is a directory with a few names in it.
    pub(super) listing: Arc<Mutex<Vec<String>>>,
    /// What `ls -1Ap -- 'DIR'`, the listing of a directory the typed path
    /// names, answers, by the directory as the shell typed it (`/`, `../`,
    /// `$HOME/`); a directory not here says nothing.
    pub(super) dir_listings: Arc<Mutex<std::collections::HashMap<String, String>>>,
    /// What a command's `complete` program answers, by the program as the
    /// bastion wrote it. A program not here says nothing.
    pub(super) complete: Arc<Mutex<std::collections::HashMap<String, String>>>,
}

impl Target {
    pub(super) fn seen(&self) -> Vec<Ev> {
        self.seen.lock().unwrap().clone()
    }

    fn push(&self, e: Ev) {
        self.seen.lock().unwrap().push(e);
    }

    /// The directory table, filled on first use.
    fn dirs(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, String>> {
        let mut dirs = self.dirs.lock().unwrap();
        if dirs.is_empty() {
            *dirs = [
                ("/srv/link", "/etc"),
                ("/var/log", "/var/log"),
                ("/var/log/nginx", "/var/log/nginx"),
                ("/home/u", "/home/u"),
                ("/home/oper", "/home/oper"),
                ("/etc", "/etc"),
                ("/var/log/gone", "/var/log/gone"),
                ("/srv", "/srv"),
                ("/", "/"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        }
        dirs
    }
}

fn finish(session: &mut Session, channel: ChannelId, status: u32) -> Result<(), russh::Error> {
    session.exit_status_request(channel, status)?;
    session.eof(channel)?;
    session.close(channel)
}

/// A word as [`sh_quote`](super::commands::sh_quote) wrote it, read back.
fn unquote_sh(s: &str) -> String {
    s.strip_prefix('\'')
        .and_then(|r| r.strip_suffix('\''))
        .map_or_else(|| s.to_owned(), |inner| inner.replace("'\\''", "'"))
}

/// What the fake should run: a become form unwrapped to the inner `/bin/sh
/// -c`'s command and the user it runs as; anything else as it is.
fn unwrap_become(cmd: &str) -> (String, Option<(String, BecomeMethod)>) {
    if let Some(rest) = cmd.strip_prefix("sudo -n -u ")
        && let Some((user, quoted)) = rest.split_once(" -- /bin/sh -c ")
    {
        return (
            unquote_sh(quoted),
            Some((user.to_owned(), BecomeMethod::Sudo)),
        );
    }
    if let Some(rest) = cmd.strip_prefix("su ")
        && let Some((user, quoted)) = rest.split_once(" -c ")
        && let Some(inner) = unquote_sh(quoted).strip_prefix("/bin/sh -c ")
    {
        return (unquote_sh(inner), Some((user.to_owned(), BecomeMethod::Su)));
    }
    (cmd.to_owned(), None)
}

impl ru_server::Handler for Target {
    type Error = russh::Error;
    type Data = ();

    async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn auth_password(&mut self, _: &str, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ru_server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        drop(channel);
        reply.accept().await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn pty_request(
        &mut self,
        _: ChannelId,
        term: &str,
        cols: u32,
        rows: u32,
        _: u32,
        _: u32,
        _: &[(Pty, u32)],
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.push(Ev::Pty(term.into(), cols, rows));
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        _: ChannelId,
        cols: u32,
        rows: u32,
        _: u32,
        _: u32,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.push(Ev::Window(cols, rows));
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).into_owned();
        let kind = self.kind.lock().unwrap().or(Some(TargetKind::Linux));
        if kind.is_some_and(|k| k.is_network_os()) {
            let kind = kind.unwrap();
            self.push(Ev::Exec(cmd.clone()));
            session.channel_success(channel)?;
            if cmd == "hang" {
                tokio::time::sleep(Duration::from_secs(60)).await;
                return session.close(channel);
            }
            if super::pager_off(kind) != Some(cmd.as_str()) {
                session.data(channel, Bytes::from(format!("{}\n", cmd)))?;
            }
            return finish(session, channel, 0);
        }
        // A test can make the target answer the shell's own queries more
        // slowly than their timeout (50ms under the test harness), which
        // is indistinguishable from a target that does not answer at all.
        if self.slow_queries.load(std::sync::atomic::Ordering::Relaxed) && cmd.contains("&& pwd -P")
        {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        self.push(Ev::Exec(cmd.clone()));
        // The target refuses the exec itself: a failure in place of the
        // success, then a close. It comes first because `channel_success`
        // clears the reply the failure would need.
        if cmd.ends_with("/bin/nope") {
            session.channel_failure(channel)?;
            return session.close(channel);
        }
        session.channel_success(channel)?;
        // A run is `cd -- '<pwd>' || exit 125; <program>`, a `cd` query
        // `cd -- '<pwd>' && cd -- '<named>' && pwd -P`. The program is what
        // follows the last of those — a run's `cd` prefix comes off first,
        // as it is never inside the become — and a become form is unwrapped
        // to what it wraps.
        let rest = match cmd.split_once("|| exit 125; ") {
            Some((_, rest)) => rest.to_owned(),
            None => cmd.clone(),
        };
        let (bare, as_who) = unwrap_become(&rest);
        // The switch probe, [`SWITCH`] inside the become: the home the
        // user can be become into, or the program's own words.
        if bare == SWITCH {
            let (user, method) = as_who.as_ref().expect("the probe always comes wrapped");
            return match self.become_homes.lock().unwrap().get(user) {
                Some(home) => {
                    let shell = self
                        .become_shells
                        .lock()
                        .unwrap()
                        .get(user)
                        .cloned()
                        .unwrap_or("/bin/bash".into());
                    session.data(
                        channel,
                        Bytes::from(format!(
                            "{home}\n{home}\n{shell}\nen_US.UTF-8\n/usr/bin:/bin\n"
                        )),
                    )?;
                    finish(session, channel, 0)
                }
                None => {
                    let words = match method {
                        BecomeMethod::Su => format!("su: user {user} does not exist\n"),
                        BecomeMethod::Sudo => format!("sudo: unknown user: {user}\n"),
                    };
                    session.extended_data(channel, 1, Bytes::from(words))?;
                    finish(session, channel, 1)
                }
            };
        }
        let program = bare.rsplit("&& ").next().unwrap_or(&bare).to_owned();
        *self.program.lock().unwrap() = program.clone();
        // The working directory the line starts from: a directory the fake
        // does not know fails, as it would on a real target, and a run then
        // reports the sentinel of its own accord. A wrapped `cd` query starts
        // with `sudo`/`su`, so it is skipped: the fake enters no directory
        // in a become.
        if let Some(dir) = cmd
            .strip_prefix("cd -- '")
            .and_then(|r| r.split('\'').next())
            && !self.dirs().contains_key(dir)
        {
            session.extended_data(channel, 1, Bytes::from(format!("cd: can't cd to {dir}\n")))?;
            let status = if cmd.contains("|| exit 125; ") {
                125
            } else {
                1
            };
            return finish(session, channel, status);
        }
        if cmd == PROBE {
            if let Some(words) = self.entry_failure.lock().unwrap().clone() {
                if !words.is_empty() {
                    session.extended_data(channel, 1, Bytes::from(words))?;
                }
                return finish(session, channel, 1);
            }
            let shell = self
                .shell
                .lock()
                .unwrap()
                .clone()
                .unwrap_or("/bin/bash".into());
            session.data(
                channel,
                Bytes::from(format!(
                    "/home/u\n/home/u\n{shell}\nen_US.UTF-8\n/usr/bin:/bin\n"
                )),
            )?;
            return finish(session, channel, 0);
        }
        match program.as_str() {
            "pwd -P" if !bare.contains("&&") => {
                session.data(channel, Bytes::from_static(b"/home/u\n"))?;
                finish(session, channel, 0)
            }
            // `cd -- '<pwd>' && cd -- '<named>' && pwd -P`: `/srv/link`
            // is a symlink to `/etc`.
            "pwd -P" => {
                // The suffix strip takes the closing quote with it, so
                // what follows the last `cd -- '` is the directory as-is.
                let dir = bare
                    .strip_suffix("' && pwd -P")
                    .and_then(|r| r.rsplit("cd -- '").next())
                    .map(str::to_owned)
                    .unwrap_or_default();
                let physical = self.dirs().get(&dir).cloned();
                match physical {
                    Some(p) => {
                        session.data(channel, Bytes::from(format!("{p}\n")))?;
                        finish(session, channel, 0)
                    }
                    None => {
                        // The target's own wording, on stderr, as sh would.
                        session.extended_data(
                            channel,
                            1,
                            Bytes::from(format!("cd: can't cd to {dir}\n")),
                        )?;
                        finish(session, channel, 1)
                    }
                }
            }
            // Root as the binding user, the become's user inside it.
            "/usr/bin/whoami" => {
                let who = as_who.as_ref().map_or("root", |(user, _)| user.as_str());
                session.data(channel, Bytes::from(format!("{who}\n")))?;
                finish(session, channel, 0)
            }
            "/bin/echo hi" => {
                session.data(channel, Bytes::from_static(b"hi\nthere\n"))?;
                finish(session, channel, 0)
            }
            "/bin/false" => finish(session, channel, 3),
            // A command that exits the sentinel's number of its own accord.
            "/usr/bin/code125" => finish(session, channel, 125),
            "/usr/bin/df -h" => {
                session.data(channel, Bytes::from_static(b"disk\n"))?;
                finish(session, channel, 0)
            }
            // The target's shell reads the pipeline the bastion joined.
            "/usr/bin/df -h | /usr/bin/grep home" => {
                session.data(channel, Bytes::from_static(b"disk\n"))?;
                finish(session, channel, 0)
            }
            // After `&&` a command needs no pipe flag: it runs, and its
            // status is the line's.
            "/usr/bin/df -h && /bin/false" => finish(session, channel, 3),
            // The directory listing a Tab asks for, and a command's
            // `complete`. `slow` answers after any completion timeout.
            p if p.starts_with("ls -1Ap") => {
                // `ls -1Ap` lists the working directory, `ls -1Ap -- 'DIR'`
                // the one named, `$HOME/` standing for a `~/`.
                let names = if p == "ls -1Ap" {
                    self.listing.lock().unwrap().clone().join("\n") + "\n"
                } else {
                    let dir = p
                        .rsplit_once(' ')
                        .map(|(_, d)| d.trim_matches(['\'', '"']).to_owned())
                        .unwrap_or_default();
                    self.dir_listings
                        .lock()
                        .unwrap()
                        .get(&dir)
                        .cloned()
                        .unwrap_or_default()
                };
                session.data(channel, Bytes::from(names))?;
                finish(session, channel, 0)
            }
            "/bin/slow" => {
                tokio::time::sleep(Duration::from_secs(1)).await;
                session.data(channel, Bytes::from_static(b"late\n"))?;
                finish(session, channel, 0)
            }
            p if self.complete.lock().unwrap().contains_key(p) => {
                let words = self.complete.lock().unwrap()[p].clone();
                session.data(channel, Bytes::from(words))?;
                finish(session, channel, 0)
            }
            "/bin/rmdir /var/log/gone" => {
                self.dirs().remove("/var/log/gone");
                finish(session, channel, 0)
            }
            // A signal, then a status anyway, as no real sshd does: the
            // first word is the one that counts.
            "/bin/sig" => {
                session.exit_signal_request(channel, Sig::INT, false, "", "")?;
                session.exit_status_request(channel, 1)?;
                session.close(channel)
            }
            // Closed with no word at all: the target went away.
            "/bin/gone" => session.close(channel),
            // `/bin/cat`, `/bin/wait` and `/bin/hang` answer input, signals,
            // or nothing at all.
            _ => Ok(()),
        }
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.push(Ev::Data(data.to_vec()));
        if self.program.lock().unwrap().as_str() == "/bin/cat" {
            session.data(channel, Bytes::copy_from_slice(data))?;
            if data.contains(&b'q') {
                finish(session, channel, 0)?;
            }
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.push(Ev::Eof);
        if self.program.lock().unwrap().as_str() == "/bin/cat" {
            finish(session, channel, 0)?;
        }
        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.push(Ev::Signal(format!("{signal:?}")));
        if self.program.lock().unwrap().as_str() == "/bin/wait" && matches!(signal, Sig::INT) {
            finish(session, channel, 130)?;
        }
        Ok(())
    }
}

pub(super) struct AnyHostKey;

impl ru_client::Handler for AnyHostKey {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// A client connection to a fresh fake target.
async fn connect() -> (ru_client::Handle<AnyHostKey>, Target) {
    connect_to(Target::default()).await
}

/// A client connection to a fake target built to the test's liking.
pub(super) async fn connect_to(target: Target) -> (ru_client::Handle<AnyHostKey>, Target) {
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
    let config = Arc::new(ru_server::Config {
        keys: vec![key],
        ..Default::default()
    });
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let handler = target.clone();
    tokio::spawn(async move {
        ru_server::run_stream(config, server_io, handler)
            .await?
            .await
    });
    let mut client = ru_client::connect_stream(
        Arc::new(ru_client::Config::default()),
        client_io,
        AnyHostKey,
    )
    .await
    .expect("connect");
    assert!(client.authenticate_none("u").await.expect("auth").success());
    (client, target)
}

/// One command run in the background, with the user's side of it.
struct Running {
    shell: Arc<ShellInput>,
    out: mpsc::Receiver<Bytes>,
    task: tokio::task::JoinHandle<(Outcome, bool)>,
    /// `rkill`: the one message the running command acts on.
    kill: mpsc::Sender<()>,
}

impl Running {
    async fn start(
        client: &ru_client::Handle<AnyHostKey>,
        command: &str,
        pty: bool,
        stdin: bool,
        timeout: Duration,
    ) -> Self {
        let channel = client.channel_open_session().await.expect("open channel");
        let (shell, from_user) = ShellInput::new((80, 24, 0, 0));
        let (out_tx, out) = mpsc::channel(64);
        let (kill, mut kill_rx) = mpsc::channel(1);
        let command = command.to_owned();
        let shell_task = shell.clone();
        let task = tokio::spawn(async move {
            let mut from_user: CommandInput = from_user;
            let terminal = Terminal {
                term: "xterm".into(),
                modes: Vec::new(),
            };
            let job = Job {
                command: &command,
                pty: pty.then_some(&terminal),
                stdin,
                timeout,
            };
            run::run(
                channel,
                job,
                &shell_task,
                &mut from_user,
                &mut kill_rx,
                &out_tx,
            )
            .await
            .expect("run")
        });
        Self {
            shell,
            out,
            task,
            kill,
        }
    }

    /// Type `data` once the command is running.
    async fn type_in(&self, data: &[u8]) {
        for _ in 0..200 {
            if self.shell.data(data).await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the command never started reading input");
    }

    async fn finish(mut self) -> (Outcome, bool, Vec<u8>) {
        let (outcome, at_line_start) = tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .expect("the command did not end")
            .expect("run task");
        let mut out = Vec::new();
        while let Ok(b) = self.out.try_recv() {
            out.extend_from_slice(&b);
        }
        (outcome, at_line_start, out)
    }
}

const NO_LIMIT: Duration = Duration::ZERO;

#[tokio::test]
async fn a_command_without_pty_gets_eof_and_its_output_crlf() {
    let (client, target) = connect().await;
    let cmd = "cd -- '/home/u' && /bin/echo hi";
    let run = Running::start(&client, cmd, false, false, NO_LIMIT).await;
    let (outcome, at_line_start, out) = run.finish().await;
    assert_eq!(outcome, Outcome::Exited(0));
    assert!(at_line_start);
    assert_eq!(out, b"hi\r\nthere\r\n");
    // The exact string that was checked, with no pty.
    assert_eq!(target.seen()[0], Ev::Exec(cmd.into()));
    assert!(!target.seen().iter().any(|e| matches!(e, Ev::Pty(..))));
}

/// Without `stdin` the command reads end-of-input at once: `cat` cannot wait
/// for a script from the user.
#[tokio::test]
async fn a_command_without_stdin_reads_eof_at_once() {
    let (client, target) = connect().await;
    let run = Running::start(&client, "cd -- '/' && /bin/cat", false, false, NO_LIMIT).await;
    assert_eq!(run.finish().await.0, Outcome::Exited(0));
    let seen = target.seen();
    assert_eq!(seen[1..], [Ev::Eof], "{seen:?}");
}

#[tokio::test]
async fn the_exit_status_comes_back() {
    let (client, _) = connect().await;
    let run = Running::start(&client, "cd -- '/' && /bin/false", false, false, NO_LIMIT).await;
    assert_eq!(run.finish().await.0, Outcome::Exited(3));
}

#[tokio::test]
async fn a_pty_command_gets_the_terminal_its_keys_and_resizes() {
    let (client, target) = connect().await;
    let run = Running::start(&client, "cd -- '/' && /bin/cat", true, true, NO_LIMIT).await;
    run.type_in(b"ab\x03").await;
    run.shell.resize((100, 30, 0, 0));
    tokio::time::sleep(Duration::from_millis(50)).await;
    run.type_in(b"q").await;
    let (outcome, _, out) = run.finish().await;
    assert_eq!(outcome, Outcome::Exited(0));
    // Raw: the bytes the target's pty would see, Ctrl-C included, and the
    // output untouched.
    assert_eq!(out, b"ab\x03q");
    let seen = target.seen();
    assert_eq!(seen[0], Ev::Pty("xterm".into(), 80, 24));
    assert!(seen.contains(&Ev::Data(b"ab\x03".to_vec())), "{seen:?}");
    assert!(seen.contains(&Ev::Window(100, 30)), "{seen:?}");
    assert!(!seen.contains(&Ev::Eof), "{seen:?}");
}

#[tokio::test]
async fn ctrl_c_signals_a_command_without_a_terminal() {
    let (client, target) = connect().await;
    let run = Running::start(&client, "cd -- '/' && /bin/wait", false, false, NO_LIMIT).await;
    // Typed input goes nowhere without `stdin`; Ctrl-C is a signal.
    run.type_in(b"rm -rf /\r\x03").await;
    assert_eq!(run.finish().await.0, Outcome::Exited(130));
    let seen = target.seen();
    assert!(seen.contains(&Ev::Signal("INT".into())), "{seen:?}");
    assert!(!seen.iter().any(|e| matches!(e, Ev::Data(_))), "{seen:?}");
}

#[tokio::test]
async fn stdin_without_a_pty_is_edited_on_the_bastion() {
    let (client, target) = connect().await;
    let run = Running::start(&client, "cd -- '/' && /bin/cat", false, true, NO_LIMIT).await;
    run.type_in(b"ab\x7fc\r").await;
    run.type_in(b"\x04").await;
    let (outcome, at_line_start, out) = run.finish().await;
    assert_eq!(outcome, Outcome::Exited(0));
    assert!(at_line_start);
    let seen = target.seen();
    assert_eq!(seen[1..], [Ev::Data(b"ac\n".to_vec()), Ev::Eof], "{seen:?}");
    // The echo, then what cat printed back.
    assert_eq!(out, b"ab\x08 \x08c\r\nac\r\n");
}

#[tokio::test]
async fn the_time_limit_stops_a_command() {
    let (client, target) = connect().await;
    let limit = Duration::from_millis(200);
    let run = Running::start(&client, "cd -- '/' && /bin/hang", false, false, limit).await;
    assert_eq!(run.finish().await.0, Outcome::TimedOut);
    assert!(target.seen().contains(&Ev::Signal("TERM".into())));
}

/// `rkill`, from another session of the same user: the bastion sends
/// `KILL` — for targets that honour `signal` requests — and closes the
/// channel, which is what works on one that ignores them (the fake's
/// `/bin/hang` ignores everything, as OpenSSH before 7.9 does). Ctrl-C
/// alone never closes: every press only signals.
#[tokio::test]
async fn a_kill_closes_a_command_that_ignores_signals() {
    let (client, target) = connect().await;
    let run = Running::start(&client, "cd -- '/' && /bin/hang", false, false, NO_LIMIT).await;
    run.type_in(b"\x03").await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!run.task.is_finished(), "no close may come on its own");
    run.kill.send(()).await.unwrap();
    assert_eq!(run.finish().await.0, Outcome::Killed);
    let seen = target.seen();
    assert!(seen.contains(&Ev::Signal("INT".into())), "{seen:?}");
    assert!(seen.contains(&Ev::Signal("KILL".into())), "{seen:?}");
}

#[tokio::test]
async fn a_kill_closes_a_pty_command() {
    let (client, target) = connect().await;
    let run = Running::start(&client, "cd -- '/' && /bin/hang", true, true, NO_LIMIT).await;
    // On a pty Ctrl-C is the target's terminal's to turn into a signal:
    // raw data, nothing sent. The kill channel is the bastion's own stop.
    run.type_in(b"\x03").await;
    assert!(!target.seen().iter().any(|e| matches!(e, Ev::Signal(_))));
    run.kill.send(()).await.unwrap();
    assert_eq!(run.finish().await.0, Outcome::Killed);
    assert!(target.seen().contains(&Ev::Signal("KILL".into())));
}

/// Two sessions may `rkill` the same job before it dies: the first stops
/// it, and the second — one press of a key people press twice — must not
/// turn into an error that takes the owning session down.
#[tokio::test]
async fn a_second_kill_of_the_same_job_is_not_an_error() {
    let (client, target) = connect().await;
    let run = Running::start(&client, "cd -- '/' && /bin/hang", false, false, NO_LIMIT).await;
    run.kill.send(()).await.unwrap();
    run.kill.send(()).await.unwrap();
    assert_eq!(run.finish().await.0, Outcome::Killed);
    assert_eq!(
        target
            .seen()
            .iter()
            .filter(|e| matches!(e, Ev::Signal(_)))
            .count(),
        1
    );
}

/// The target reports the command dead of a signal, then sends a status
/// anyway: the first word wins, as for two statuses, and the name is kept.
#[tokio::test]
async fn a_signal_from_the_target_ends_the_run_naming_it() {
    let (client, _) = connect().await;
    let run = Running::start(&client, "cd -- '/' && /bin/sig", false, false, NO_LIMIT).await;
    assert_eq!(run.finish().await.0, Outcome::Signalled("INT".into()));
}

#[tokio::test]
async fn a_refused_exec_ends_the_run_as_refused() {
    let (client, _) = connect().await;
    let run = Running::start(&client, "cd -- '/' && /bin/nope", false, false, NO_LIMIT).await;
    assert_eq!(run.finish().await.0, Outcome::Refused);
}

#[tokio::test]
async fn a_channel_closed_with_no_status_ends_the_run_as_closed() {
    let (client, _) = connect().await;
    let run = Running::start(&client, "cd -- '/' && /bin/gone", false, false, NO_LIMIT).await;
    assert_eq!(run.finish().await.0, Outcome::Closed);
}

/// The other way to `Closed`: the user's side goes before the output
/// arrives, and the run ends with no status of its own.
#[tokio::test]
async fn a_user_who_leaves_mid_command_ends_the_run_as_closed() {
    let (client, _) = connect().await;
    let mut run =
        Running::start(&client, "cd -- '/' && /bin/echo hi", false, false, NO_LIMIT).await;
    run.out.close();
    assert_eq!(run.finish().await.0, Outcome::Closed);
}

#[tokio::test]
async fn input_goes_to_the_prompt_while_no_command_runs() {
    let (shell, _) = ShellInput::new((80, 24, 0, 0));
    assert!(!shell.data(b"x").await);
}

#[tokio::test]
async fn queries_collect_the_output() {
    let (client, _) = connect().await;
    let channel = client.channel_open_session().await.unwrap();
    let (outcome, stdout, _) = run::query(channel, "pwd -P").await.unwrap();
    assert_eq!(
        (outcome, stdout),
        (Outcome::Exited(0), b"/home/u\n".to_vec())
    );

    let channel = client.channel_open_session().await.unwrap();
    let (outcome, _, stderr) = run::query(channel, "cd -- '/nope' && pwd -P")
        .await
        .unwrap();
    assert_eq!(outcome, Outcome::Exited(1));
    // The target's stderr is collected, not swallowed.
    assert_eq!(stderr, b"cd: can't cd to /nope\n".to_vec());

    // A become form reaches the target's shell whole: the fake answers the
    // probe with the user's home, or the program's own words.
    let target = Target {
        become_homes: Arc::new(Mutex::new(
            [("oper".to_owned(), "/home/oper".to_owned())]
                .into_iter()
                .collect(),
        )),
        ..Default::default()
    };
    let (client, _) = connect_to(target).await;
    for method in [BecomeMethod::Sudo, BecomeMethod::Su] {
        let channel = client.channel_open_session().await.unwrap();
        let (outcome, stdout, _) =
            run::query(channel, &in_become(SWITCH, Some("oper"), Some(method)))
                .await
                .unwrap();
        assert_eq!(
            (outcome, stdout),
            (
                Outcome::Exited(0),
                b"/home/oper\n/home/oper\n/bin/bash\nen_US.UTF-8\n/usr/bin:/bin\n".to_vec()
            ),
            "{method:?}"
        );
    }
    let channel = client.channel_open_session().await.unwrap();
    let (outcome, _, stderr) = run::query(
        channel,
        &in_become(SWITCH, Some("dev"), Some(BecomeMethod::Su)),
    )
    .await
    .unwrap();
    assert_eq!(
        (outcome, stderr),
        (
            Outcome::Exited(1),
            b"su: user dev does not exist\n".to_vec()
        )
    );
    let channel = client.channel_open_session().await.unwrap();
    let (outcome, _, stderr) = run::query(
        channel,
        &in_become(SWITCH, Some("dev"), Some(BecomeMethod::Sudo)),
    )
    .await
    .unwrap();
    assert_eq!(
        (outcome, stderr),
        (Outcome::Exited(1), b"sudo: unknown user: dev\n".to_vec())
    );
}

#[test]
fn the_fake_unwraps_both_become_forms() {
    let (bare, who) = unwrap_become("sudo -n -u oper -- /bin/sh -c '/usr/bin/whoami'");
    assert_eq!(
        (bare.as_str(), who),
        ("/usr/bin/whoami", Some(("oper".into(), BecomeMethod::Sudo)))
    );
    let (bare, who) =
        unwrap_become(in_become(SWITCH, Some("oper"), Some(BecomeMethod::Su)).as_str());
    assert_eq!(
        (bare.as_str(), who),
        (SWITCH, Some(("oper".into(), BecomeMethod::Su)))
    );
    assert_eq!(
        unwrap_become("cd -- '/home/u' && pwd -P"),
        ("cd -- '/home/u' && pwd -P".to_owned(), None)
    );
    assert_eq!(
        unquote_sh(&format!("'/bin/sh -c {}'", sh_quote(SWITCH))),
        format!("/bin/sh -c {}", sh_quote(SWITCH))
    );
}

/// One session through a real `BastionServer` to a fake target on a local
/// port. Each test seeds its own SQLite file and opens a server on it; run
/// under the whole suite at once they starved each other's disk and timed
/// out, so they run one after another (`serial`), the rest of the suite
/// staying parallel.
mod through_the_bastion {
    use super::super::commands::in_become;
    use super::super::{Landing, PROBE, SWITCH, landing, runs_lines};
    use super::{AnyHostKey, Ev, Outcome, Target};
    use crate::config::Config;
    use crate::database::Uuid;
    use crate::database::common::InternalUuids;
    use crate::database::entity::target::TargetKind;
    use crate::database::entity::{
        casbin_name, casbin_rule, command_set, secret, target, target_secret,
    };
    use crate::database::fixture::{self, LUKA, PASSWORD};
    use crate::database::models::{BecomeMethod, EventKind, HistoryScope, NamePtype, Ptype};
    use crate::server::{BastionServer, HandlerBackend};
    use russh::keys::{Algorithm, PrivateKey};
    use russh::{ChannelMsg, client as ru_client, server as ru_server};
    use sea_orm::ActiveValue::Set;
    use serial_test::serial;
    use std::sync::Arc;
    use std::time::Duration;

    const CONFIG: &str = r#"{"commands":[{"alias":"code125","exec":"/usr/bin/code125","description":"Exits 125"},{"alias":"df","exec":"/usr/bin/df -h","description":"Disk usage","pipeout":true},{"alias":"false","exec":"/bin/false","description":"Fails"},{"alias":"grep","exec":"/usr/bin/grep {{args}}","argsList":["{{name:PATTERN}}"],"pipein":true,"description":"Filters lines"},{"alias":"hang","exec":"/bin/hang","description":"Hangs"},{"alias":"rmdir","exec":"/bin/rmdir /var/log/gone","description":"Deletes /var/log/gone"},{"alias":"gone","exec":"/bin/gone","description":"Closes with no word"},{"alias":"nope","exec":"/bin/nope","description":"Is refused"},{"alias":"sig","exec":"/bin/sig","description":"Dies of a signal"}],"cd":["/var/log(/.*)?"]}"#;

    /// The set the become tests grant. `whoami` names the binding user too,
    /// so one alias pins both the unwrapped run at the binding prompt and
    /// the wrapped one in a mode.
    const BECOME_CONFIG: &str = r#"{"commands":[
        {"alias":"whoami","exec":"/usr/bin/whoami","description":"Who am I","become":["root","oper"]},
        {"alias":"df","exec":"/usr/bin/df -h","description":"Disk usage"},
        {"alias":"hang","exec":"/bin/hang","description":"Hangs","become":["oper"]},
        {"alias":"rmdir","exec":"/bin/rmdir /var/log/gone","description":"Deletes /var/log/gone","become":["oper"]},
        {"alias":"devcmd","exec":"/usr/bin/devcmd","description":"A dev command","become":["dev"]}
    ],"cd":["/srv(/.*)?","/var/log(/.*)?"]}"#;

    /// The top prompt as painted: the green, then the `> ` indicator at
    /// once. A visit's prompt has `user@target` between the two, so this
    /// tells the `>` prompt from a `user@target>` one.
    const TOP_PROMPT: &str = "\x1b[92m\x1b[96m> ";

    async fn policy(server: &BastionServer, admin: Uuid, v0: Uuid, v1: Uuid, v2: Uuid) {
        server
            .db_repository()
            .create_casbin_rule(casbin_rule::ActiveModel {
                id: Set(Uuid::now_v7()),
                ptype: Set(Ptype::Policy),
                v0: Set(v0),
                v1: Set(v1),
                v2: Set(v2),
                v3: Set("{}".into()),
                v4: Set(String::new()),
                v5: Set(String::new()),
                updated_by: Set(admin),
                ..Default::default()
            })
            .await
            .expect("insert policy");
    }

    /// A target on a local port, bound with a secret, and a set granting `df`
    /// on it to `user`. Returns the target's name and what it sees.
    async fn target_with_commands(
        server: &BastionServer,
        f: &fixture::Fixture,
        user: Uuid,
    ) -> (String, Target) {
        target_with(server, f, user, CONFIG, None).await
    }

    /// [`target_with_commands`] with the set's config and the binding's
    /// become method to the test's liking. The fake can be become into
    /// `oper`, whose home is `/home/oper`.
    async fn target_with(
        server: &BastionServer,
        f: &fixture::Fixture,
        user: Uuid,
        config: &str,
        method: Option<BecomeMethod>,
    ) -> (String, Target) {
        target_as(server, f, user, config, method, TargetKind::Linux).await
    }

    /// The set granted on a switch: one command that runs anywhere, and the
    /// host-only kinds the shell must turn down.
    const SWITCH_CONFIG: &str = r#"{"commands":[
        {"alias":"ver","exec":"show version","description":"Shows the version"},
        {"alias":"df","exec":"/usr/bin/df -h","description":"Disk usage","pipeout":true},
        {"alias":"grep","exec":"/usr/bin/grep {{args}}","argsList":["{{name:PATTERN}}"],"pipein":true,"description":"Filters lines"},
        {"alias":"ping","exec":"/bin/ping {{args}}","argsList":["{{name:HOST}}"],"stdin":true,"description":"Pings"},
        {"alias":"top","exec":"/bin/top","pty":true,"description":"Top"},
        {"alias":"becomes","exec":"/usr/bin/id","become":["oper"],"description":"Ids"},
        {"alias":"hang","exec":"hang","description":"Hangs"}
    ]}"#;

    /// [`target_with`] on a target of the given class.
    async fn target_as(
        server: &BastionServer,
        f: &fixture::Fixture,
        user: Uuid,
        config: &str,
        method: Option<BecomeMethod>,
        kind: TargetKind,
    ) -> (String, Target) {
        target_tuned(server, f, user, config, method, kind, |_| {}).await
    }

    /// [`target_as`] with the fake set to the test's liking before it is
    /// listened on.
    async fn target_tuned(
        server: &BastionServer,
        f: &fixture::Fixture,
        user: Uuid,
        config: &str,
        method: Option<BecomeMethod>,
        kind: TargetKind,
        tune: impl FnOnce(&mut Target),
    ) -> (String, Target) {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
        let public = key.public_key().to_openssh().expect("openssh key");
        let config_key = Arc::new(ru_server::Config {
            keys: vec![key],
            ..Default::default()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut fake = Target {
            become_homes: Arc::new(std::sync::Mutex::new(
                [("oper".to_owned(), "/home/oper".to_owned())]
                    .into_iter()
                    .collect(),
            )),
            kind: Arc::new(std::sync::Mutex::new(
                (kind != TargetKind::Linux).then_some(kind),
            )),
            ..Default::default()
        };
        tune(&mut fake);
        let handler = fake.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let (config, handler) = (config_key.clone(), handler.clone());
                tokio::spawn(
                    async move { ru_server::run_stream(config, socket, handler).await?.await },
                );
            }
        });

        let repo = server.db_repository();
        let name = format!("cmd-{port}");
        let t = repo
            .create_target(target::ActiveModel {
                id: Set(Uuid::now_v7()),
                name: Set(name.clone()),
                hostname: Set("127.0.0.1".into()),
                port: Set(port as i32),
                server_public_key: Set(public),
                kind: Set(kind),
                is_active: Set(true),
                updated_by: Set(f.admin_id),
                ..Default::default()
            })
            .await
            .expect("target");
        let s = repo
            .create_secret(secret::ActiveModel {
                id: Set(Uuid::now_v7()),
                name: Set(format!("cmd-secret-{port}")),
                user: Set("root".into()),
                password: Set(Some(server.encrypt_plain_text("pw").unwrap())),
                is_active: Set(true),
                updated_by: Set(f.admin_id),
                ..Default::default()
            })
            .await
            .expect("secret");
        let binding = repo
            .create_target_secret(target_secret::ActiveModel {
                id: Set(Uuid::now_v7()),
                target_id: Set(t.id),
                secret_id: Set(s.id),
                is_active: Set(true),
                become_method: Set(method),
                updated_by: Set(f.admin_id),
                ..Default::default()
            })
            .await
            .expect("binding")
            .id;
        let set = repo
            .create_command_set(command_set::ActiveModel {
                id: Set(Uuid::now_v7()),
                name: Set("ops".into()),
                config: Set(config.into()),
                is_active: Set(true),
                updated_by: Set(f.admin_id),
                ..Default::default()
            })
            .await
            .expect("command set")
            .id;
        policy(server, f.admin_id, user, binding, set).await;
        (name, fake)
    }

    /// Let `user` log in under the process-wide `InternalUuids`, which belong
    /// to whichever server in the test binary was built first.
    async fn grant_login(server: &BastionServer, f: &fixture::Fixture, user: Uuid) {
        let ids = InternalUuids::get();
        if ids.obj_login != f.name(crate::database::common::OBJ_LOGIN) {
            server
                .db_repository()
                .create_casbin_name(casbin_name::ActiveModel {
                    id: Set(ids.obj_login),
                    ptype: Set(NamePtype::InternalObjectType),
                    name: Set(format!("login-{}", ids.obj_login)),
                    is_active: Set(true),
                    updated_by: Set(f.admin_id),
                    ..Default::default()
                })
                .await
                .expect("insert login object");
        }
        policy(server, f.admin_id, user, ids.obj_login, ids.act_login).await;
    }

    /// The `command_ran` row of `user`'s run of `line`, once it is written:
    /// the row lands behind the prompt.
    async fn ran_row(server: &mut BastionServer, user: Uuid, line: &str) -> String {
        let want = format!("\"line\":\"{line}\"");
        let wait = async {
            loop {
                let rows: Vec<String> = server
                    .db_repository()
                    .list_logs()
                    .await
                    .unwrap()
                    .into_iter()
                    .filter(|l| l.user_id == user && l.log_type == EventKind::Command)
                    .map(|l| l.detail)
                    .filter(|d| d.contains("\"command_ran\"") && d.contains(&want))
                    .collect();
                if !rows.is_empty() {
                    return rows;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let rows = tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .unwrap_or_else(|_| panic!("no run row for {line:?}"));
        assert_eq!(rows.len(), 1, "{line:?}: {rows:?}");
        rows.into_iter().next().unwrap()
    }

    /// Every `command_ran` row of `user`, once there are `at_least` of
    /// them: the rows land behind the prompt.
    async fn run_rows(server: &mut BastionServer, user: Uuid, at_least: usize) -> Vec<String> {
        let wait = async {
            loop {
                let rows: Vec<String> = server
                    .db_repository()
                    .list_logs()
                    .await
                    .unwrap()
                    .into_iter()
                    .filter(|l| l.user_id == user && l.log_type == EventKind::Command)
                    .map(|l| l.detail)
                    .filter(|d| d.contains("\"command_ran\""))
                    .collect();
                if rows.len() >= at_least {
                    return rows;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .unwrap_or_else(|_| panic!("fewer than {at_least} run rows"))
    }

    /// The `command_denied` row of `user`'s refused `line`, once it is
    /// written.
    async fn denied_row(server: &mut BastionServer, user: Uuid, line: &str) -> String {
        let want = format!("\"line\":\"{line}\"");
        let wait = async {
            loop {
                let rows: Vec<String> = denied_rows(server, user)
                    .await
                    .into_iter()
                    .filter(|d| d.contains(&want))
                    .collect();
                if !rows.is_empty() {
                    return rows;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let rows = tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .unwrap_or_else(|_| panic!("no denied row for {line:?}"));
        assert_eq!(rows.len(), 1, "{line:?}: {rows:?}");
        rows.into_iter().next().unwrap()
    }

    /// Every `command_denied` row of `user`, as they are now.
    async fn denied_rows(server: &mut BastionServer, user: Uuid) -> Vec<String> {
        server
            .db_repository()
            .list_logs()
            .await
            .unwrap()
            .into_iter()
            .filter(|l| l.user_id == user && l.log_type == EventKind::Command)
            .map(|l| l.detail)
            .filter(|d| d.contains("\"command_denied\""))
            .collect()
    }

    /// The exec strings the fake was asked for, in order.
    fn execs(fake: &Target) -> Vec<String> {
        fake.seen()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Exec(cmd) => Some(cmd),
                _ => None,
            })
            .collect()
    }

    /// [`execs`] without the entry probe, for a test that asks the target
    /// only its own questions.
    fn queries(fake: &Target) -> Vec<String> {
        execs(fake)
            .into_iter()
            .filter(|cmd| cmd != super::PROBE)
            .collect()
    }

    /// What the client has been shown, answering the cursor-position queries
    /// the line editor makes as a terminal would.
    struct Screen {
        channel: russh::Channel<ru_client::Msg>,
        text: String,
    }

    impl Screen {
        async fn until(&mut self, want: &str) {
            let wait = async {
                while !self.text.contains(want) {
                    match self.channel.wait().await {
                        Some(ChannelMsg::Data { data }) => {
                            let chunk = String::from_utf8_lossy(&data);
                            if chunk.contains("\x1b[6n") {
                                self.channel.data(&b"\x1b[1;1R"[..]).await.unwrap();
                            }
                            self.text.push_str(&chunk);
                        }
                        Some(ChannelMsg::Close) | None => break,
                        Some(_) => {}
                    }
                }
            };
            tokio::time::timeout(Duration::from_secs(10), wait)
                .await
                .unwrap_or_else(|_| panic!("{want:?} never shown; screen:\n{}", self.text));
            assert!(
                self.text.contains(want),
                "{want:?} never shown; screen:\n{}",
                self.text
            );
        }

        /// Wait for the server to close the channel, still collecting what
        /// it says on the way out.
        async fn until_closed(&mut self) {
            let wait = async {
                loop {
                    match self.channel.wait().await {
                        Some(ChannelMsg::Data { data }) => {
                            let chunk = String::from_utf8_lossy(&data);
                            if chunk.contains("\x1b[6n") {
                                self.channel.data(&b"\x1b[1;1R"[..]).await.unwrap();
                            }
                            self.text.push_str(&chunk);
                        }
                        Some(ChannelMsg::Close) | None => break,
                        Some(_) => {}
                    }
                }
            };
            tokio::time::timeout(Duration::from_secs(10), wait)
                .await
                .unwrap_or_else(|_| panic!("channel never closed; screen:\n{}", self.text));
        }

        /// The exit status the client is shown, or `None` if the channel
        /// ended without sending one.
        async fn exit_status(&mut self) -> Option<u32> {
            let wait = async {
                loop {
                    match self.channel.wait().await {
                        Some(ChannelMsg::Data { data }) => {
                            let chunk = String::from_utf8_lossy(&data);
                            if chunk.contains("\x1b[6n") {
                                self.channel.data(&b"\x1b[1;1R"[..]).await.unwrap();
                            }
                            self.text.push_str(&chunk);
                        }
                        Some(ChannelMsg::ExitStatus { exit_status }) => break Some(exit_status),
                        Some(ChannelMsg::Close) | None => break None,
                        Some(_) => {}
                    }
                }
            };
            tokio::time::timeout(Duration::from_secs(10), wait)
                .await
                .unwrap_or_else(|_| panic!("no exit status; screen:\n{}", self.text))
        }

        /// Wait for a fresh `prompt`, then let the shell settle before the
        /// next line: one typed against a repaint of the old prompt is read
        /// by whatever is running.
        async fn at_prompt(&mut self, prompt: &str) {
            self.text.clear();
            self.until(prompt).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        async fn type_line(&mut self, line: &str) {
            self.text.clear();
            self.channel
                .data(format!("{line}\r").as_bytes())
                .await
                .unwrap();
        }

        /// Ctrl-C on a line: what the shell reads as cancel.
        async fn ctrl_c(&mut self) {
            self.text.clear();
            self.channel.data(&b"\x03"[..]).await.unwrap();
        }

        /// Ctrl-D on an empty line: what a shell reads as EOF.
        async fn ctrl_d(&mut self) {
            self.text.clear();
            self.channel.data(&b"\x04"[..]).await.unwrap();
        }

        /// Type the line one key at a time, as a terminal sends them, then
        /// Enter. A paste sends the whole line as one chunk; this shifts
        /// the timing the line editor sees.
        async fn type_keys(&mut self, line: &str) {
            self.text.clear();
            for c in line.chars() {
                self.channel.data(c.to_string().as_bytes()).await.unwrap();
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            self.channel.data(&b"\r"[..]).await.unwrap();
        }
    }

    /// A client logged in as `user@cmd`, with a pty and the shell asked
    /// for, and the screen it is shown.
    async fn connect_shell(server: &mut BastionServer) -> Screen {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let server_config = Arc::new(ru_server::Config {
            keys: vec![key],
            ..Default::default()
        });
        let handler = ru_server::Server::new_client(server, None);
        let (server_io, client_io) = tokio::io::duplex(1 << 20);
        tokio::spawn(async move {
            ru_server::run_stream(server_config, server_io, handler)
                .await?
                .await
        });

        let mut client = ru_client::connect_stream(
            Arc::new(ru_client::Config::default()),
            client_io,
            AnyHostKey,
        )
        .await
        .expect("connect");
        let auth = client
            .authenticate_password(format!("{LUKA}@cmd"), PASSWORD)
            .await
            .expect("authenticate");
        assert!(auth.success());
        let channel = client.channel_open_session().await.expect("session");
        channel
            .request_pty(false, "xterm", 80, 24, 0, 0, &[])
            .await
            .unwrap();
        channel.request_shell(false).await.unwrap();
        Screen {
            channel,
            text: String::new(),
        }
    }

    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_user_runs_only_what_the_set_allows() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) = target_with_commands(&server, f, luka).await;
        server.reload_policies().await.unwrap();

        let mut screen = connect_shell(&mut server).await;

        screen.until("> ").await;
        screen.type_line("help").await;
        screen.until(&format!("root@{target}")).await;

        screen.type_line(&target).await;
        let prompt = format!("root@{target}\x1b[96m> ");
        screen.until(&prompt).await;

        screen.type_line("df").await;
        screen.until("disk\r\n").await;
        screen.until(&prompt).await;

        // A `cd` the target cannot do: the target's own words come back.
        screen.type_line("cd /var/log/nope").await;
        screen.until("cd: can't cd to /var/log/nope").await;
        screen.until(&prompt).await;

        // A failed command leaves its exit code in the prompt, in red.
        screen.type_line("false").await;
        screen.until("\x1b[91m[3]\x1b[96m> ").await;

        // Refused on the bastion: nothing reaches the target, and the
        // refusal leaves its shell-style code in the prompt.
        screen.type_line("df ; sh").await;
        screen.until("arguments not allowed").await;
        screen.until("\x1b[91m[126]\x1b[96m> ").await;
        screen.type_line("sh").await;
        screen.until("command not found").await;
        screen.until("\x1b[91m[127]\x1b[96m> ").await;
        // A built-in that succeeds clears the code again.
        screen.type_line("help df").await;
        screen.until("USAGE:").await;
        screen.until(&prompt).await;
        // A `cd` the policy refuses leaves a failed `cd`'s 1.
        screen.type_line("cd /etc").await;
        screen.until("not allowed").await;
        screen.until("\x1b[91m[1]\x1b[96m> ").await;
        assert!(!screen.text.contains("/usr/bin"), "{}", screen.text);

        screen.type_line("exit").await;
        screen.until("\x1b[96m> ").await;
        screen.type_line("exit").await;

        let execs: Vec<String> = fake
            .seen()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Exec(cmd) => Some(cmd),
                _ => None,
            })
            .collect();
        assert_eq!(
            execs,
            [
                PROBE,
                "cd -- '/home/u' || exit 125; /usr/bin/df -h",
                "cd -- '/home/u' && cd -- '/var/log/nope' && pwd -P",
                "cd -- '/home/u' && pwd -P",
                "cd -- '/home/u' || exit 125; /bin/false",
            ]
        );

        // The audit trail has the visit, the run and both refusals.
        let wait = async {
            loop {
                let rows: Vec<String> = server
                    .db_repository()
                    .list_logs()
                    .await
                    .unwrap()
                    .into_iter()
                    .filter(|l| l.user_id == luka && l.log_type == EventKind::Command)
                    .map(|l| l.detail)
                    .collect();
                if rows.len() >= 4 {
                    return rows;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let rows = tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .expect("audit rows");
        for event in ["command_shell", "command_ran", "command_denied"] {
            assert!(rows.iter().any(|r| r.contains(event)), "{event}: {rows:?}");
        }
    }

    /// `df | grep home`, `df && false`: each command checked as if typed
    /// alone, run as one exec on the target with each command replaced by
    /// what its alias means, joined by the operators as typed. A command that
    /// may not stand there, or is no command, is refused here and nothing
    /// reaches the target.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_chain_runs_as_one_exec_on_the_target() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) = target_with_commands(&server, f, luka).await;
        server.reload_policies().await.unwrap();

        let mut screen = connect_shell(&mut server).await;
        screen.until("> ").await;
        screen.type_line(&target).await;
        let prompt = format!("root@{target}\x1b[96m> ");
        screen.until(&prompt).await;

        screen.type_line("df | grep home").await;
        screen.until("disk\r\n").await;
        screen.until(&prompt).await;
        // `false` may not read from a pipe: refused here, 126 in the prompt.
        screen.type_line("df | false").await;
        screen.until("false: not allowed in a pipeline").await;
        screen.until("\x1b[91m[126]\x1b[96m> ").await;
        // Nothing after the pipe.
        screen.type_line("df |").await;
        screen.until("Refused: empty command after |").await;
        screen.until("\x1b[91m[2]\x1b[96m> ").await;
        // A shell after the pipe is still no command.
        screen.type_line("df | sh").await;
        screen.until("sh: command not found").await;
        screen.until("\x1b[91m[127]\x1b[96m> ").await;
        // After && a command needs no pipe flag; the status is the last
        // command's.
        screen.type_line("df && false").await;
        screen.until("\x1b[91m[3]\x1b[96m> ").await;
        // Nothing after the &&.
        screen.type_line("df &&").await;
        screen.until("Refused: empty command after &&").await;
        screen.until("\x1b[91m[2]\x1b[96m> ").await;

        screen.type_line("exit").await;
        screen.until("\x1b[96m> ").await;
        screen.type_line("exit").await;

        let execs: Vec<String> = fake
            .seen()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Exec(cmd) => Some(cmd),
                _ => None,
            })
            .collect();
        assert_eq!(
            execs,
            [
                PROBE,
                "cd -- '/home/u' || exit 125; /usr/bin/df -h | /usr/bin/grep home",
                "cd -- '/home/u' || exit 125; /usr/bin/df -h && /bin/false",
            ]
        );
    }

    /// `rjobs` and `rkill` from a second ssh session of the same user: the
    /// first session's command is listed there and stopped there — the way
    /// out when the target ignores `signal` requests, as the fake `/bin/hang`
    /// does and OpenSSH before 7.9 does.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_second_session_lists_and_kills_a_running_command() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, _fake) = target_with_commands(&server, f, luka).await;
        server.reload_policies().await.unwrap();

        let mut a = connect_shell(&mut server).await;
        a.until("> ").await;
        a.type_line(&target).await;
        let prompt = format!("root@{target}\x1b[96m> ");
        a.until(&prompt).await;
        a.type_line("hang").await;

        let mut b = connect_shell(&mut server).await; // a second ssh, same user
        b.until("> ").await;
        b.type_line("rjobs").await; // at the top prompt
        b.until("hang").await;
        assert!(b.text.contains("[1]"), "{}", b.text);
        assert!(b.text.contains(&target), "{}", b.text);

        b.type_line("rkill 1").await;
        a.until("Stopped").await; // session 1 is freed
        a.until(&prompt).await;

        // The stopped run's own row says so and names its job: the only
        // record of the stop, written by the session that ran the command.
        let ran = async {
            loop {
                let rows: Vec<String> = server
                    .db_repository()
                    .list_logs()
                    .await
                    .unwrap()
                    .into_iter()
                    .filter(|l| l.user_id == luka && l.log_type == EventKind::Command)
                    .map(|l| l.detail)
                    .filter(|d| d.contains("\"command_ran\"") && d.contains("\"line\":\"hang\""))
                    .collect();
                if !rows.is_empty() {
                    return rows;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let rows = tokio::time::timeout(Duration::from_secs(5), ran)
            .await
            .expect("the run is audited");
        assert_eq!(rows.len(), 1, "{rows:?}");
        for want in [
            format!("root@{target}("),
            "\"killed\":true".into(),
            "\"job\":1".into(),
        ] {
            assert!(rows[0].contains(&want), "{want:?} not in {}", rows[0]);
        }

        b.type_line("rkill 1").await; // the job is gone
        b.until("No such job").await;
        // Nothing stopped, nothing recorded: still the one row.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let count = server
            .db_repository()
            .list_logs()
            .await
            .unwrap()
            .into_iter()
            .filter(|l| l.user_id == luka && l.log_type == EventKind::Command)
            .filter(|l| {
                l.detail.contains("\"command_ran\"") && l.detail.contains("\"line\":\"hang\"")
            })
            .count();
        assert_eq!(count, 1);
    }

    /// A signal, a refusal and a silent close each leave a row that says
    /// which it was, where before all three read as a run that merely ended.
    /// A refused run is a job too: its row names the number.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_run_row_says_how_the_run_ended() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, _fake) = target_with_commands(&server, f, luka).await;
        server.reload_policies().await.unwrap();

        let mut a = connect_shell(&mut server).await;
        a.until("> ").await;
        a.type_line(&target).await;
        let prompt = format!("root@{target}\x1b[96m> ");
        a.until(&prompt).await;

        a.type_line("sig").await;
        a.until("killed by signal INT").await;
        let row = ran_row(&mut server, luka, "sig").await;
        for want in [
            "\"status\":null",
            "\"signal\":\"INT\"",
            "\"refused\":false",
            "\"job\":1",
        ] {
            assert!(row.contains(want), "{want:?} not in {row}");
        }

        a.until(&prompt).await;
        a.type_line("nope").await;
        a.until("The target refused to run the command").await;
        let row = ran_row(&mut server, luka, "nope").await;
        for want in ["\"status\":null", "\"refused\":true", "\"job\":2"] {
            assert!(row.contains(want), "{want:?} not in {row}");
        }
        assert!(!row.contains("\"signal\""), "{row}");

        a.until(&prompt).await;
        a.type_line("gone").await;
        a.until("Stopped").await;
        let row = ran_row(&mut server, luka, "gone").await;
        for want in ["\"status\":null", "\"refused\":false", "\"job\":3"] {
            assert!(row.contains(want), "{want:?} not in {row}");
        }
        assert!(!row.contains("\"signal\""), "{row}");
    }

    /// The lines accepted at the limited shell's prompts land in
    /// `command_history` under the one `limited` scope, behind the prompt;
    /// the admin shell's scope stays apart.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn the_lines_run_are_kept_in_the_limited_history() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, _fake) = target_with_commands(&server, f, luka).await;
        server.reload_policies().await.unwrap();

        let mut screen = connect_shell(&mut server).await;
        screen.until("> ").await;
        screen.type_line(&target).await;
        let prompt = format!("root@{target}\x1b[96m> ");
        screen.until(&prompt).await;
        screen.type_line("df").await;
        screen.until("disk\r\n").await;

        // The write lands behind the prompt; give the drain task its moment.
        let wait = async {
            loop {
                let rows = server
                    .db_repository()
                    .list_history(luka, HistoryScope::Limited)
                    .await
                    .unwrap();
                if rows.iter().any(|r| r.command_line == "df") {
                    return rows;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let rows = tokio::time::timeout(Duration::from_secs(2), wait)
            .await
            .expect("the run reaches the history table");
        let df = rows.iter().find(|r| r.command_line == "df").unwrap();
        assert!(df.created_at > 0, "the row carries its time: {df:?}");
        // Both prompt levels share the scope: the binding's name, read at
        // `>`, is kept too.
        assert!(rows.iter().any(|r| r.command_line == target), "{rows:?}");
        // The admin shell's history is another scope entirely.
        assert!(
            server
                .db_repository()
                .list_history(luka, HistoryScope::Admin)
                .await
                .unwrap()
                .is_empty()
        );

        screen.type_line("exit").await;
        screen.until("\x1b[96m> ").await;
        screen.type_line("exit").await;
    }

    /// Typing is coloured by the word list the completer offers, as in the
    /// admin and selector prompts: red while the line matches nothing of
    /// it, green for the word once it completes.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn typing_shows_the_set_matches_in_colour() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, _fake) = target_with_commands(&server, f, luka).await;
        server.reload_policies().await.unwrap();

        let mut screen = connect_shell(&mut server).await;
        screen.until("> ").await;
        screen.type_line(&target).await;
        let prompt = format!("root@{target}\x1b[96m> ");
        screen.until(&prompt).await;

        // "d" alone matches nothing the set grants, "df" does.
        screen.type_keys("df").await;
        screen.until("disk\r\n").await;
        screen.until("\x1b[31md").await;
        screen.until("\x1b[32mdf").await;
        screen.until(&prompt).await;

        screen.type_line("exit").await;
        screen.until("\x1b[96m> ").await;
        screen.type_line("exit").await;
    }

    /// A clean `exit` reports status 0 to the client, so `ssh` itself
    /// exits 0; a channel closed without a status reads as failure.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_normal_exit_reports_zero() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        // The fixture grants login through its own internal-uuids, but the
        // process-wide `InternalUuids` belong to whichever test's server was
        // built first, and every seeded database draws fresh ones. Reload,
        // so the rule `grant_login` wrote under those ids is what `enforce`
        // reads, whichever server won that race.
        server.reload_policies().await.unwrap();

        let mut screen = connect_shell(&mut server).await;
        screen.until("> ").await;
        screen.type_line("exit").await;
        assert_eq!(screen.exit_status().await, Some(0));
    }

    /// A command may exit 125 of its own accord — the same number the run
    /// exec uses to say it could not enter its working directory. The check
    /// tells the two apart: the directory is still there, so the prompt
    /// keeps the command's own 125 and nothing is said.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_commands_own_125_is_not_the_sentinel() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) = target_with_commands(&server, f, luka).await;
        server.reload_policies().await.unwrap();

        let mut screen = connect_shell(&mut server).await;
        screen.until("> ").await;
        screen.type_line(&target).await;
        let clean = format!("root@{target}\x1b[96m> ");
        screen.until(&clean).await;

        // The line runs — the working directory is alive — and exits 125
        // on its own: the prompt keeps the number, and neither the hint
        // nor a `cd:` error is said.
        screen.type_line("code125").await;
        screen.until("\x1b[91m[125]\x1b[96m> ").await;
        assert!(
            !screen.text.contains("no longer exists"),
            "the directory is alive; nothing is said:\n{}",
            screen.text
        );
        assert!(
            !screen.text.contains("can't cd"),
            "the line started fine:\n{}",
            screen.text
        );

        // A clean run after it works as usual.
        screen.type_line("df").await;
        screen.until("disk\r\n").await;
        screen.until(&clean).await;

        screen.type_line("exit").await;
        screen.until("\x1b[96m> ").await;
        screen.type_line("exit").await;

        let execs: Vec<String> = fake
            .seen()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Exec(cmd) => Some(cmd),
                _ => None,
            })
            .collect();
        assert_eq!(
            execs,
            [
                PROBE,
                // The run itself, then the check that finds the directory
                // still there — which is what keeps the 125 the command's
                // own instead of reading it as the sentinel.
                "cd -- '/home/u' || exit 125; /usr/bin/code125",
                "cd -- '/home/u' && pwd -P",
                "cd -- '/home/u' || exit 125; /usr/bin/df -h",
            ]
        );
    }

    /// A target slower than the query timeout has not answered, and the
    /// shell must not read silence as a verdict: a 125 keeps its own
    /// meaning — nothing says the directory is gone — and a `cd` the
    /// target never answered moves the visit nowhere and claims nothing.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_target_slower_than_the_query_timeout_claims_nothing() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) = target_with_commands(&server, f, luka).await;
        // From here the target answers every query past its timeout.
        fake.slow_queries
            .store(true, std::sync::atomic::Ordering::Relaxed);
        server.reload_policies().await.unwrap();

        let mut screen = connect_shell(&mut server).await;
        screen.until("> ").await;
        screen.type_line(&target).await;
        let clean = format!("root@{target}\x1b[96m> ");
        screen.until(&clean).await;

        // The run exits 125 of its own accord, and the check that tells
        // the sentinel apart never gets its answer: the code stays the
        // command's own, and the hint is not said.
        screen.type_line("code125").await;
        screen.until("\x1b[91m[125]\x1b[96m> ").await;
        assert!(
            !screen.text.contains("no longer exists"),
            "a slow target has not said the directory is gone:\n{}",
            screen.text
        );

        // A `cd` the target never answered: no denial, no move, no claim
        // the anchor is gone — the failed prompt alone says the line did
        // not go through.
        screen.type_line("cd /var/log").await;
        screen.until("\x1b[91m[1]\x1b[96m> ").await;
        assert!(
            !screen.text.contains("not allowed"),
            "the target never resolved it:\n{}",
            screen.text
        );
        assert!(
            !screen.text.contains("no longer exists"),
            "the target never said the anchor was gone:\n{}",
            screen.text
        );

        // The visit never moved: still at the home the fast opening `pwd`
        // found, and a later line runs anchored there.
        fake.slow_queries
            .store(false, std::sync::atomic::Ordering::Relaxed);
        screen.type_line("pwd").await;
        screen.until("/home/u\r\n").await;
        screen.type_line("df").await;
        screen.until("disk\r\n").await;
        screen.until(&clean).await;

        screen.type_line("exit").await;
        screen.until("\x1b[96m> ").await;
        screen.type_line("exit").await;

        // The sentinel check is sent — its answer just never comes in
        // time — and the `cd` chain stops at its first unanswered query:
        // no cd_check, no retry, no guess. The later `df` still runs
        // anchored at the home the visit never left.
        let execs: Vec<String> = fake
            .seen()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Exec(cmd) => Some(cmd),
                _ => None,
            })
            .collect();
        assert_eq!(
            execs,
            [
                PROBE,
                "cd -- '/home/u' || exit 125; /usr/bin/code125",
                "cd -- '/home/u' && pwd -P",
                "cd -- '/home/u' && cd -- '/var/log' && pwd -P",
                "cd -- '/home/u' || exit 125; /usr/bin/df -h",
            ]
        );
    }

    /// A failed `cd` must not poison the lines after it. The sequence the
    /// bug report showed: a `cd` the target cannot do, Enter on empty
    /// lines, then commands — each one must run what was typed, not replay
    /// the failed `cd` or carry the missing directory into a run.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_failed_cd_does_not_replay_on_later_lines() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) = target_with_commands(&server, f, luka).await;
        server.reload_policies().await.unwrap();

        let mut screen = connect_shell(&mut server).await;
        screen.until("> ").await;
        screen.type_line(&target).await;
        let clean = format!("root@{target}\x1b[96m> ");
        let failed = "\x1b[91m[1]\x1b[96m> ";
        screen.until(&clean).await;

        for round in 0..3 {
            screen.type_line("cd /var/log/nope").await;
            screen.until("cd: can't cd to /var/log/nope").await;
            screen.until(failed).await;
            // Empty lines keep the failed code; they must keep nothing else.
            for _ in 0..7 {
                screen.type_line("").await;
                screen.until(failed).await;
            }
            for i in 0..3 {
                if round == 0 {
                    screen.type_line("df").await;
                } else {
                    screen.type_keys("df").await;
                }
                // The `df` runs: the target's answer, not the `cd`'s error
                // again, and the prompt comes back clean.
                screen.until("disk\r\n").await;
                screen.until(&clean).await;
                assert!(
                    !screen.text.contains("can't cd"),
                    "round {round} df {i} replayed the cd: {}",
                    screen.text
                );
            }
        }

        screen.type_line("exit").await;
        screen.until("\x1b[96m> ").await;
        screen.type_line("exit").await;

        // One cd query for the `cd`, one run for each `df`: nothing more.
        let mut execs: Vec<String> = fake
            .seen()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Exec(cmd) => Some(cmd),
                _ => None,
            })
            .collect();
        assert_eq!(execs.first().map(String::as_str), Some(PROBE));
        execs.remove(0);
        let mut want = Vec::new();
        for _ in 0..3 {
            want.push("cd -- '/home/u' && cd -- '/var/log/nope' && pwd -P".to_owned());
            // The check that the working directory is still there.
            want.push("cd -- '/home/u' && pwd -P".to_owned());
            for _ in 0..3 {
                want.push("cd -- '/home/u' || exit 125; /usr/bin/df -h".to_owned());
            }
        }
        assert_eq!(execs, want);
    }

    /// The visit's working directory can stop existing on the target — a
    /// share unmounted, a directory removed. The bug report showed what
    /// happened before the fix: every line after failed with the target's
    /// bare `cd:` error, and nothing recovered until the user left and
    /// re-entered. Now each failing line says what happened — and moves
    /// nothing: the visit stays in the dead directory until the user `cd`s
    /// out of it themselves.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_run_from_a_vanished_directory_hints_until_the_user_moves() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) = target_with_commands(&server, f, luka).await;
        server.reload_policies().await.unwrap();

        let mut screen = connect_shell(&mut server).await;
        screen.until("> ").await;
        screen.type_line(&target).await;
        let clean = format!("root@{target}\x1b[96m> ");
        let failed = "\x1b[91m[1]\x1b[96m> ";
        screen.until(&clean).await;

        // Into a directory that is then removed from under the visit.
        screen.type_line("cd /var/log/gone").await;
        screen.until(&clean).await;
        screen.type_line("rmdir").await;
        screen.until(&clean).await;

        // The run cannot enter it: the target's own error, the hint, and a
        // failed `cd`'s code in the prompt.
        screen.type_line("df").await;
        screen.until("cd: can't cd to /var/log/gone").await;
        screen
            .until("no longer exists; type cd to go back to /home/u")
            .await;
        screen.until(failed).await;

        // Nothing was moved: the next run fails the same way, and says so
        // again.
        screen.type_line("df").await;
        screen
            .until("no longer exists; type cd to go back to /home/u")
            .await;
        screen.until(failed).await;

        // The user moves; their `cd` names an absolute path, which needs
        // no dead directory to resolve, and it goes through — silently: the
        // hint would tell them to do what they just did.
        screen.type_line("cd /var/log").await;
        screen.until(&clean).await;
        assert!(
            !screen.text.contains("no longer exists"),
            "the escape says nothing:\n{}",
            screen.text
        );

        screen.type_line("df").await;
        screen.until("disk\r\n").await;
        screen.until(&clean).await;

        screen.type_line("exit").await;
        screen.until("\x1b[96m> ").await;
        screen.type_line("exit").await;

        let execs: Vec<String> = fake
            .seen()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Exec(cmd) => Some(cmd),
                _ => None,
            })
            .collect();
        assert_eq!(
            execs,
            [
                PROBE,
                "cd -- '/home/u' && cd -- '/var/log/gone' && pwd -P",
                "cd -- '/var/log/gone' || exit 125; /bin/rmdir /var/log/gone",
                // Both runs fail on the dead directory, each followed by
                // the check that it is really gone.
                "cd -- '/var/log/gone' || exit 125; /usr/bin/df -h",
                "cd -- '/var/log/gone' && pwd -P",
                "cd -- '/var/log/gone' || exit 125; /usr/bin/df -h",
                "cd -- '/var/log/gone' && pwd -P",
                // The user's `cd`: the dead anchor fails, the check finds
                // it gone, and the `cd` is asked once more on its own —
                // an absolute path resolves from any start.
                "cd -- '/var/log/gone' && cd -- '/var/log' && pwd -P",
                "cd -- '/var/log/gone' && pwd -P",
                "cd -- '/var/log' && pwd -P",
                "cd -- '/var/log' || exit 125; /usr/bin/df -h",
            ]
        );
    }

    /// The same failure found by a `cd`: the working directory is gone, and
    /// the `cd` dies on it before reaching the directory the user named.
    /// A relative `cd` cannot be resolved at all, so the hint is the whole
    /// answer; an absolute one is asked once more on its own — silently
    /// when it goes through, and with the target's own words when the
    /// directory the user named is not there either.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_cd_leaves_a_vanished_working_directory() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) = target_with_commands(&server, f, luka).await;
        server.reload_policies().await.unwrap();

        let mut screen = connect_shell(&mut server).await;
        screen.until("> ").await;
        screen.type_line(&target).await;
        let clean = format!("root@{target}\x1b[96m> ");
        let failed = "\x1b[91m[1]\x1b[96m> ";
        screen.until(&clean).await;

        screen.type_line("cd /var/log/gone").await;
        screen.until(&clean).await;
        screen.type_line("rmdir").await;
        screen.until(&clean).await;

        // A relative `cd` cannot be resolved without the directory that
        // held it; the hint is all there is to say for it.
        screen.type_line("cd sub").await;
        screen
            .until("no longer exists; type cd to go back to /home/u")
            .await;
        screen.until(failed).await;

        // A `cd` naming a directory that does not exist either: asked
        // once more on its own, it shows the target's words for the one
        // the user named — and no hint, which would only repeat what
        // `cd sub` just said.
        screen.type_line("cd /var/log/nope").await;
        screen.until("cd: can't cd to /var/log/nope").await;
        screen.until(failed).await;
        assert!(
            !screen.text.contains("no longer exists"),
            "the failed absolute cd needs no hint:\n{}",
            screen.text
        );

        // A `cd` to a real directory escapes the dead one, silently.
        screen.type_line("cd /var/log").await;
        screen.until(&clean).await;
        assert!(
            !screen.text.contains("no longer exists"),
            "the escape says nothing:\n{}",
            screen.text
        );

        screen.type_line("df").await;
        screen.until("disk\r\n").await;
        screen.until(&clean).await;

        screen.type_line("exit").await;
        screen.until("\x1b[96m> ").await;
        screen.type_line("exit").await;

        let execs: Vec<String> = fake
            .seen()
            .into_iter()
            .filter_map(|e| match e {
                Ev::Exec(cmd) => Some(cmd),
                _ => None,
            })
            .collect();
        assert_eq!(
            execs,
            [
                PROBE,
                "cd -- '/home/u' && cd -- '/var/log/gone' && pwd -P",
                "cd -- '/var/log/gone' || exit 125; /bin/rmdir /var/log/gone",
                // A relative `cd` dies on the working directory, and the
                // check that finds it gone is the last query: there is no
                // resolving it from anywhere else.
                "cd -- '/var/log/gone' && cd -- 'sub' && pwd -P",
                "cd -- '/var/log/gone' && pwd -P",
                // The `cd` to a missing directory dies the same way; the
                // check finds the anchor gone, and the `cd` on its own
                // fails on the directory the user named.
                "cd -- '/var/log/gone' && cd -- '/var/log/nope' && pwd -P",
                "cd -- '/var/log/gone' && pwd -P",
                "cd -- '/var/log/nope' && pwd -P",
                // The escape, asked once more on its own.
                "cd -- '/var/log/gone' && cd -- '/var/log' && pwd -P",
                "cd -- '/var/log/gone' && pwd -P",
                "cd -- '/var/log' && pwd -P",
                "cd -- '/var/log' || exit 125; /usr/bin/df -h",
            ]
        );
    }

    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_visit_that_cannot_be_recorded_ends() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        // Recording is on, but the cast file cannot be made: no directory
        // can be created under a file.
        config.enable_record = true;
        config.record_path = "/dev/null/record".into();
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, _fake) = target_with_commands(&server, f, luka).await;
        server.reload_policies().await.unwrap();

        let mut screen = connect_shell(&mut server).await;
        screen.until("> ").await;
        screen.type_line(&target).await;
        // The visit ends rather than run unrecorded, and the shell with
        // it: the channel closes without the entered-target greeting.
        screen.until_closed().await;
        assert!(
            !screen.text.contains("Type help to list commands"),
            "the visit never started; screen:\n{}",
            screen.text
        );
    }

    /// The mode: every line then runs inside one become on the target, a
    /// `cd` query included; `become` alone says who is at the prompt; a
    /// command that does not name the user is refused here; `exit` is back
    /// to the binding user, with no probe, in the directory the mode was
    /// entered from.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_become_mode_runs_every_line_as_the_user() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) =
            target_with(&server, f, luka, BECOME_CONFIG, Some(BecomeMethod::Sudo)).await;
        server.reload_policies().await.unwrap();

        let mut a = connect_shell(&mut server).await;
        a.until("> ").await;
        a.type_line(&target).await;
        let p = |user: &str| format!("{user}@{target}\x1b[96m> ");
        let f = |user: &str, code: u32| format!("{user}@{target} \x1b[91m[{code}]\x1b[96m> ");
        a.until(&p("root")).await;

        a.type_line("whoami").await;
        a.until("root\r\n").await;
        a.until(&p("root")).await;
        a.type_line("cd /srv").await;
        a.until(&p("root")).await;
        a.type_line("df").await;
        a.until("disk\r\n").await;
        a.until(&p("root")).await;
        a.type_line("become").await; // alone: who
        a.until("root\r\n").await;
        a.until(&p("root")).await;
        a.type_line("become oper").await; // the probe, then the switch
        a.until(&p("oper")).await;
        a.type_line("become").await;
        a.until("oper\r\n").await;
        a.until(&p("oper")).await;
        // The user at the prompt again: nothing happens, and no probe.
        a.type_line("become oper").await;
        a.until(&p("oper")).await;
        a.type_line("whoami").await;
        a.until("oper\r\n").await;
        a.until(&p("oper")).await;
        a.type_line("cd /var/log").await; // the wrapped cd query
        a.until(&p("oper")).await;
        // `df` names no user: at the binding prompt it runs as the binding
        // user; in the mode it is refused here, and nothing reaches the target.
        a.type_line("df").await;
        a.until("df: runs as root").await;
        a.until(&f("oper", 126)).await;
        a.type_line("become nobody").await;
        a.until("nobody: cannot become here; available: dev, oper, root")
            .await;
        a.until(&f("oper", 126)).await;
        a.type_line("become 'oper; id'").await;
        a.until("Usage: become [USER]").await;
        a.until(&f("oper", 2)).await;
        a.type_line("exit").await; // back: no probe, `/srv` as it was left
        a.until(&p("root")).await;
        a.type_line("pwd").await;
        a.until("/srv\r\n").await;
        a.until(&p("root")).await;
        a.type_line("df").await;
        a.until("disk\r\n").await;
        a.until(&p("root")).await;
        // The other way back is `become` naming the binding user: the same
        // return, no probe.
        a.type_line("become oper").await;
        a.until(&p("oper")).await;
        a.type_line("become root").await;
        a.until(&p("root")).await;
        a.type_line("pwd").await;
        a.until("/srv\r\n").await;
        a.until(&p("root")).await;
        // Naming the user at the prompt does nothing.
        a.type_line("become root").await;
        a.until(&p("root")).await;

        assert_eq!(
            execs(&fake),
            [
                PROBE.to_owned(),
                "cd -- '/home/u' || exit 125; /usr/bin/whoami".to_owned(),
                "cd -- '/home/u' && cd -- '/srv' && pwd -P".to_owned(),
                "cd -- '/srv' || exit 125; /usr/bin/df -h".to_owned(),
                in_become(SWITCH, Some("oper"), Some(BecomeMethod::Sudo)),
                "cd -- '/home/oper' || exit 125; sudo -n -u oper -- /bin/sh -c '/usr/bin/whoami'".to_owned(),
                "sudo -n -u oper -- /bin/sh -c 'cd -- '\\''/home/oper'\\'' && cd -- '\\''/var/log'\\'' && pwd -P'".to_owned(),
                "cd -- '/srv' || exit 125; /usr/bin/df -h".to_owned(),
                in_become(SWITCH, Some("oper"), Some(BecomeMethod::Sudo)),
            ]
        );
        // The row of a run in the mode keeps the binding's label and the
        // line as typed, and names the become in its command.
        let rows = run_rows(&mut server, luka, 4).await;
        let whoami = rows
            .iter()
            .find(|r| r.contains("sudo -n -u oper -- /bin/sh -c '/usr/bin/whoami'"))
            .unwrap();
        assert!(
            whoami.contains(&format!("\"target\":\"root@{target}(")),
            "{whoami}"
        );
        assert!(whoami.contains("\"line\":\"whoami\""), "{whoami}");
        assert!(
            rows.iter().any(|r| r
                .contains("\"command\":\"cd -- '/home/u' || exit 125; /usr/bin/whoami\"")),
            "{rows:?}"
        );
        assert!(
            denied_row(&mut server, luka, "df")
                .await
                .contains(r#""reason":"not_as_user""#)
        );
        assert!(
            denied_row(&mut server, luka, "become nobody")
                .await
                .contains(r#""reason":"become_not_allowed""#)
        );
        assert!(
            denied_row(&mut server, luka, "become 'oper; id'")
                .await
                .contains(r#""reason":"bad_usage""#)
        );
        // The switches and `exit` write no row.
        assert_eq!(denied_rows(&mut server, luka).await.len(), 3);

        a.type_line("exit").await;
        a.until("> ").await;
        a.type_line("exit").await;
        a.until_closed().await;
    }

    /// Ctrl-D is `exit`: in a mode, back to the binding user — no probe,
    /// the directory put back — and only out of the target at the binding
    /// prompt, then out of the shell at `>`.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn ctrl_d_in_a_become_mode_returns_to_the_binding_user() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) =
            target_with(&server, f, luka, BECOME_CONFIG, Some(BecomeMethod::Sudo)).await;
        server.reload_policies().await.unwrap();

        let mut a = connect_shell(&mut server).await;
        a.until("> ").await;
        a.type_line(&target).await;
        let p = |user: &str| format!("{user}@{target}\x1b[96m> ");
        a.until(&p("root")).await;
        a.type_line("cd /srv").await;
        a.until(&p("root")).await;
        a.type_line("become oper").await; // the probe, then the switch
        a.until(&p("oper")).await;

        a.ctrl_d().await; // back, as `exit` is: no probe, `/srv` as it was left
        a.until(&p("root")).await;
        a.type_line("pwd").await;
        a.until("/srv\r\n").await;
        a.until(&p("root")).await;
        a.type_line("whoami").await;
        a.until("root\r\n").await;
        a.until(&p("root")).await;

        assert_eq!(
            execs(&fake),
            [
                PROBE.to_owned(),
                "cd -- '/home/u' && cd -- '/srv' && pwd -P".to_owned(),
                in_become(SWITCH, Some("oper"), Some(BecomeMethod::Sudo)),
                "cd -- '/srv' || exit 125; /usr/bin/whoami".to_owned(),
            ]
        );
        assert!(denied_rows(&mut server, luka).await.is_empty());

        // At the binding prompt, Ctrl-D leaves the target; at `>`, the shell.
        // The wait is for the top prompt itself — its `> ` comes straight
        // after the green, with no name before it — since a visit's prompt
        // holds `> ` too, and a Ctrl-D sent before the next prompt reads is
        // read into the same batch as the one before it, and dropped with it.
        a.ctrl_d().await;
        a.until(TOP_PROMPT).await;
        a.ctrl_d().await;
        a.until_closed().await;
    }

    /// A binding with the `su` method sends the `su` form: the probe and
    /// every line. A user the target refuses leaves the mode as it was,
    /// with the target's words, and writes no row.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_su_binding_sends_the_su_form() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) =
            target_with(&server, f, luka, BECOME_CONFIG, Some(BecomeMethod::Su)).await;
        server.reload_policies().await.unwrap();

        let mut a = connect_shell(&mut server).await;
        a.until("> ").await;
        a.type_line(&target).await;
        let p = |user: &str| format!("{user}@{target}\x1b[96m> ");
        let f = |user: &str, code: u32| format!("{user}@{target} \x1b[91m[{code}]\x1b[96m> ");
        a.until(&p("root")).await;

        a.type_line("become oper").await;
        a.until(&p("oper")).await;
        a.type_line("whoami").await;
        a.until("oper\r\n").await;
        a.until(&p("oper")).await;
        a.type_line("become dev").await; // the fake knows no home for dev
        a.until("su: user dev does not exist").await;
        a.until(&f("oper", 1)).await;
        a.type_line("whoami").await; // still oper
        a.until("oper\r\n").await;
        a.until(&p("oper")).await;

        let execs = execs(&fake);
        for want in [
            in_become(SWITCH, Some("oper"), Some(BecomeMethod::Su)),
            "cd -- '/home/oper' || exit 125; su oper -c '/bin/sh -c '\\''/usr/bin/whoami'\\'''"
                .to_owned(),
            in_become(SWITCH, Some("dev"), Some(BecomeMethod::Su)),
        ] {
            assert!(execs.contains(&want.to_owned()), "{want:?}: {execs:?}");
        }
        assert!(
            !denied_rows(&mut server, luka)
                .await
                .iter()
                .any(|r| r.contains("\"line\":\"become dev\""))
        );

        a.type_line("exit").await;
        a.until(&p("root")).await;
        a.type_line("exit").await;
        a.until("> ").await;
        a.type_line("exit").await;
        a.until_closed().await;
    }

    /// A binding with no become method: `become` is refused here, with a
    /// row, and the target is not asked.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_binding_without_a_method_refuses_become_and_the_target_is_not_asked() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) = target_with(&server, f, luka, BECOME_CONFIG, None).await;
        server.reload_policies().await.unwrap();

        let mut a = connect_shell(&mut server).await;
        a.until("> ").await;
        a.type_line(&target).await;
        let f = |user: &str, code: u32| format!("{user}@{target} \x1b[91m[{code}]\x1b[96m> ");
        a.until(&format!("root@{target}\x1b[96m> ")).await;

        a.type_line("become oper").await;
        a.until("Become is not enabled here").await;
        a.until(&f("root", 126)).await;
        assert!(
            denied_row(&mut server, luka, "become oper")
                .await
                .contains(r#""reason":"become_blocked""#)
        );
        assert_eq!(execs(&fake), [PROBE.to_owned()]);

        a.type_line("exit").await;
        a.until("> ").await;
        a.type_line("exit").await;
        a.until_closed().await;
    }

    /// No granted command names another user: `become` is refused here, with
    /// a row, and the target is not asked.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_user_no_command_names_is_refused_here() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) = target_with(&server, f, luka, CONFIG, Some(BecomeMethod::Sudo)).await;
        server.reload_policies().await.unwrap();

        let mut a = connect_shell(&mut server).await;
        a.until("> ").await;
        a.type_line(&target).await;
        let f = |user: &str, code: u32| format!("{user}@{target} \x1b[91m[{code}]\x1b[96m> ");
        a.until(&format!("root@{target}\x1b[96m> ")).await;

        a.type_line("become oper").await;
        a.until("oper: cannot become here; no command names another user")
            .await;
        a.until(&f("root", 126)).await;
        assert!(
            denied_row(&mut server, luka, "become oper")
                .await
                .contains(r#""reason":"become_not_allowed""#)
        );
        assert_eq!(execs(&fake), [PROBE.to_owned()]);

        a.type_line("exit").await;
        a.until("> ").await;
        a.type_line("exit").await;
        a.until_closed().await;
    }

    /// A directory deleted while in the mode is the one `exit` returns to:
    /// nothing is asked on the way back, and the next run finds it gone.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_directory_deleted_while_become_tells_its_story_on_return() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) =
            target_with(&server, f, luka, BECOME_CONFIG, Some(BecomeMethod::Sudo)).await;
        server.reload_policies().await.unwrap();

        let mut a = connect_shell(&mut server).await;
        a.until("> ").await;
        a.type_line(&target).await;
        let p = |user: &str| format!("{user}@{target}\x1b[96m> ");
        let f = |user: &str, code: u32| format!("{user}@{target} \x1b[91m[{code}]\x1b[96m> ");
        a.until(&p("root")).await;

        a.type_line("cd /var/log/gone").await;
        a.until(&p("root")).await;
        a.type_line("become oper").await;
        a.until(&p("oper")).await;
        a.type_line("rmdir").await; // removes the directory the mode was entered from
        a.until(&p("oper")).await;
        a.type_line("exit").await; // back in it, no probe
        a.until(&p("root")).await;
        a.type_line("df").await;
        a.until("no longer exists").await;
        a.until(&f("root", 1)).await;

        let execs = execs(&fake);
        assert!(
            execs.contains(&"cd -- '/var/log/gone' || exit 125; /usr/bin/df -h".to_owned()),
            "{execs:?}"
        );
        // The vanished-directory check, asked unwrapped.
        assert!(
            execs.contains(&"cd -- '/var/log/gone' && pwd -P".to_owned()),
            "{execs:?}"
        );

        a.type_line("exit").await;
        a.until("> ").await;
        a.type_line("exit").await;
        a.until_closed().await;
    }

    /// `rjobs` lists a run in the mode under the user it runs as, and its
    /// row's command names the become.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_run_in_the_mode_is_listed_under_that_user() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, _fake) =
            target_with(&server, f, luka, BECOME_CONFIG, Some(BecomeMethod::Sudo)).await;
        server.reload_policies().await.unwrap();

        let mut a = connect_shell(&mut server).await;
        a.until("> ").await;
        a.type_line(&target).await;
        let p = |user: &str| format!("{user}@{target}\x1b[96m> ");
        a.until(&p("root")).await;
        a.type_line("become oper").await;
        a.until(&p("oper")).await;
        a.type_line("hang").await;
        tokio::time::sleep(Duration::from_millis(300)).await;

        let mut b = connect_shell(&mut server).await; // a second ssh, same user
        b.until("> ").await;
        b.type_line("rjobs").await; // at the top prompt
        b.until("hang").await;
        assert!(b.text.contains(&format!("oper@{target}")), "{}", b.text);

        b.type_line("rkill 1").await;
        a.until("Stopped").await; // session 1 is freed
        assert!(
            ran_row(&mut server, luka, "hang").await.contains(
                "\"command\":\"cd -- '/home/oper' || exit 125; sudo -n -u oper -- /bin/sh -c '/bin/hang'\""
            )
        );

        b.type_line("exit").await;
        b.until_closed().await;
        a.type_line("exit").await;
        a.until(&p("root")).await;
        a.type_line("exit").await;
        a.until("> ").await;
        a.type_line("exit").await;
        a.until_closed().await;
    }

    /// What the target says of itself when the shell enters it: the
    /// directory, then `$HOME`, `$SHELL`, `$LANG` and `$PATH`, one per line.
    /// Only the directory is required; a value the target did not set is empty
    /// and read as `None`.
    #[test]
    fn the_entry_probe_reads_the_directory_then_the_environment() {
        assert_eq!(
            PROBE,
            r#"pwd -P; echo "$HOME"; echo "$SHELL"; echo "$LANG"; echo "$PATH""#
        );
        assert_eq!(
            landing(
                &Outcome::Exited(0),
                b"/home/u\n/root\n/bin/bash\nen_US.UTF-8\n/usr/bin:/bin\n"
            ),
            Some(Landing {
                dir: "/home/u".into(),
                home: Some("/root".into()),
                shell: Some("/bin/bash".into()),
                lang: Some("en_US.UTF-8".into()),
                path: Some("/usr/bin:/bin".into()),
            })
        );
        // Unset variables come back empty: known, and not set.
        assert_eq!(
            landing(&Outcome::Exited(0), b"/\n\n\n\n\n"),
            Some(Landing {
                dir: "/".into(),
                home: None,
                shell: None,
                lang: None,
                path: None,
            })
        );
        // Short answers still give the directory.
        assert_eq!(
            landing(&Outcome::Exited(0), b"/home/u\n"),
            Some(Landing {
                dir: "/home/u".into(),
                home: None,
                shell: None,
                lang: None,
                path: None,
            })
        );
        // Not a directory first, or not a clean exit: nothing.
        assert_eq!(landing(&Outcome::Exited(0), b"bash\n"), None);
        assert_eq!(landing(&Outcome::Exited(0), b"home/u\n"), None);
        assert_eq!(landing(&Outcome::Exited(1), b"/home/u\n"), None);
        assert_eq!(landing(&Outcome::Closed, b"/home/u\n"), None);
    }

    /// The login shell has to be able to run `sh -c` lines: `sh`, `bash`,
    /// `zsh` and `dash` are the ones known to, by the name they are called
    /// by.
    #[test]
    fn only_sh_bash_zsh_and_dash_run_lines() {
        for shell in [
            "/bin/sh",
            "/bin/bash",
            "/usr/local/bin/zsh",
            "sh",
            "/bin/dash",
        ] {
            assert!(runs_lines(Some(shell)), "{shell}");
        }
        for shell in [
            "/bin/ksh",
            "/bin/csh",
            "/bin/fish",
            "/sbin/nologin",
            "",
            "/bin/bashx",
        ] {
            assert!(!runs_lines(Some(shell)), "{shell:?}");
        }
        assert!(!runs_lines(None));
    }

    /// The entry probe is one exec asking for the directory, `$HOME`,
    /// `$SHELL`, `$LANG` and `$PATH`: the directory is where the visit
    /// starts, and
    /// the rest is logged. `sh`, `bash` and `zsh` all get in.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn the_entry_probe_asks_for_the_login_shell_home_and_lang() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) = target_with(&server, f, luka, CONFIG, None).await;
        server.reload_policies().await.unwrap();

        let mut a = connect_shell(&mut server).await;
        a.until("> ").await;
        let mut want = Vec::new();
        for shell in [None, Some("/bin/sh"), Some("/bin/zsh"), Some("/bin/dash")] {
            *fake.shell.lock().unwrap() = shell.map(str::to_owned);
            a.type_line(&target).await;
            a.until(&format!("root@{target}\x1b[96m> ")).await;
            // The visit starts in the directory the probe named.
            a.type_line("pwd").await;
            a.until("/home/u\r\n").await;
            a.type_line("exit").await;
            a.until(TOP_PROMPT).await;
            want.push(PROBE.to_owned());
        }
        a.type_line("exit").await;
        a.until_closed().await;
        assert_eq!(execs(&fake), want);
    }

    /// A login shell that cannot run `sh -c` lines is refused by name, the
    /// target is asked nothing more, and the user stays at `>`. A shell
    /// the target did not set is refused the same way, as unset.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_login_shell_that_cannot_run_lines_is_refused() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) = target_with(&server, f, luka, CONFIG, None).await;
        server.reload_policies().await.unwrap();

        let mut a = connect_shell(&mut server).await;
        a.until("> ").await;
        let mut want = Vec::new();
        for (shell, shown) in [("/bin/ksh", "/bin/ksh"), ("", "(unset)")] {
            *fake.shell.lock().unwrap() = Some(shell.to_owned());
            a.type_line(&target).await;
            a.until(&format!(
                "its login shell is {shown}, not sh, bash, zsh or dash"
            ))
            .await;
            // Back at `>` with nothing entered: no visit, no recording.
            a.until(TOP_PROMPT).await;
            assert!(!a.text.contains("Type help to list commands"));
            want.push(PROBE.to_owned());
        }
        a.type_line("exit").await;
        a.until_closed().await;
        assert_eq!(execs(&fake), want);
    }
    /// The switch probe is the entry probe after a bare `cd` to the
    /// become user's home, run inside the become.
    #[test]
    fn the_switch_probe_is_the_entry_probe_after_a_cd() {
        assert_eq!(
            SWITCH,
            concat!(
                "cd && ",
                "pwd -P; echo \"$HOME\"; echo \"$SHELL\"; echo \"$LANG\"; echo \"$PATH\""
            )
        );
        assert!(SWITCH.ends_with(PROBE));
    }

    /// A become user whose login shell cannot run `sh -c` lines is refused
    /// by name: the mode is not entered, the next line runs as the binding
    /// user, and the target is asked nothing more for the switch. As every
    /// refusal by the target, it writes no row.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_become_user_whose_shell_cannot_run_lines_is_refused() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) =
            target_with(&server, f, luka, BECOME_CONFIG, Some(BecomeMethod::Su)).await;
        fake.become_shells
            .lock()
            .unwrap()
            .insert("oper".into(), "/bin/ksh".into());
        server.reload_policies().await.unwrap();

        let mut a = connect_shell(&mut server).await;
        a.until("> ").await;
        a.type_line(&target).await;
        a.until(&format!("root@{target}\x1b[96m> ")).await;

        a.type_line("become oper").await;
        a.until("Cannot become oper: their login shell is /bin/ksh")
            .await;
        a.until(&format!("root@{target} \x1b[91m[1]\x1b[96m> "))
            .await;
        // Still the binding user.
        a.type_line("whoami").await;
        a.until("root\r\n").await;
        a.until(&format!("root@{target}\x1b[96m> ")).await;

        a.type_line("exit").await;
        a.until(TOP_PROMPT).await;
        a.type_line("exit").await;
        a.until_closed().await;

        assert_eq!(
            execs(&fake),
            [
                PROBE.to_owned(),
                in_become(SWITCH, Some("oper"), Some(BecomeMethod::Su)),
                "cd -- '/home/u' || exit 125; /usr/bin/whoami".to_owned(),
            ]
        );
        assert!(denied_rows(&mut server, luka).await.is_empty());
    }

    /// The entry probe failing with words on stderr shows them, as a
    /// become's does: the login did not land in a directory, and the
    /// target said why. Failing silently is still "cannot connect".
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_failed_entry_probe_shows_the_targets_words() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) = target_with(&server, f, luka, CONFIG, None).await;
        server.reload_policies().await.unwrap();

        let mut a = connect_shell(&mut server).await;
        a.until("> ").await;
        for (words, shown) in [
            (
                "/bin/sh: cd: can't cd to /gone\n",
                "/bin/sh: cd: can't cd to /gone",
            ),
            ("", "Cannot connect to"),
        ] {
            *fake.entry_failure.lock().unwrap() = Some(words.to_owned());
            a.type_line(&target).await;
            a.until(shown).await;
            // Back at `>`: no visit was started.
            a.until(TOP_PROMPT).await;
            assert!(!a.text.contains("Type help to list commands"));
        }
        a.type_line("exit").await;
        a.until_closed().await;
        assert_eq!(execs(&fake), [PROBE.to_owned(), PROBE.to_owned()]);
    }

    /// A Cisco target is entered without the entry probe, its pager is
    /// turned off once, and every line runs bare — no `cd`, no shell. What
    /// needs a host — `cd`, `pwd`, `become`, a chain, a command with a pipe
    /// flag, a pty, `stdin` or a become list — is refused on the bastion
    /// with its own row, and never reaches the device.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_cisco_switch_is_entered_without_a_probe_and_runs_bare_lines() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) =
            target_as(&server, f, luka, SWITCH_CONFIG, None, TargetKind::CiscoIos).await;
        server.reload_policies().await.unwrap();

        let mut a = connect_shell(&mut server).await;
        a.until("> ").await;
        a.type_line(&target).await;
        let prompt = format!("root@{target}\x1b[96m> ");
        a.until(&prompt).await;
        // In, and nothing was asked of the device yet.
        assert_eq!(execs(&fake), Vec::<String>::new());

        a.type_line("help").await;
        a.until("rjobs").await;
        a.until(&prompt).await;
        assert!(!a.text.contains("Change directory"), "{}", a.text);
        assert!(!a.text.contains("Switch to USER"), "{}", a.text);

        a.type_line("ver").await;
        a.until("show version\r\n").await;
        // The row is written once the run is over, before the next prompt:
        // typing before then hands the line to the running command.
        run_rows(&mut server, luka, 1).await;
        a.text.clear();
        a.at_prompt(&prompt).await;
        a.type_line("ver").await;
        a.until("show version\r\n").await;
        let rows = run_rows(&mut server, luka, 2).await;
        a.text.clear();
        a.until(&prompt).await;
        // The pager, once; then each line as it is.
        assert_eq!(
            execs(&fake),
            ["terminal length 0", "show version", "show version"]
        );
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert!(
            rows.iter()
                .all(|r| r.contains("\"command\":\"show version\"")),
            "{rows:?}"
        );

        // Refused here: code 2 in the prompt, nothing sent.
        for (line, what) in [
            ("cd /tmp", "cd"),
            ("cd", "cd"),
            ("pwd", "pwd"),
            ("become", "become"),
            ("help become", "become"),
            ("df | grep home", "|"),
            ("df && ver", "&&"),
            ("df || ver", "||"),
            ("df", "df"),
            ("ping 10.0.0.1", "ping"),
            ("top", "top"),
        ] {
            let before = execs(&fake).len();
            a.type_line(line).await;
            a.until(&format!("Not on a switch: {what}")).await;
            a.until("\x1b[91m[2]\x1b[96m> ").await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            let row = denied_row(&mut server, luka, line).await;
            assert!(
                row.contains("\"reason\":\"not_on_switch\""),
                "{line}: {row}"
            );
            assert_eq!(execs(&fake).len(), before, "{line}: {:?}", execs(&fake));
        }
        // A become list is refused by the reading before the switch is asked.
        a.type_line("becomes").await;
        a.until("becomes: runs as oper").await;
        a.until("\x1b[91m[126]\x1b[96m> ").await;
        assert_eq!(
            execs(&fake).len(),
            3,
            "a refused line reached the device: {:?}",
            execs(&fake)
        );
    }

    /// Junos pages nothing before a command, and each line carries `| no-more`.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_junos_line_carries_no_more() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) = target_as(
            &server,
            f,
            luka,
            SWITCH_CONFIG,
            None,
            TargetKind::JuniperJunos,
        )
        .await;
        server.reload_policies().await.unwrap();

        let mut a = connect_shell(&mut server).await;
        a.until("> ").await;
        a.type_line(&target).await;
        let prompt = format!("root@{target}\x1b[96m> ");
        a.at_prompt(&prompt).await;
        a.type_line("ver").await;
        a.until("show version | no-more\r\n").await;
        a.until(&prompt).await;
        assert_eq!(execs(&fake), ["show version | no-more"]);
    }

    /// The job table works on a switch: a hanging line is listed and stopped
    /// from a second session, and its row says so.
    #[tokio::test]
    #[serial(limited_shell)]
    async fn a_hanging_switch_command_is_listed_and_killed() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) =
            target_as(&server, f, luka, SWITCH_CONFIG, None, TargetKind::HuaweiVrp).await;
        server.reload_policies().await.unwrap();

        let mut a = connect_shell(&mut server).await;
        a.until("> ").await;
        a.type_line(&target).await;
        let prompt = format!("root@{target}\x1b[96m> ");
        a.at_prompt(&prompt).await;
        a.type_line("hang").await;
        // The pager first, then the line: the job is listed once it runs.
        let hang = async {
            while execs(&fake).last().map(String::as_str) != Some("hang") {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), hang)
            .await
            .expect("the line reached the device");

        let mut b = connect_shell(&mut server).await;
        b.until("> ").await;
        b.type_line("rjobs").await;
        b.until("hang").await;
        b.type_line("rkill 1").await;
        a.until("Stopped").await;
        a.until(&prompt).await;
        assert_eq!(execs(&fake), ["screen-length disable", "hang"]);
        let row = ran_row(&mut server, luka, "hang").await;
        assert!(row.contains("\"killed\":true"), "{row}");
    }

    /// The set the completion tests grant: a `systemctl` whose unit slot has
    /// a `complete`, and a `cat` whose file slot lists the directory.
    const COMPLETION_CONFIG: &str = r#"{"types":{"paths":{"home":"/home/u(/.*)?"}},"commands":[
        {"alias":"systemctl","exec":"/usr/bin/systemctl {{args}}","argsList":[
            "show {{name:unit::unit}}", "restart {{name:unit::unit}}",
            "status {{name:unit::unit}}"], "options":["--user"],
            "complete":{"unit":"/bin/units"},"description":"Controls systemd"},
        {"alias":"cat","exec":"/usr/bin/cat {{args}}","argsList":["{{path:FILE}}"],
            "description":"Shows a file"},
        {"alias":"dff","exec":"/usr/bin/df {{args}}","argsList":["{{name:NAME::p}}","-h {{name:NAME::q}}"],
            "complete":{"p":"echo asdf"}},
        {"alias":"dummy","exec":"/usr/bin/dummy {{args}}",
            "argsList":["{{name:NAME::p}}/etc/{{name:conf}}/sys","-h {{name:NAME::q}}"],
            "complete":{"p":"echo zz"}}
    ],"cd":["/var/log(/.*)?"]}"#;

    #[tokio::test]
    #[serial(limited_shell)]
    async fn tab_completes_from_the_sets_and_from_the_target() {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let mut server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        let (target, fake) = target_tuned(
            &server,
            f,
            luka,
            COMPLETION_CONFIG,
            None,
            TargetKind::Linux,
            |t| {
                *t.listing.lock().unwrap() = vec!["bin/".to_owned(), "notes.txt".to_owned()];
                t.complete.lock().unwrap().insert(
                    "/bin/units".to_owned(),
                    "sshd.service\nnginx.service\n".to_owned(),
                );
                t.complete
                    .lock()
                    .unwrap()
                    .insert("echo asdf".to_owned(), "asdf\n".to_owned());
            },
        )
        .await;
        server.reload_policies().await.unwrap();

        let mut screen = connect_shell(&mut server).await;
        screen.until("> ").await;
        screen.type_line(&target).await;
        let prompt = format!("root@{target}\x1b[96m> ");
        screen.at_prompt(&prompt).await;

        // After `systemctl`, Tab offers the set's own words — and asks the
        // target nothing.
        screen.text.clear();
        screen.channel.data(&b"systemctl \t"[..]).await.unwrap();
        screen.until("restart").await;
        screen.until("status").await;
        assert!(queries(&fake).is_empty(), "{:?}", execs(&fake));
        screen.ctrl_c().await;
        screen.at_prompt(&prompt).await;

        // After `systemctl show`, the menu names what the `complete` lists:
        // one exec, the line's own shape, and no audit row for it.
        screen.text.clear();
        screen
            .channel
            .data(&b"systemctl show \t"[..])
            .await
            .unwrap();
        screen.until("sshd.service").await;
        screen.until("nginx.service").await;
        let asked = async {
            while queries(&fake).is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), asked)
            .await
            .expect("the query reached the target");
        assert_eq!(queries(&fake), ["cd -- '/home/u' || exit 125; /bin/units"]);
        let rows: Vec<String> = server
            .db_repository()
            .list_logs()
            .await
            .unwrap()
            .into_iter()
            .filter(|l| l.user_id == luka && l.log_type == EventKind::Command)
            .map(|l| l.detail)
            .filter(|d| d.contains("command_ran") || d.contains("command_denied"))
            .collect();
        assert!(rows.is_empty(), "{rows:?}");
        screen.ctrl_c().await;
        screen.at_prompt(&prompt).await;

        // A literal beside a query: the menu waits for the answer, then
        // shows both.
        screen.text.clear();
        screen.channel.data(&b"dff \t"[..]).await.unwrap();
        screen.until("asdf").await;
        screen.until("-h").await;
        screen.ctrl_c().await;
        screen.at_prompt(&prompt).await;

        // Typed into the literal after a mixed word's second slot, Tab
        // finishes the word — and offers neither the first slot's answer
        // nor the other template's `-h`, which matches nothing of it.
        screen.text.clear();
        screen
            .channel
            .data(&b"dummy asdf/etc/dd/\t"[..])
            .await
            .unwrap();
        screen.until("asdf/etc/dd/sys").await;
        assert!(!screen.text.contains("-h"), "{:?}", screen.text);
        screen.ctrl_c().await;
        screen.at_prompt(&prompt).await;

        // A set saved while the prompt sat open is what the next Tab
        // completes from, with no line run in between.
        let mut set = server
            .db_repository()
            .list_command_sets(true)
            .await
            .unwrap()
            .into_iter()
            .find(|s| s.name == "ops")
            .unwrap();
        set.config = COMPLETION_CONFIG.replace(
            "\"complete\":{\"p\":\"echo asdf\"}",
            "\"complete\":{\"p\":\"echo asdf\",\"q\":\"echo 1234\"}",
        );
        assert!(set.config.contains("echo 1234"));
        server
            .db_repository()
            .update_command_set(command_set::ActiveModel {
                id: Set(set.id),
                name: Set(set.name),
                config: Set(set.config),
                is_active: Set(true),
                updated_by: Set(set.updated_by),
                ..Default::default()
            })
            .await
            .unwrap();
        server.reload_policies().await.unwrap();
        fake.complete
            .lock()
            .unwrap()
            .insert("echo 1234".to_owned(), "1234\n".to_owned());
        screen.text.clear();
        screen.channel.data(&b"dff -h \t"[..]).await.unwrap();
        screen.until("1234").await;
        screen.ctrl_c().await;
        screen.at_prompt(&prompt).await;

        // `cd` + Tab lists the directory, asked for once however many Tabs.
        screen.text.clear();
        screen.channel.data(&b"cd \t"[..]).await.unwrap();
        screen.until("notes.txt").await;
        // The two `complete` queries above, then the listing.
        let asked = async {
            while queries(&fake).len() < 5 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), asked)
            .await
            .expect("the listing reached the target");
        screen.channel.data(&b"\t"[..]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            queries(&fake),
            [
                "cd -- '/home/u' || exit 125; /bin/units",
                "cd -- '/home/u' || exit 125; echo asdf",
                "cd -- '/home/u' || exit 125; echo zz",
                "cd -- '/home/u' || exit 125; echo 1234",
                "cd -- '/home/u' || exit 125; ls -1Ap",
            ]
        );
        screen.ctrl_c().await;
        screen.at_prompt(&prompt).await;

        // The listing is the visit's: the next prompt's Tab finds it
        // answered, and nothing new reaches the target.
        screen.ctrl_c().await;
        screen.at_prompt(&prompt).await;
        screen.text.clear();
        screen.channel.data(&b"cd \t"[..]).await.unwrap();
        screen.until("notes.txt").await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(queries(&fake).len(), 5, "{:?}", queries(&fake));
        screen.ctrl_c().await;
        screen.at_prompt(&prompt).await;
        screen.ctrl_d().await;
        screen.until("> ").await;
        screen.ctrl_d().await;
        screen.until_closed().await;
    }
}
