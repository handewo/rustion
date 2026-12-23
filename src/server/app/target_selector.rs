use super::PtyParams;
use crate::database::Uuid;
use crate::database::models::{HistoryScope, TargetSecretName};
use crate::server::app::NextApplication;
use crate::server::app::error::AppError;
use bytes::Bytes;
use crossterm::event::SenderWriter;
use log::{debug, trace, warn};
use reedline::{
    ColumnarMenu, DefaultPrompt, DefaultPromptSegment, Emacs, ExampleHighlighter, MenuBuilder,
    Reedline, ReedlineMenu, Signal, default_emacs_keybindings,
};
use reedline::{KeyCode, KeyModifiers, Keybindings, ReedlineEvent};
use russh::ChannelId;
use russh::server as ru_server;
use tokio::sync::mpsc;

#[derive(Clone)]
enum TerminalStatus {
    SelectTarget,
    SelectUser,
    Connect,
    /// How the channel ends: the code is sent to the client before the
    /// close — 0 when the user leaves, 1 when the selector fails.
    Terminate(u32),
}

pub(crate) async fn shell_request<B>(
    select_target_name: Option<String>,
    params: PtyParams<B>,
    channel: ChannelId,
    session: &mut ru_server::Session,
) -> Result<(), AppError>
where
    B: 'static + crate::server::HandlerBackend + Send + Sync,
{
    let tr = params.lang.strings();
    let (handler_id, user_id, _, backend, tty, mut recv_from_tty, _, app_sender) = params.split();

    let mut allowed_targets = backend.list_targets_for_user(&user_id, true).await?;
    trace!(
        "[{}] list targets: {:?}",
        handler_id,
        allowed_targets.iter().map(|v| v.id).collect::<Vec<Uuid>>()
    );

    if let Some(t) = select_target_name {
        allowed_targets.retain(|target| target.target_name == t);
    }
    if allowed_targets.is_empty() {
        return Err(AppError::NoTargetAvailable);
    }

    let (send_status, mut recv_status) = mpsc::channel(1);

    let handle_prompt = session.handle();
    let handle_status = session.handle();

    let (send_to_session, mut recv_from_prompt) = mpsc::channel::<Bytes>(16);
    let send_to_session_from_tty = send_to_session.clone();

    let (tty, _) = tty.split();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                data = recv_from_prompt.recv() => {
                    match data {
                        Some(d) => {
                            if handle_prompt.data(channel, d).await.is_err() {
                                warn!("[{}] Fail to send data to session from prompt", handler_id);
                                break;
                            }
                        }
                        // Every sender is gone, so nothing more can arrive. Without a
                        // `break` the `select!` re-polls a closed channel, which returns
                        // `None` immediately and spins hot — measured at ~5.8M iterations
                        // in 200ms, i.e. a pinned core for the life of the process.
                        None => break,
                    }
                }
                status = recv_status.recv() => {
                    // `None` means the prompt task returned without sending a
                    // status, so `send_status` dropped: the prompt failed, not
                    // the user leaving. Same hot-spin risk as the data branch,
                    // and nobody else will close the channel, so do both.
                    let Some(s) = status else {
                        let _ = handle_status.exit_status_request(channel, 1).await;
                        if handle_status.close(channel).await.is_err() {
                            warn!("[{}] Fail to close channel", handler_id);
                        };
                        break;
                    };
                    match s {
                        TerminalStatus::SelectTarget | TerminalStatus::SelectUser => {}
                        // Not a teardown: the channel stays open and `connect_target`
                        // takes it over with its own handle. Still drain, because
                        // anything the prompt wrote last is buffered here and this task
                        // stops forwarding after the `break`, so nothing else would ever
                        // deliver it.
                        TerminalStatus::Connect => {
                            while let Ok(d) = recv_from_prompt.try_recv() {
                                if handle_prompt.data(channel, d).await.is_err() {
                                    break;
                                }
                            }
                            break;
                        }
                        TerminalStatus::Terminate(status) => {
                            // Reedline's output reaches `recv_from_prompt` through
                            // `SenderWriter`, whose `send().await` only waits for
                            // buffering, not for this task to consume it. Both branches
                            // are then ready at once and `select!` picks at random, so
                            // without this drain `close` below discards whatever the
                            // prompt wrote last. `try_recv`, not `recv`: the tty task
                            // still holds a `send_to_session` clone, so `recv` would wait
                            // for input that is not coming.
                            while let Ok(d) = recv_from_prompt.try_recv() {
                                if handle_prompt.data(channel, d).await.is_err() {
                                    break;
                                }
                            }
                            // The status goes before the close, as every
                            // application sends it — a channel closed without
                            // one reads to the client as failure.
                            let _ = handle_status.exit_status_request(channel, status).await;
                            if handle_status.close(channel).await.is_err() {
                                warn!("[{}] Fail to close channel", handler_id);
                            };
                            break;
                        }
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        while let Some(data) = recv_from_tty.recv().await {
            if send_to_session_from_tty.send(data).await.is_err() {
                debug!("[{}] Fail to send data to session from tty", handler_id);
                break;
            }
        }
    });

    tokio::spawn(async move {
        // TODO: Classify different target type in future
        let target_prompt = tr.select_target;
        let user_prompt = tr.select_target_user;
        let mut status = TerminalStatus::SelectTarget;
        let mut selected_target_name = String::new();

        let mut selected_target_secret_name = TargetSecretName::default();
        let backend = backend;
        let target_commands: Vec<String> = allowed_targets
            .iter()
            .map(|v| v.target_name.clone())
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();

        // init prompt
        let history = super::history::history(&backend, user_id, HistoryScope::Selector).await;

        let mut line_editor = Reedline::create(tty, SenderWriter::new(send_to_session.clone()))
            .with_quick_completions(true)
            .with_menu(ReedlineMenu::EngineCompleter(Box::new(
                ColumnarMenu::default().with_name("completion_menu"),
            )))
            .with_partial_completions(true)
            .with_history(history);

        let mut keybindings = default_emacs_keybindings();
        add_menu_keybindings(&mut keybindings);

        let edit_mode = Box::new(Emacs::new(keybindings));

        line_editor = line_editor.with_edit_mode(edit_mode);

        loop {
            match status {
                TerminalStatus::SelectTarget => {
                    if target_commands.len() == 1 {
                        status = TerminalStatus::SelectUser;
                        selected_target_name = target_commands.first().unwrap().clone();
                        continue;
                    }
                    let prompt = DefaultPrompt::new(
                        DefaultPromptSegment::Basic(target_prompt.to_string()),
                        DefaultPromptSegment::Empty,
                    );

                    let mut completer = Box::new(
                        crate::terminal::BastionCompleter::with_inclusions(&['-', '_'])
                            .set_min_word_len(0),
                    );
                    completer.insert(target_commands.clone());

                    line_editor = line_editor
                        .with_completer(completer)
                        .with_highlighter(Box::new(ExampleHighlighter::new(
                            target_commands.clone(),
                        )));
                    let sig = line_editor.read_line(&prompt).await;

                    match sig {
                        Ok(Signal::Success(p)) => {
                            if p.is_empty() {
                                continue;
                            }
                            if p.as_str() == "quit" || p.as_str() == "exit" {
                                status = TerminalStatus::Terminate(0);
                                continue;
                            }
                            if !target_commands.iter().any(|v| v == &p) {
                                status = TerminalStatus::SelectTarget;
                                if let Err(e) = send_to_session
                                    .send(crate::fill!(tr.no_such_target, name = p).into())
                                    .await
                                {
                                    warn!(
                                        "[{}] Fail to send data to channel from prompt: {}",
                                        handler_id, e
                                    );
                                    status = TerminalStatus::Terminate(1);
                                };
                                continue;
                            }
                            status = TerminalStatus::SelectUser;
                            selected_target_name = p;
                        }
                        Ok(Signal::CtrlC(_buf)) => {
                            continue;
                        }
                        Ok(Signal::CtrlD) => status = TerminalStatus::Terminate(0),
                        Ok(_) => unreachable!(),
                        Err(e) => {
                            warn!("[{}] Fail to get signal from prompt: {}", handler_id, e);
                            return;
                        }
                    }
                }
                TerminalStatus::SelectUser => {
                    let user_commands: Vec<String> = allowed_targets
                        .iter()
                        .filter(|v| v.target_name == selected_target_name)
                        .map(|v| v.secret_user.clone())
                        .collect::<std::collections::HashSet<_>>()
                        .into_iter()
                        .collect();

                    if user_commands.len() == 1 {
                        selected_target_secret_name = allowed_targets
                            .iter()
                            .find(|v| {
                                &v.secret_user == user_commands.first().unwrap()
                                    && v.target_name == selected_target_name
                            })
                            .unwrap_or_else(|| panic!("[{}] secret must exist", handler_id))
                            .clone();
                        status = TerminalStatus::Connect;
                        continue;
                    }

                    let prompt = DefaultPrompt::new(
                        DefaultPromptSegment::Basic(user_prompt.to_string()),
                        DefaultPromptSegment::Empty,
                    );

                    let mut completer = Box::new(
                        crate::terminal::BastionCompleter::with_inclusions(&['-', '_'])
                            .set_min_word_len(0),
                    );
                    completer.insert(user_commands.clone());

                    line_editor = line_editor
                        .with_completer(completer)
                        .with_highlighter(Box::new(ExampleHighlighter::new(user_commands.clone())));

                    let sig = line_editor.read_line(&prompt).await;

                    match sig {
                        Ok(Signal::Success(p)) => {
                            if p.is_empty() {
                                continue;
                            }
                            if p.as_str() == "quit" || p.as_str() == "exit" {
                                status = TerminalStatus::Terminate(0);
                                continue;
                            }
                            if !user_commands.iter().any(|v| v == &p) {
                                status = TerminalStatus::SelectUser;
                                if let Err(e) = send_to_session
                                    .send(crate::fill!(tr.no_such_target_user, name = p).into())
                                    .await
                                {
                                    warn!(
                                        "[{}] Fail to send data to channel from prompt: {}",
                                        handler_id, e
                                    );
                                    status = TerminalStatus::Terminate(1);
                                };
                                continue;
                            }
                            let target_secret_name = allowed_targets
                                .iter()
                                .find(|v| {
                                    v.secret_user == p && v.target_name == selected_target_name
                                })
                                .unwrap_or_else(|| panic!("[{}] secret should exist", handler_id))
                                .clone();

                            selected_target_secret_name = target_secret_name;
                            status = TerminalStatus::Connect;
                        }
                        Ok(Signal::CtrlC(_buf)) => {
                            continue;
                        }
                        Ok(Signal::CtrlD) => {
                            status = TerminalStatus::SelectTarget;
                            if allowed_targets
                                .iter()
                                .map(|v| v.target_id)
                                .collect::<std::collections::HashSet<_>>()
                                .len()
                                == 1
                            {
                                status = TerminalStatus::Terminate(0);
                            }
                        }
                        Ok(_) => unreachable!(),
                        Err(e) => {
                            warn!("[{}] Fail to get signal from prompt: {}", handler_id, e);
                            return;
                        }
                    }
                }
                TerminalStatus::Terminate(_) => {
                    if let Err(e) = send_status.send(status).await {
                        warn!("[{}] Fail to send status: {}", handler_id, e);
                    };
                    return;
                }
                TerminalStatus::Connect => {
                    break;
                }
            }
        }

        let target_id = if let Some(ts) = allowed_targets
            .iter()
            .find(|v| v.id == selected_target_secret_name.id)
        {
            ts.target_id
        } else {
            Uuid::default()
        };
        let target = match backend
            .db_repository()
            .get_target_by_id(target_id, true)
            .await
        {
            Ok(t) => t,
            Err(e) => {
                warn!("[{}] Fail to get target: {}", handler_id, e);
                status = TerminalStatus::Terminate(1);
                if let Err(e) = send_status.send(status).await {
                    warn!("[{}] Fail to send status: {}", handler_id, e);
                };
                return;
            }
        };

        let next_app = if let Some(target) = target {
            NextApplication::ConnectTargetShell(Box::new((target, selected_target_secret_name)))
        } else {
            warn!("[{}] Target: [{}] not found", handler_id, target_id);
            NextApplication::None
        };
        if app_sender.send((channel, next_app)).await.is_err() {
            status = TerminalStatus::Terminate(1);
        }
        if let Err(e) = send_status.send(status).await {
            warn!("[{}] Fail to send status: {}", handler_id, e);
        };
    });
    Ok(())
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

#[cfg(test)]
mod tests {
    use crate::config::Config;
    use crate::database::Uuid;
    use crate::database::common::InternalUuids;
    use crate::database::entity::target::TargetKind;
    use crate::database::entity::{casbin_name, casbin_rule, secret, target, target_secret};
    use crate::database::fixture::{self, LUKA, PASSWORD};
    use crate::database::models::{NamePtype, Ptype};
    use crate::server::{BastionServer, HandlerBackend};
    use russh::keys::{Algorithm, PrivateKey, PublicKeyOrCertificate};
    use russh::{ChannelMsg, client as ru_client, server as ru_server};
    use sea_orm::ActiveValue::Set;
    use std::sync::Arc;
    use std::time::Duration;

    /// A `p` rule: `user` may act `v2` on `v1` (a binding).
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

    /// Two targets `user` can see, so the selector shows its prompt instead
    /// of connecting at once. They are never reached: the tests leave before
    /// choosing one.
    async fn two_targets(server: &BastionServer, f: &fixture::Fixture, user: Uuid) {
        let repo = server.db_repository();
        for i in 0..2 {
            let t = repo
                .create_target(target::ActiveModel {
                    id: Set(Uuid::now_v7()),
                    name: Set(format!("sel-{i}")),
                    hostname: Set("127.0.0.1".into()),
                    port: Set(1),
                    server_public_key: Set(String::new()),
                    kind: Set(TargetKind::Linux),
                    is_active: Set(true),
                    updated_by: Set(f.admin_id),
                    ..Default::default()
                })
                .await
                .expect("target");
            let s = repo
                .create_secret(secret::ActiveModel {
                    id: Set(Uuid::now_v7()),
                    name: Set(format!("sel-secret-{i}")),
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
                    updated_by: Set(f.admin_id),
                    ..Default::default()
                })
                .await
                .expect("binding")
                .id;
            policy(
                server,
                f.admin_id,
                user,
                binding,
                InternalUuids::get().act_login,
            )
            .await;
        }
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

        /// The status the server reports for the channel, waiting for it to
        /// close if it closes first without one.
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

        async fn type_line(&mut self, line: &str) {
            self.text.clear();
            self.channel
                .data(format!("{line}\r").as_bytes())
                .await
                .unwrap();
        }
    }

    /// A client logged in under its plain name — the target selector — with
    /// a pty and the shell asked for, and the screen it is shown.
    async fn connect_selector(server: &mut BastionServer) -> Screen {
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
            .authenticate_password(LUKA.to_string(), PASSWORD)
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

    struct AnyHostKey;

    impl ru_client::Handler for AnyHostKey {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// The server and the database it answers from, for two targets `user`
    /// can see, so the selector shows its prompt instead of connecting at
    /// once. The targets are never reached: the tests leave before choosing
    /// one. The `TestDb` is returned because it owns the temp directory —
    /// the server's pool opens connections lazily, and one opened after the
    /// directory is gone takes the handler down with it.
    async fn server_with_two_targets() -> (BastionServer, fixture::TestDb) {
        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        config.reuse_target_connection = false;
        let server = BastionServer::with_config(config).await.expect("server");
        let f = &db.fixture;
        let luka = f.user(LUKA);
        grant_login(&server, f, luka).await;
        two_targets(&server, f, luka).await;
        server.reload_policies().await.unwrap();
        (server, db)
    }

    /// `exit` leaves the selector and reports status 0, so `ssh` itself
    /// exits 0; a channel closed without a status reads as failure.
    #[tokio::test]
    async fn a_typed_exit_reports_zero() {
        let (mut server, _db) = server_with_two_targets().await;
        let mut screen = connect_selector(&mut server).await;

        screen.until("Select target").await;
        screen.until("\x1b[96m> ").await;
        screen.type_line("exit").await;
        assert_eq!(screen.exit_status().await, Some(0));
    }

    /// Ctrl+D at the prompt leaves the selector the same way `exit` does.
    #[tokio::test]
    async fn ctrl_d_reports_zero() {
        let (mut server, _db) = server_with_two_targets().await;
        let mut screen = connect_selector(&mut server).await;

        screen.until("\x1b[96m> ").await;
        screen.channel.data(&b"\x04"[..]).await.unwrap();
        assert_eq!(screen.exit_status().await, Some(0));
    }
}
