use super::super::error::AdminError;
use super::super::validate::describe;
use crate::database::Uuid;
use crate::database::models::{BecomeMethod, SecretInfo, TargetInfo};
use crate::server::event_log::{Audit, EventLogger, labelled};
use crate::server::widgets::{
    AdminTable, DisplayMode, FieldsToArray, Help, Strings, TableData, Theme,
};
use crate::server::widgets::{Message, centered_area, pane_block, render_message_popup};
use ::log::{error, info};
use crossterm::event::{KeyCode, KeyModifiers};
use ratatui::{
    buffer::Buffer,
    layout::{Constraint, Direction, Layout, Rect},
    widgets::Widget,
};
use std::sync::Arc;
use unicode_width::UnicodeWidthStr;

pub const HELP_TEXT: Help = |tr| [tr.help_bind, tr.help_bind_nav];

#[derive(Debug, Clone, Copy, PartialEq)]
enum FocusedTable {
    Left,    // Targets
    Right,   // Secrets
    Options, // The bindings' options: the Secrets rows over again
}

impl FocusedTable {
    fn next(&self) -> Self {
        match self {
            Self::Left => Self::Right,
            Self::Right => Self::Options,
            Self::Options => Self::Left,
        }
    }
}

pub(super) struct BindEditor<B>
where
    B: 'static + crate::server::HandlerBackend + Send + Sync,
{
    targets: Vec<TargetInfo>,
    secrets: Vec<SecretInfo>,
    longest_target_lens: Vec<Constraint>,
    longest_secret_lens: Vec<Constraint>,
    target_table: AdminTable,
    secret_table: AdminTable,
    /// The Options pane, which shares the secret table's cursor and scroll.
    option_table: AdminTable,
    focused_table: FocusedTable,
    backend: Arc<B>,
    handler_id: Uuid,
    admin_id: Uuid,
    save_error: Option<AdminError>,
    notice: Option<Message>,
    log: EventLogger<B>,
    tr: &'static Strings,
    pub help_text: Help,
}

impl<B> BindEditor<B>
where
    B: 'static + crate::server::HandlerBackend + Send + Sync,
{
    pub fn new(
        targets: Vec<TargetInfo>,
        secrets: Vec<SecretInfo>,
        backend: Arc<B>,
        handler_id: Uuid,
        admin_id: Uuid,
        log: EventLogger<B>,
        tr: &'static Strings,
    ) -> Self {
        Self {
            targets: targets.clone(),
            secrets: secrets.clone(),
            longest_target_lens: target_len_calculator(&targets),
            longest_secret_lens: secret_len_calculator(&secrets),
            target_table: AdminTable::new(&targets),
            secret_table: AdminTable::new(&secrets),
            option_table: AdminTable::new(&Options {
                rows: secrets.iter().map(OptionRow).collect(),
            }),
            focused_table: FocusedTable::Left,
            backend,
            handler_id,
            admin_id,
            save_error: None,
            notice: None,
            log,
            tr,
            help_text: HELP_TEXT,
        }
    }

    pub async fn handle_key_event(&mut self, key: KeyCode, modifiers: KeyModifiers) -> bool {
        if self.save_error.is_some() || self.notice.is_some() {
            if key == KeyCode::Enter {
                self.save_error = None;
                self.notice = None;
            }
            return false;
        }

        // Store current state to avoid borrowing issues
        let focused_table = self.focused_table;

        // The Options pane lists the Secrets rows over again under one cursor,
        // so its keys move the secret table.
        let (table, items_len) = match focused_table {
            FocusedTable::Left => (&mut self.target_table, self.targets.len()),
            FocusedTable::Right | FocusedTable::Options => {
                (&mut self.secret_table, self.secrets.len())
            }
        };

        let ctrl_pressed = modifiers.contains(KeyModifiers::CONTROL);

        match key {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Tab | KeyCode::BackTab => return true,
            KeyCode::Char('c') if ctrl_pressed => return true,
            KeyCode::Char('+') => {
                self.target_table.zoom_in();
                self.secret_table.zoom_in();
                self.option_table.zoom_in();
            }
            KeyCode::Char('-') => {
                self.target_table.zoom_out();
                self.secret_table.zoom_out();
                self.option_table.zoom_out();
            }
            KeyCode::PageDown => {
                table.next_page(items_len);
                if self.focused_table == FocusedTable::Left {
                    self.refresh_secrets().await;
                }
            }
            KeyCode::PageUp => {
                table.previous_page();
                if self.focused_table == FocusedTable::Left {
                    self.refresh_secrets().await;
                }
            }
            KeyCode::Char('f') if ctrl_pressed => {
                table.next_page(items_len);
                if self.focused_table == FocusedTable::Left {
                    self.refresh_secrets().await;
                }
            }
            KeyCode::Char('b') if ctrl_pressed => {
                table.previous_page();
                if self.focused_table == FocusedTable::Left {
                    self.refresh_secrets().await;
                }
            }
            // Either arrow moves the focus on to the next pane. Options has
            // one column, so there is nothing for them to move between there;
            // a second column takes the arrows within the pane first.
            KeyCode::Right | KeyCode::Char('l') => {
                self.focused_table = self.focused_table.next();
            }
            KeyCode::Left | KeyCode::Char('h') => {
                self.focused_table = self.focused_table.next();
            }
            KeyCode::Down | KeyCode::Char('j') => {
                table.next_row(items_len);
                if self.focused_table == FocusedTable::Left {
                    self.refresh_secrets().await;
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                table.previous_row(items_len);
                if self.focused_table == FocusedTable::Left {
                    self.refresh_secrets().await;
                }
            }
            // `m` cycles the method from any pane: the pair it acts on is
            // the selected target and secret whichever pane has the focus,
            // so Options need not be reached first.
            KeyCode::Char('m') => {
                if let Err(e) = self.change_method().await {
                    self.save_error = Some(e);
                }
                self.refresh_secrets().await;
            }
            KeyCode::Char(' ') | KeyCode::Enter => {
                let result = if self.focused_table == FocusedTable::Options {
                    self.change_method().await
                } else {
                    self.save_bindings().await
                };
                if let Err(e) = result {
                    self.save_error = Some(e);
                }
                self.refresh_secrets().await;
            }
            _ => {}
        }

        false
    }

    /// `Space/Enter` on an Options cell: the binding's method moves one step
    /// round `block → su → sudo → block`. A secret not bound has no row to
    /// write, and the pane says so.
    async fn change_method(&mut self) -> Result<(), AdminError> {
        let t_idx = self.target_table.state.selected().unwrap();
        let s_idx = self.secret_table.state.selected().unwrap();
        let t = self.targets.get(t_idx).unwrap();
        let s = self.secrets.get(s_idx).unwrap();
        let bind_first = || Message::Warning(vec![self.tr.m_bind_first.into()]);
        if !s.is_bound {
            self.notice = Some(bind_first());
            return Ok(());
        }
        let method = next_method(s.become_method);
        let row = self
            .backend
            .db_repository()
            .set_become_method(t.id, s.id, method, self.admin_id)
            .await?;
        if row.is_none() {
            self.notice = Some(bind_first());
            return Ok(());
        }
        info!(
            "[{}] Secret '{}({})' set to become {} on target '{}({})' by admin_id={}",
            self.handler_id,
            s.name,
            s.id,
            method.map_or("block", |m| m.as_str()),
            t.name,
            t.id,
            self.admin_id
        );
        let (secret, target) = (labelled(&s.name, s.id), labelled(&t.name, t.id));
        self.log
            .record(Audit::BecomeMethod {
                secret,
                target,
                method,
            })
            .await;
        Ok(())
    }

    async fn save_bindings(&mut self) -> Result<(), AdminError> {
        let t_idx = self.target_table.state.selected().unwrap();
        let s_idx = self.secret_table.state.selected().unwrap();
        let t = self.targets.get(t_idx).unwrap();
        let s = self.secrets.get(s_idx).unwrap();

        // Verify that binding won't create duplicate system user on the same target.
        if !s.is_bound {
            let duplicate = self
                .secrets
                .iter()
                .any(|other| other.id != s.id && other.is_bound && other.user == s.user);
            if duplicate {
                return Err(AdminError::DuplicateTargetUser {
                    target: t.name.clone(),
                    user: s.user.clone(),
                });
            }
        }

        let action = if s.is_bound {
            "unbound from"
        } else {
            "bound to"
        };
        self.backend
            .db_repository()
            .upsert_target_secret(t.id, s.id, !s.is_bound, self.admin_id)
            .await?;
        info!(
            "[{}] Secret '{}({})' {} target '{}({})' by admin_id={}",
            self.handler_id, s.name, s.id, action, t.name, t.id, self.admin_id
        );
        let (secret, target) = (labelled(&s.name, s.id), labelled(&t.name, t.id));
        self.log
            .record(if s.is_bound {
                Audit::SecretUnbound { secret, target }
            } else {
                Audit::SecretBound { secret, target }
            })
            .await;
        Ok(())
    }

    async fn refresh_secrets(&mut self) {
        let idx = self.target_table.state.selected().unwrap();
        if let Some(t) = self.targets.get(idx).as_ref() {
            let result = self
                .backend
                .db_repository()
                .list_secrets_by_target_id(t.id)
                .await;
            match result {
                Ok(res) => self.secrets = res,
                Err(e) => {
                    error!(
                        "[{}] List secrets by target_id failed: {}",
                        self.handler_id, e
                    );
                    self.save_error = Some(e.into())
                }
            }
        }
    }

    pub fn render(&mut self, area: Rect, buf: &mut Buffer, theme: &Theme) {
        // Create main layout with three columns
        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Ratio(1, 3), // Targets
                Constraint::Ratio(1, 3), // Secrets
                Constraint::Ratio(1, 3), // Options
            ])
            .split(area);

        let tr = self.tr;
        let target_border = pane_block(
            tr.tab_targets,
            self.focused_table == FocusedTable::Left,
            theme,
        );
        let secret_border = pane_block(
            tr.tab_secrets,
            self.focused_table == FocusedTable::Right,
            theme,
        );
        let option_border = pane_block(
            tr.tab_options,
            self.focused_table == FocusedTable::Options,
            theme,
        );
        self.target_table
            .dim(self.focused_table != FocusedTable::Left);
        self.secret_table
            .dim(self.focused_table != FocusedTable::Right);
        self.option_table
            .dim(self.focused_table != FocusedTable::Options);

        target_border.render(chunks[0], buf);
        secret_border.render(chunks[1], buf);
        option_border.render(chunks[2], buf);

        let left_table = centered_area(chunks[0], chunks[0].width - 2, chunks[0].height - 2);
        let right_table = centered_area(chunks[1], chunks[1].width - 2, chunks[1].height - 2);
        let option_area = centered_area(chunks[2], chunks[2].width - 2, chunks[2].height - 2);

        self.target_table.size = (left_table.width, left_table.height);
        self.secret_table.size = (right_table.width, right_table.height);
        self.option_table.size = (option_area.width, option_area.height);

        // Render left table (Targets)
        self.target_table.render(
            buf,
            left_table,
            &self.targets,
            &self.longest_target_lens,
            DisplayMode::Manage,
            theme,
            tr,
        );
        // Render right table (Secrets)
        self.secret_table.render(
            buf,
            right_table,
            &self.secrets,
            &self.longest_secret_lens,
            DisplayMode::Manage,
            theme,
            tr,
        );
        // The Options rows are the Secrets rows: one cursor and one scroll
        // serve both, so the cursor is handed over before drawing. The values
        // are a word long; `render` widens the column to its header.
        self.option_table.state = self.secret_table.state;
        let options = Options {
            rows: self.secrets.iter().map(OptionRow).collect(),
        };
        self.option_table.render(
            buf,
            option_area,
            &options,
            &[Constraint::Length(5)],
            DisplayMode::Manage,
            theme,
            tr,
        );

        if let Some(message) = self.notice.as_ref() {
            render_message_popup(area, buf, message, theme, tr);
        }
        if let Some(err) = self.save_error.as_ref() {
            if matches!(err, AdminError::DuplicateTargetUser { .. }) {
                let message = Message::Error(vec![describe(err, tr)]);
                render_message_popup(area, buf, &message, theme, tr);
            } else {
                let message = Message::Error(vec![tr.internal_error.into()]);
                render_message_popup(area, buf, &message, theme, tr);
            }
        }
    }
}

impl TableData for Vec<TargetInfo> {
    fn header(&self, tr: &'static Strings) -> Vec<&'static str> {
        vec![tr.col_name, tr.col_hostname, tr.col_port]
    }

    fn as_vec(&self) -> Vec<&dyn FieldsToArray> {
        self.iter()
            .map(|v| v as &dyn FieldsToArray)
            .collect::<Vec<_>>()
    }

    fn len(&self) -> usize {
        self.len()
    }
}

impl FieldsToArray for TargetInfo {
    fn to_array(&self, mode: DisplayMode, _tr: &Strings) -> Vec<String> {
        match mode {
            DisplayMode::Full => {
                todo!()
            }
            DisplayMode::Manage => {
                vec![
                    self.name.clone(),
                    self.hostname.clone(),
                    self.port.to_string(),
                ]
            }
        }
    }
}

impl TableData for Vec<SecretInfo> {
    fn header(&self, tr: &'static Strings) -> Vec<&'static str> {
        vec!["", tr.col_name, tr.col_user]
    }

    fn as_vec(&self) -> Vec<&dyn FieldsToArray> {
        self.iter()
            .map(|v| v as &dyn FieldsToArray)
            .collect::<Vec<_>>()
    }

    fn len(&self) -> usize {
        self.len()
    }
}

impl FieldsToArray for SecretInfo {
    fn to_array(&self, mode: DisplayMode, _tr: &Strings) -> Vec<String> {
        match mode {
            DisplayMode::Full => {
                todo!()
            }
            DisplayMode::Manage => {
                vec![
                    if self.is_bound {
                        "[X]".to_string()
                    } else {
                        "[ ]".to_string()
                    },
                    self.name.clone(),
                    self.user.clone(),
                ]
            }
        }
    }
}

/// An Options cell for `become_method`: the method by name, `block` when
/// become is off for the binding, and `-` while the secret is not bound —
/// then there is no binding to carry a method.
fn method_cell(info: &SecretInfo, tr: &Strings) -> String {
    if !info.is_bound {
        return "-".into();
    }
    match info.become_method {
        Some(m) => m.as_str().to_owned(),
        None => tr.become_method_block.to_owned(),
    }
}

/// One press on an Options cell: `block → su → sudo → block`.
fn next_method(current: Option<BecomeMethod>) -> Option<BecomeMethod> {
    match current {
        None => Some(BecomeMethod::Su),
        Some(BecomeMethod::Su) => Some(BecomeMethod::Sudo),
        Some(BecomeMethod::Sudo) => None,
    }
}

/// One row of the Options pane: a secret of the selected target, one cell per
/// option its binding carries. Today that is `become_method` alone.
struct OptionRow<'a>(&'a SecretInfo);

impl FieldsToArray for OptionRow<'_> {
    fn to_array(&self, mode: DisplayMode, tr: &Strings) -> Vec<String> {
        match mode {
            DisplayMode::Full => {
                todo!()
            }
            DisplayMode::Manage => vec![method_cell(self.0, tr)],
        }
    }
}

/// The Options pane's rows: the Secrets rows over again.
struct Options<'a> {
    rows: Vec<OptionRow<'a>>,
}

impl TableData for Options<'_> {
    fn header(&self, tr: &'static Strings) -> Vec<&'static str> {
        vec![tr.col_become_method]
    }

    fn as_vec(&self) -> Vec<&dyn FieldsToArray> {
        self.rows
            .iter()
            .map(|v| v as &dyn FieldsToArray)
            .collect::<Vec<_>>()
    }

    fn len(&self) -> usize {
        self.rows.len()
    }
}

fn target_len_calculator(data: &[TargetInfo]) -> Vec<Constraint> {
    let name_len = data
        .iter()
        .map(|v| v.name.as_str())
        .map(UnicodeWidthStr::width)
        .max()
        .unwrap_or(0)
        .max(4);

    let hostname_len = data
        .iter()
        .map(|v| v.hostname.len())
        .max()
        .unwrap_or(0)
        .max(8);

    vec![
        Constraint::Length(name_len as u16),
        Constraint::Length(hostname_len as u16),
        Constraint::Length(5),
    ]
}

fn secret_len_calculator(data: &[SecretInfo]) -> Vec<Constraint> {
    let name_len = data
        .iter()
        .map(|v| v.name.as_str())
        .map(UnicodeWidthStr::width)
        .max()
        .unwrap_or(0)
        .max(4);

    let user_len = data
        .iter()
        .map(|v| v.user.as_str())
        .map(UnicodeWidthStr::width)
        .max()
        .unwrap_or(0)
        .max(4);

    vec![
        Constraint::Length(4),
        Constraint::Length(name_len as u16),
        Constraint::Length(user_len as u16),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Lang;

    /// The binding tab is one of the manage tabs — its editor is the tab,
    /// so `Tab`/`Shift Tab` (handed back by `handle_key_event`) switch tabs
    /// and `q`/`Esc`/`Ctrl+c` quit, as on every tab. Nothing closes.
    #[test]
    fn the_help_names_tab_switching_and_quit() {
        let tr = Lang::En.strings();
        assert_eq!((HELP_TEXT)(tr), [tr.help_bind, tr.help_bind_nav]);
        assert!(
            tr.help_bind_nav
                .starts_with("(Tab/Shift Tab) next/previous tab"),
            "{}",
            tr.help_bind_nav
        );
        assert!(!tr.help_bind_nav.contains("close"), "{}", tr.help_bind_nav);
        assert!(
            tr.help_bind.contains("(q/Esc/Ctrl+c) quit"),
            "{}",
            tr.help_bind
        );
    }

    fn info(is_bound: bool, become_method: Option<BecomeMethod>) -> SecretInfo {
        SecretInfo {
            id: Uuid::nil(),
            name: "root".into(),
            user: "root".into(),
            is_bound,
            become_method,
        }
    }

    /// The Options pane's one column: the binding's method by name, *block*
    /// for become off, and a dash while the secret is not bound — then
    /// there is no binding to carry a method.
    #[test]
    fn an_options_cell_shows_the_method_block_or_a_dash() {
        let tr = Lang::En.strings();
        assert_eq!(method_cell(&info(true, Some(BecomeMethod::Su)), tr), "su");
        assert_eq!(
            method_cell(&info(true, Some(BecomeMethod::Sudo)), tr),
            "sudo"
        );
        assert_eq!(method_cell(&info(true, None), tr), "block");
        assert_eq!(method_cell(&info(false, Some(BecomeMethod::Su)), tr), "-");
    }

    #[test]
    fn the_method_cycles_block_su_sudo_block() {
        let mut m = None;
        for want in [Some(BecomeMethod::Su), Some(BecomeMethod::Sudo), None] {
            m = next_method(m);
            assert_eq!(m, want);
        }
    }

    #[test]
    fn the_focus_cycles_through_options() {
        assert_eq!(FocusedTable::Left.next().next(), FocusedTable::Options);
        assert_eq!(FocusedTable::Left.next().next().next(), FocusedTable::Left);
    }

    #[test]
    fn the_help_says_toggle_or_change() {
        let tr = Lang::En.strings();
        assert!(
            tr.help_bind.starts_with("(Space/Enter) toggle or change |"),
            "{}",
            tr.help_bind
        );
    }

    /// The help names the key that cycles the method from any pane.
    #[test]
    fn the_help_names_the_method_key() {
        let tr = Lang::En.strings();
        assert!(
            tr.help_bind.contains("(m) cycle become method |"),
            "{}",
            tr.help_bind
        );
    }

    /// `m` cycles the selected binding's method from Targets and from
    /// Secrets as from Options: the same write, so the focus need not move
    /// to the Options pane first. Each press records its audit row.
    #[tokio::test]
    async fn m_cycles_the_method_from_targets_and_secrets() {
        use crate::config::Config;
        use crate::database::fixture;
        use crate::server::HandlerBackend;
        use crate::server::bastion_server::BastionServer;
        use crate::server::event_log::{EventKind, EventLogger};

        async fn method_of(
            server: &BastionServer,
            target_id: Uuid,
            secret_id: Uuid,
        ) -> Option<BecomeMethod> {
            server
                .db_repository()
                .list_secrets_by_target_id(target_id)
                .await
                .unwrap()
                .into_iter()
                .find(|s| s.id == secret_id)
                .unwrap()
                .become_method
        }

        async fn method_rows(server: &BastionServer, admin: Uuid) -> Vec<String> {
            server
                .db_repository()
                .list_logs()
                .await
                .unwrap()
                .into_iter()
                .filter(|l| l.user_id == admin && l.detail.contains("\"become_method\""))
                .map(|l| l.detail)
                .collect()
        }

        let db = fixture::seed().await;
        let mut config = Config::default().gen_secret_token();
        config.database = db.url.clone();
        let server = Arc::new(BastionServer::with_config(config).await.expect("server"));
        let admin = db.fixture.user(fixture::ADMIN);
        let targets = server.db_repository().list_targets_info().await.unwrap();
        // The first target with a bound secret: a binding to carry a method.
        let mut found = None;
        for (i, t) in targets.iter().enumerate() {
            let secrets = server
                .db_repository()
                .list_secrets_by_target_id(t.id)
                .await
                .unwrap();
            if secrets.iter().any(|s| s.is_bound) {
                found = Some((i, secrets));
                break;
            }
        }
        let (t_idx, secrets) = found.expect("fixture: a target with a bound secret");
        let mut editor = BindEditor::new(
            targets,
            secrets,
            server.clone(),
            Uuid::nil(),
            admin,
            EventLogger::new(server.clone(), Uuid::nil(), admin, EventKind::Server),
            Lang::En.strings(),
        );
        editor.target_table.state.select(Some(t_idx));
        let s_idx = editor.secrets.iter().position(|s| s.is_bound).unwrap();
        editor.secret_table.state.select(Some(s_idx));
        let (target_id, secret_id) = (editor.targets[t_idx].id, editor.secrets[s_idx].id);
        assert_eq!(method_of(&server, target_id, secret_id).await, None);

        // From Targets: the method the fixture leaves off becomes `su`.
        assert_eq!(editor.focused_table, FocusedTable::Left);
        assert!(
            !editor
                .handle_key_event(KeyCode::Char('m'), KeyModifiers::NONE)
                .await
        );
        assert_eq!(
            method_of(&server, target_id, secret_id).await,
            Some(BecomeMethod::Su)
        );
        // From Secrets: one step on, to `sudo`.
        assert!(
            !editor
                .handle_key_event(KeyCode::Right, KeyModifiers::NONE)
                .await
        );
        assert_eq!(editor.focused_table, FocusedTable::Right);
        assert!(
            !editor
                .handle_key_event(KeyCode::Char('m'), KeyModifiers::NONE)
                .await
        );
        assert_eq!(
            method_of(&server, target_id, secret_id).await,
            Some(BecomeMethod::Sudo)
        );
        let rows = method_rows(&server, admin).await;
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert!(
            rows.iter().any(|r| r.contains("\"method\":\"sudo\"")),
            "{rows:?}"
        );
    }
}
