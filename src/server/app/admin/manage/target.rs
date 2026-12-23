use super::super::error::AdminError;
use super::super::validate;
use crate::database::entity::target::{self, TargetKind};
use crate::database::models::Target;
use crate::server::widgets::*;
use crossterm::event::{KeyCode, KeyModifiers};
use ratatui::{buffer::Buffer, layout::Rect};
use sea_orm::ActiveValue::{Set, Unchanged};
#[cfg(test)]
use uuid::Uuid;

// Field indices
const F_NAME: usize = 0;
const F_HOSTNAME: usize = 1;
const F_PORT: usize = 2;
const F_SERVER_PUBLIC_KEY: usize = 3;
const F_DESCRIPTION: usize = 4;
const F_PROXY: usize = 5;
const F_KIND: usize = 6;
const F_IS_ACTIVE: usize = 7;

/// One option per class; the value is [`TargetKind::as_str`].
static KIND_OPTIONS: [RadioOption; 5] = [
    RadioOption::new(|tr| tr.kind_linux, "linux"),
    RadioOption::new(|tr| tr.kind_cisco_ios, "cisco-ios"),
    RadioOption::new(|tr| tr.kind_huawei_vrp, "huawei-vrp"),
    RadioOption::new(|tr| tr.kind_h3c_comware, "h3c-comware"),
    RadioOption::new(|tr| tr.kind_junos, "junos"),
];

#[derive(Debug)]
pub struct TargetEditor {
    pub target: Target,
    pub active_model: target::ActiveModel,
    pub form: FormEditor,
    tr: &'static Strings,
}

impl TargetEditor {
    pub fn new(target: Target, is_new: bool, tr: &'static Strings) -> Self {
        let form = FormEditor::new(vec![
            FormField::text(|tr| tr.field_name, Some(target.name.clone())),
            FormField::text(|tr| tr.field_hostname, Some(target.hostname.clone())),
            FormField::text(|tr| tr.field_port, Some(target.port.to_string())),
            FormField::text(
                |tr| tr.field_server_public_key,
                Some(target.server_public_key.clone()),
            ),
            FormField::text(|tr| tr.field_description, target.description.clone()),
            FormField::text(|tr| tr.field_proxy, target.proxy.clone()),
            FormField::radio(
                |tr| tr.field_kind,
                &KIND_OPTIONS,
                target.kind.as_str(),
                // The block's two border rows come out of the field's height.
                KIND_OPTIONS.len() as u16 + 2,
            ),
            FormField::checkbox(|tr| tr.field_is_active, target.is_active),
        ]);

        let active_model = if is_new {
            target::ActiveModel {
                id: Set(target.id),
                port: Set(target.port.into()),
                kind: Set(target.kind),
                is_active: Set(target.is_active),
                updated_by: Set(target.updated_by),
                ..Default::default()
            }
        } else {
            target::ActiveModel {
                id: Unchanged(target.id),
                updated_by: Set(target.updated_by),
                ..Default::default()
            }
        };

        Self {
            target,
            active_model,
            form,
            tr,
        }
    }

    pub fn handle_paste_event(&mut self, paste: &str) -> bool {
        self.form.handle_paste_event(paste)
    }

    pub fn handle_key_event(&mut self, key: KeyCode, modifiers: KeyModifiers) -> bool {
        match self.form.handle_key_event(key, modifiers) {
            FormEvent::Save => {
                if let Err(e) = self.save_target() {
                    self.form
                        .set_save_error(vec![validate::describe(&e, self.tr)]);
                    return false;
                }
                true
            }
            FormEvent::Cancel => {
                self.form.show_cancel_confirmation = true;
                true
            }
            FormEvent::None => false,
        }
    }

    fn save_target(&mut self) -> Result<(), AdminError> {
        let name = self.form.get_text(F_NAME).trim().to_string();
        if self.target.name != name || self.target.name.is_empty() {
            validate::varify_name(&name)?;
            self.active_model.name = Set(name.clone());
        }

        let hostname = self.form.get_text(F_HOSTNAME).trim().to_string();
        if self.target.hostname != hostname || self.target.hostname.is_empty() {
            validate::varify_hostname(&hostname)?;
            self.active_model.hostname = Set(hostname.clone());
        }

        // Compared as text, so a re-typed but identical port is not a write.
        let port = self.form.get_text(F_PORT).trim().to_string();
        if self.target.port.to_string() != port {
            let port = validate::varify_port(&port)?;
            self.active_model.port = Set(port.into());
        }

        let server_public_key = self.form.get_text(F_SERVER_PUBLIC_KEY).trim().to_string();
        if self.target.server_public_key != server_public_key
            || self.target.server_public_key.is_empty()
        {
            validate::varify_server_public_key(&server_public_key)?;
            self.active_model.server_public_key = Set(server_public_key.clone());
        }

        let description = self.form.get_text(F_DESCRIPTION).trim().to_string();
        let description = (!description.is_empty()).then_some(description);
        if self.target.description != description {
            self.active_model.description = Set(description.clone());
        }

        let proxy = self.form.get_text(F_PROXY).trim().to_string();
        let proxy = (!proxy.is_empty()).then_some(proxy);
        if self.target.proxy != proxy {
            if let Some(p) = proxy.as_ref() {
                validate::varify_proxy(p)?;
            }
            self.active_model.proxy = Set(proxy.clone());
        }

        let kind = TargetKind::from_name(self.form.get_radio(F_KIND)).unwrap_or(TargetKind::Linux);
        if self.target.kind != kind {
            self.active_model.kind = Set(kind);
        }

        let is_active = self.form.get_checkbox(F_IS_ACTIVE);
        if self.target.is_active != is_active {
            self.active_model.is_active = Set(is_active);
        }

        Ok(())
    }
}

impl TargetEditor {
    pub fn render(&mut self, area: Rect, buf: &mut Buffer, theme: &Theme) {
        self.form.render_ui(area, buf, theme, self.tr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n;
    use crate::server::widgets::theme::DEFAULT;

    /// Every class is on the form, under its stored name, and the form opens on
    /// the target's class.
    #[test]
    fn the_form_offers_every_class_and_opens_on_the_targets() {
        let tr = i18n::Lang::En.strings();
        let all = TargetKind::all();
        for kind in all {
            let mut target = Target::new(Uuid::now_v7());
            target.kind = kind;
            let editor = TargetEditor::new(target, true, tr);
            assert_eq!(
                TargetKind::from_name(editor.form.get_radio(F_KIND)),
                Some(kind)
            );
        }
        for option in &KIND_OPTIONS {
            assert!(
                TargetKind::from_name(option.value).is_some(),
                "{}",
                option.value
            );
        }
        assert!(TargetKind::from_name("ios").is_none());
    }

    /// Every option is on screen. A radio field is drawn inside a titled
    /// block, whose two border rows come out of the field's height: a field
    /// only as tall as its options shows all but the first two off screen.
    #[test]
    fn every_class_option_is_on_screen() {
        let tr = i18n::Lang::En.strings();
        let editor = TargetEditor::new(Target::new(Uuid::now_v7()), true, tr);
        let mut form = editor.form;
        // Tall enough for the whole form; the editor centres itself inside.
        let area = Rect::new(0, 0, 80, 60);
        let theme = &DEFAULT;
        let mut buf = theme.buffer(area);
        form.render_ui(area, &mut buf, &theme, tr);
        let width = buf.area.width as usize;
        let text: String = buf
            .content
            .chunks(width)
            .map(|row| row.iter().map(|c| c.symbol()).collect::<String>() + "\n")
            .collect();
        for option in &KIND_OPTIONS {
            let label = (option.label)(tr);
            assert!(text.contains(&label), "{label} is not on screen:\n{text}");
        }
    }
}
