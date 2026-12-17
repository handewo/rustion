use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// How a binding runs a command as another user — the limited shell's
/// `become`. See [`Model::become_method`].
///
/// Stored as a small integer whose `num_value`s are the on-disk format and
/// must never be renumbered; the serde rename is the name the audit row and the
/// bind screen's Options pane show.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, EnumIter, DeriveActiveEnum, Serialize, Deserialize,
)]
#[sea_orm(rs_type = "i32", db_type = "Integer")]
pub enum BecomeMethod {
    /// `su USER -c '/bin/sh -c …'`: util-linux and busybox `su`; the account's
    /// home and shell, the caller's `PATH`.
    #[sea_orm(num_value = 0)]
    #[serde(rename = "su")]
    Su,
    /// `sudo -n -u USER -- /bin/sh -c …`: sudoers must grant a shell.
    #[sea_orm(num_value = 1)]
    #[serde(rename = "sudo")]
    Sudo,
}

impl BecomeMethod {
    /// The human-facing name, matching the serde rename; the cell in the
    /// bind screen and the audit row show it.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Su => "su",
            Self::Sudo => "sudo",
        }
    }
}

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "target_secret")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// `UNIQUE(target_id, secret_id)` — columns sharing a `unique_key` name are
    /// grouped into one unique index. `upsert_target_secret` relies on this.
    #[sea_orm(unique_key = "target_secret")]
    pub target_id: Uuid,
    #[sea_orm(unique_key = "target_secret")]
    pub secret_id: Uuid,
    pub is_active: bool,
    pub updated_by: Uuid,
    pub updated_at: i64,
    /// How the limited shell may run a command as another user through this
    /// binding; `None` means *become off*. Nullable, so a binding written
    /// before the column existed reads as off.
    pub become_method: Option<BecomeMethod>,
    #[sea_orm(
        belongs_to,
        from = "target_id",
        to = "id",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    pub target: BelongsTo<super::target::Entity>,
    #[sea_orm(
        belongs_to,
        from = "secret_id",
        to = "id",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    pub secret: BelongsTo<super::secret::Entity>,
}

impl ActiveModelBehavior for ActiveModel {}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{ActiveEnum, Iterable};

    /// The `num_value`s are the on-disk format. Renumbering them silently
    /// reinterprets every existing row, so assert them literally — this test is
    /// meant to fail loudly if anyone reorders the variants.
    #[test]
    fn become_method_stored_discriminants_are_stable() {
        for (want, m) in [(0, BecomeMethod::Su), (1, BecomeMethod::Sudo)] {
            assert_eq!(m.to_value(), want, "{m:?} changed its stored value");
            assert_eq!(BecomeMethod::try_from_value(&want).unwrap(), m);
        }
        assert_eq!(BecomeMethod::iter().count(), 2, "a variant was added");
    }

    /// `as_str` and the serde rename are two hand-written spellings of one name —
    /// pin them.
    #[test]
    fn become_method_name_spellings_agree() {
        for m in [BecomeMethod::Su, BecomeMethod::Sudo] {
            let name = m.as_str();
            assert_eq!(serde_json::to_string(&m).unwrap(), format!("\"{name}\""));
            assert_eq!(
                serde_json::from_str::<BecomeMethod>(&format!("\"{name}\"")).unwrap(),
                m
            );
        }
    }

    /// A method outside the two known values is a corrupt row, not a default.
    #[test]
    fn become_method_rejects_unknown_discriminants() {
        assert!(BecomeMethod::try_from_value(&2).is_err());
        assert!(BecomeMethod::try_from_value(&-1).is_err());
        assert!(serde_json::from_str::<BecomeMethod>("\"doas\"").is_err());
    }

    #[test]
    fn become_method_column_is_an_integer() {
        assert_eq!(
            BecomeMethod::db_type().get_column_type(),
            &sea_orm::ColumnType::Integer
        );
    }
}
