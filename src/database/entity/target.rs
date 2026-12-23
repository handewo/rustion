use sea_orm::Iterable;
use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};

/// What a target is — the class the rest of the app branches on. See
/// [`Model::kind`].
///
/// Stored as a small integer whose `num_value`s are the on-disk format and
/// must never be renumbered.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, EnumIter, DeriveActiveEnum, Serialize, Deserialize,
)]
#[sea_orm(rs_type = "i32", db_type = "Integer")]
pub enum TargetKind {
    /// A Linux host: a POSIX shell, `cd`, `become`, pipelines, SFTP.
    #[sea_orm(num_value = 0)]
    #[serde(rename = "linux")]
    Linux,
    /// Cisco IOS / IOS-XE: a CLI shell, no `exec` pager once
    /// `terminal length 0` is sent.
    #[sea_orm(num_value = 1)]
    #[serde(rename = "cisco-ios")]
    CiscoIos,
    /// Huawei VRP.
    #[sea_orm(num_value = 2)]
    #[serde(rename = "huawei-vrp")]
    HuaweiVrp,
    /// H3C Comware.
    #[sea_orm(num_value = 3)]
    #[serde(rename = "h3c-comware")]
    H3cComware,
    /// Juniper Junos: lines run as `<line> | no-more`.
    #[sea_orm(num_value = 4)]
    #[serde(rename = "junos")]
    JuniperJunos,
}

impl TargetKind {
    /// The human-facing name, matching the serde rename.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::CiscoIos => "cisco-ios",
            Self::HuaweiVrp => "huawei-vrp",
            Self::H3cComware => "h3c-comware",
            Self::JuniperJunos => "junos",
        }
    }

    /// Every class, in stored order.
    pub const fn all() -> [Self; 5] {
        [
            Self::Linux,
            Self::CiscoIos,
            Self::HuaweiVrp,
            Self::H3cComware,
            Self::JuniperJunos,
        ]
    }

    /// The class a form or a stored JSON names, by [`as_str`]; `None` when the
    /// name is not one of them.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::iter().find(|k| k.as_str() == name)
    }

    /// Whether the target runs a network operating system whose SSH server is a
    /// CLI rather than a POSIX shell: the limited shell sends bare `exec`s, and
    /// SFTP is refused. A Linux host — SONiC among them, being Debian with bash —
    /// runs a real shell, so it is not.
    pub const fn is_network_os(&self) -> bool {
        matches!(
            self,
            Self::CiscoIos | Self::HuaweiVrp | Self::H3cComware | Self::JuniperJunos
        )
    }
}

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "target")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Bounded `varchar`: unique-indexed, and MySQL cannot index `TEXT` without a
    /// prefix length. The admin form caps names at `MAX_NAME_LEN` (50).
    #[sea_orm(column_type = "String(StringLen::N(255))", unique)]
    pub name: String,
    #[sea_orm(column_type = "String(StringLen::N(255))")]
    pub hostname: String,
    /// Stored as `i32`, not `u16`: sea-orm's `TryGetable for u16` errors on
    /// PostgreSQL. Narrowed to `u16` when converting to
    /// [`crate::database::models::Target`], which validates the 1..=65535 range.
    pub port: i32,
    pub server_public_key: String,
    pub description: Option<String>,
    pub proxy: Option<String>,
    /// The target's class. `NOT NULL` on every table the schema creates; a
    /// database from before the column gets it with `0` (`Linux`) from
    /// `migrations/005-target-kind-not-null.sql`.
    pub kind: TargetKind,
    pub is_active: bool,
    pub updated_by: Uuid,
    pub updated_at: i64,
    /// Many-to-many to targets through the junction table.
    #[sea_orm(has_many, via = "target_secret")]
    pub secrets: HasMany<super::secret::Entity>,
    /// Reverse of [`super::target_secret::Model::target`]. A compound field, so
    /// it declares the relation and the `Related` impl without adding a column —
    /// the junction table owns the foreign key.
    #[sea_orm(has_many)]
    pub target_secrets: HasMany<super::target_secret::Entity>,
}

impl ActiveModelBehavior for ActiveModel {}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{ActiveEnum, Iterable};

    /// The `num_value`s are the on-disk format; reordering reinterprets rows.
    #[test]
    fn target_kind_stored_discriminants_are_stable() {
        let all = [
            (0, TargetKind::Linux),
            (1, TargetKind::CiscoIos),
            (2, TargetKind::HuaweiVrp),
            (3, TargetKind::H3cComware),
            (4, TargetKind::JuniperJunos),
        ];
        for (want, k) in all {
            assert_eq!(k.to_value(), want, "{k:?} changed its stored value");
            assert_eq!(TargetKind::try_from_value(&want).unwrap(), k);
            assert_eq!(
                k.as_str(),
                serde_json::to_string(&k).unwrap().trim_matches('"')
            );
            assert_eq!(k.is_network_os(), k != TargetKind::Linux);
        }
        assert_eq!(TargetKind::iter().count(), all.len(), "a variant was added");
        assert!(TargetKind::try_from_value(&5).is_err());
        assert!(serde_json::from_str::<TargetKind>("\"ios\"").is_err());
    }
}
