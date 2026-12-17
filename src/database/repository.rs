//! Backend-agnostic [`DatabaseRepository`] implementation.
//!
//! One implementation serves SQLite, PostgreSQL and MySQL — sea-orm resolves the
//! driver from the connection URL, and every query here is built through
//! sea-query so identifiers, booleans and parameter placeholders are emitted in
//! each backend's own dialect.

use async_trait::async_trait;
use chrono::Utc;
use log::{debug, info};
use sea_orm::ActiveValue::{NotSet, Set, Unchanged};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectOptions, ConnectionTrait, Database,
    DatabaseConnection, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Schema,
    TransactionTrait,
};
use uuid::Uuid;

use crate::database::entity::{
    casbin_name, casbin_rule, command_history, command_set, event_log, secret, session_recording,
    target, target_secret, user,
};
use crate::database::error::DatabaseError;
use crate::database::models::{
    BecomeMethod, CasbinName, CasbinRule, CasbinRuleGroup, CommandHistory, CommandSet, Dependents,
    EventLog, GroupType, HistoryScope, NamePtype, ObjectGroup, PermissionPolicy, Ptype,
    RecordingView, Role, Secret, SecretInfo, SessionRecording, Target, TargetInfo, TargetSecret,
    TargetSecretName, User, UserWithRole,
};
use crate::database::{DatabaseRepository, redact_url};

/// Matches the sqlx pool default. sea-orm defaults SQLite to a single
/// connection, which would serialise every database call.
const MAX_CONNECTIONS: u32 = 10;

pub struct SeaOrmRepository {
    pub(in crate::database) db: DatabaseConnection,
}

impl SeaOrmRepository {
    /// `url` is handed to sea-orm verbatim; its scheme picks the driver.
    pub async fn new(url: &str) -> Result<Self, DatabaseError> {
        info!("Connecting to database: {}", redact_url(url));

        let mut options = ConnectOptions::new(url);
        options
            .max_connections(MAX_CONNECTIONS)
            // Statements are logged through our own `debug!` calls; sea-orm's
            // own logging would duplicate them at info level.
            .sqlx_logging(false);

        let db = Database::connect(options).await?;

        let repo = Self { db };
        repo.initialize().await?;

        Ok(repo)
    }

    /// Whether every table exists, probed with a zero-row select per entity.
    ///
    /// Portable across backends and cheap (the planner short-circuits `LIMIT 0`),
    /// unlike querying each backend's own catalogue tables. Any error is treated
    /// as "not complete", so the caller falls through to sync.
    async fn schema_is_complete(&self) -> bool {
        macro_rules! exists {
            ($entity:path) => {
                <$entity>::find().limit(0).all(&self.db).await.is_ok()
            };
        }

        exists!(user::Entity)
            && exists!(target::Entity)
            && exists!(secret::Entity)
            && exists!(target_secret::Entity)
            && exists!(casbin_rule::Entity)
            && exists!(casbin_name::Entity)
            && exists!(event_log::Entity)
            && exists!(session_recording::Entity)
            && exists!(command_set::Entity)
            && exists!(command_history::Entity)
    }
}

#[async_trait]
impl DatabaseRepository for SeaOrmRepository {
    /// Creates any missing tables, columns and indexes for the registered
    /// entities, in the dialect of whichever backend is connected.
    ///
    /// Additive only — it never drops or alters existing tables, which is the
    /// same guarantee the previous `CREATE TABLE IF NOT EXISTS` gave.
    ///
    /// Skipped entirely when every table already exists. Sync compares declared
    /// column types against the live ones and warns on each difference; against
    /// a database created by the previous sqlx implementation that means ~30
    /// warnings per start (`blob` vs `uuid_text`, `text` vs `varchar`) which are
    /// all benign — the stored bytes are identical, only the declared type name
    /// differs. Skipping when nothing is missing keeps the steady-state path
    /// silent, exactly as `CREATE TABLE IF NOT EXISTS` was.
    async fn initialize(&self) -> Result<(), DatabaseError> {
        debug!("Initializing database schema");

        if self.schema_is_complete().await {
            debug!("All tables present; skipping schema sync");
            return Ok(());
        }

        info!("Creating missing database tables");
        Schema::new(self.db.get_database_backend())
            .builder()
            .register(user::Entity)
            .register(target::Entity)
            .register(secret::Entity)
            .register(target_secret::Entity)
            .register(casbin_rule::Entity)
            .register(casbin_name::Entity)
            .register(event_log::Entity)
            .register(session_recording::Entity)
            .register(command_set::Entity)
            .register(command_history::Entity)
            .sync(&self.db)
            .await?;

        info!("Database tables and indexes are up to date");
        Ok(())
    }

    // ---------------------------------------------------------------- users

    async fn create_user(&self, mut user: user::ActiveModel) -> Result<User, DatabaseError> {
        let now = Utc::now().timestamp_millis();
        user.updated_at = Set(now);
        let res = user.insert(&self.db).await?;
        Ok(res.into())
    }

    async fn get_user_by_id(&self, id: Uuid) -> Result<Option<User>, DatabaseError> {
        Ok(user::Entity::find_by_id(id)
            .one(&self.db)
            .await?
            .map(User::from))
    }

    async fn get_user_by_username(
        &self,
        username: &str,
        active_only: bool,
    ) -> Result<Option<User>, DatabaseError> {
        let mut q = user::Entity::find().filter(user::Column::Username.eq(username));
        if active_only {
            q = q.filter(user::Column::IsActive.eq(true));
        }
        Ok(q.one(&self.db).await?.map(User::from))
    }

    async fn update_user(&self, mut user: user::ActiveModel) -> Result<User, DatabaseError> {
        user.updated_at = Set(Utc::now().timestamp_millis());
        let res = user::Entity::update(user).exec(&self.db).await?;
        Ok(res.into())
    }

    async fn delete_user(&self, id: Uuid) -> Result<Option<Dependents>, DatabaseError> {
        debug!("Deleting user: id={}", id);
        let txn = self.db.begin().await?;
        let removed = delete_dependents(&txn, id).await?;
        let res = user::Entity::delete_by_id(id).exec(&txn).await?;
        txn.commit().await?;
        let deleted = res.rows_affected > 0;
        if deleted {
            debug!("User deleted successfully: id={} with {:?}", id, removed);
        }
        Ok(deleted.then_some(removed))
    }

    async fn list_users(&self, active_only: bool) -> Result<Vec<User>, DatabaseError> {
        let mut q = user::Entity::find();
        if active_only {
            q = q.filter(user::Column::IsActive.eq(true));
        }
        Ok(q.order_by_asc(user::Column::Username)
            .all(&self.db)
            .await?
            .into_iter()
            .map(User::from)
            .collect())
    }

    async fn list_users_with_role(
        &self,
        active_only: bool,
    ) -> Result<Vec<UserWithRole>, DatabaseError> {
        super::query::list_users_with_role(&self.db, active_only).await
    }

    async fn create_users_batch(&self, users: Vec<User>) -> Result<u64, DatabaseError> {
        if users.is_empty() {
            return Ok(0);
        }
        let rows = user::Entity::insert_many(
            users
                .into_iter()
                .map(User::into_active_model)
                .collect::<Vec<_>>(),
        )
        .exec_without_returning(&self.db)
        .await?;
        Ok(rows)
    }

    // -------------------------------------------------------------- targets

    async fn create_target(
        &self,
        mut target: target::ActiveModel,
    ) -> Result<Target, DatabaseError> {
        target.updated_at = Set(Utc::now().timestamp_millis());
        let res = target.insert(&self.db).await?;
        Ok(res.into())
    }

    async fn get_target_by_id(
        &self,
        id: Uuid,
        active_only: bool,
    ) -> Result<Option<Target>, DatabaseError> {
        let mut q = target::Entity::find_by_id(id);
        if active_only {
            q = q.filter(target::Column::IsActive.eq(true));
        }
        Ok(q.one(&self.db).await?.map(Target::from))
    }

    async fn update_target(
        &self,
        mut target: target::ActiveModel,
    ) -> Result<Target, DatabaseError> {
        target.updated_at = Set(Utc::now().timestamp_millis());
        let res = target::Entity::update(target).exec(&self.db).await?;
        Ok(res.into())
    }

    async fn delete_target(&self, id: Uuid) -> Result<Option<Dependents>, DatabaseError> {
        debug!("Deleting target: id={}", id);
        let txn = self.db.begin().await?;
        let removed = delete_dependents(&txn, id).await?;
        let res = target::Entity::delete_by_id(id).exec(&txn).await?;
        txn.commit().await?;
        let deleted = res.rows_affected > 0;
        if deleted {
            debug!("Target deleted successfully: id={} with {:?}", id, removed);
        }
        Ok(deleted.then_some(removed))
    }

    async fn list_targets(&self, active_only: bool) -> Result<Vec<Target>, DatabaseError> {
        let mut q = target::Entity::find();
        if active_only {
            q = q.filter(target::Column::IsActive.eq(true));
        }
        // Ordered for the same reason as the pickers in `query.rs`: only SQLite
        // returns unordered rows consistently, and these feed rendered lists.
        Ok(q.order_by_asc(target::Column::Name)
            .all(&self.db)
            .await?
            .into_iter()
            .map(Target::from)
            .collect())
    }

    async fn list_targets_info(&self) -> Result<Vec<TargetInfo>, DatabaseError> {
        Ok(target::Entity::find()
            .select_only()
            .column(target::Column::Id)
            .column(target::Column::Name)
            .column(target::Column::Hostname)
            .column(target::Column::Port)
            .order_by_asc(target::Column::Name)
            .into_model::<TargetInfo>()
            .all(&self.db)
            .await?)
    }

    async fn create_targets_batch(&self, targets: Vec<Target>) -> Result<u64, DatabaseError> {
        if targets.is_empty() {
            return Ok(0);
        }
        let rows = target::Entity::insert_many(
            targets
                .into_iter()
                .map(Target::into_active_model)
                .collect::<Vec<_>>(),
        )
        .exec_without_returning(&self.db)
        .await?;
        Ok(rows)
    }

    // -------------------------------------------------------------- secrets

    async fn create_secret(
        &self,
        mut secret: secret::ActiveModel,
    ) -> Result<Secret, DatabaseError> {
        secret.updated_at = Set(Utc::now().timestamp_millis());
        let res = secret.insert(&self.db).await?;
        Ok(res.into())
    }

    async fn update_secret(
        &self,
        mut secret: secret::ActiveModel,
    ) -> Result<Secret, DatabaseError> {
        secret.updated_at = Set(Utc::now().timestamp_millis());
        let res = secret::Entity::update(secret).exec(&self.db).await?;
        Ok(res.into())
    }

    async fn list_secrets(&self, active_only: bool) -> Result<Vec<Secret>, DatabaseError> {
        let mut q = secret::Entity::find();
        if active_only {
            q = q.filter(secret::Column::IsActive.eq(true));
        }
        Ok(q.order_by_asc(secret::Column::Name)
            .all(&self.db)
            .await?
            .into_iter()
            .map(Secret::from)
            .collect())
    }

    async fn get_secret_by_id(&self, id: Uuid) -> Result<Option<Secret>, DatabaseError> {
        Ok(secret::Entity::find_by_id(id)
            .one(&self.db)
            .await?
            .map(Secret::from))
    }

    async fn delete_secret(&self, id: Uuid) -> Result<Option<Dependents>, DatabaseError> {
        debug!("Deleting secret: id={}", id);
        let txn = self.db.begin().await?;
        let removed = delete_dependents(&txn, id).await?;
        let res = secret::Entity::delete_by_id(id).exec(&txn).await?;
        txn.commit().await?;
        let deleted = res.rows_affected > 0;
        if deleted {
            debug!("Secret deleted successfully: id={} with {:?}", id, removed);
        }
        Ok(deleted.then_some(removed))
    }

    async fn create_secrets_batch(&self, secrets: Vec<Secret>) -> Result<u64, DatabaseError> {
        if secrets.is_empty() {
            return Ok(0);
        }
        let rows = secret::Entity::insert_many(
            secrets
                .into_iter()
                .map(Secret::into_active_model)
                .collect::<Vec<_>>(),
        )
        .exec_without_returning(&self.db)
        .await?;
        Ok(rows)
    }

    // ------------------------------------------------------- target_secrets

    async fn list_target_secrets(
        &self,
        active_only: bool,
    ) -> Result<Vec<TargetSecret>, DatabaseError> {
        let mut q = target_secret::Entity::find();
        if active_only {
            q = q.filter(target_secret::Column::IsActive.eq(true));
        }
        Ok(q.order_by_asc(target_secret::Column::TargetId)
            .order_by_asc(target_secret::Column::SecretId)
            .all(&self.db)
            .await?
            .into_iter()
            .map(TargetSecret::from)
            .collect())
    }

    async fn create_target_secret(
        &self,
        mut target_secret: target_secret::ActiveModel,
    ) -> Result<TargetSecret, DatabaseError> {
        target_secret.updated_at = Set(Utc::now().timestamp_millis());
        let res = target_secret.insert(&self.db).await?;
        Ok(res.into())
    }

    async fn update_target_secret(
        &self,
        mut target_secret: target_secret::ActiveModel,
    ) -> Result<TargetSecret, DatabaseError> {
        target_secret.updated_at = Set(Utc::now().timestamp_millis());
        let res = target_secret::Entity::update(target_secret)
            .exec(&self.db)
            .await?;
        Ok(res.into())
    }

    async fn delete_target_secret(&self, id: Uuid) -> Result<Option<Dependents>, DatabaseError> {
        let txn = self.db.begin().await?;
        let removed = delete_dependents(&txn, id).await?;
        let res = target_secret::Entity::delete_by_id(id).exec(&txn).await?;
        txn.commit().await?;
        Ok((res.rows_affected > 0).then_some(removed))
    }

    async fn dependents(&self, id: Uuid) -> Result<Dependents, DatabaseError> {
        let (bindings, rules) = find_dependents(&self.db, id).await?;
        Ok(count_dependents(&bindings, &rules))
    }

    /// Upsert the binding between a target and a secret.
    ///
    /// * If the pair `(target_id, secret_id)` does **not** exist yet → insert a new row
    /// * If it **does** exist → flip `is_active` to the provided value
    async fn upsert_target_secret(
        &self,
        target_id: Uuid,
        secret_id: Uuid,
        is_active: bool,
        updated_by: Uuid,
    ) -> Result<(), DatabaseError> {
        let existing = target_secret::Entity::find_by_target_secret((target_id, secret_id))
            .one(&self.db)
            .await?;

        match existing {
            Some(m) => {
                // `is_active` is the only column that moves. `updated_by` stays
                // as it was, which is what this did before the row was expressed
                // as an `ActiveModel` — the parameter feeds the insert only.
                self.update_target_secret(target_secret::ActiveModel {
                    id: Unchanged(m.id),
                    is_active: Set(is_active),
                    updated_by: Set(updated_by),
                    ..Default::default()
                })
                .await?;
            }
            None => {
                self.create_target_secret(target_secret::ActiveModel {
                    id: Set(Uuid::now_v7()),
                    target_id: Set(target_id),
                    secret_id: Set(secret_id),
                    is_active: Set(is_active),
                    updated_by: Set(updated_by),
                    ..Default::default()
                })
                .await?;
            }
        };

        Ok(())
    }

    async fn set_become_method(
        &self,
        target_id: Uuid,
        secret_id: Uuid,
        method: Option<BecomeMethod>,
        updated_by: Uuid,
    ) -> Result<Option<TargetSecret>, DatabaseError> {
        // Active or not: the unique index makes the pair the row, and the
        // method belongs to the binding rather than to its current state.
        let Some(m) = target_secret::Entity::find_by_target_secret((target_id, secret_id))
            .one(&self.db)
            .await?
        else {
            return Ok(None);
        };
        let row = self
            .update_target_secret(target_secret::ActiveModel {
                id: Unchanged(m.id),
                become_method: Set(method),
                updated_by: Set(updated_by),
                ..Default::default()
            })
            .await?;
        Ok(Some(row))
    }

    async fn create_target_secrets_batch(
        &self,
        target_secrets: Vec<TargetSecret>,
    ) -> Result<u64, DatabaseError> {
        if target_secrets.is_empty() {
            return Ok(0);
        }
        let rows = target_secret::Entity::insert_many(
            target_secrets
                .into_iter()
                .map(TargetSecret::into_active_model)
                .collect::<Vec<_>>(),
        )
        .exec_without_returning(&self.db)
        .await?;
        Ok(rows)
    }

    // ---------------------------------------------------------- casbin_rule

    async fn list_casbin_rules(&self) -> Result<Vec<CasbinRule>, DatabaseError> {
        Ok(casbin_rule::Entity::find()
            .order_by_asc(casbin_rule::Column::Ptype)
            .order_by_asc(casbin_rule::Column::Id)
            .all(&self.db)
            .await?
            .into_iter()
            .map(CasbinRule::from)
            .collect())
    }

    async fn list_casbin_rules_by_ptype(
        &self,
        ptype: Ptype,
    ) -> Result<Vec<CasbinRule>, DatabaseError> {
        Ok(casbin_rule::Entity::find()
            .filter(casbin_rule::Column::Ptype.eq(ptype))
            .all(&self.db)
            .await?
            .into_iter()
            .map(CasbinRule::from)
            .collect())
    }

    async fn create_casbin_rule(
        &self,
        mut rule: casbin_rule::ActiveModel,
    ) -> Result<CasbinRule, DatabaseError> {
        rule.updated_at = Set(Utc::now().timestamp_millis());
        let res = rule.insert(&self.db).await?;
        Ok(res.into())
    }

    async fn update_casbin_rule(
        &self,
        mut rule: casbin_rule::ActiveModel,
    ) -> Result<CasbinRule, DatabaseError> {
        rule.updated_at = Set(Utc::now().timestamp_millis());
        let res = casbin_rule::Entity::update(rule).exec(&self.db).await?;
        Ok(res.into())
    }

    async fn delete_casbin_rule(&self, id: Uuid) -> Result<bool, DatabaseError> {
        debug!("Deleting casbin_rule: '({})'", id);
        let res = casbin_rule::Entity::delete_by_id(id).exec(&self.db).await?;
        let deleted = res.rows_affected > 0;
        if deleted {
            debug!("Casbin_rule deleted successfully: '({})'", id);
        }
        Ok(deleted)
    }

    async fn delete_casbin_rule_by_group(
        &self,
        group_type: GroupType,
        v0: Uuid,
        v1: Uuid,
    ) -> Result<bool, DatabaseError> {
        let ptype = Ptype::from(group_type);
        debug!(
            "Deleting casbin_rule where ptype={} v0={} v1={}",
            ptype, v0, v1
        );
        let res = casbin_rule::Entity::delete_many()
            .filter(casbin_rule::Column::Ptype.eq(ptype))
            .filter(casbin_rule::Column::V0.eq(v0))
            .filter(casbin_rule::Column::V1.eq(v1))
            .exec(&self.db)
            .await?;

        let deleted = res.rows_affected > 0;
        if deleted {
            debug!(
                "Casbin_rule deleted successfully: ptype={} v0={} v1={}",
                ptype, v0, v1
            );
        }
        Ok(deleted)
    }

    async fn create_casbin_rules_batch(
        &self,
        rules: Vec<CasbinRule>,
    ) -> Result<u64, DatabaseError> {
        if rules.is_empty() {
            return Ok(0);
        }
        let rows = casbin_rule::Entity::insert_many(
            rules
                .into_iter()
                .map(CasbinRule::into_active_model)
                .collect::<Vec<_>>(),
        )
        .exec_without_returning(&self.db)
        .await?;
        Ok(rows)
    }

    // --------------------------------------------------------- casbin_names

    async fn create_casbin_name(
        &self,
        mut name: casbin_name::ActiveModel,
    ) -> Result<CasbinName, DatabaseError> {
        name.updated_at = Set(Utc::now().timestamp_millis());
        let res = name.insert(&self.db).await?;
        Ok(res.into())
    }

    async fn update_casbin_name(
        &self,
        mut name: casbin_name::ActiveModel,
    ) -> Result<CasbinName, DatabaseError> {
        // Internal types may not be renamed or re-typed. A `NotSet` column is not
        // being written, so it cannot be a modification — only an explicit `Set`
        // that differs from the stored row counts.
        if let Some(id) = name.id.try_as_ref()
            && let Some(existing) = casbin_name::Entity::find_by_id(*id)
                .one(&self.db)
                .await?
                .map(CasbinName::from)
            && existing.is_internal()
            && (name.ptype.is_set() || name.name.is_set())
        {
            return Err(DatabaseError::InternalTypeModification);
        }

        name.updated_at = Set(Utc::now().timestamp_millis());
        let res = casbin_name::Entity::update(name).exec(&self.db).await?;
        Ok(res.into())
    }

    async fn delete_casbin_name(&self, id: Uuid) -> Result<Option<Dependents>, DatabaseError> {
        debug!("Deleting casbin_name: id={}", id);

        if let Some(casbin_name) = casbin_name::Entity::find_by_id(id)
            .one(&self.db)
            .await?
            .map(CasbinName::from)
            && casbin_name.is_internal()
        {
            return Err(DatabaseError::InternalTypeModification);
        }

        let txn = self.db.begin().await?;
        let removed = delete_dependents(&txn, id).await?;
        let res = casbin_name::Entity::delete_by_id(id).exec(&txn).await?;
        txn.commit().await?;
        let deleted = res.rows_affected > 0;
        if deleted {
            debug!(
                "Casbin_name deleted successfully: id={} with {:?}",
                id, removed
            );
        }
        Ok(deleted.then_some(removed))
    }

    async fn get_casbin_name_by_name(
        &self,
        name: &str,
    ) -> Result<Option<CasbinName>, DatabaseError> {
        Ok(casbin_name::Entity::find_by_name(name)
            .one(&self.db)
            .await?
            .map(CasbinName::from))
    }

    async fn list_casbin_names_by_ptype(
        &self,
        ptype: NamePtype,
        active_only: bool,
    ) -> Result<Vec<CasbinName>, DatabaseError> {
        let mut q = casbin_name::Entity::find().filter(casbin_name::Column::Ptype.eq(ptype));
        if active_only {
            q = q.filter(casbin_name::Column::IsActive.eq(true));
        }
        Ok(q.all(&self.db)
            .await?
            .into_iter()
            .map(CasbinName::from)
            .collect())
    }

    async fn list_casbin_names(&self, active_only: bool) -> Result<Vec<CasbinName>, DatabaseError> {
        let mut q = casbin_name::Entity::find();
        if active_only {
            q = q.filter(casbin_name::Column::IsActive.eq(true));
        }
        Ok(q.order_by_asc(casbin_name::Column::Ptype)
            .order_by_asc(casbin_name::Column::Name)
            .all(&self.db)
            .await?
            .into_iter()
            .map(CasbinName::from)
            .collect())
    }

    async fn list_casbin_names_user_visible(
        &self,
        active_only: bool,
    ) -> Result<Vec<CasbinName>, DatabaseError> {
        let mut q = casbin_name::Entity::find().filter(casbin_name::Column::Ptype.is_not_in([
            casbin_name::NamePtype::InternalActionType,
            casbin_name::NamePtype::InternalObjectType,
        ]));
        if active_only {
            q = q.filter(casbin_name::Column::IsActive.eq(true));
        }
        Ok(q.all(&self.db)
            .await?
            .into_iter()
            .map(CasbinName::from)
            .collect())
    }

    async fn create_casbin_names_batch(
        &self,
        names: Vec<CasbinName>,
    ) -> Result<u64, DatabaseError> {
        if names.is_empty() {
            return Ok(0);
        }
        let rows = casbin_name::Entity::insert_many(
            names
                .into_iter()
                .map(CasbinName::into_active_model)
                .collect::<Vec<_>>(),
        )
        .exec_without_returning(&self.db)
        .await?;
        Ok(rows)
    }

    // ----------------------------------------------------------- command_set

    async fn create_command_set(
        &self,
        mut set: command_set::ActiveModel,
    ) -> Result<CommandSet, DatabaseError> {
        set.updated_at = Set(Utc::now().timestamp_millis());
        Ok(set.insert(&self.db).await?.into())
    }

    async fn update_command_set(
        &self,
        mut set: command_set::ActiveModel,
    ) -> Result<CommandSet, DatabaseError> {
        set.updated_at = Set(Utc::now().timestamp_millis());
        Ok(command_set::Entity::update(set)
            .exec(&self.db)
            .await?
            .into())
    }

    async fn delete_command_set(&self, id: Uuid) -> Result<Option<Dependents>, DatabaseError> {
        debug!("Deleting command_set: id={}", id);
        let txn = self.db.begin().await?;
        let removed = delete_dependents(&txn, id).await?;
        let res = command_set::Entity::delete_by_id(id).exec(&txn).await?;
        txn.commit().await?;
        Ok((res.rows_affected > 0).then_some(removed))
    }

    async fn list_command_sets(&self, active_only: bool) -> Result<Vec<CommandSet>, DatabaseError> {
        let mut q = command_set::Entity::find();
        if active_only {
            q = q.filter(command_set::Column::IsActive.eq(true));
        }
        Ok(q.order_by_asc(command_set::Column::Name)
            .all(&self.db)
            .await?
            .into_iter()
            .map(CommandSet::from)
            .collect())
    }

    async fn create_command_sets_batch(&self, sets: Vec<CommandSet>) -> Result<u64, DatabaseError> {
        if sets.is_empty() {
            return Ok(0);
        }
        Ok(command_set::Entity::insert_many(
            sets.into_iter()
                .map(CommandSet::into_active_model)
                .collect::<Vec<_>>(),
        )
        .exec_without_returning(&self.db)
        .await?)
    }

    // ------------------------------------------------------------------ logs

    async fn insert_log(&self, mut log: event_log::ActiveModel) -> Result<(), DatabaseError> {
        log.created_at = Set(Utc::now().timestamp_millis());
        // `exec`, not `ActiveModel::insert`: the row is discarded, and with a
        // generated key `insert` would follow the write with a `SELECT` to
        // reconstruct a model nobody reads (SQLite and MySQL have no `RETURNING`
        // here). `id` is left `NotSet` so the database assigns it.
        event_log::Entity::insert(log).exec(&self.db).await?;
        Ok(())
    }

    async fn list_logs(&self) -> Result<Vec<EventLog>, DatabaseError> {
        Ok(event_log::Entity::find()
            // `id` breaks ties: `created_at` is milliseconds, and a burst on one
            // connection shares a stamp. Descending id puts the later write first,
            // which is the order they were appended in.
            .order_by_desc(event_log::Column::CreatedAt)
            .order_by_desc(event_log::Column::Id)
            .all(&self.db)
            .await?
            .into_iter()
            .map(EventLog::from)
            .collect())
    }

    // ------------------------------------------------------ command history

    async fn insert_history(
        &self,
        mut entry: command_history::ActiveModel,
    ) -> Result<(), DatabaseError> {
        // A stamp the caller set is the line's accept time and must survive the
        // write-behind lag; only fill one in when absent, unlike `insert_log`,
        // which always stamps. `exec` for the same reason as there: the row is
        // never read back by the writer, and `id` is left `NotSet` for the
        // database to assign.
        if matches!(entry.created_at, NotSet) {
            entry.created_at = Set(Utc::now().timestamp_millis());
        }
        command_history::Entity::insert(entry)
            .exec(&self.db)
            .await?;
        Ok(())
    }

    async fn list_history(
        &self,
        user_id: Uuid,
        scope: HistoryScope,
    ) -> Result<Vec<CommandHistory>, DatabaseError> {
        Ok(command_history::Entity::find()
            .filter(command_history::Column::UserId.eq(user_id))
            .filter(command_history::Column::Scope.eq(scope))
            // Oldest first: the preload walks this order into the editor, and
            // reedline's navigation relies on "greater id" meaning "more recent".
            .order_by_asc(command_history::Column::Id)
            .all(&self.db)
            .await?
            .into_iter()
            .map(CommandHistory::from)
            .collect())
    }

    async fn prune_history(
        &self,
        user_id: Uuid,
        scope: HistoryScope,
        keep: usize,
    ) -> Result<(), DatabaseError> {
        // One `(user, scope)` filter spelled once. A macro, not a closure:
        // the finder and the deleter are different types, and a closure
        // would have to pick one.
        macro_rules! pair {
            ($q:expr) => {
                $q.filter(command_history::Column::UserId.eq(user_id))
                    .filter(command_history::Column::Scope.eq(scope))
            };
        }

        // The id of the oldest survivor: the `keep`-th newest row, reached by
        // stepping past the `keep - 1` newer ones. Deleting "below that id"
        // spells the bound as a plain comparison rather than a `NOT IN`
        // subquery, which MySQL would refuse in a `DELETE`.
        let cutoff = if keep == 0 {
            // Keeping nothing deletes the pair outright. A `limit(0)` lookup
            // would find no cutoff row, which elsewhere means "fewer than
            // `keep` rows — nothing to prune"; zero is the opposite case, so
            // it cannot share that path.
            pair!(command_history::Entity::delete_many())
                .exec(&self.db)
                .await?;
            return Ok(());
        } else {
            pair!(command_history::Entity::find())
                .order_by_desc(command_history::Column::Id)
                .offset(keep as u64 - 1)
                .limit(1)
                .one(&self.db)
                .await?
        };
        // No `keep`-th newest row: there are fewer than `keep` lines, so every
        // one of them is a survivor.
        if let Some(cutoff) = cutoff {
            pair!(command_history::Entity::delete_many())
                .filter(command_history::Column::Id.lt(cutoff.id))
                .exec(&self.db)
                .await?;
        }
        Ok(())
    }

    async fn delete_history(&self, id: i64) -> Result<(), DatabaseError> {
        command_history::Entity::delete_by_id(id)
            .exec(&self.db)
            .await?;
        Ok(())
    }

    async fn clear_history(&self, user_id: Uuid, scope: HistoryScope) -> Result<(), DatabaseError> {
        command_history::Entity::delete_many()
            .filter(command_history::Column::UserId.eq(user_id))
            .filter(command_history::Column::Scope.eq(scope))
            .exec(&self.db)
            .await?;
        Ok(())
    }

    // ------------------------------------------------------ session records

    async fn create_session_recording(
        &self,
        mut recording: session_recording::ActiveModel,
    ) -> Result<SessionRecording, DatabaseError> {
        // `started_at` is this table's write stamp; the others use `updated_at`.
        recording.started_at = Set(Utc::now().timestamp_millis());
        let res = recording.insert(&self.db).await?;
        Ok(res.into())
    }

    async fn update_session_recording(
        &self,
        recording: session_recording::ActiveModel,
    ) -> Result<SessionRecording, DatabaseError> {
        let res = session_recording::Entity::update(recording)
            .exec(&self.db)
            .await?;
        Ok(res.into())
    }

    async fn get_session_recording_by_id(
        &self,
        id: Uuid,
    ) -> Result<Option<SessionRecording>, DatabaseError> {
        Ok(session_recording::Entity::find_by_id(id)
            .one(&self.db)
            .await?
            .map(SessionRecording::from))
    }

    async fn list_session_recordings(
        &self,
        limit: Option<i64>,
    ) -> Result<Vec<SessionRecording>, DatabaseError> {
        let mut q =
            session_recording::Entity::find().order_by_desc(session_recording::Column::StartedAt);
        if let Some(l) = limit {
            q = q.limit(l as u64);
        }
        Ok(q.all(&self.db)
            .await?
            .into_iter()
            .map(SessionRecording::from)
            .collect())
    }

    async fn list_session_recordings_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<SessionRecording>, DatabaseError> {
        Ok(session_recording::Entity::find()
            .filter(session_recording::Column::UserId.eq(user_id))
            .order_by_desc(session_recording::Column::StartedAt)
            .all(&self.db)
            .await?
            .into_iter()
            .map(SessionRecording::from)
            .collect())
    }

    async fn list_session_recordings_for_target(
        &self,
        target_id: Uuid,
    ) -> Result<Vec<SessionRecording>, DatabaseError> {
        Ok(session_recording::Entity::find()
            .filter(session_recording::Column::TargetId.eq(target_id))
            .order_by_desc(session_recording::Column::StartedAt)
            .all(&self.db)
            .await?
            .into_iter()
            .map(SessionRecording::from)
            .collect())
    }

    // ------------------------------------- queries with joins / aggregation
    // Delegated to `super::query`, which builds them through sea-query so the
    // emitted SQL is valid on every backend.

    async fn get_target_by_target_secret_id(
        &self,
        id: Uuid,
        active_only: bool,
    ) -> Result<Option<Target>, DatabaseError> {
        super::query::get_target_by_target_secret_id(&self.db, id, active_only).await
    }

    async fn get_targets_by_target_secret_ids(
        &self,
        ids: Vec<Uuid>,
        active_only: bool,
    ) -> Result<Vec<Target>, DatabaseError> {
        super::query::get_targets_by_target_secret_ids(&self.db, ids, active_only).await
    }

    async fn get_secret_by_target_secret_id(
        &self,
        id: Uuid,
        active_only: bool,
    ) -> Result<Option<Secret>, DatabaseError> {
        super::query::get_secret_by_target_secret_id(&self.db, id, active_only).await
    }

    async fn list_secrets_by_target_id(
        &self,
        target_id: Uuid,
    ) -> Result<Vec<SecretInfo>, DatabaseError> {
        super::query::list_secrets_for_target(&self.db, target_id).await
    }

    async fn list_roles_by_user_id(&self, user_id: Uuid) -> Result<Vec<Role>, DatabaseError> {
        super::query::list_roles_by_user_id(&self.db, user_id).await
    }

    async fn list_casbin_rule_group_by_ptype(
        &self,
        ptype: Ptype,
    ) -> Result<Vec<CasbinRuleGroup>, DatabaseError> {
        super::query::list_casbin_rule_group_by_ptype(&self.db, ptype).await
    }

    async fn list_targets_by_ids(
        &self,
        ids: Vec<Uuid>,
        pid: Uuid,
        active_only: bool,
    ) -> Result<Vec<TargetSecretName>, DatabaseError> {
        super::query::list_targets_by_ids(&self.db, ids, pid, active_only).await
    }

    async fn list_user_group(&self) -> Result<Vec<ObjectGroup>, DatabaseError> {
        super::query::list_user_group(&self.db).await
    }

    async fn list_target_group(&self) -> Result<Vec<ObjectGroup>, DatabaseError> {
        super::query::list_target_group(&self.db).await
    }

    async fn list_action_group(&self) -> Result<Vec<ObjectGroup>, DatabaseError> {
        super::query::list_action_group(&self.db).await
    }

    async fn check_object_active(&self, id: Uuid) -> Result<bool, DatabaseError> {
        super::query::check_object_active(&self.db, id).await
    }

    async fn list_recording_view_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<RecordingView>, DatabaseError> {
        super::query::list_recording_view_for_user(&self.db, user_id).await
    }

    async fn list_permission_polices(&self) -> Result<Vec<PermissionPolicy>, DatabaseError> {
        super::query::list_permission_polices(&self.db).await
    }
}

/// The rows that cannot outlive `id`: the bindings of a target or a secret,
/// and the `casbin_rule` rows naming `id` or one of those bindings.
///
/// `v0`–`v2` are polymorphic (a user, a binding or a name, by `ptype`), so no
/// foreign key can find the rules. Ids are uuids, unique across tables, so a
/// match in any of the three columns is a reference, and one query serves
/// every kind of row. A rule left behind points at nothing, and the readers
/// that label rules have to skip it.
async fn find_dependents<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
) -> Result<(Vec<Uuid>, Vec<casbin_rule::Model>), DatabaseError> {
    let bindings: Vec<Uuid> = target_secret::Entity::find()
        .filter(
            Condition::any()
                .add(target_secret::Column::TargetId.eq(id))
                .add(target_secret::Column::SecretId.eq(id)),
        )
        .all(db)
        .await?
        .into_iter()
        .map(|m| m.id)
        .collect();
    let named: Vec<Uuid> = bindings.iter().copied().chain([id]).collect();
    let rules = casbin_rule::Entity::find()
        .filter(
            Condition::any()
                .add(casbin_rule::Column::V0.is_in(named.clone()))
                .add(casbin_rule::Column::V1.is_in(named.clone()))
                .add(casbin_rule::Column::V2.is_in(named)),
        )
        .all(db)
        .await?;
    Ok((bindings, rules))
}

fn count_dependents(bindings: &[Uuid], rules: &[casbin_rule::Model]) -> Dependents {
    let permissions = rules.iter().filter(|r| r.ptype == Ptype::Policy).count() as u64;
    Dependents {
        bindings: bindings.len() as u64,
        memberships: rules.len() as u64 - permissions,
        permissions,
    }
}

/// Delete what cannot outlive `id`, before `id` itself goes, in the caller's
/// transaction. The foreign key would cascade the bindings on its own but not
/// the rules, so the rules are found while the bindings can still be.
async fn delete_dependents<C: ConnectionTrait>(
    db: &C,
    id: Uuid,
) -> Result<Dependents, DatabaseError> {
    let (bindings, rules) = find_dependents(db, id).await?;
    let removed = count_dependents(&bindings, &rules);
    if !rules.is_empty() {
        casbin_rule::Entity::delete_many()
            .filter(casbin_rule::Column::Id.is_in(rules.iter().map(|r| r.id)))
            .exec(db)
            .await?;
    }
    if !bindings.is_empty() {
        target_secret::Entity::delete_many()
            .filter(target_secret::Column::Id.is_in(bindings))
            .exec(db)
            .await?;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads a database written by the previous sqlx implementation and checks
    /// the storage-level assumptions this refactor depends on: UUIDs held as
    /// BLOB decode, `port` reads back in range, `authorized_keys` still parses
    /// as JSON-in-TEXT, and `event_log`'s pre-surrogate-key columns are queryable.
    ///
    /// Skipped unless `RUSTION_LEGACY_DB` points at such a file, so the normal
    /// test run stays self-contained:
    ///
    /// ```text
    /// RUSTION_LEGACY_DB=/path/to/old.db cargo test reads_legacy_sqlx_database -- --nocapture
    /// ```
    ///
    /// Uses the real entities rather than copies, so it fails if one drifts away
    /// from the on-disk layout.
    #[tokio::test]
    async fn reads_legacy_sqlx_database() {
        let Ok(path) = std::env::var("RUSTION_LEGACY_DB") else {
            eprintln!("RUSTION_LEGACY_DB not set; skipping");
            return;
        };

        // Read-only: this may be pointed at a real database.
        let db = sea_orm::Database::connect(format!("sqlite://{path}?mode=ro"))
            .await
            .expect("connect to legacy database");

        let users = user::Entity::find().all(&db).await.expect("read users");
        assert!(!users.is_empty(), "expected users in {path}");
        for u in &users {
            assert!(!u.id.is_nil(), "user id decoded as nil: {}", u.username);
            assert!(!u.updated_by.is_nil(), "updated_by decoded as nil");
        }

        let targets = target::Entity::find().all(&db).await.expect("read targets");
        for t in &targets {
            assert!(
                (1..=65535).contains(&t.port),
                "target {} port {} out of range",
                t.name,
                t.port
            );
        }

        // Exercises the StringArray JSON-in-TEXT value type.
        let keyed = users
            .iter()
            .filter_map(|u| u.authorized_keys.as_ref())
            .count();

        // `id` and `log_type` are excluded for the same reason as `ptype` below: a
        // legacy row predates the surrogate key and holds `log_type` as the text
        // `'server'` rather than a discriminant, so selecting either would assert
        // the opposite of the intended change. Both are what migrations 003 and 004
        // are for. The columns that were the old composite key still have to read,
        // along with the widest legacy `detail` values.
        let logs: Vec<(i64, Uuid, String)> = event_log::Entity::find()
            .select_only()
            .columns([
                event_log::Column::CreatedAt,
                event_log::Column::ConnectionId,
                event_log::Column::Detail,
            ])
            .into_tuple()
            .all(&db)
            .await
            .expect("read logs");
        for (created_at, connection_id, _) in &logs {
            assert!(*created_at > 0, "log created_at decoded as {created_at}");
            assert!(!connection_id.is_nil(), "log connection_id decoded as nil");
        }

        // `ptype` is deliberately excluded from both casbin reads below.
        //
        // It used to hold the strings `p`/`g1`/`g2`/`g3`; it is now
        // `Ptype`/`NamePtype`, stored as an integer. A legacy row therefore
        // cannot decode, and asserting that it does would be asserting the
        // opposite of the intended change. The rest of each row still has to
        // read, which is what this test is for — so select the other columns and
        // let `ptype` be the one thing that needs a migration.
        let rules: Vec<(Uuid, Uuid, Uuid)> = casbin_rule::Entity::find()
            .select_only()
            .columns([
                casbin_rule::Column::Id,
                casbin_rule::Column::V0,
                casbin_rule::Column::V1,
            ])
            .into_tuple()
            .all(&db)
            .await
            .expect("read casbin_rule");
        for (id, v0, v1) in &rules {
            assert!(!id.is_nil(), "rule id decoded as nil");
            assert!(!v0.is_nil() || !v1.is_nil(), "rule uuids decoded as nil");
        }

        session_recording::Entity::find()
            .all(&db)
            .await
            .expect("read session_recordings");
        secret::Entity::find().all(&db).await.expect("read secrets");
        target_secret::Entity::find()
            .all(&db)
            .await
            .expect("read target_secrets");
        let names: Vec<(Uuid, String)> = casbin_name::Entity::find()
            .select_only()
            .columns([casbin_name::Column::Id, casbin_name::Column::Name])
            .into_tuple()
            .all(&db)
            .await
            .expect("read casbin_names");

        eprintln!(
            "legacy read OK: {} users ({} with keys), {} targets, {} logs, {} rules, {} names \
             (ptype excluded: needs migration to integer; event_log.id needs 003, \
             event_log.log_type needs 004)",
            users.len(),
            keyed,
            targets.len(),
            logs.len(),
            rules.len(),
            names.len()
        );
    }
}
