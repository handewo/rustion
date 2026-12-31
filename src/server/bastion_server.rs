use super::RunningJobs;
use super::casbin;
use super::extend_policy::ExtendPolicyReq;
use crate::database::DatabaseRepository;
use crate::database::Uuid;
use crate::database::common::{INTERNAL_ACTIONS, INTERNAL_OBJECTS, InternalUuids};
use crate::database::entity::{casbin_name, event_log, user};
use crate::database::models::NamePtype;
use crate::server::HandlerBackend;
use crate::server::error::ServerError;
use crate::utils::proxy_connect;
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, Generate, KeyInit, Nonce},
};
use argon2::{Argon2, password_hash::PasswordHasher};
use log::{error, info, trace, warn};
use moka::future::Cache;
use moka::ops::compute::{CompResult, Op};
use petgraph::stable_graph::StableDiGraph;
use rand::rng;
use russh::client as ru_client;
use russh::keys::Algorithm;
use russh::server::{Config as RusshConfig, Server};
use sea_orm::ActiveValue::Set;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;

use super::bastion_handler::BastionHandler;
use crate::config::Config;
use crate::database::models;
use crate::database::models::{GroupType, Ptype};
use crate::database::service::DatabaseService;
use base64::{Engine as _, engine::general_purpose};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::RwLock;

type PinBoxStream<'a> = Pin<
    Box<
        dyn Future<Output = Result<Option<Pin<Box<dyn super::target_client::Stream>>>, ServerError>>
            + Send
            + 'a,
    >,
>;

#[derive(Clone)]
pub struct BastionServer {
    config: Config,
    secret_key: Aes256Gcm,
    database: DatabaseService,
    client_ip_pool: Cache<std::net::IpAddr, u32>,
    client_user_pool: Cache<String, u32>,
    connection_pool: Option<super::connection_pool::ConnectionPool>,
    /// The role graphs and policies `enforce` reads, held in memory. See
    /// [`casbin::Snapshot`] for when it is reloaded.
    snapshot: Arc<RwLock<casbin::Snapshot>>,
    /// Changes at every swap of `snapshot`. A limited-shell prompt that
    /// reads the sets once compares it to know when to read them again.
    policies_id: Arc<AtomicU64>,
    /// The commands running, for `rjobs` and `rkill` from any of a user's
    /// sessions.
    jobs: RunningJobs,
}

/// Said after the policy snapshot was swapped: a prompt that read the
/// command sets under the old one reads them again.
fn policies_swapped(policies_id: &AtomicU64) {
    policies_id.fetch_add(1, Ordering::SeqCst);
}

impl Server for BastionServer {
    type Handler = BastionHandler<Self>;
    fn new_client(&mut self, client_ip: Option<std::net::SocketAddr>) -> BastionHandler<Self> {
        BastionHandler::new(
            client_ip,
            self.config.max_auth_attempts_per_conn,
            Arc::new(self.clone()),
        )
    }

    fn handle_session_error(&mut self, error: <Self::Handler as russh::server::Handler>::Error) {
        error!("Session error: {}", error);
    }
}

impl BastionServer {
    pub async fn with_config(mut config: Config) -> Result<Self, ServerError> {
        let b64_token = match config.take_secret_token() {
            Some(token) => token,
            None => return Err(ServerError::MissingSecretToken),
        };

        let plain_token = general_purpose::STANDARD
            .decode(b64_token)
            .map_err(|e| ServerError::SecretTokenDecode { source: e })?;

        let token = aes_gcm::Aes256Gcm::new_from_slice(&plain_token).map_err(|e| {
            ServerError::EncryptionKeyError {
                reason: e.to_string(),
            }
        })?;

        // Initialize database service
        let database = DatabaseService::new(&config.database).await?;

        const MAX_CAPACITY: u64 = 5000;
        let connection_pool = if config.reuse_target_connection {
            let idle = config.target_cache_duration;
            let cache = Cache::builder()
                .max_capacity(MAX_CAPACITY)
                .time_to_idle(idle)
                .build();
            let res = cache.clone();
            tokio::spawn(async move {
                loop {
                    // Expired cache will be removed every 1 minute
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                    cache.run_pending_tasks().await;
                }
            });
            Some(res)
        } else {
            None
        };

        let client_ip_pool = Cache::builder().time_to_idle(config.unban_duration).build();
        let cache = client_ip_pool.clone();
        tokio::spawn(async move {
            loop {
                // Expired cache will be removed every 1 minute
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                cache.run_pending_tasks().await;
            }
        });

        let client_user_pool = Cache::builder().time_to_idle(config.unban_duration).build();
        let cache = client_user_pool.clone();
        tokio::spawn(async move {
            loop {
                // Expired cache will be removed every 1 minute
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                cache.run_pending_tasks().await;
            }
        });

        let snapshot = Arc::new(RwLock::new(load_snapshot(database.repository()).await?));
        let policies_id = Arc::new(AtomicU64::new(0));
        // Changes the admin TUI makes reload the snapshot as they are made.
        // The timer is for changes this process does not make: another rustion
        // on the same database, or SQL run by hand. See
        // `Config::policy_reload_interval`; zero is off.
        let every = config.policy_reload_interval;
        if !every.is_zero() {
            let (database, snapshot, policies_id) =
                (database.clone(), snapshot.clone(), policies_id.clone());
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(every);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                // The first tick completes at once, and the snapshot was just loaded.
                tick.tick().await;
                loop {
                    tick.tick().await;
                    match load_snapshot(database.repository()).await {
                        Ok(s) => {
                            *snapshot.write().await = s;
                            policies_swapped(&policies_id);
                        }
                        Err(e) => warn!("Periodic policy reload failed, keeping the last: {}", e),
                    }
                }
            });
        }

        // Every server resolves the internal names against its own database, so
        // each database gains any action this version added. The global keeps the
        // first; see `InternalUuids::init`.
        InternalUuids::init(load_internal_uuids(database.repository()).await?);

        Ok(Self {
            config,
            secret_key: token,
            database,
            client_ip_pool,
            client_user_pool,
            connection_pool,
            snapshot,
            policies_id,
            jobs: RunningJobs::default(),
        })
    }

    /// The process boundary: called straight from `cli`, and mixes the config
    /// and russh setup this needs with the server's own errors, so it still
    /// speaks [`crate::error::Error`]. Everything below it speaks
    /// [`ServerError`].
    pub async fn run(&mut self) -> Result<(), crate::error::Error> {
        // Load server key or generate a random one
        let key_file = Path::new(&self.config.server_key);
        let keys = if key_file.exists() {
            vec![russh::keys::PrivateKey::read_openssh_file(key_file).map_err(russh::Error::from)?]
        } else {
            warn!("Server key file not found, generating a random key",);
            vec![
                russh::keys::PrivateKey::random(&mut rng(), Algorithm::Ed25519)
                    .map_err(russh::Error::from)?,
            ]
        };

        let russh_config = RusshConfig {
            keys,
            server_id: russh::SshId::Standard(self.config.server_id.clone().into()),
            inactivity_timeout: self.config.inactivity_timeout,
            auth_rejection_time: self.config.auth_rejection_time,
            ..Default::default()
        };

        let listen_addr = self.config.parse_listen_addr()?;
        info!("Starting rustion server on {}", listen_addr);

        let socket = tokio::net::TcpListener::bind(listen_addr).await?;
        let server = self.run_on_socket(Arc::new(russh_config), &socket);
        // TODO: gracefully shutdown when catch TERM signal
        let _handle = server.handle();

        server.await?;
        Ok(())
    }

    /// Hash a plain-text password and return a PHC string.
    fn hash_password(&self, password: &str) -> Result<String, argon2::password_hash::Error> {
        let argon2 = Argon2::default();
        let hash = argon2.hash_password(password.as_bytes())?;
        Ok(hash.to_string())
    }

    fn connect_to_proxy<'a>(
        &'a self,
        dest: &'a models::Target,
        proxy: http::Uri,
    ) -> PinBoxStream<'a> {
        Box::pin(async move {
            match proxy.scheme_str() {
                Some("ssh") => {
                    let host = proxy.host().ok_or(ServerError::InvalidProxyUrl)?;
                    let id = crate::database::Uuid::parse_str(host)
                        .map_err(|_| ServerError::InvalidProxyUrl)?;
                    let target = if let Some(t) = self
                        .db_repository()
                        .get_target_by_target_secret_id(id, true)
                        .await?
                    {
                        t
                    } else {
                        return Ok(None);
                    };
                    let agent =
                        if let Some(t) = self.connect_to_target(target.clone(), id, false).await? {
                            t
                        } else {
                            return Ok(None);
                        };
                    match agent
                        .as_ref()
                        .channel_open_direct_tcpip(&dest.hostname, dest.port as u32, "127.0.0.1", 0)
                        .await
                    {
                        Ok(ch) => Ok(Some(Box::pin(ch.into_stream())
                            as Pin<Box<dyn super::target_client::Stream>>)),
                        Err(
                            russh::Error::ChannelOpenFailure(
                                russh::ChannelOpenFailure::AdministrativelyProhibited,
                            )
                            | russh::Error::SendError,
                        ) => {
                            let agent =
                                if let Some(t) = self.connect_to_target(target, id, true).await? {
                                    t
                                } else {
                                    return Ok(None);
                                };
                            let ch = agent
                                .as_ref()
                                .channel_open_direct_tcpip(
                                    &dest.hostname,
                                    dest.port as u32,
                                    "127.0.0.1",
                                    0,
                                )
                                .await?;
                            Ok(Some(Box::pin(ch.into_stream())
                                as Pin<Box<dyn super::target_client::Stream>>))
                        }
                        Err(e) => Err(e.into()),
                    }
                }
                Some("http") | Some("https") => {
                    let stream = proxy_connect(proxy, dest.hostname.clone(), dest.port).await?;
                    Ok(Some(
                        Box::pin(stream) as Pin<Box<dyn super::target_client::Stream>>
                    ))
                }
                _ => Err(ServerError::InvalidProxyUrl),
            }
        })
    }

    fn decrypt_with_secret_key(&self, text: &str) -> Result<String, ServerError> {
        let encrypt_key = general_purpose::STANDARD
            .decode(text)
            .map_err(|e| ServerError::Base64Decode { source: e })?;
        let (nonce, ciphertext) = encrypt_key.split_at(12);
        let nonce =
            Nonce::<Aes256Gcm>::try_from(nonce).map_err(|e| ServerError::DecryptionFailed {
                reason: e.to_string(),
            })?;

        match self.secret_key.decrypt(&nonce, ciphertext) {
            Ok(plain) => Ok(String::from_utf8_lossy(&plain).to_string()),
            Err(e) => Err(ServerError::DecryptionFailed {
                reason: e.to_string(),
            }),
        }
    }

    pub async fn generate_random_password(
        &self,
        mut user: user::ActiveModel,
    ) -> Result<String, ServerError> {
        let password = crate::common::gen_password(12);
        let h = self
            .hash_password(&password)
            .map_err(|_| ServerError::PasswordHashFailed)?;
        user.password_hash = Set(Some(h));
        self.database.repository().update_user(user).await?;
        Ok(password.to_string())
    }
}

/// Look up every internal name.
///
/// A missing action is inserted and warned about: a database created by an
/// older version lacks the actions added since, and refusing to start would
/// leave it with no way forward. A missing object is still an error, because
/// objects have existed since `--init` and losing one means the database is
/// damaged, not old.
async fn load_internal_uuids(repo: &dyn DatabaseRepository) -> Result<InternalUuids, ServerError> {
    let mut ids = HashMap::new();
    for name in INTERNAL_OBJECTS {
        let n = repo.get_casbin_name_by_name(name).await?.ok_or_else(|| {
            ServerError::InternalObjectNotFound {
                name: name.to_string(),
            }
        })?;
        ids.insert(name, n.id);
    }
    for name in INTERNAL_ACTIONS {
        let id = match repo.get_casbin_name_by_name(name).await? {
            Some(n) => n.id,
            None => {
                let n = repo
                    .create_casbin_name(casbin_name::ActiveModel {
                        id: Set(Uuid::now_v7()),
                        ptype: Set(NamePtype::InternalActionType),
                        name: Set(name.to_string()),
                        is_active: Set(true),
                        // Written by the system, not by any user.
                        updated_by: Set(Uuid::nil()),
                        ..Default::default()
                    })
                    .await?;
                warn!(
                    "Internal action '{}' was missing; inserted as {}. No policy grants it yet, so its operations are denied until an admin adds one.",
                    name, n.id
                );
                n.id
            }
        };
        ids.insert(name, id);
    }
    Ok(InternalUuids::from_ids(&ids))
}

impl super::HandlerBackend for BastionServer {
    async fn get_user_by_username(
        &self,
        name: &str,
        active_only: bool,
    ) -> Result<Option<models::User>, ServerError> {
        self.database
            .repository()
            .get_user_by_username(name, active_only)
            .await
            .map_err(ServerError::from)
    }

    async fn list_targets_for_user(
        &self,
        user_id: &Uuid,
        active_only: bool,
    ) -> Result<Vec<models::TargetSecretName>, ServerError> {
        let mut res = Vec::new();
        // Taken from the snapshot first, so the lock is not held across the
        // queries below: (policy id, its object, every id under that object).
        let allowed_policies: Vec<(Uuid, Uuid, Vec<Uuid>)> = {
            let snapshot = self.snapshot.read().await;
            snapshot
                .match_sub(*user_id)
                .map(|p| {
                    let group_ids = snapshot
                        .roles
                        .fetch_role_from_start(p.rule.v1, GroupType::Object);
                    (p.rule.id, p.rule.v1, group_ids)
                })
                .collect()
        };

        // NOTE: Duplicate ids of target_secrets due to different policies.
        for (pol_id, pol_v1, group_ids) in allowed_policies {
            let ts = self
                .database
                .repository()
                .list_targets_by_ids(group_ids, pol_id, active_only)
                .await?;
            if ts.is_empty() {
                // Try pol.v1 directly as a target_secret ID
                let t = self
                    .database
                    .repository()
                    .list_targets_by_ids(vec![pol_v1], pol_id, active_only)
                    .await?;
                if !t.is_empty() {
                    res.extend_from_slice(&t);
                }
            } else {
                res.extend_from_slice(&ts);
            }
        }
        Ok(res)
    }

    async fn connect_to_target(
        &self,
        target: models::Target,
        target_secret_id: Uuid,
        force_build_connect: bool,
    ) -> Result<Option<Arc<ru_client::Handle<models::Target>>>, ServerError> {
        if let Some(pool) = self.connection_pool.as_ref() {
            if force_build_connect {
                pool.invalidate(&target_secret_id).await;
            }
            if let Some(t) = pool.get(&target_secret_id).await {
                return Ok(Some(t));
            }
        };
        let mut secret = match self
            .database
            .repository()
            .get_secret_by_target_secret_id(target_secret_id, true)
            .await?
        {
            Some(s) => {
                if !s.is_active {
                    return Ok(None);
                }
                s
            }
            None => return Ok(None),
        };

        let proxy = target
            .proxy
            .as_deref()
            .map(http::Uri::try_from)
            .transpose()
            .map_err(|_| ServerError::InvalidProxyUrl)?;

        let stream = match proxy {
            Some(p) => {
                if let Some(s) = self.connect_to_proxy(&target, p).await? {
                    Some(s)
                } else {
                    return Ok(None);
                }
            }
            None => None,
        };
        let mut handle = target
            .build_connect(self.config.client_id.clone(), stream)
            .await?;

        if let Some(k) = secret.take_private_key() {
            let key = match russh::keys::decode_secret_key(
                self.decrypt_with_secret_key(&k)?.as_str(),
                None,
            ) {
                Ok(k) => k,
                Err(e) => {
                    if matches!(e, russh::keys::Error::KeyIsEncrypted) {
                        let pass = match secret.take_password() {
                            Some(pub_key) => Some(self.decrypt_with_secret_key(&pub_key)?),
                            None => None,
                        };
                        match russh::keys::decode_secret_key(
                            self.decrypt_with_secret_key(&k)?.as_str(),
                            pass.as_deref(),
                        ) {
                            Ok(key) => key,
                            Err(e) => return Err(e.into()),
                        }
                    } else {
                        return Err(e.into());
                    }
                }
            };
            let auth_res = handle
                .authenticate_publickey(
                    secret.user.clone(),
                    russh::keys::PrivateKeyWithHashAlg::new(
                        Arc::new(key),
                        handle.best_supported_rsa_hash().await?.flatten(),
                    ),
                )
                .await?;
            if auth_res.success() {
                let handle = Arc::new(handle);
                if let Some(pool) = self.connection_pool.as_ref() {
                    pool.insert(target_secret_id, handle.clone()).await;
                };
                return Ok(Some(handle));
            }
        };

        if let Some(p) = secret.take_password() {
            let pass = self.decrypt_with_secret_key(&p)?;
            let auth_res = handle.authenticate_password(secret.user, pass).await?;
            if auth_res.success() {
                let handle = Arc::new(handle);
                if let Some(pool) = self.connection_pool.as_ref() {
                    pool.insert(target_secret_id, handle.clone()).await;
                };
                return Ok(Some(handle));
            }
        }

        Ok(None)
    }

    async fn update_user_password(
        &self,
        password: String,
        mut user: user::ActiveModel,
    ) -> Result<models::User, ServerError> {
        let h = self
            .hash_password(&password)
            .map_err(|_| ServerError::PasswordHashFailed)?;
        user.password_hash = Set(Some(h));
        self.database
            .repository()
            .update_user(user)
            .await
            .map_err(ServerError::from)
    }

    fn set_password(
        &self,
        user: &mut user::ActiveModel,
        password: &str,
    ) -> Result<(), ServerError> {
        let h = self
            .hash_password(password)
            .map_err(|_| ServerError::PasswordHashFailed)?;
        user.password_hash = Set(Some(h));
        Ok(())
    }

    async fn insert_log(&self, event: super::Event) {
        // `created_at` is stamped by the repository.
        let l = event_log::ActiveModel {
            connection_id: Set(event.connection_id),
            user_id: Set(event.user_id),
            log_type: Set(event.kind),
            detail: Set(event.detail),
            ..Default::default()
        };
        if let Err(e) = self.database.repository().insert_log(l).await {
            error!("Insert log to database failed: {}", e);
        };
    }

    async fn clear_auth_attempts(
        &self,
        socket_addr: Option<std::net::SocketAddr>,
        username: String,
    ) {
        if let Some(sa) = socket_addr {
            let ip = sa.ip();
            remove_counter(&self.client_ip_pool, &ip).await;
        }

        remove_counter(&self.client_user_pool, &username).await;
    }

    async fn reject_auth_attempts(
        &self,
        socket_addr: Option<std::net::SocketAddr>,
        username: String,
    ) -> bool {
        let mut res = false;
        if let Some(sa) = socket_addr {
            let ip = sa.ip();
            let result = increment_counter(&self.client_ip_pool, &ip).await;
            if let CompResult::ReplacedWith(entry) = result
                && entry.value() > &self.config.max_ip_attempts
            {
                warn!("Brute-force login detected from {}", ip);
                res = true;
            }
        }

        let result = increment_counter(&self.client_user_pool, &username).await;
        if let CompResult::ReplacedWith(entry) = result
            && entry.value() > &self.config.max_user_attempts
        {
            warn!("Brute-force login detected for user: {}", username);
            res = true;
        }

        res
    }

    fn db_repository(&self) -> &dyn DatabaseRepository {
        self.database.repository()
    }

    async fn enforce(
        &self,
        sub: Uuid,
        obj: Uuid,
        act: Uuid,
        ext: ExtendPolicyReq,
    ) -> Result<bool, ServerError> {
        // Decided from the snapshot alone, under one read lock and with no
        // query, so a reload is never left waiting on a database round trip.
        let granted = self.snapshot.read().await.grants(sub, obj, act, &ext)?;
        if !granted {
            return Ok(false);
        }
        // Activity is not in the snapshot: `is_active` is edited on targets,
        // secrets, bindings and names, none of which reload it.
        if !self.database.repository().check_object_active(obj).await? {
            trace!(
                "Reject due to object not active, sub: {}, obj: {}",
                sub, obj
            );
            return Ok(false);
        }
        Ok(true)
    }

    async fn command_sets_for(
        &self,
        sub: Uuid,
        obj: Uuid,
        ext: ExtendPolicyReq,
    ) -> Result<Vec<Arc<casbin::CompiledCommandSet>>, ServerError> {
        let sets = self
            .snapshot
            .read()
            .await
            .granted_command_sets(sub, obj, &ext)?;
        // TODO: Check if command set is active
        if sets.is_empty() || !self.database.repository().check_object_active(obj).await? {
            return Ok(Vec::new());
        }
        Ok(sets)
    }

    fn command_timeout(&self) -> std::time::Duration {
        self.config.command_timeout
    }

    fn jobs(&self) -> &RunningJobs {
        &self.jobs
    }

    fn history_size(&self) -> usize {
        self.config.history_size
    }

    fn enable_record(&self) -> bool {
        self.config.enable_record
    }

    fn record_input(&self) -> bool {
        self.config.record_input
    }

    fn record_path(&self) -> &str {
        &self.config.record_path
    }

    fn theme(&self) -> crate::config::ThemeName {
        self.config.theme
    }

    fn language(&self) -> crate::i18n::Lang {
        self.config.language
    }

    /// Read before the lock is taken, so checks keep answering from the old
    /// snapshot until the swap.
    async fn reload_policies(&self) -> Result<(), ServerError> {
        let snapshot = load_snapshot(self.database.repository()).await?;
        *self.snapshot.write().await = snapshot;
        policies_swapped(&self.policies_id);
        Ok(())
    }

    fn policies_id(&self) -> u64 {
        self.policies_id.load(Ordering::SeqCst)
    }

    fn encrypt_plain_text(&self, text: &str) -> Result<String, ServerError> {
        let nonce = Nonce::<Aes256Gcm>::generate();

        let ciphertext = self
            .secret_key
            .encrypt(&nonce, text.as_bytes())
            .map_err(|e| ServerError::EncryptionFailed {
                reason: e.to_string(),
            })?;

        let mut blob = Vec::with_capacity(nonce.len() + ciphertext.len());
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);

        Ok(general_purpose::STANDARD.encode(blob))
    }

    async fn get_graph(&self, rt: GroupType) -> StableDiGraph<casbin::RuleNode, ()> {
        self.snapshot.read().await.roles.get_group(rt)
    }
}

/// Read `casbin_rule` into a [`casbin::Snapshot`]: the three role graphs and
/// the `p` rules, with each rule's `v3` parsed.
async fn load_snapshot(repo: &dyn DatabaseRepository) -> Result<casbin::Snapshot, ServerError> {
    let g1 = repo.list_casbin_rule_group_by_ptype(Ptype::G1).await?;
    let g2 = repo.list_casbin_rule_group_by_ptype(Ptype::G2).await?;
    let g3 = repo.list_casbin_rule_group_by_ptype(Ptype::G3).await?;
    let policies = repo.list_casbin_rules_by_ptype(Ptype::Policy).await?;
    let command_sets = repo.list_command_sets(true).await?;
    Ok(casbin::Snapshot::new(
        casbin::RoleManage::new(g1, g2, g3)?,
        policies,
        command_sets,
    ))
}

async fn remove_counter<T>(cache: &Cache<T, u32>, key: &T)
where
    T: ToOwned<Owned = T> + std::hash::Hash + Eq + Sized + Send + Sync + 'static,
{
    cache.invalidate(key).await;
}

async fn increment_counter<T>(cache: &Cache<T, u32>, key: &T) -> CompResult<T, u32>
where
    T: ToOwned<Owned = T> + std::hash::Hash + Eq + Sized + Send + Sync + 'static,
{
    cache
        .entry_by_ref(key)
        .and_compute_with(|maybe_entry| {
            let op = if let Some(entry) = maybe_entry {
                let counter = entry.into_value();
                Op::Put(counter.saturating_add(1)) // Update
            } else {
                Op::Put(1) // Insert
            };
            // Return a Future that is resolved to `op` immediately.
            std::future::ready(op)
        })
        .await
}
