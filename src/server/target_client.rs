//! Reaching a target as an SSH *client*: the stream the connection runs
//! over, the dial-up, and the host-key check.
//!
//! Connection dialect, so it lives in `server` beside its only caller,
//! [`BastionServer::connect_to_target`](super::bastion_server::BastionServer),
//! not in `database::models` with the storage type it dials for. The target's
//! row is data; connecting to it is server work.

use crate::database::models::Target;
use crate::server::error::ServerError;
use log::{debug, warn};
use russh::client as ru_client;
use russh::keys::PublicKeyOrCertificate;
use russh::keys::ssh_key::{self, PublicKey};
use russh::{Preferred, SshId, keys::Algorithm};
use std::borrow::Cow;
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(test)]
use uuid::Uuid;

/// Whatever a connection to a target — direct or through a proxy — runs over.
pub(crate) trait Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for T {}

impl Target {
    pub(crate) async fn build_connect(
        self,
        client_id: String,
        proxy: Option<Pin<Box<dyn Stream>>>,
    ) -> Result<ru_client::Handle<Self>, ServerError> {
        let preferred = self.preferred();

        let config = Arc::new(russh::client::Config {
            client_id: SshId::Standard(Cow::Owned(client_id)),
            preferred,
            ..Default::default()
        });

        match proxy {
            Some(p) => ru_client::connect_stream(config, p, self).await,
            None => ru_client::connect(config, (self.hostname.clone(), self.port), self).await,
        }
    }
}

/// The algorithms offered to a target.
///
/// The host key's own algorithm comes first, as before. A target running a
/// network operating system also offers `hmac-sha1` — plain and
/// `etm@openssh.com` — *after* the defaults, so a device with a better MAC
/// still picks it and only an old one falls back. Those devices pair it with
/// `aes…-ctr`; the default AEAD ciphers never negotiate a MAC at all.
fn preferred_for(target: &Target) -> Preferred {
    let mut preferred = if let Ok(pub_key) = PublicKey::from_openssh(&target.server_public_key) {
        if let Ok(algo) = Algorithm::new(pub_key.algorithm().as_str()) {
            debug!(
                "Preferred key: {} from target: {}({})",
                algo, target.name, target.id
            );
            Preferred {
                key: Cow::Owned(vec![algo]),
                ..<_>::default()
            }
        } else {
            Preferred::default()
        }
    } else {
        Preferred::default()
    };
    if target.kind.is_network_os() {
        let mut mac = preferred.mac.to_vec();
        mac.extend_from_slice(&[russh::mac::HMAC_SHA1_ETM, russh::mac::HMAC_SHA1]);
        preferred.mac = Cow::Owned(mac);
    }
    preferred
}

impl Target {
    fn preferred(&self) -> Preferred {
        preferred_for(self)
    }
}

impl ru_client::Handler for Target {
    type Error = ServerError;
    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let target_public_key = ssh_key::PublicKey::from_openssh(self.server_public_key.as_str())
            .map_err(russh::keys::Error::from)?;
        if target_public_key.key_data() == server_public_key.public_key().key_data() {
            return Ok(true);
        }
        warn!(
            "The public key of target: {}({}) doesn't match: {}",
            self.name,
            self.id,
            server_public_key.public_key().to_string()
        );
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::entity::target::TargetKind;

    fn target(kind: TargetKind) -> Target {
        let mut t = Target::new(Uuid::now_v7());
        t.kind = kind;
        t
    }

    fn macs(kind: TargetKind) -> Vec<russh::mac::Name> {
        preferred_for(&target(kind)).mac.to_vec()
    }

    fn names(macs: &[russh::mac::Name]) -> Vec<&str> {
        macs.iter().map(|m| m.as_ref()).collect()
    }

    /// A Linux host — SONiC among them — offers exactly what it did.
    #[test]
    fn a_host_offers_the_default_macs() {
        assert_eq!(macs(TargetKind::Linux), Preferred::default().mac.to_vec());
    }

    /// A switch offers hmac-sha1 too, last: better MACs are still preferred.
    #[test]
    fn a_switch_offers_hmac_sha1_after_the_defaults() {
        let defaults = Preferred::default().mac.to_vec();
        let default_names = names(&defaults);
        for kind in [
            TargetKind::CiscoIos,
            TargetKind::HuaweiVrp,
            TargetKind::H3cComware,
            TargetKind::JuniperJunos,
        ] {
            let macs = macs(kind);
            assert_eq!(macs.len(), defaults.len() + 2, "{kind:?}");
            assert_eq!(names(&macs[..defaults.len()]), default_names, "{kind:?}");
            assert_eq!(
                names(&macs[defaults.len()..]),
                ["hmac-sha1-etm@openssh.com", "hmac-sha1"],
                "{kind:?}"
            );
        }
    }
}
