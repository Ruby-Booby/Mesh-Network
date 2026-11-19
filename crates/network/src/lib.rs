//! Experimental shared orchestration, not an agent daemon or desktop listener.
//! All traffic uses PeerConnection's existing authenticated A/B/C transport.
mod dial;
mod dial_controller;
mod dial_policy;
mod discovery_cache;
#[cfg(test)]
mod tests;
mod worker;
pub use dial::{connect_plan, connect_plan_with_policy, DialedPeer};
pub use dial_controller::{DialController, DialLimits, DialUsage};
pub use dial_policy::DialPolicy;
pub use discovery_cache::DiscoveryCache;
use std::{collections::VecDeque, path::Path, time::Duration};
use tripath_identity::{LocalIdentity, RepairInvitation, VerifiedRepairInvitation};
pub use tripath_messaging::durable::EmptyHistoryApproval;
use tripath_messaging::{
    durable::{
        DurableConversation, LocalMessage, MessageId, QueueEntry, ReceiveEvent, RecoveryReport,
    },
    establishment::{Initiator, Purpose, Responder},
    Conversation, PendingConversation,
};
use tripath_transport::{unix_now, PeerConnection};
use worker::{run, Owned};
use zeroize::Zeroizing;

const DEADLINE: Duration = Duration::from_secs(20);
const MAX_FRAME: usize = 32751;
const MAX_CONTROL: usize = 8192;
const MAX_EARLY: usize = 4;
const OFFER: u8 = 1;
const READY: u8 = 2;
const CONFIRM: u8 = 3;
const FINISHED: u8 = 4;
const DATA: u8 = 5;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("network lifecycle protocol or identity mismatch")]
    Protocol,
    #[error("session establishment deadline exceeded")]
    Timeout,
    #[error("connection is unavailable; establish a fresh session")]
    Disconnected,
    #[error("repair destination already exists; open the existing vault instead")]
    ExistingVault,
    #[error("local blocking-work capacity reached; retry later")]
    WorkerBusy,
    #[error("local worker was interrupted or failed; reopen committed records")]
    Worker,
    #[error("none of the approved addresses authenticated the expected peer")]
    Unreachable,
    #[error("invalid local dial retry policy")]
    DialPolicy,
    #[error("approved dial time budget exhausted")]
    DialDeadline,
    #[error("invalid local dial controller limits")]
    DialLimits,
    #[error("local outbound connection capacity reached; retry later")]
    DialCapacity,
    #[error("local outbound attempt budget exhausted; retry after the configured window")]
    DialRateLimited,
    #[error("local dial controller has stopped")]
    DialStopped,
    #[error(transparent)]
    Discovery(#[from] tripath_discovery::Error),
    #[error(transparent)]
    DiscoveryVault(#[from] tripath_discovery::persistent::Error),
    #[error(transparent)]
    Transport(#[from] tripath_transport::Error),
    #[error(transparent)]
    Messaging(#[from] tripath_messaging::Error),
    #[error(transparent)]
    Vault(#[from] tripath_messaging::durable::Error),
}
type Result<T> = std::result::Result<T, Error>;

fn secret(passphrase: &str) -> Result<Zeroizing<String>> {
    if !(12..=256).contains(&passphrase.len()) {
        return Err(Error::Vault(tripath_messaging::durable::Error::Invalid));
    }
    Ok(Zeroizing::new(passphrase.to_owned()))
}

/// Unlock existing records off the async runtime thread. This does not restore
/// live MLS keys; use authenticated recovery before any network delivery.
pub async fn open_vault(
    path: &Path,
    passphrase: &str,
    expected_owner: &str,
    expected_peer: &str,
) -> Result<DurableConversation> {
    if expected_owner.len() != 68 || expected_peer.len() != 68 {
        return Err(Error::Protocol);
    }
    let path = path.to_owned();
    let passphrase = secret(passphrase)?;
    let owner = expected_owner.to_owned();
    let peer = expected_peer.to_owned();
    run(move || {
        Ok(DurableConversation::open(
            &path,
            &passphrase,
            &owner,
            &peer,
            unix_now()?,
        )?)
    })
    .await
}

// Owning the connection makes dropping/cancelling a handshake close it, even
// before the first poll. Cancelled crypto work can finish but cannot continue
// the network exchange or return its state to a new handshake.
struct ConnectionGuard(PeerConnection);
impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.close();
    }
}

fn encode(kind: u8, payload: &[u8]) -> Result<Vec<u8>> {
    if !(OFFER..=DATA).contains(&kind)
        || payload.is_empty()
        || payload.len() > MAX_FRAME - 5
        || (kind != DATA && payload.len() > MAX_CONTROL)
    {
        return Err(Error::Protocol);
    }
    let mut bytes = b"TNS1".to_vec();
    bytes.push(kind);
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

fn decode(bytes: &[u8]) -> Result<(u8, &[u8])> {
    if bytes.len() <= 5
        || bytes.len() > MAX_FRAME
        || &bytes[..4] != b"TNS1"
        || !(OFFER..=DATA).contains(&bytes[4])
        || (bytes[4] != DATA && bytes.len() - 5 > MAX_CONTROL)
    {
        return Err(Error::Protocol);
    }
    Ok((bytes[4], &bytes[5..]))
}

async fn send(connection: &mut PeerConnection, kind: u8, payload: &[u8]) -> Result<()> {
    connection.send_ciphertext(&encode(kind, payload)?).await?;
    Ok(())
}

async fn expected(
    connection: &mut PeerConnection,
    kind: u8,
    early: &mut VecDeque<Vec<u8>>,
) -> Result<Vec<u8>> {
    loop {
        let packet = connection.receive().await?;
        let (received_kind, payload) = decode(&packet.ciphertext)?;
        if received_kind == kind {
            return Ok(payload.to_vec());
        }
        // Different QUIC streams can reorder the responder's FINISHED and its
        // first application packets. Buffer only here, with a fixed byte bound.
        if kind == FINISHED && received_kind == DATA && early.len() < MAX_EARLY {
            early.push_back(payload.to_vec());
        } else {
            return Err(Error::Protocol);
        }
    }
}

async fn establish(
    connection: &mut PeerConnection,
    pending: PendingConversation,
    purpose: Purpose,
) -> Result<(Conversation, VecDeque<Vec<u8>>)> {
    let peer = connection.verified_peer().clone();
    let local_id = pending.identity_id()?;
    if local_id == peer.identity_id() {
        return Err(Error::Protocol);
    }
    let initiate = local_id < peer.identity_id();
    let mut early = VecDeque::new();
    let conversation = if initiate {
        let (initiator, welcome) =
            run(move || Ok(Initiator::start(pending, &peer, unix_now()?, purpose)?)).await?;
        send(connection, OFFER, &welcome).await?;
        let ready = expected(connection, READY, &mut early).await?;
        let (initiator, confirm) = run(move || Ok(initiator.ready(&ready)?)).await?;
        send(connection, CONFIRM, &confirm).await?;
        let finished = expected(connection, FINISHED, &mut early).await?;
        run(move || Ok(initiator.finish(&finished)?)).await?
    } else {
        let welcome = expected(connection, OFFER, &mut early).await?;
        let (responder, ready) = run(move || {
            Ok(Responder::join(
                pending,
                &peer,
                unix_now()?,
                purpose,
                &welcome,
            )?)
        })
        .await?;
        send(connection, READY, &ready).await?;
        let confirm = expected(connection, CONFIRM, &mut early).await?;
        let (conversation, finished) = run(move || Ok(responder.confirm(&confirm)?)).await?;
        send(connection, FINISHED, &finished).await?;
        conversation
    };
    Ok((conversation, early))
}

/// A confirmed live session, encrypted local records and its authenticated link.
/// Dropping it closes the link. Owned blocking work may finish a commit after
/// cancellation, then drops its state; it cannot transmit packets or ACKs.
pub struct ConnectedConversation {
    connection: ConnectionGuard,
    vault: Owned<DurableConversation>,
    early: VecDeque<Vec<u8>>,
    recovery: Option<RecoveryReport>,
}

struct OperationGuard<'a> {
    session: &'a mut ConnectedConversation,
    completed: bool,
}
impl Drop for OperationGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.session.disconnect();
        }
    }
}

impl ConnectedConversation {
    /// Explicit local creation only. A remote packet cannot supply the path,
    /// passphrase, retention choice or permission to create a conversation.
    pub async fn create(
        connection: PeerConnection,
        pending: PendingConversation,
        path: &Path,
        passphrase: &str,
        retention: u64,
    ) -> Result<Self> {
        let mut connection = ConnectionGuard(connection);
        let (conversation, early) = tokio::time::timeout(
            DEADLINE,
            establish(&mut connection.0, pending, Purpose::New),
        )
        .await
        .map_err(|_| Error::Timeout)??;
        let path = path.to_owned();
        let passphrase = secret(passphrase)?;
        let vault = run(move || {
            Ok(DurableConversation::create(
                &path,
                &passphrase,
                conversation,
                retention,
                unix_now()?,
            )?)
        })
        .await?;
        Ok(Self {
            connection,
            vault: Owned::new(vault),
            early,
            recovery: None,
        })
    }

    /// Takes ownership: errors/cancellation drop unlocked state and close the
    /// link. Persisted records remain. Reopen and use fresh packages to retry.
    pub async fn recover(
        connection: PeerConnection,
        pending: PendingConversation,
        vault: DurableConversation,
    ) -> Result<Self> {
        let mut connection = ConnectionGuard(connection);
        let mut vault = Owned::new(vault);
        let (owner, peer, id) = vault
            .call(|vault| {
                vault.suspend();
                let (owner, peer) = vault.participants(unix_now()?)?;
                Ok((owner, peer, vault.conversation_id(unix_now()?)?))
            })
            .await?;
        if owner != pending.identity_id()? || peer != connection.0.verified_peer().identity_id() {
            return Err(Error::Protocol);
        }
        let purpose = Purpose::Recovery(id);
        let (conversation, early) =
            tokio::time::timeout(DEADLINE, establish(&mut connection.0, pending, purpose))
                .await
                .map_err(|_| Error::Timeout)??;
        let report = vault
            .call(move |vault| Ok(vault.recover(conversation, unix_now()?)?))
            .await?;
        Ok(Self {
            connection,
            vault,
            early,
            recovery: Some(report),
        })
    }

    pub fn recovery_report(&self) -> Option<&RecoveryReport> {
        self.recovery.as_ref()
    }

    /// The surviving side must explicitly authorize this operation locally.
    /// The signed proposal must refer to this vault and the connected identity.
    pub async fn resume_repair(
        connection: PeerConnection,
        pending: PendingConversation,
        vault: DurableConversation,
        invitation: VerifiedRepairInvitation,
    ) -> Result<Self> {
        let mut connection = ConnectionGuard(connection);
        let mut vault = Owned::new(vault);
        let (owner, peer, id) = vault
            .call(|vault| {
                vault.suspend();
                let (owner, peer) = vault.participants(unix_now()?)?;
                Ok((owner, peer, vault.conversation_id(unix_now()?)?))
            })
            .await?;
        if !invitation.valid_at(unix_now()?)
            || invitation.issuer() != owner
            || invitation.recipient() != peer
            || owner != pending.identity_id()?
            || peer != connection.0.verified_peer().identity_id()
            || invitation.conversation_id() != id
        {
            return Err(Error::Protocol);
        }
        let purpose = Purpose::Repair {
            conversation_id: invitation.conversation_id().to_vec(),
            invitation_id: *invitation.invitation_id(),
        };
        let (conversation, early) =
            tokio::time::timeout(DEADLINE, establish(&mut connection.0, pending, purpose))
                .await
                .map_err(|_| Error::Timeout)??;
        let report = vault
            .call(move |vault| {
                if !invitation.valid_at(unix_now()?) {
                    return Err(Error::Protocol);
                }
                Ok(vault.recover(conversation, unix_now()?)?)
            })
            .await?;
        Ok(Self {
            connection,
            vault,
            early,
            recovery: Some(report),
        })
    }

    /// Create an empty local vault only after local approval of the verified
    /// proposal. No remote message can select a path or overwrite existing data.
    pub async fn repair_missing(
        connection: PeerConnection,
        pending: PendingConversation,
        path: &Path,
        passphrase: &str,
        retention: u64,
        approval: EmptyHistoryApproval,
    ) -> Result<Self> {
        let mut connection = ConnectionGuard(connection);
        // Early refusal avoids changing the peer's session unnecessarily. The
        // storage layer also uses atomic no-clobber publication against races.
        let checked_path = path.to_owned();
        if run(move || Ok(checked_path.exists())).await? {
            return Err(Error::ExistingVault);
        }
        let invitation = approval.invitation();
        if !invitation.valid_at(unix_now()?)
            || invitation.recipient() != pending.identity_id()?
            || invitation.issuer() != connection.0.verified_peer().identity_id()
        {
            return Err(Error::Protocol);
        }
        let purpose = Purpose::Repair {
            conversation_id: invitation.conversation_id().to_vec(),
            invitation_id: *invitation.invitation_id(),
        };
        let (conversation, early) =
            tokio::time::timeout(DEADLINE, establish(&mut connection.0, pending, purpose))
                .await
                .map_err(|_| Error::Timeout)??;
        let path = path.to_owned();
        let passphrase = secret(passphrase)?;
        let vault = run(move || {
            Ok(DurableConversation::create_repaired(
                &path,
                &passphrase,
                conversation,
                retention,
                unix_now()?,
                approval,
            )?)
        })
        .await?;
        Ok(Self {
            connection,
            vault: Owned::new(vault),
            early,
            recovery: None,
        })
    }

    pub async fn history_gap(&mut self) -> Result<Option<u64>> {
        self.vault_call(|vault| Ok(vault.history_gap(unix_now()?)?))
            .await
    }

    pub async fn repair_invitation(
        &mut self,
        identity: &LocalIdentity,
    ) -> Result<RepairInvitation> {
        let identity = identity.clone();
        self.vault_call(move |vault| Ok(vault.repair_invitation(&identity, unix_now()?)?))
            .await
    }

    async fn vault_call<R: Send + 'static>(
        &mut self,
        operation: impl FnOnce(&mut DurableConversation) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        let mut guard = OperationGuard {
            session: self,
            completed: false,
        };
        let result = guard.session.vault.call(operation).await;
        guard.completed = result.is_ok();
        result
    }

    async fn ready(&mut self) -> Result<()> {
        match self
            .vault_call(|vault| Ok(vault.recovery_required(unix_now()?)?))
            .await
        {
            Ok(false) if !self.connection.0.is_closed() => Ok(()),
            Ok(_) => {
                self.disconnect();
                Err(Error::Disconnected)
            }
            Err(error) => {
                self.disconnect();
                Err(error)
            }
        }
    }

    pub fn disconnect(&mut self) {
        self.connection.0.close();
        if let Some(vault) = self.vault.get_mut() {
            vault.suspend();
        }
        self.early.clear();
    }

    pub fn into_vault(mut self) -> Result<DurableConversation> {
        self.disconnect();
        self.vault.into_inner()
    }

    pub async fn conversation_id(&mut self) -> Result<Vec<u8>> {
        self.vault_call(|vault| Ok(vault.conversation_id(unix_now()?)?))
            .await
    }
    pub async fn session_id(&mut self) -> Result<Vec<u8>> {
        self.vault_call(|vault| Ok(vault.session_id(unix_now()?)?))
            .await
    }
    pub async fn history(&mut self) -> Result<Vec<LocalMessage>> {
        self.vault_call(|vault| Ok(vault.history(unix_now()?)?))
            .await
    }
    pub async fn queued(&mut self) -> Result<Vec<QueueEntry>> {
        self.vault_call(|vault| Ok(vault.queued(unix_now()?)?))
            .await
    }
    pub async fn set_retention(&mut self, seconds: u64) -> Result<()> {
        self.vault_call(move |vault| Ok(vault.set_retention(seconds, unix_now()?)?))
            .await
    }
    pub async fn delete_history(&mut self, id: MessageId) -> Result<()> {
        self.vault_call(move |vault| Ok(vault.delete_history(id, unix_now()?)?))
            .await
    }
    pub async fn cancel_pending(&mut self, id: MessageId) -> Result<()> {
        self.vault_call(move |vault| Ok(vault.cancel_pending(id, unix_now()?)?))
            .await
    }

    pub async fn queue_text(&mut self, text: &str) -> Result<MessageId> {
        if text.len() > 16 * 1024 {
            return Err(Error::Vault(tripath_messaging::durable::Error::Invalid));
        }
        self.ready().await?;
        let text = Zeroizing::new(text.to_owned());
        self.vault_call(move |vault| Ok(vault.queue_text(&text, unix_now()?)?))
            .await
    }

    /// Number handed to the transport, NOT number delivered. Each packet remains
    /// pending until receive processes an authenticated application ACK.
    pub async fn send_pending(&mut self) -> Result<usize> {
        self.ready().await?;
        let mut guard = OperationGuard {
            session: self,
            completed: false,
        };
        let result = guard.session.send_pending_inner().await;
        guard.completed = result.is_ok();
        result
    }

    async fn send_pending_inner(&mut self) -> Result<usize> {
        let packets = self
            .vault
            .call(|vault| Ok(vault.pending(unix_now()?)?))
            .await?;
        let mut sent = 0;
        for packet in packets {
            if unix_now()? >= packet.expires_at {
                continue;
            }
            if let Err(error) = send(&mut self.connection.0, DATA, &packet.ciphertext).await {
                self.disconnect();
                return Err(error);
            }
            sent += 1;
        }
        Ok(sent)
    }

    /// Commits incoming text before sending its ACK. If ACK transmission fails,
    /// history may already contain it; recovery deduplicates the sender's retry.
    pub async fn receive(&mut self) -> Result<ReceiveEvent> {
        self.ready().await?;
        let mut guard = OperationGuard {
            session: self,
            completed: false,
        };
        let result = guard.session.receive_inner().await;
        guard.completed = result.is_ok();
        result
    }

    async fn receive_inner(&mut self) -> Result<ReceiveEvent> {
        let ciphertext = if let Some(packet) = self.early.pop_front() {
            packet
        } else {
            let packet = self.connection.0.receive().await?;
            let (kind, payload) = decode(&packet.ciphertext)?;
            if kind != DATA {
                return Err(Error::Protocol);
            }
            payload.to_vec()
        };
        let result = self
            .vault
            .call(move |vault| Ok(vault.receive(&ciphertext, unix_now()?)?))
            .await?;
        if let Some(ack) = result.acknowledgement {
            send(&mut self.connection.0, DATA, &ack).await?;
        }
        Ok(result.event)
    }
}
