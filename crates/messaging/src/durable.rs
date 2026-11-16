//! Encrypted delivery records with process-local MLS keys. Reopening requires a fresh session.
use super::{validate_text, Conversation, MAX_MLS_MESSAGE};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use tripath_identity::{LocalIdentity, RepairInvitation, VerifiedRepairInvitation};
use tripath_storage::Store;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub(crate) const MAX_SNAPSHOT: usize = 1024 * 1024;
pub const MESSAGE_TTL: u64 = 86400;
pub const MAX_PENDING: usize = 32;
pub const MAX_HISTORY: usize = 128;
pub const MAX_RECEIPTS: usize = 256;
pub const RETENTION_SECONDS: [u64; 4] = [3600, 86400, 604800, 2592000];
const SNAPSHOT_FORMAT: &str = "tripath:dm:v3:volatile-mls-0.57.0";
const PREVIOUS_FORMAT: &str = "tripath:dm:v2:volatile-mls-0.57.0";
const LEGACY_FORMAT: &str = "tripath:dm:v1:mls-rs-0.57.0";
const CLOCK_SKEW: u64 = 300;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("durable session is locked")]
    Locked,
    #[error("a fresh authenticated MLS session is required")]
    RecoveryRequired,
    #[error("invalid session data, identity or application envelope")]
    Invalid,
    #[error("local session quota exceeded")]
    Capacity,
    #[error("message has expired")]
    Expired,
    #[error("local timestamp is outside supported bounds")]
    Clock,
    #[error(transparent)]
    Messaging(#[from] super::Error),
    #[error(transparent)]
    Storage(#[from] tripath_storage::Error),
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct MessageId([u8; 16]);

impl MessageId {
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub enum MessageStatus {
    Pending,
    Delivered,
    Expired,
    Received,
    Cancelled,
}

#[derive(Debug, PartialEq, Eq)]
pub enum QueueStatus {
    Ready,
    AwaitingSession,
    ContentUnavailable,
}

pub struct QueueEntry {
    pub id: MessageId,
    pub expires_at: u64,
    pub status: QueueStatus,
}

pub struct RecoveryReport {
    pub requeued: Vec<MessageId>,
    pub needs_resend: Vec<MessageId>,
}

/// Local approval, not a permission inferred from receiving an invitation.
/// A GUI/daemon host must obtain it through its protected local authorization
/// path. This object deliberately cannot be deserialized from a network packet.
pub struct EmptyHistoryApproval {
    invitation: VerifiedRepairInvitation,
}

impl EmptyHistoryApproval {
    pub fn acknowledge_missing_history(invitation: VerifiedRepairInvitation) -> Self {
        Self { invitation }
    }

    pub fn invitation(&self) -> &VerifiedRepairInvitation {
        &self.invitation
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct LocalMessage {
    pub id: MessageId,
    pub text: String,
    pub timestamp: u64,
    pub status: MessageStatus,
}

/// Already committed, MLS-encrypted bytes. Retry these exact bytes.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PendingMessage {
    pub id: MessageId,
    pub ciphertext: Vec<u8>,
    pub expires_at: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReceiveEvent {
    TextStored(MessageId),
    Acknowledged(MessageId),
    Duplicate(MessageId),
}

pub struct ReceiveOutcome {
    pub event: ReceiveEvent,
    /// Return to the same authenticated peer; generated and saved only once.
    pub acknowledgement: Option<Vec<u8>>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct PendingRecord {
    id: MessageId,
    ciphertext: Vec<u8>,
    created_at: u64,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Receipt {
    id: MessageId,
    hash: [u8; 32],
    acknowledgement: Vec<u8>,
    received_at: u64,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct ReceivedText {
    id: MessageId,
    // Legacy receipts did not retain a payload digest. They only suppress IDs.
    payload_hash: Option<[u8; 32]>,
    received_at: u64,
    expires_at: u64,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct DiskState {
    format: String,
    #[serde(default)]
    conversation_id: Vec<u8>,
    group_id: Vec<u8>,
    owner: String,
    peer: String,
    // Read-only migration of v1. New vaults never persist MLS ratchet secrets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    snapshot: Vec<u8>,
    retention: u64,
    last_seen: u64,
    pending: Vec<PendingRecord>,
    history: Vec<LocalMessage>,
    receipts: Vec<Receipt>,
    #[serde(default)]
    received: Vec<ReceivedText>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    history_gap_at: Option<u64>,
}

struct Active {
    store: Store,
    conversation: Option<Conversation>,
    state: DiskState,
}

/// Private state and keys are dropped on lock or a persistence-integrity error.
/// Disk state can never reactivate an MLS ratchet. History freshness still depends
/// on the local database and clock; see the documented rollback limitations.
pub struct DurableConversation {
    active: Option<Active>,
}

enum Envelope<'a> {
    Text {
        id: MessageId,
        created_at: u64,
        text: &'a str,
    },
    Ack(MessageId),
}

fn deadline(timestamp: u64, duration: u64) -> Result<u64> {
    timestamp.checked_add(duration).ok_or(Error::Clock)
}

fn text_payload(
    id: MessageId,
    created_at: u64,
    text: &str,
    conversation_id: &[u8],
) -> Zeroizing<Vec<u8>> {
    let mut payload = Zeroizing::new(b"TPD2\x01".to_vec());
    payload.extend_from_slice(&Sha256::digest(conversation_id));
    payload.extend_from_slice(&id.0);
    payload.extend_from_slice(&created_at.to_be_bytes());
    payload.extend_from_slice(text.as_bytes());
    payload
}

fn ack_payload(id: MessageId, conversation_id: &[u8]) -> Vec<u8> {
    let mut payload = b"TPD2\x02".to_vec();
    payload.extend_from_slice(&Sha256::digest(conversation_id));
    payload.extend_from_slice(&id.0);
    payload
}

fn parse_payload<'a>(payload: &'a [u8], now: u64, conversation_id: &[u8]) -> Result<Envelope<'a>> {
    if payload.len() < 53
        || &payload[..4] != b"TPD2"
        || payload[5..37] != Sha256::digest(conversation_id)[..]
    {
        return Err(Error::Invalid);
    }
    let id = MessageId(payload[37..53].try_into().map_err(|_| Error::Invalid)?);
    match payload[4] {
        1 if payload.len() > 61 => {
            let created_at =
                u64::from_be_bytes(payload[53..61].try_into().map_err(|_| Error::Invalid)?);
            if created_at > now.saturating_add(CLOCK_SKEW) {
                return Err(Error::Invalid);
            }
            if now >= deadline(created_at, MESSAGE_TTL)? {
                return Err(Error::Expired);
            }
            let text = std::str::from_utf8(&payload[61..]).map_err(|_| Error::Invalid)?;
            validate_text(text)?;
            Ok(Envelope::Text {
                id,
                created_at,
                text,
            })
        }
        2 if payload.len() == 53 => Ok(Envelope::Ack(id)),
        _ => Err(Error::Invalid),
    }
}

impl DiskState {
    fn validate(&self) -> Result<()> {
        let legacy = self.format == LEGACY_FORMAT;
        if (!legacy && self.format != PREVIOUS_FORMAT && self.format != SNAPSHOT_FORMAT)
            || (self.format != SNAPSHOT_FORMAT && self.history_gap_at.is_some())
            || self.history_gap_at.is_some_and(|at| at > self.last_seen)
            || !RETENTION_SECONDS.contains(&self.retention)
            || self.group_id.is_empty()
            || self.group_id.len() > 128
            || self.owner.len() != 68
            || self.peer.len() != 68
            || self.owner == self.peer
            || (legacy && (self.snapshot.is_empty() || self.snapshot.len() > MAX_SNAPSHOT))
            || (!legacy && (!self.snapshot.is_empty() || self.conversation_id.is_empty()))
            || self.conversation_id.len() > 128
            || self.pending.len() > MAX_PENDING
            || self.history.len() > MAX_HISTORY
            || self.receipts.len() > MAX_RECEIPTS
            || self.received.len() > MAX_RECEIPTS
        {
            return Err(Error::Invalid);
        }
        for (index, pending) in self.pending.iter().enumerate() {
            if pending.ciphertext.len() > MAX_MLS_MESSAGE
                || pending.created_at > self.last_seen
                || self.pending[..index].iter().any(|p| p.id == pending.id)
            {
                return Err(Error::Invalid);
            }
            deadline(pending.created_at, MESSAGE_TTL)?;
        }
        for (index, message) in self.history.iter().enumerate() {
            validate_text(&message.text)?;
            if message.timestamp > self.last_seen
                || self.history[..index].iter().any(|m| m.id == message.id)
            {
                return Err(Error::Invalid);
            }
        }
        for (index, receipt) in self.receipts.iter().enumerate() {
            if receipt.acknowledgement.len() > MAX_MLS_MESSAGE
                || receipt.received_at > self.last_seen
                || self.receipts[..index]
                    .iter()
                    .any(|r| r.hash == receipt.hash)
            {
                return Err(Error::Invalid);
            }
            deadline(receipt.received_at, MESSAGE_TTL)?;
        }
        for (index, record) in self.received.iter().enumerate() {
            if record.received_at > self.last_seen
                || self.received[..index].iter().any(|r| r.id == record.id)
                || record.expires_at < deadline(record.received_at, MESSAGE_TTL)?
                || record.expires_at > deadline(record.received_at, MESSAGE_TTL + CLOCK_SKEW)?
            {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }

    fn purge(&mut self, now: u64) -> bool {
        let before = (
            self.pending.len(),
            self.history.len(),
            self.receipts.len(),
            self.received.len(),
        );
        for pending in &self.pending {
            if now >= pending.created_at.saturating_add(MESSAGE_TTL) {
                if let Some(message) = self.history.iter_mut().find(|m| m.id == pending.id) {
                    message.status = MessageStatus::Expired;
                }
            }
        }
        self.pending
            .retain(|p| now < p.created_at.saturating_add(MESSAGE_TTL));
        self.history
            .retain(|m| now < m.timestamp.saturating_add(self.retention));
        self.receipts
            .retain(|r| now < r.received_at.saturating_add(MESSAGE_TTL));
        self.received.retain(|r| now < r.expires_at);
        before
            != (
                self.pending.len(),
                self.history.len(),
                self.receipts.len(),
                self.received.len(),
            )
    }
}

impl DurableConversation {
    pub fn create(
        path: &Path,
        passphrase: &str,
        conversation: Conversation,
        retention: u64,
        now: u64,
    ) -> Result<Self> {
        let id = conversation.id().to_vec();
        Self::create_bound(path, passphrase, conversation, retention, now, id, None)
    }

    /// Creates only a new file after explicit local approval. Existing paths
    /// are never overwritten. Missing history/receipts are not reconstructed.
    pub fn create_repaired(
        path: &Path,
        passphrase: &str,
        conversation: Conversation,
        retention: u64,
        now: u64,
        approval: EmptyHistoryApproval,
    ) -> Result<Self> {
        let invitation = approval.invitation();
        if !invitation.valid_at(now)
            || invitation.recipient() != conversation.owner_id()?
            || invitation.issuer() != conversation.peer_id()?
        {
            return Err(Error::Invalid);
        }
        let id = invitation.conversation_id().to_vec();
        Self::create_bound(
            path,
            passphrase,
            conversation,
            retention,
            now,
            id,
            Some(now),
        )
    }

    fn create_bound(
        path: &Path,
        passphrase: &str,
        conversation: Conversation,
        retention: u64,
        now: u64,
        conversation_id: Vec<u8>,
        history_gap_at: Option<u64>,
    ) -> Result<Self> {
        if !RETENTION_SECONDS.contains(&retention) {
            return Err(Error::Invalid);
        }
        let state = DiskState {
            format: SNAPSHOT_FORMAT.into(),
            conversation_id,
            group_id: conversation.id().to_vec(),
            owner: conversation.owner_id()?.into(),
            peer: conversation.peer_id()?.into(),
            snapshot: Vec::new(),
            retention,
            last_seen: now,
            pending: Vec::new(),
            history: Vec::new(),
            receipts: Vec::new(),
            received: Vec::new(),
            history_gap_at,
        };
        state.validate()?;
        let bytes = encode(&state)?;
        let store = Store::create(path, passphrase, &bytes)?;
        Ok(Self {
            active: Some(Active {
                store,
                conversation: Some(conversation),
                state,
            }),
        })
    }

    pub fn open(
        path: &Path,
        passphrase: &str,
        expected_owner: &str,
        expected_peer: &str,
        now: u64,
    ) -> Result<Self> {
        let (mut store, bytes) = Store::unlock(path, passphrase)?;
        let mut state: DiskState = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
        state.validate()?;
        if state.owner != expected_owner || state.peer != expected_peer {
            return Err(Error::Invalid);
        }
        if state.format == LEGACY_FORMAT {
            // Validate the old encrypted snapshot, but NEVER use its ratchets.
            Conversation::validate_legacy_snapshot(
                &state.snapshot,
                &state.group_id,
                expected_owner,
                expected_peer,
            )?;
            state.snapshot.zeroize();
            state.format = SNAPSHOT_FORMAT.into();
            state.conversation_id = state.group_id.clone();
            state.received = state
                .receipts
                .iter()
                .filter(|r| !r.acknowledgement.is_empty())
                .map(|r| {
                    Ok(ReceivedText {
                        id: r.id,
                        payload_hash: None,
                        received_at: r.received_at,
                        expires_at: deadline(r.received_at, MESSAGE_TTL + CLOCK_SKEW)?,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            state.validate()?;
            store.save(&encode(&state)?)?;
        } else if state.format == PREVIOUS_FORMAT {
            state.format = SNAPSHOT_FORMAT.into();
            state.validate()?;
            store.save(&encode(&state)?)?;
        }
        let mut result = Self {
            active: Some(Active {
                store,
                conversation: None,
                state,
            }),
        };
        result.refresh(now)?;
        Ok(result)
    }

    pub fn lock(&mut self) {
        self.active = None;
    }
    pub fn is_unlocked(&self) -> bool {
        self.active.is_some()
    }

    /// Discard the live ratchet without locking local history. Recovery must
    /// establish fresh keys; no saved ratchet is resumed.
    pub fn suspend(&mut self) {
        if let Some(active) = self.active.as_mut() {
            active.conversation = None;
        }
    }

    pub fn participants(&mut self, now: u64) -> Result<(String, String)> {
        self.refresh(now)?;
        let state = &self.get()?.state;
        Ok((state.owner.clone(), state.peer.clone()))
    }

    pub fn history_gap(&mut self, now: u64) -> Result<Option<u64>> {
        self.refresh(now)?;
        Ok(self.get()?.state.history_gap_at)
    }

    /// Only the identity owning this authenticated local record may issue the
    /// proposal. The host must separately authorize both sides of the repair.
    pub fn repair_invitation(
        &mut self,
        identity: &LocalIdentity,
        now: u64,
    ) -> Result<RepairInvitation> {
        let now = self.refresh(now)?;
        let state = &self.get()?.state;
        if state.owner != identity.id() {
            return Err(Error::Invalid);
        }
        identity
            .repair_invitation(&state.peer, &state.conversation_id, now)
            .map_err(|_| Error::Invalid)
    }

    fn get(&self) -> Result<&Active> {
        self.active.as_ref().ok_or(Error::Locked)
    }

    fn commit(&mut self, state: DiskState, conversation: Option<Conversation>) -> Result<()> {
        state.validate()?;
        let bytes = encode(&state)?;
        let result = self
            .active
            .as_mut()
            .ok_or(Error::Locked)?
            .store
            .save(&bytes);
        if let Err(error) = result {
            self.lock();
            return Err(error.into());
        }
        let active = self.active.as_mut().ok_or(Error::Locked)?;
        active.state = state;
        active.conversation = conversation;
        Ok(())
    }

    fn refresh(&mut self, now: u64) -> Result<u64> {
        let current = self.get()?.store.check_current();
        if let Err(error) = current {
            self.lock();
            return Err(error.into());
        }
        let active = self.get()?;
        let now = now.max(active.state.last_seen);
        let mut state = active.state.clone();
        if state.purge(now) {
            state.last_seen = now;
            self.commit(state, active.conversation.as_ref().map(Conversation::fork))?;
        }
        Ok(now)
    }

    pub fn conversation_id(&mut self, now: u64) -> Result<Vec<u8>> {
        self.refresh(now)?;
        Ok(self.get()?.state.conversation_id.clone())
    }

    pub fn session_id(&mut self, now: u64) -> Result<Vec<u8>> {
        self.refresh(now)?;
        Ok(self.get()?.state.group_id.clone())
    }

    pub fn recovery_required(&mut self, now: u64) -> Result<bool> {
        self.refresh(now)?;
        Ok(self.get()?.conversation.is_none())
    }

    /// Consume a fresh, independently authenticated session for these identities.
    /// Both peers must establish/join the same new MLS group before exchanging data.
    pub fn recover(&mut self, mut conversation: Conversation, now: u64) -> Result<RecoveryReport> {
        let now = self.refresh(now)?;
        let active = self.get()?;
        if conversation.owner_id()? != active.state.owner
            || conversation.peer_id()? != active.state.peer
            || conversation.id() == active.state.group_id
        {
            return Err(Error::Invalid);
        }
        let mut state = active.state.clone();
        state.last_seen = now;
        state.group_id = conversation.id().to_vec();
        state.receipts.clear();
        let mut report = RecoveryReport {
            requeued: Vec::new(),
            needs_resend: Vec::new(),
        };
        for pending in &mut state.pending {
            pending.ciphertext.zeroize();
            if let Some(message) = state
                .history
                .iter()
                .find(|m| m.id == pending.id && m.status == MessageStatus::Pending)
            {
                pending.ciphertext = conversation.encrypt_payload(&text_payload(
                    pending.id,
                    pending.created_at,
                    &message.text,
                    &state.conversation_id,
                ))?;
                report.requeued.push(pending.id);
            } else {
                report.needs_resend.push(pending.id);
            }
        }
        self.commit(state, Some(conversation))?;
        Ok(report)
    }

    /// Queue diagnostics remain available while recovered encryption is blocked.
    pub fn queued(&mut self, now: u64) -> Result<Vec<QueueEntry>> {
        self.refresh(now)?;
        let active = self.get()?;
        active
            .state
            .pending
            .iter()
            .map(|p| {
                let status = if active.conversation.is_some() && !p.ciphertext.is_empty() {
                    QueueStatus::Ready
                } else if active
                    .state
                    .history
                    .iter()
                    .any(|m| m.id == p.id && m.status == MessageStatus::Pending)
                {
                    QueueStatus::AwaitingSession
                } else {
                    QueueStatus::ContentUnavailable
                };
                Ok(QueueEntry {
                    id: p.id,
                    expires_at: deadline(p.created_at, MESSAGE_TTL)?,
                    status,
                })
            })
            .collect()
    }

    /// Cancel local retries; never purport to erase a recipient's existing copy.
    pub fn cancel_pending(&mut self, id: MessageId, now: u64) -> Result<()> {
        let now = self.refresh(now)?;
        let active = self.get()?;
        let mut state = active.state.clone();
        state.last_seen = now;
        state.pending.retain(|p| p.id != id);
        if let Some(message) = state
            .history
            .iter_mut()
            .find(|m| m.id == id && m.status == MessageStatus::Pending)
        {
            message.status = MessageStatus::Cancelled;
        }
        self.commit(state, active.conversation.as_ref().map(Conversation::fork))
    }

    pub fn queue_text(&mut self, text: &str, now: u64) -> Result<MessageId> {
        validate_text(text)?;
        let now = self.refresh(now)?;
        deadline(now, MESSAGE_TTL)?;
        let active = self.get()?;
        if active.state.pending.len() >= MAX_PENDING || active.state.history.len() >= MAX_HISTORY {
            return Err(Error::Capacity);
        }
        let id = MessageId(tripath_crypto::random());
        if active.state.history.iter().any(|m| m.id == id)
            || active.state.pending.iter().any(|p| p.id == id)
        {
            return Err(Error::Invalid);
        }
        let mut conversation = active
            .conversation
            .as_ref()
            .ok_or(Error::RecoveryRequired)?
            .fork();
        let ciphertext = conversation.encrypt_payload(&text_payload(
            id,
            now,
            text,
            &active.state.conversation_id,
        ))?;
        let mut state = active.state.clone();
        state.last_seen = now;
        state.pending.push(PendingRecord {
            id,
            ciphertext,
            created_at: now,
        });
        state.history.push(LocalMessage {
            id,
            text: text.into(),
            timestamp: now,
            status: MessageStatus::Pending,
        });
        self.commit(state, Some(conversation))?;
        Ok(id)
    }

    pub fn pending(&mut self, now: u64) -> Result<Vec<PendingMessage>> {
        self.refresh(now)?;
        self.get()?
            .conversation
            .as_ref()
            .ok_or(Error::RecoveryRequired)?;
        self.get()?
            .state
            .pending
            .iter()
            .filter(|p| !p.ciphertext.is_empty())
            .map(|p| {
                Ok(PendingMessage {
                    id: p.id,
                    ciphertext: p.ciphertext.clone(),
                    expires_at: deadline(p.created_at, MESSAGE_TTL)?,
                })
            })
            .collect()
    }

    pub fn history(&mut self, now: u64) -> Result<Vec<LocalMessage>> {
        self.refresh(now)?;
        Ok(self.get()?.state.history.clone())
    }

    pub fn receive(&mut self, ciphertext: &[u8], now: u64) -> Result<ReceiveOutcome> {
        if ciphertext.is_empty() || ciphertext.len() > MAX_MLS_MESSAGE {
            return Err(Error::Invalid);
        }
        let now = self.refresh(now)?;
        let active = self.get()?;
        let current = active
            .conversation
            .as_ref()
            .ok_or(Error::RecoveryRequired)?;
        let hash: [u8; 32] = Sha256::digest(ciphertext).into();
        if let Some(receipt) = active.state.receipts.iter().find(|r| r.hash == hash) {
            return Ok(ReceiveOutcome {
                event: ReceiveEvent::Duplicate(receipt.id),
                acknowledgement: (!receipt.acknowledgement.is_empty())
                    .then(|| receipt.acknowledgement.clone()),
            });
        }
        if active.state.receipts.len() >= MAX_RECEIPTS {
            return Err(Error::Capacity);
        }
        deadline(now, MESSAGE_TTL)?;
        let (group, payload) = current.process_payload(ciphertext)?;
        let envelope = parse_payload(&payload, now, &active.state.conversation_id)?;
        let mut state = active.state.clone();
        state.last_seen = now;
        let mut conversation = current.fork();
        conversation.group = group;
        let (id, event, acknowledgement) = match envelope {
            Envelope::Text {
                id,
                created_at,
                text,
            } => {
                let payload_hash: [u8; 32] = Sha256::digest(&payload).into();
                let duplicate = if let Some(record) = state.received.iter().find(|r| r.id == id) {
                    if record.payload_hash.is_some_and(|h| h != payload_hash) {
                        return Err(Error::Invalid);
                    }
                    true
                } else {
                    if state.history.iter().any(|m| m.id == id)
                        || state.pending.iter().any(|p| p.id == id)
                    {
                        return Err(Error::Invalid);
                    }
                    if state.history.len() >= MAX_HISTORY || state.received.len() >= MAX_RECEIPTS {
                        return Err(Error::Capacity);
                    }
                    let _expires_at = deadline(created_at, MESSAGE_TTL)?;
                    state.history.push(LocalMessage {
                        id,
                        text: text.into(),
                        timestamp: now,
                        status: MessageStatus::Received,
                    });
                    state.received.push(ReceivedText {
                        id,
                        payload_hash: Some(payload_hash),
                        received_at: now,
                        expires_at: deadline(created_at.max(now), MESSAGE_TTL)?,
                    });
                    false
                };
                let ack = conversation.encrypt_payload(&ack_payload(id, &state.conversation_id))?;
                let event = if duplicate {
                    ReceiveEvent::Duplicate(id)
                } else {
                    ReceiveEvent::TextStored(id)
                };
                (id, event, Some(ack))
            }
            Envelope::Ack(id) => {
                if !state.pending.iter().any(|p| p.id == id) {
                    return Err(Error::Invalid);
                }
                state.pending.retain(|p| p.id != id);
                if let Some(message) = state.history.iter_mut().find(|m| m.id == id) {
                    message.status = MessageStatus::Delivered;
                }
                (id, ReceiveEvent::Acknowledged(id), None)
            }
        };
        state.receipts.push(Receipt {
            id,
            hash,
            acknowledgement: acknowledgement.clone().unwrap_or_default(),
            received_at: now,
        });
        self.commit(state, Some(conversation))?;
        Ok(ReceiveOutcome {
            event,
            acknowledgement,
        })
    }

    pub fn set_retention(&mut self, retention: u64, now: u64) -> Result<()> {
        if !RETENTION_SECONDS.contains(&retention) {
            return Err(Error::Invalid);
        }
        let now = self.refresh(now)?;
        let active = self.get()?;
        let mut state = active.state.clone();
        state.retention = retention;
        state.last_seen = now;
        state.purge(now);
        self.commit(state, active.conversation.as_ref().map(Conversation::fork))
    }

    /// Removes local content only. Pending delivery and minimal retry receipts
    /// keep their independent expiration; this is not a remote unsend operation.
    pub fn delete_history(&mut self, id: MessageId, now: u64) -> Result<()> {
        let now = self.refresh(now)?;
        let active = self.get()?;
        let mut state = active.state.clone();
        state.last_seen = now;
        state.history.retain(|m| m.id != id);
        self.commit(state, active.conversation.as_ref().map(Conversation::fork))
    }
}

fn encode(state: &DiskState) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = Zeroizing::new(serde_json::to_vec(state).map_err(|_| Error::Invalid)?);
    if bytes.len() > tripath_crypto::MAX_VAULT_BYTES {
        return Err(Error::Capacity);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PendingConversation;
    use tripath_identity::LocalIdentity;
    const PASS: &str = "a unique durable session test passphrase";
    const NOW: u64 = 1000;

    fn fresh(a: &LocalIdentity, b: &LocalIdentity, now: u64) -> (Conversation, Conversation) {
        let ap = PendingConversation::new(a).unwrap();
        let bp = PendingConversation::new(b).unwrap();
        let av = a
            .advertise(&[1], ap.key_package(), now)
            .unwrap()
            .verify(&a.id(), now)
            .unwrap();
        let bv = b
            .advertise(&[2], bp.key_package(), now)
            .unwrap()
            .verify(&b.id(), now)
            .unwrap();
        let (alice, welcome) = ap.start(&bv, now).unwrap();
        let bob = bp.join(&av, now, &welcome).unwrap();
        (alice, bob)
    }

    struct Pair {
        dir: tempfile::TempDir,
        alice: DurableConversation,
        bob: DurableConversation,
        a: LocalIdentity,
        b: LocalIdentity,
    }
    impl Pair {
        fn new() -> Self {
            let a = LocalIdentity::generate();
            let b = LocalIdentity::generate();
            let (alice, bob) = fresh(&a, &b, NOW);
            let dir = tempfile::tempdir().unwrap();
            Self {
                alice: DurableConversation::create(
                    &dir.path().join("a.db"),
                    PASS,
                    alice,
                    604800,
                    NOW,
                )
                .unwrap(),
                bob: DurableConversation::create(&dir.path().join("b.db"), PASS, bob, 604800, NOW)
                    .unwrap(),
                dir,
                a,
                b,
            }
        }
        fn reopen(&mut self, now: u64) {
            self.alice.lock();
            self.bob.lock();
            self.alice = DurableConversation::open(
                &self.dir.path().join("a.db"),
                PASS,
                &self.a.id(),
                &self.b.id(),
                now,
            )
            .unwrap();
            self.bob = DurableConversation::open(
                &self.dir.path().join("b.db"),
                PASS,
                &self.b.id(),
                &self.a.id(),
                now,
            )
            .unwrap();
        }
        fn recover(&mut self, now: u64) -> RecoveryReport {
            let (a, b) = fresh(&self.a, &self.b, now);
            let report = self.alice.recover(a, now).unwrap();
            self.bob.recover(b, now).unwrap();
            report
        }
        fn packet(&mut self, now: u64) -> Vec<u8> {
            self.alice.pending(now).unwrap()[0].ciphertext.clone()
        }
    }

    #[test]
    fn reopening_never_reactivates_ratchets_and_keeps_encrypted_history() {
        let mut p = Pair::new();
        let id = p
            .alice
            .queue_text("persistent private marker", NOW)
            .unwrap();
        let packet = p.packet(NOW);
        let old_group = p.alice.session_id(NOW).unwrap();
        p.reopen(NOW + 1);
        assert!(p.alice.recovery_required(NOW + 1).unwrap());
        assert!(matches!(
            p.alice.queue_text("blocked", NOW + 1),
            Err(Error::RecoveryRequired)
        ));
        assert!(matches!(
            p.alice.pending(NOW + 1),
            Err(Error::RecoveryRequired)
        ));
        assert!(matches!(
            p.bob.receive(&packet, NOW + 1),
            Err(Error::RecoveryRequired)
        ));
        assert_eq!(
            p.alice.queued(NOW + 1).unwrap()[0].status,
            QueueStatus::AwaitingSession
        );
        assert_eq!(p.alice.history(NOW + 1).unwrap()[0].id, id);
        let report = p.recover(NOW + 1);
        assert_eq!(report.requeued, vec![id]);
        assert!(report.needs_resend.is_empty());
        assert_ne!(p.alice.session_id(NOW + 1).unwrap(), old_group);
        assert_eq!(p.alice.conversation_id(NOW + 1).unwrap(), old_group);
        assert!(!p.alice.recovery_required(NOW + 1).unwrap());
        assert_ne!(p.packet(NOW + 1), packet);
        assert!(p.bob.receive(&packet, NOW + 1).is_err());
        for name in ["a.db", "b.db"] {
            let path = p.dir.path().join(name);
            let raw = std::fs::read(&path).unwrap();
            for secret in [
                b"persistent private marker".as_slice(),
                p.a.id().as_bytes(),
                old_group.as_slice(),
            ] {
                assert!(!raw.windows(secret.len()).any(|w| w == secret));
            }
            let (_, plain) = Store::unlock(&path, PASS).unwrap();
            let value: serde_json::Value = serde_json::from_slice(&plain).unwrap();
            assert!(value.get("snapshot").is_none());
        }
    }

    #[test]
    fn lost_ack_recovery_deduplicates_ids_and_rejects_old_session_packets() {
        let mut p = Pair::new();
        let id = p.alice.queue_text("lost ack", NOW).unwrap();
        let old_packet = p.packet(NOW);
        let old_ack = p
            .bob
            .receive(&old_packet, NOW)
            .unwrap()
            .acknowledgement
            .unwrap();
        p.reopen(NOW + 1);
        p.recover(NOW + 1);
        let packet = p.packet(NOW + 1);
        let result = p.bob.receive(&packet, NOW + 1).unwrap();
        assert_eq!(result.event, ReceiveEvent::Duplicate(id));
        let ack = result.acknowledgement.unwrap();
        assert_ne!(ack, old_ack);
        assert_eq!(
            p.bob
                .receive(&packet, NOW + 1)
                .unwrap()
                .acknowledgement
                .unwrap(),
            ack
        );
        assert!(p.alice.receive(&old_ack, NOW + 1).is_err());
        assert!(p.bob.receive(&old_packet, NOW + 1).is_err());
        assert_eq!(
            p.alice.receive(&ack, NOW + 1).unwrap().event,
            ReceiveEvent::Acknowledged(id)
        );
        assert_eq!(
            p.alice.receive(&ack, NOW + 1).unwrap().event,
            ReceiveEvent::Duplicate(id)
        );
        assert!(p.alice.pending(NOW + 1).unwrap().is_empty());
        assert_eq!(
            p.alice.history(NOW + 1).unwrap()[0].status,
            MessageStatus::Delivered
        );
        assert_eq!(p.bob.history(NOW + 1).unwrap().len(), 1);
        let reply = p.bob.queue_text("fresh reply", NOW + 1).unwrap();
        let packet = p.bob.pending(NOW + 1).unwrap()[0].ciphertext.clone();
        assert_eq!(
            p.alice.receive(&packet, NOW + 1).unwrap().event,
            ReceiveEvent::TextStored(reply)
        );
    }

    #[test]
    fn reordered_messages_and_acks_work_before_and_after_recovery() {
        let mut p = Pair::new();
        let first = p.alice.queue_text("first", NOW).unwrap();
        let second = p.alice.queue_text("second", NOW).unwrap();
        let packets = p.alice.pending(NOW).unwrap();
        p.bob.receive(&packets[1].ciphertext, NOW).unwrap();
        p.reopen(NOW + 1);
        p.recover(NOW + 1);
        let packets = p.alice.pending(NOW + 1).unwrap();
        let second_result = p.bob.receive(&packets[1].ciphertext, NOW + 1).unwrap();
        assert_eq!(second_result.event, ReceiveEvent::Duplicate(second));
        let first_result = p.bob.receive(&packets[0].ciphertext, NOW + 1).unwrap();
        assert_eq!(first_result.event, ReceiveEvent::TextStored(first));
        assert_eq!(
            p.alice
                .receive(&first_result.acknowledgement.unwrap(), NOW + 1)
                .unwrap()
                .event,
            ReceiveEvent::Acknowledged(first)
        );
        assert_eq!(
            p.alice
                .receive(&second_result.acknowledgement.unwrap(), NOW + 1)
                .unwrap()
                .event,
            ReceiveEvent::Acknowledged(second)
        );
        assert_eq!(p.bob.history(NOW + 1).unwrap().len(), 2);
    }

    #[test]
    fn expired_or_deleted_received_history_is_not_recreated_by_fresh_retries() {
        let mut p = Pair::new();
        let first = p.alice.queue_text("expire", NOW).unwrap();
        let second = p.alice.queue_text("delete", NOW).unwrap();
        for packet in p.alice.pending(NOW).unwrap() {
            p.bob.receive(&packet.ciphertext, NOW).unwrap();
        }
        p.bob.delete_history(second, NOW).unwrap();
        p.bob.set_retention(3600, NOW).unwrap();
        p.reopen(NOW + 3600);
        assert!(p.bob.history(NOW + 3600).unwrap().is_empty());
        p.recover(NOW + 3600);
        for packet in p.alice.pending(NOW + 3600).unwrap() {
            let result = p.bob.receive(&packet.ciphertext, NOW + 3600).unwrap();
            assert!(
                matches!(result.event, ReceiveEvent::Duplicate(id) if id == first || id == second)
            );
            p.alice
                .receive(&result.acknowledgement.unwrap(), NOW + 3600)
                .unwrap();
        }
        assert!(p.bob.history(NOW + 3600).unwrap().is_empty());
        assert!(p.alice.pending(NOW + 3600).unwrap().is_empty());
    }

    #[test]
    fn missing_outgoing_content_is_reported_never_silently_restored() {
        let mut p = Pair::new();
        let id = p.alice.queue_text("delete before recovery", NOW).unwrap();
        p.alice.delete_history(id, NOW).unwrap();
        // A live session can still retry its already committed ciphertext.
        assert_eq!(p.alice.queued(NOW).unwrap()[0].status, QueueStatus::Ready);
        p.reopen(NOW + 1);
        assert_eq!(
            p.alice.queued(NOW + 1).unwrap()[0].status,
            QueueStatus::ContentUnavailable
        );
        let report = p.recover(NOW + 1);
        assert_eq!(report.needs_resend, vec![id]);
        assert!(report.requeued.is_empty());
        assert!(p.alice.pending(NOW + 1).unwrap().is_empty());
        assert!(p.alice.history(NOW + 1).unwrap().is_empty());
        p.alice.cancel_pending(id, NOW + 1).unwrap();
        assert!(p.alice.queued(NOW + 1).unwrap().is_empty());
        let id2 = p
            .alice
            .queue_text("retention removes this", NOW + 1)
            .unwrap();
        p.alice.set_retention(3600, NOW + 1).unwrap();
        p.reopen(NOW + 3601);
        assert_eq!(p.recover(NOW + 3601).needs_resend, vec![id2]);
        p.reopen(NOW + 1 + MESSAGE_TTL);
        assert!(p.alice.queued(NOW + 1 + MESSAGE_TTL).unwrap().is_empty());
    }

    #[test]
    fn expiration_and_cancellation_never_claim_delivery() {
        let mut p = Pair::new();
        let first = p.alice.queue_text("cancel", NOW).unwrap();
        p.alice.cancel_pending(first, NOW).unwrap();
        p.alice.queue_text("expires", NOW).unwrap();
        p.reopen(NOW + MESSAGE_TTL);
        let history = p.alice.history(NOW + MESSAGE_TTL).unwrap();
        assert_eq!(history[0].status, MessageStatus::Cancelled);
        assert_eq!(history[1].status, MessageStatus::Expired);
        assert!(p.alice.queued(NOW + MESSAGE_TTL).unwrap().is_empty());
    }

    #[test]
    fn tampering_does_not_burn_live_ratchets_or_fake_delivery() {
        let mut p = Pair::new();
        p.alice.queue_text("untampered", NOW).unwrap();
        let packet = p.packet(NOW);
        let mut tampered = packet.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(p.bob.receive(&tampered, NOW).is_err());
        assert!(p.bob.history(NOW).unwrap().is_empty());
        let ack = p
            .bob
            .receive(&packet, NOW)
            .unwrap()
            .acknowledgement
            .unwrap();
        let mut bad_ack = ack.clone();
        *bad_ack.last_mut().unwrap() ^= 1;
        assert!(p.alice.receive(&bad_ack, NOW).is_err());
        assert_eq!(
            p.alice.history(NOW).unwrap()[0].status,
            MessageStatus::Pending
        );
        p.alice.receive(&ack, NOW).unwrap();
    }

    #[test]
    fn conflicting_writer_and_corruption_lock_cached_access() {
        let mut p = Pair::new();
        let path = p.dir.path().join("a.db");
        let mut stale = DurableConversation::open(&path, PASS, &p.a.id(), &p.b.id(), NOW).unwrap();
        p.alice.queue_text("winning writer", NOW).unwrap();
        assert!(stale.history(NOW).is_err());
        assert!(!stale.is_unlocked());
        assert!(DurableConversation::open(
            &path,
            "wrong long passphrase",
            &p.a.id(),
            &p.b.id(),
            NOW
        )
        .is_err());
        assert!(DurableConversation::open(&path, PASS, &p.b.id(), &p.a.id(), NOW).is_err());
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute("UPDATE vault SET blob=zeroblob(80)", [])
            .unwrap();
        assert!(p.alice.pending(NOW).is_err());
        assert!(!p.alice.is_unlocked());
    }

    #[test]
    fn failed_send_or_receive_commit_releases_no_success() {
        let mut p = Pair::new();
        let a = rusqlite::Connection::open(p.dir.path().join("a.db")).unwrap();
        let b = rusqlite::Connection::open(p.dir.path().join("b.db")).unwrap();
        let trigger = "CREATE TRIGGER reject_write BEFORE UPDATE ON vault BEGIN SELECT RAISE(ABORT, 'test write failure'); END;";
        a.execute_batch(trigger).unwrap();
        assert!(p.alice.queue_text("must not escape", NOW).is_err());
        assert!(!p.alice.is_unlocked());
        a.execute_batch("DROP TRIGGER reject_write;").unwrap();
        p.reopen(NOW);
        assert!(p.alice.queued(NOW).unwrap().is_empty());
        assert!(p.alice.history(NOW).unwrap().is_empty());
        p.recover(NOW);
        let id = p.alice.queue_text("retry after fault", NOW).unwrap();
        let packet = p.packet(NOW);
        b.execute_batch(trigger).unwrap();
        assert!(p.bob.receive(&packet, NOW).is_err());
        assert!(!p.bob.is_unlocked());
        b.execute_batch("DROP TRIGGER reject_write;").unwrap();
        p.reopen(NOW);
        assert!(p.bob.history(NOW).unwrap().is_empty());
        p.recover(NOW);
        let packet = p.packet(NOW);
        assert_eq!(
            p.bob.receive(&packet, NOW).unwrap().event,
            ReceiveEvent::TextStored(id)
        );
    }

    #[test]
    fn failed_recovery_commit_is_atomic_and_requires_another_fresh_session() {
        let mut p = Pair::new();
        let id = p.alice.queue_text("retry recovery", NOW).unwrap();
        p.reopen(NOW);
        let conn = rusqlite::Connection::open(p.dir.path().join("a.db")).unwrap();
        conn.execute_batch("CREATE TRIGGER reject_write BEFORE UPDATE ON vault BEGIN SELECT RAISE(ABORT, 'test write failure'); END;").unwrap();
        let (a, _) = fresh(&p.a, &p.b, NOW);
        assert!(p.alice.recover(a, NOW).is_err());
        assert!(!p.alice.is_unlocked());
        conn.execute_batch("DROP TRIGGER reject_write;").unwrap();
        p.reopen(NOW);
        assert_eq!(p.alice.queued(NOW).unwrap()[0].id, id);
        p.recover(NOW);
        let packet = p.packet(NOW);
        assert_eq!(
            p.bob.receive(&packet, NOW).unwrap().event,
            ReceiveEvent::TextStored(id)
        );
    }

    #[test]
    fn restoring_an_authentic_old_database_cannot_restore_an_encrypting_ratchet() {
        let mut p = Pair::new();
        let path = p.dir.path().join("a.db");
        let old_database = std::fs::read(&path).unwrap();
        p.alice.queue_text("sent after backup", NOW).unwrap();
        let old_packet = p.packet(NOW);
        p.bob.receive(&old_packet, NOW).unwrap();
        p.alice.lock();
        std::fs::write(&path, &old_database).unwrap();
        p.reopen(NOW + 1);
        assert!(p.alice.history(NOW + 1).unwrap().is_empty()); // Rollback cannot recover absent records.
        assert!(matches!(
            p.alice.queue_text("no old generation", NOW + 1),
            Err(Error::RecoveryRequired)
        ));
        p.recover(NOW + 1);
        let id = p.alice.queue_text("fresh session", NOW + 1).unwrap();
        let packet = p.packet(NOW + 1);
        assert!(p.bob.receive(&old_packet, NOW + 1).is_err());
        assert_eq!(
            p.bob.receive(&packet, NOW + 1).unwrap().event,
            ReceiveEvent::TextStored(id)
        );
    }

    #[test]
    fn copied_vaults_establish_distinct_sessions_and_cannot_share_ciphertexts() {
        let mut p = Pair::new();
        p.alice.queue_text("queued before copy", NOW).unwrap();
        p.reopen(NOW);
        let copy_path = p.dir.path().join("copy.db");
        std::fs::copy(p.dir.path().join("a.db"), &copy_path).unwrap();
        let mut copy =
            DurableConversation::open(&copy_path, PASS, &p.a.id(), &p.b.id(), NOW).unwrap();
        assert!(copy.recovery_required(NOW).unwrap());
        p.recover(NOW);
        let (other, _) = fresh(&p.a, &p.b, NOW);
        copy.recover(other, NOW).unwrap();
        assert_ne!(
            copy.session_id(NOW).unwrap(),
            p.alice.session_id(NOW).unwrap()
        );
        let foreign = copy.pending(NOW).unwrap()[0].ciphertext.clone();
        assert!(p.bob.receive(&foreign, NOW).is_err());
        let packet = p.packet(NOW);
        assert!(p.bob.receive(&packet, NOW).is_ok());
    }

    #[test]
    fn legacy_snapshot_is_validated_then_removed_without_activating_it() {
        let mut p = Pair::new();
        p.alice.queue_text("legacy queued text", NOW).unwrap();
        let packet = p.packet(NOW);
        p.bob.receive(&packet, NOW).unwrap();
        for (name, session) in [("a.db", &p.alice), ("b.db", &p.bob)] {
            let active = session.get().unwrap();
            let mut legacy = active.state.clone();
            legacy.format = LEGACY_FORMAT.into();
            legacy.conversation_id.clear();
            legacy.received.clear();
            legacy.snapshot = active
                .conversation
                .as_ref()
                .unwrap()
                .fork()
                .snapshot()
                .unwrap()
                .to_vec();
            let (mut store, _) = Store::unlock(&p.dir.path().join(name), PASS).unwrap();
            let mut malformed = legacy.clone();
            malformed.snapshot.push(0);
            store.save(&encode(&malformed).unwrap()).unwrap();
            assert!(DurableConversation::open(
                &p.dir.path().join(name),
                PASS,
                &legacy.owner,
                &legacy.peer,
                NOW
            )
            .is_err());
            let mut json = serde_json::to_value(&legacy).unwrap();
            // Match the actual older schema, which had neither new field.
            json.as_object_mut().unwrap().remove("conversation_id");
            json.as_object_mut().unwrap().remove("received");
            store.save(&serde_json::to_vec(&json).unwrap()).unwrap();
        }
        p.reopen(NOW);
        assert!(p.alice.recovery_required(NOW).unwrap());
        assert!(p.alice.get().unwrap().state.snapshot.is_empty());
        assert_eq!(p.bob.get().unwrap().state.received.len(), 1);
        p.recover(NOW);
        let packet = p.packet(NOW);
        assert!(matches!(
            p.bob.receive(&packet, NOW).unwrap().event,
            ReceiveEvent::Duplicate(_)
        ));
        assert_eq!(p.bob.history(NOW).unwrap().len(), 1);
    }

    #[test]
    fn recovery_rejects_wrong_identity_same_session_and_conversation_confusion() {
        let mut p = Pair::new();
        let wrong = LocalIdentity::generate();
        let (a, _) = fresh(&p.a, &wrong, NOW);
        assert!(matches!(p.alice.recover(a, NOW), Err(Error::Invalid)));
        let same = p.alice.get().unwrap().conversation.as_ref().unwrap().fork();
        assert!(matches!(p.alice.recover(same, NOW), Err(Error::Invalid)));
        // Same pair of identities, but a different logical conversation binding.
        let current = p.alice.get().unwrap().conversation.as_ref().unwrap();
        let mut attacker = current.fork();
        let bad = attacker
            .encrypt_payload(&text_payload(
                MessageId([7; 16]),
                NOW,
                "wrong conversation",
                b"another conversation",
            ))
            .unwrap();
        assert!(matches!(p.bob.receive(&bad, NOW), Err(Error::Invalid)));
        assert!(p.bob.history(NOW).unwrap().is_empty());
        let id = p.alice.queue_text("correct binding", NOW).unwrap();
        let packet = p.packet(NOW);
        assert_eq!(
            p.bob.receive(&packet, NOW).unwrap().event,
            ReceiveEvent::TextStored(id)
        );
    }

    #[test]
    fn same_message_id_with_changed_text_is_rejected_after_recovery() {
        let mut p = Pair::new();
        let id = p.alice.queue_text("original", NOW).unwrap();
        let packet = p.packet(NOW);
        p.bob.receive(&packet, NOW).unwrap();
        p.reopen(NOW);
        p.recover(NOW);
        let active = p.alice.get().unwrap();
        let bad = active
            .conversation
            .as_ref()
            .unwrap()
            .fork()
            .encrypt_payload(&text_payload(
                id,
                NOW,
                "substitution",
                &active.state.conversation_id,
            ))
            .unwrap();
        assert!(matches!(p.bob.receive(&bad, NOW), Err(Error::Invalid)));
        let packet = p.packet(NOW);
        assert_eq!(
            p.bob.receive(&packet, NOW).unwrap().event,
            ReceiveEvent::Duplicate(id)
        );
        assert_eq!(p.bob.history(NOW).unwrap()[0].text, "original");
    }

    #[test]
    fn quotas_invalid_envelopes_expiration_and_schema_are_enforced() {
        let mut p = Pair::new();
        for _ in 0..MAX_PENDING {
            p.alice.queue_text("bounded", NOW).unwrap();
        }
        assert!(matches!(
            p.alice.queue_text("too much", NOW),
            Err(Error::Capacity)
        ));
        let mut rogue = p.bob.get().unwrap().conversation.as_ref().unwrap().fork();
        let invalid = rogue
            .encrypt_payload(b"TPD2\x03not an instruction")
            .unwrap();
        assert!(p.alice.receive(&invalid, NOW).is_err());
        let packet = p.packet(NOW);
        assert!(matches!(
            p.bob.receive(&packet, NOW + MESSAGE_TTL),
            Err(Error::Expired)
        ));
        assert!(p.bob.history(NOW + MESSAGE_TTL).unwrap().is_empty());
        let path = p.dir.path().join("a.db");
        let (mut store, bytes) = Store::unlock(&path, PASS).unwrap();
        let mut state: DiskState = serde_json::from_slice(&bytes).unwrap();
        state.format = "unsupported".into();
        store.save(&encode(&state).unwrap()).unwrap();
        assert!(DurableConversation::open(&path, PASS, &p.a.id(), &p.b.id(), NOW).is_err());
    }

    #[test]
    fn allowed_clock_skew_cannot_outlive_duplicate_suppression() {
        let mut p = Pair::new();
        let sender_time = NOW + CLOCK_SKEW;
        let id = p
            .alice
            .queue_text("sender clock slightly ahead", sender_time)
            .unwrap();
        let packet = p.packet(sender_time);
        p.bob.receive(&packet, NOW).unwrap();
        p.bob.set_retention(3600, NOW).unwrap();
        // Receipt's ordinary 24-hour deadline has passed, but the authenticated
        // message is still valid for the permitted clock-skew interval.
        let now = NOW + MESSAGE_TTL;
        p.reopen(now);
        p.recover(now);
        let packet = p.packet(now);
        assert_eq!(
            p.bob.receive(&packet, now).unwrap().event,
            ReceiveEvent::Duplicate(id)
        );
        assert!(p.bob.history(now).unwrap().is_empty());
        p.reopen(now + CLOCK_SKEW);
        assert!(p.bob.get().unwrap().state.received.is_empty());
        assert!(p.alice.queued(now + CLOCK_SKEW).unwrap().is_empty());
    }

    #[test]
    fn repaired_vault_has_a_persistent_history_gap_and_cannot_overwrite_a_file() {
        let mut p = Pair::new();
        let invitation = p.alice.repair_invitation(&p.a, NOW).unwrap();
        assert!(p.alice.repair_invitation(&p.b, NOW).is_err());
        let verified = || invitation.verify(&p.a.id(), &p.b.id(), NOW).unwrap();
        let logical = p.alice.conversation_id(NOW).unwrap();
        let (_, fresh_bob) = fresh(&p.a, &p.b, NOW);
        let path = p.dir.path().join("repaired.db");
        let mut repaired = DurableConversation::create_repaired(
            &path,
            PASS,
            fresh_bob,
            3600,
            NOW,
            EmptyHistoryApproval::acknowledge_missing_history(verified()),
        )
        .unwrap();
        assert_eq!(repaired.conversation_id(NOW).unwrap(), logical);
        assert!(repaired.history(NOW).unwrap().is_empty());
        assert_eq!(repaired.history_gap(NOW).unwrap(), Some(NOW));
        repaired.lock();
        let before = std::fs::read(&path).unwrap();
        let (_, fresh_bob) = fresh(&p.a, &p.b, NOW);
        assert!(DurableConversation::create_repaired(
            &path,
            PASS,
            fresh_bob,
            3600,
            NOW,
            EmptyHistoryApproval::acknowledge_missing_history(verified())
        )
        .is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let mut reopened =
            DurableConversation::open(&path, PASS, &p.b.id(), &p.a.id(), NOW + 3600).unwrap();
        reopened.set_retention(3600, NOW + 3600).unwrap();
        assert_eq!(reopened.history_gap(NOW + 3600).unwrap(), Some(NOW));
        assert!(reopened.recovery_required(NOW + 3600).unwrap());
    }

    #[test]
    fn expired_or_wrong_recipient_repair_approval_creates_no_file() {
        let mut p = Pair::new();
        let invitation = p.alice.repair_invitation(&p.a, NOW).unwrap();
        let verified = || invitation.verify(&p.a.id(), &p.b.id(), NOW).unwrap();
        let path = p.dir.path().join("never-created.db");
        let (wrong_recipient, _) = fresh(&p.a, &p.b, NOW);
        assert!(DurableConversation::create_repaired(
            &path,
            PASS,
            wrong_recipient,
            3600,
            NOW,
            EmptyHistoryApproval::acknowledge_missing_history(verified())
        )
        .is_err());
        assert!(!path.exists());
        let (_, bob) = fresh(&p.a, &p.b, NOW);
        assert!(DurableConversation::create_repaired(
            &path,
            PASS,
            bob,
            3600,
            NOW + 86400,
            EmptyHistoryApproval::acknowledge_missing_history(verified())
        )
        .is_err());
        assert!(!path.exists());
    }

    #[test]
    fn v2_migration_preserves_records_and_does_not_invent_a_history_gap() {
        let mut p = Pair::new();
        let id = p.alice.queue_text("preserve older metadata", NOW).unwrap();
        let path = p.dir.path().join("a.db");
        p.alice.lock();
        let (mut store, bytes) = Store::unlock(&path, PASS).unwrap();
        let mut state: DiskState = serde_json::from_slice(&bytes).unwrap();
        state.format = PREVIOUS_FORMAT.into();
        store.save(&encode(&state).unwrap()).unwrap();
        drop(store);
        let mut migrated =
            DurableConversation::open(&path, PASS, &p.a.id(), &p.b.id(), NOW).unwrap();
        assert_eq!(migrated.get().unwrap().state.format, SNAPSHOT_FORMAT);
        assert_eq!(migrated.history(NOW).unwrap()[0].id, id);
        assert_eq!(migrated.history_gap(NOW).unwrap(), None);
        assert!(migrated.recovery_required(NOW).unwrap());
        assert!(migrated.get().unwrap().state.snapshot.is_empty());
    }
}
