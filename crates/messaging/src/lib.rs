//! Experimental two-member MLS sessions with process-local ratchets. The durable
//! adapter persists delivery records, but requires fresh sessions after reopen.
//! No collector privileges or private-group membership expansion are provided.
pub mod durable;
pub mod establishment;
use mls_rs::{
    client_builder::{BaseConfig, WithCryptoProvider, WithIdentityProvider},
    external_client::ExternalClient,
    group::{
        mls_rules::{CommitOptions, DefaultMlsRules, EncryptionOptions},
        ContentType, Group, ReceivedMessage,
    },
    identity::{
        basic::{BasicCredential, BasicIdentityProvider},
        SigningIdentity,
    },
    storage_provider::in_memory::InMemoryGroupStateStorage,
    CipherSuite, CipherSuiteProvider, Client, CryptoProvider, GroupStateStorage, MlsMessage,
    MlsMessageDescription,
};
use mls_rs_crypto_awslc::AwsLcCryptoProvider;
use tripath_identity::{LocalIdentity, VerifiedPeer};
use zeroize::Zeroizing;

const SUITE: CipherSuite = CipherSuite::CURVE25519_AES128;
pub const MAX_TEXT: usize = 16 * 1024;
pub const MAX_MLS_MESSAGE: usize = 32751;
type Config = WithIdentityProvider<
    BasicIdentityProvider,
    WithCryptoProvider<AwsLcCryptoProvider, BaseConfig>,
>;

#[derive(Debug, thiserror::Error)]
#[error("messaging rejected operation: {0}")]
pub struct Error(&'static str);

/// Single-use key-package owner. Never restore MLS ratchets from old snapshots.
pub struct PendingConversation {
    client: Client<Config>,
    signing_identity: SigningIdentity,
    key_package: Vec<u8>,
}

pub struct Conversation {
    group: Group<Config>,
    storage: InMemoryGroupStateStorage,
    peer_identity: SigningIdentity,
    peer_index: u32,
}

fn provider() -> AwsLcCryptoProvider {
    AwsLcCryptoProvider::with_enabled_cipher_suites(vec![SUITE])
}

fn rules() -> DefaultMlsRules {
    DefaultMlsRules::new()
        .with_commit_options(
            CommitOptions::new()
                .with_path_required(true)
                .with_allow_external_commit(false),
        )
        .with_encryption_options(EncryptionOptions::new(true, Default::default()))
}

impl PendingConversation {
    pub fn new(identity: &LocalIdentity) -> Result<Self, Error> {
        let crypto = provider();
        let suite = crypto
            .cipher_suite_provider(SUITE)
            .ok_or(Error("unsupported suite"))?;
        let (secret, public) = suite
            .signature_key_generate()
            .map_err(|_| Error("signer generation"))?;
        let signing_identity = SigningIdentity::new(
            BasicCredential::new(identity.id().into_bytes()).into_credential(),
            public,
        );
        let client = Client::builder()
            .crypto_provider(crypto)
            .identity_provider(BasicIdentityProvider::new())
            .mls_rules(rules())
            .key_package_lifetime(std::time::Duration::from_secs(86400))
            .signing_identity(signing_identity.clone(), secret, SUITE)
            .build();
        let key_package = client
            .generate_key_package_message(Default::default(), Default::default(), None)
            .map_err(|_| Error("key package generation"))?
            .to_bytes()
            .map_err(|_| Error("key package encoding"))?;
        Ok(Self {
            client,
            signing_identity,
            key_package,
        })
    }

    pub fn key_package(&self) -> &[u8] {
        &self.key_package
    }

    pub fn identity_id(&self) -> Result<&str, Error> {
        let basic = self
            .signing_identity
            .credential
            .as_basic()
            .ok_or(Error("local credential type"))?;
        std::str::from_utf8(basic.identifier()).map_err(|_| Error("local identity encoding"))
    }

    fn validate_peer(
        &self,
        peer: &VerifiedPeer,
        now: u64,
    ) -> Result<(MlsMessage, SigningIdentity), Error> {
        if !peer.valid_at(now)
            || self
                .signing_identity
                .credential
                .as_basic()
                .is_some_and(|c| c.identifier() == peer.identity_id().as_bytes())
        {
            return Err(Error("expired or self peer"));
        }
        let message = MlsMessage::from_bytes(peer.key_package())
            .map_err(|_| Error("key package encoding"))?;
        // This library verifier validates the key-package signature, leaf and lifetime.
        // Basic credentials are only labels: our root-signed advertisement supplies
        // their trust binding. No central identity or certificate service is consulted.
        let validator = ExternalClient::builder()
            .crypto_provider(provider())
            .identity_provider(BasicIdentityProvider::new())
            .build();
        let package = validator
            .validate_key_package(message.clone(), None)
            .map_err(|_| Error("key package authentication"))?;
        let signing_identity = package.signing_identity();
        if package.cipher_suite() != SUITE
            || !signing_identity
                .credential
                .as_basic()
                .is_some_and(|c| c.identifier() == peer.identity_id().as_bytes())
        {
            return Err(Error("package identity or suite"));
        }
        Ok((message, signing_identity.clone()))
    }

    pub fn start(self, peer: &VerifiedPeer, now: u64) -> Result<(Conversation, Vec<u8>), Error> {
        let (package, peer_identity) = self.validate_peer(peer, now)?;
        let mut group = self
            .client
            .group_builder()
            .map_err(|_| Error("group configuration"))?
            .build()
            .map_err(|_| Error("group creation"))?;
        let commit = group
            .commit_builder()
            .add_member(package)
            .map_err(|_| Error("member validation"))?
            .build()
            .map_err(|_| Error("member addition"))?;
        group
            .apply_pending_commit()
            .map_err(|_| Error("initial commit"))?;
        let welcome = commit
            .welcome_messages
            .first()
            .ok_or(Error("missing welcome"))?
            .to_bytes()
            .map_err(|_| Error("welcome encoding"))?;
        bounded(&welcome)?;
        let peer_index = group
            .roster()
            .members_iter()
            .find(|m| m.signing_identity == peer_identity)
            .ok_or(Error("missing peer"))?
            .index;
        Ok((
            Conversation {
                group,
                storage: self.client.group_state_storage(),
                peer_identity,
                peer_index,
            },
            welcome,
        ))
    }

    pub fn join(
        self,
        peer: &VerifiedPeer,
        now: u64,
        welcome: &[u8],
    ) -> Result<Conversation, Error> {
        bounded(welcome)?;
        let (_, peer_identity) = self.validate_peer(peer, now)?;
        let message = MlsMessage::from_bytes(welcome).map_err(|_| Error("welcome encoding"))?;
        if !matches!(
            message.description(),
            MlsMessageDescription::Welcome {
                cipher_suite: SUITE,
                ..
            }
        ) {
            return Err(Error("expected compatible welcome"));
        }
        let (group, info) = self
            .client
            .join_group(None, &message, None)
            .map_err(|_| Error("welcome authentication"))?;
        let members = group.roster().members();
        let peer_member = members.iter().find(|m| m.signing_identity == peer_identity);
        if members.len() != 2
            || !members
                .iter()
                .any(|m| m.signing_identity == self.signing_identity)
            || peer_member.is_none()
            || group.cipher_suite() != SUITE
            || group
                .context()
                .extensions
                .iter()
                .any(|e| e.extension_type == mls_rs::extension::ExtensionType::EXTERNAL_SENDERS)
        {
            return Err(Error("unauthorized welcome membership"));
        }
        let peer_index = peer_member.ok_or(Error("missing peer"))?.index;
        if info.sender != peer_index {
            return Err(Error("untrusted welcome author"));
        }
        Ok(Conversation {
            group,
            storage: self.client.group_state_storage(),
            peer_identity,
            peer_index,
        })
    }
}

fn bounded(bytes: &[u8]) -> Result<(), Error> {
    if bytes.is_empty() || bytes.len() > MAX_MLS_MESSAGE {
        return Err(Error("message size"));
    }
    Ok(())
}

fn validate_text(text: &str) -> Result<(), Error> {
    if text.is_empty()
        || text.len() > MAX_TEXT
        || text
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(Error("text size or control characters"));
    }
    Ok(())
}

impl Conversation {
    pub fn id(&self) -> &[u8] {
        self.group.group_id()
    }

    pub fn encrypt_text(&mut self, text: &str) -> Result<Vec<u8>, Error> {
        validate_text(text)?;
        self.encrypt_payload(text.as_bytes())
    }

    fn encrypt_payload(&mut self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        if payload.is_empty() || payload.len() > MAX_TEXT + 61 {
            return Err(Error("application payload size"));
        }
        let message = self
            .group
            .encrypt_application_message(payload, Vec::new())
            .map_err(|_| Error("message encryption"))?;
        let bytes = message.to_bytes().map_err(|_| Error("message encoding"))?;
        bounded(&bytes)?;
        Ok(bytes)
    }

    pub fn decrypt_text(&mut self, bytes: &[u8]) -> Result<Zeroizing<String>, Error> {
        let (candidate, payload) = self.process_payload(bytes)?;
        let text = std::str::from_utf8(&payload).map_err(|_| Error("text encoding"))?;
        validate_text(text)?;
        self.group = candidate;
        Ok(Zeroizing::new(text.to_owned()))
    }

    fn process_payload(&self, bytes: &[u8]) -> Result<(Group<Config>, Zeroizing<Vec<u8>>), Error> {
        bounded(bytes)?;
        let message = MlsMessage::from_bytes(bytes).map_err(|_| Error("message encoding"))?;
        if !matches!(
            message.description(),
            MlsMessageDescription::PrivateProtocolMessage {
                content_type: ContentType::Application,
                ..
            }
        ) {
            return Err(Error("encrypted application message required"));
        }
        // Reject commits before processing: this adapter has a fixed two-member
        // roster, and process_incoming_message can otherwise apply a commit.
        // The library may consume a ratchet key before ciphertext authentication
        // fails. Stage the in-memory state so an invalid packet cannot burn the
        // key needed by the legitimate retransmission. No storage write occurs.
        let mut candidate = self.group.clone();
        let processed = candidate
            .process_incoming_message(message)
            .map_err(|_| Error("message authentication or replay"))?;
        let ReceivedMessage::ApplicationMessage(app) = processed else {
            return Err(Error("text required"));
        };
        if app.sender_index != self.peer_index
            || self
                .group
                .member_at_index(app.sender_index)
                .is_none_or(|m| m.signing_identity != self.peer_identity)
        {
            return Err(Error("unexpected message author"));
        }
        if app.data().len() > MAX_TEXT + 61 {
            return Err(Error("application payload size"));
        }
        Ok((candidate, Zeroizing::new(app.data().to_vec())))
    }

    // Deliberately private: callers must not fork live sending ratchets.
    fn fork(&self) -> Self {
        Self {
            group: self.group.clone(),
            storage: self.storage.clone(),
            peer_identity: self.peer_identity.clone(),
            peer_index: self.peer_index,
        }
    }

    fn owner_id(&self) -> Result<&str, Error> {
        let identity = self
            .group
            .current_member_signing_identity()
            .map_err(|_| Error("local MLS identity"))?;
        let basic = identity
            .credential
            .as_basic()
            .ok_or(Error("local credential type"))?;
        std::str::from_utf8(basic.identifier()).map_err(|_| Error("local identity encoding"))
    }

    fn peer_id(&self) -> Result<&str, Error> {
        let basic = self
            .peer_identity
            .credential
            .as_basic()
            .ok_or(Error("peer credential type"))?;
        std::str::from_utf8(basic.identifier()).map_err(|_| Error("peer identity encoding"))
    }

    fn snapshot(&mut self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.group
            .write_to_storage()
            .map_err(|_| Error("MLS snapshot"))?;
        let result = self
            .storage
            .state(self.id())
            .map_err(|_| Error("MLS snapshot read"))?;
        // The durable envelope owns the only serialized copy after this call.
        self.storage.delete_group(self.id());
        let snapshot = result.ok_or(Error("missing MLS snapshot"))?;
        if snapshot.len() > durable::MAX_SNAPSHOT {
            return Err(Error("MLS snapshot limit"));
        }
        Ok(snapshot)
    }

    // Compatibility validation only. A restored ratchet must never escape this
    // function or perform an encryption/decryption operation.
    fn validate_legacy_snapshot(
        snapshot: &[u8],
        group_id: &[u8],
        owner: &str,
        peer: &str,
    ) -> Result<(), Error> {
        if snapshot.is_empty()
            || snapshot.len() > durable::MAX_SNAPSHOT
            || group_id.is_empty()
            || group_id.len() > 128
            || owner == peer
        {
            return Err(Error("invalid session snapshot bounds"));
        }
        let mut storage = InMemoryGroupStateStorage::new();
        storage
            .write(
                mls_rs_core::group::GroupState {
                    id: group_id.to_vec(),
                    data: Zeroizing::new(snapshot.to_vec()),
                },
                Vec::new(),
                Vec::new(),
            )
            .map_err(|_| Error("MLS snapshot import"))?;
        let client = Client::builder()
            .crypto_provider(provider())
            .identity_provider(BasicIdentityProvider::new())
            .mls_rules(rules())
            .group_state_storage(storage.clone())
            .build();
        let group = client
            .load_group(group_id)
            .map_err(|_| Error("MLS restore"))?;
        storage.delete_group(group_id);
        let members = group.roster().members();
        let own = group.current_member_index();
        let has_id = |m: &&mls_rs_core::group::Member, id: &str| {
            m.signing_identity
                .credential
                .as_basic()
                .is_some_and(|c| c.identifier() == id.as_bytes())
        };
        let owner_member = members.iter().find(|m| m.index == own && has_id(m, owner));
        let peer_member = members.iter().find(|m| m.index != own && has_id(m, peer));
        if members.len() != 2
            || owner_member.is_none()
            || peer_member.is_none()
            || group.group_id() != group_id
            || group.cipher_suite() != SUITE
            || group.has_pending_commit()
            || group
                .context()
                .extensions
                .iter()
                .any(|e| e.extension_type == mls_rs::extension::ExtensionType::EXTERNAL_SENDERS)
        {
            return Err(Error("restored membership mismatch"));
        }
        let peer_member = peer_member.ok_or(Error("missing restored peer"))?;
        let mut result = Self {
            group,
            storage,
            peer_identity: peer_member.signing_identity.clone(),
            peer_index: peer_member.index,
        };
        if result.snapshot()?.as_slice() != snapshot {
            return Err(Error("noncanonical or incompatible MLS snapshot"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn peer(identity: &LocalIdentity, pending: &PendingConversation) -> VerifiedPeer {
        identity
            .advertise(&[1], pending.key_package(), 1000)
            .unwrap()
            .verify(&identity.id(), 1000)
            .unwrap()
    }
    fn pair() -> (Conversation, Conversation) {
        let a = LocalIdentity::generate();
        let b = LocalIdentity::generate();
        let ap = PendingConversation::new(&a).unwrap();
        let bp = PendingConversation::new(&b).unwrap();
        let av = peer(&a, &ap);
        let bv = peer(&b, &bp);
        let (alice, welcome) = ap.start(&bv, 1000).unwrap();
        let bob = bp.join(&av, 1000, &welcome).unwrap();
        (alice, bob)
    }
    #[test]
    fn two_member_encryption_reordering_and_replay() {
        let (mut alice, mut bob) = pair();
        assert_eq!(alice.id(), bob.id());
        let first = alice.encrypt_text("secret message one").unwrap();
        let second = alice.encrypt_text("secret message two").unwrap();
        assert!(!first.windows(18).any(|w| w == b"secret message one"));
        assert_eq!(&*bob.decrypt_text(&second).unwrap(), "secret message two");
        assert_eq!(&*bob.decrypt_text(&first).unwrap(), "secret message one");
        assert!(bob.decrypt_text(&first).is_err());
        let reply = bob.encrypt_text("reply").unwrap();
        assert_eq!(&*alice.decrypt_text(&reply).unwrap(), "reply");
    }
    #[test]
    fn tampering_wrong_conversation_and_input_limits() {
        let (mut alice, mut bob) = pair();
        let (_, mut outsider) = pair();
        let message = alice.encrypt_text("private payload").unwrap();
        assert!(outsider.decrypt_text(&message).is_err());
        let mut changed = message.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert!(bob.decrypt_text(&changed).is_err());
        assert_eq!(&*bob.decrypt_text(&message).unwrap(), "private payload");
        assert!(alice.encrypt_text(&"x".repeat(MAX_TEXT + 1)).is_err());
        assert!(alice.encrypt_text("\0").is_err());
        assert!(bob.decrypt_text(&vec![0; MAX_MLS_MESSAGE + 1]).is_err());
        assert!(bob.decrypt_text(&[255; 32]).is_err());
        let mut trailing = alice.encrypt_text("trailing").unwrap();
        trailing.push(0);
        assert!(bob.decrypt_text(&trailing).is_err());
    }
    #[test]
    fn valid_root_signature_cannot_bind_another_identitys_mls_credential() {
        let alice = LocalIdentity::generate();
        let mallory = LocalIdentity::generate();
        let alice_pending = PendingConversation::new(&alice).unwrap();
        let misbound = mallory
            .advertise(&[1], alice_pending.key_package(), 1000)
            .unwrap()
            .verify(&mallory.id(), 1000)
            .unwrap();
        assert!(PendingConversation::new(&LocalIdentity::generate())
            .unwrap()
            .start(&misbound, 1000)
            .is_err());
    }
    #[test]
    fn wrong_welcome_author_and_extra_members_are_rejected() {
        let alice = LocalIdentity::generate();
        let bob = LocalIdentity::generate();
        let mallory = LocalIdentity::generate();
        let ap = PendingConversation::new(&alice).unwrap();
        let bp = PendingConversation::new(&bob).unwrap();
        let mp = PendingConversation::new(&mallory).unwrap();
        let bv = peer(&bob, &bp);
        let mv = peer(&mallory, &mp);
        let (_, welcome) = ap.start(&bv, 1000).unwrap();
        assert!(bp.join(&mv, 1000, &welcome).is_err());

        let ap = PendingConversation::new(&alice).unwrap();
        let bp = PendingConversation::new(&bob).unwrap();
        let bv = peer(&bob, &bp);
        let av = peer(&alice, &ap);
        let (bpkg, _) = ap.validate_peer(&bv, 1000).unwrap();
        let (mpkg, _) = ap.validate_peer(&mv, 1000).unwrap();
        let mut group = ap.client.group_builder().unwrap().build().unwrap();
        let commit = group
            .commit_builder()
            .add_member(bpkg)
            .unwrap()
            .add_member(mpkg)
            .unwrap()
            .build()
            .unwrap();
        assert!(bp
            .join(&av, 1000, &commit.welcome_messages[0].to_bytes().unwrap())
            .is_err());
    }
    #[test]
    fn encrypted_membership_commit_cannot_change_the_dm_roster() {
        let (mut alice, mut bob) = pair();
        let commit = alice.group.commit_builder().build().unwrap();
        assert!(bob
            .decrypt_text(&commit.commit_message.to_bytes().unwrap())
            .is_err());
        assert_eq!(bob.group.roster().members().len(), 2);
        alice.group.clear_pending_commit();
        let next = alice.encrypt_text("still the same epoch").unwrap();
        assert_eq!(&*bob.decrypt_text(&next).unwrap(), "still the same epoch");
    }
}
