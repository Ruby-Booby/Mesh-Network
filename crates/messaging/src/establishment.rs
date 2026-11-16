//! Single-use MLS application confirmations. This adds lifecycle framing, not
//! cryptography. Traffic still uses the existing authenticated MLS primitives.
use super::{Conversation, Error, PendingConversation};
use sha2::{Digest, Sha256};
use tripath_identity::VerifiedPeer;

/// Supplied by the local host, never selected by an incoming peer message.
pub enum Purpose {
    New,
    Recovery(Vec<u8>),
    Repair {
        conversation_id: Vec<u8>,
        invitation_id: [u8; 16],
    },
}

impl Purpose {
    fn binding(&self, group_id: &[u8]) -> Result<[u8; 32], Error> {
        let (kind, id) = match self {
            Self::New => (0u8, group_id),
            Self::Recovery(id) => (1, id.as_slice()),
            Self::Repair {
                conversation_id, ..
            } => (2, conversation_id.as_slice()),
        };
        if id.is_empty() || id.len() > 128 {
            return Err(Error("conversation binding size"));
        }
        let mut hash = Sha256::new();
        hash.update(b"tripath:session-confirmation:v1\0");
        hash.update([kind]);
        hash.update((id.len() as u32).to_be_bytes());
        hash.update(id);
        if let Self::Repair { invitation_id, .. } = self {
            hash.update(invitation_id);
        }
        Ok(hash.finalize().into())
    }
}

// No public cloning or serialization: failed/interrupted handshakes are thrown
// away. A new attempt uses new PendingConversation objects and key packages.
pub struct Initiator {
    conversation: Conversation,
    binding: [u8; 32],
}
pub struct AwaitFinished {
    conversation: Conversation,
    binding: [u8; 32],
}
pub struct Responder {
    conversation: Conversation,
    binding: [u8; 32],
}

fn proof(conversation: &mut Conversation, kind: u8, binding: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let mut payload = b"TPS1".to_vec();
    payload.push(kind);
    payload.extend_from_slice(binding);
    conversation.encrypt_payload(&payload)
}

fn verify(
    conversation: &mut Conversation,
    bytes: &[u8],
    kind: u8,
    binding: &[u8; 32],
) -> Result<(), Error> {
    let (group, payload) = conversation.process_payload(bytes)?;
    if payload.len() != 37
        || &payload[..4] != b"TPS1"
        || payload[4] != kind
        || &payload[5..] != binding
    {
        return Err(Error("session confirmation or conversation mismatch"));
    }
    conversation.group = group;
    Ok(())
}

impl Initiator {
    pub fn start(
        pending: PendingConversation,
        peer: &VerifiedPeer,
        now: u64,
        purpose: Purpose,
    ) -> Result<(Self, Vec<u8>), Error> {
        let (conversation, welcome) = pending.start(peer, now)?;
        let binding = purpose.binding(conversation.id())?;
        Ok((
            Self {
                conversation,
                binding,
            },
            welcome,
        ))
    }

    pub fn ready(mut self, ready: &[u8]) -> Result<(AwaitFinished, Vec<u8>), Error> {
        verify(&mut self.conversation, ready, 1, &self.binding)?;
        let confirm = proof(&mut self.conversation, 2, &self.binding)?;
        Ok((
            AwaitFinished {
                conversation: self.conversation,
                binding: self.binding,
            },
            confirm,
        ))
    }
}

impl AwaitFinished {
    pub fn finish(mut self, finished: &[u8]) -> Result<Conversation, Error> {
        verify(&mut self.conversation, finished, 3, &self.binding)?;
        Ok(self.conversation)
    }
}

impl Responder {
    pub fn join(
        pending: PendingConversation,
        peer: &VerifiedPeer,
        now: u64,
        purpose: Purpose,
        welcome: &[u8],
    ) -> Result<(Self, Vec<u8>), Error> {
        let mut conversation = pending.join(peer, now, welcome)?;
        let binding = purpose.binding(conversation.id())?;
        let ready = proof(&mut conversation, 1, &binding)?;
        Ok((
            Self {
                conversation,
                binding,
            },
            ready,
        ))
    }

    pub fn confirm(mut self, confirm: &[u8]) -> Result<(Conversation, Vec<u8>), Error> {
        verify(&mut self.conversation, confirm, 2, &self.binding)?;
        let finished = proof(&mut self.conversation, 3, &self.binding)?;
        Ok((self.conversation, finished))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tripath_identity::LocalIdentity;

    fn setup() -> (
        PendingConversation,
        VerifiedPeer,
        PendingConversation,
        VerifiedPeer,
    ) {
        let a = LocalIdentity::generate();
        let b = LocalIdentity::generate();
        let ap = PendingConversation::new(&a).unwrap();
        let bp = PendingConversation::new(&b).unwrap();
        let av = a
            .advertise(&[1], ap.key_package(), 1000)
            .unwrap()
            .verify(&a.id(), 1000)
            .unwrap();
        let bv = b
            .advertise(&[2], bp.key_package(), 1000)
            .unwrap()
            .verify(&b.id(), 1000)
            .unwrap();
        (ap, av, bp, bv)
    }

    #[test]
    fn new_and_recovered_confirmations_leave_usable_ratchets() {
        for recovering in [false, true] {
            let purpose = || {
                if recovering {
                    Purpose::Recovery(b"stable conversation".to_vec())
                } else {
                    Purpose::New
                }
            };
            let (ap, av, bp, bv) = setup();
            let (a, welcome) = Initiator::start(ap, &bv, 1000, purpose()).unwrap();
            let (b, ready) = Responder::join(bp, &av, 1000, purpose(), &welcome).unwrap();
            let (a, confirm) = a.ready(&ready).unwrap();
            let (mut b, finished) = b.confirm(&confirm).unwrap();
            let mut a = a.finish(&finished).unwrap();
            assert_eq!(a.id(), b.id());
            assert_eq!(
                &*b.decrypt_text(&a.encrypt_text("after confirmation").unwrap())
                    .unwrap(),
                "after confirmation"
            );
            assert_eq!(
                &*a.decrypt_text(&b.encrypt_text("both directions").unwrap())
                    .unwrap(),
                "both directions"
            );
            assert!(a.decrypt_text(&finished).is_err());
        }
    }

    #[test]
    fn different_local_purposes_or_conversations_cannot_confirm() {
        for other in [Purpose::New, Purpose::Recovery(b"different".to_vec())] {
            let (ap, av, bp, bv) = setup();
            let (a, welcome) =
                Initiator::start(ap, &bv, 1000, Purpose::Recovery(b"expected".to_vec())).unwrap();
            let (_, ready) = Responder::join(bp, &av, 1000, other, &welcome).unwrap();
            assert!(a.ready(&ready).is_err());
        }
        assert!(Purpose::Recovery(Vec::new()).binding(b"group").is_err());
        assert!(Purpose::Recovery(vec![1; 129]).binding(b"group").is_err());
    }

    #[test]
    fn repair_requires_the_same_invitation_and_cannot_fall_back_to_recovery() {
        let purpose = || Purpose::Repair {
            conversation_id: b"stable".to_vec(),
            invitation_id: [7; 16],
        };
        for other in [
            Purpose::Recovery(b"stable".to_vec()),
            Purpose::New,
            Purpose::Repair {
                conversation_id: b"stable".to_vec(),
                invitation_id: [8; 16],
            },
        ] {
            let (ap, av, bp, bv) = setup();
            let (a, welcome) = Initiator::start(ap, &bv, 1000, purpose()).unwrap();
            let (_, ready) = Responder::join(bp, &av, 1000, other, &welcome).unwrap();
            assert!(a.ready(&ready).is_err());
        }
        let (ap, av, bp, bv) = setup();
        let (a, welcome) = Initiator::start(ap, &bv, 1000, purpose()).unwrap();
        let (b, ready) = Responder::join(bp, &av, 1000, purpose(), &welcome).unwrap();
        let (a, confirm) = a.ready(&ready).unwrap();
        let (b, finished) = b.confirm(&confirm).unwrap();
        let a = a.finish(&finished).unwrap();
        assert_eq!(a.id(), b.id());
    }

    #[test]
    fn wrong_step_tampering_and_cross_session_replay_are_rejected() {
        let (ap, av, bp, bv) = setup();
        let (a, welcome) = Initiator::start(ap, &bv, 1000, Purpose::New).unwrap();
        let (mut b, ready) = Responder::join(bp, &av, 1000, Purpose::New, &welcome).unwrap();
        let wrong = proof(&mut b.conversation, 3, &b.binding).unwrap();
        assert!(a.ready(&wrong).is_err());

        let (ap, _, _, bv) = setup();
        let (a, _) = Initiator::start(ap, &bv, 1000, Purpose::New).unwrap();
        assert!(a.ready(&ready).is_err());

        let (ap, av, bp, bv) = setup();
        let (a, welcome) = Initiator::start(ap, &bv, 1000, Purpose::New).unwrap();
        let (b, ready) = Responder::join(bp, &av, 1000, Purpose::New, &welcome).unwrap();
        let (_, mut confirm) = a.ready(&ready).unwrap();
        *confirm.last_mut().unwrap() ^= 1;
        assert!(b.confirm(&confirm).is_err());
    }
}
