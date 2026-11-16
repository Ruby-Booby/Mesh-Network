//! Public repair proposals. Signature verification is NOT local consent.
use super::*;
use rand::RngCore;

pub const REPAIR_INVITATION_TTL: u64 = 86400;
const MAX_INVITATION: usize = 2048;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairInvitation {
    version: u8,
    issuer: String,
    recipient: String,
    conversation: String,
    invitation_id: String,
    issued_at: u64,
    expires_at: u64,
    signature: String,
}

/// Private fields prevent an unverified remote record from becoming authority.
/// No Clone/Deserialize implementation: local approval consumes this value.
pub struct VerifiedRepairInvitation {
    issuer: String,
    recipient: String,
    conversation: Vec<u8>,
    invitation_id: [u8; 16],
    issued_at: u64,
    expires_at: u64,
}

impl VerifiedRepairInvitation {
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    pub fn recipient(&self) -> &str {
        &self.recipient
    }
    pub fn conversation_id(&self) -> &[u8] {
        &self.conversation
    }
    pub fn invitation_id(&self) -> &[u8; 16] {
        &self.invitation_id
    }
    pub fn valid_at(&self, now: u64) -> bool {
        self.issued_at <= now.saturating_add(300) && now < self.expires_at
    }
}

fn key(id: &str) -> Result<VerifyingKey, Error> {
    if id.len() != 68 {
        return Err(Error("repair identity length"));
    }
    let hex_id = id
        .strip_prefix("tp1:")
        .ok_or(Error("repair identity version"))?;
    let bytes: [u8; 32] = hex::decode(hex_id)
        .map_err(|_| Error("repair identity encoding"))?
        .try_into()
        .map_err(|_| Error("repair identity length"))?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| Error("repair identity key"))?;
    if hex::encode(bytes) != hex_id || key.is_weak() {
        return Err(Error("repair identity canonical form"));
    }
    Ok(key)
}

impl LocalIdentity {
    /// Issuing an invitation must be an authorized local action. The durable
    /// helper additionally checks it refers to this identity's existing vault.
    pub fn repair_invitation(
        &self,
        recipient: &str,
        conversation: &[u8],
        now: u64,
    ) -> Result<RepairInvitation, Error> {
        key(recipient)?;
        let issuer = self.id();
        if issuer == recipient || conversation.is_empty() || conversation.len() > 128 {
            return Err(Error("repair invitation bounds"));
        }
        let mut invitation_id = [0u8; 16];
        OsRng.fill_bytes(&mut invitation_id);
        let mut record = RepairInvitation {
            version: 1,
            issuer,
            recipient: recipient.into(),
            conversation: hex::encode(conversation),
            invitation_id: hex::encode(invitation_id),
            issued_at: now,
            expires_at: now
                .checked_add(REPAIR_INVITATION_TTL)
                .ok_or(Error("repair time overflow"))?,
            signature: String::new(),
        };
        record.signature = hex::encode(
            SigningKey::from_bytes(&self.seed)
                .sign(&record.transcript())
                .to_bytes(),
        );
        Ok(record)
    }
}

impl RepairInvitation {
    fn transcript(&self) -> Vec<u8> {
        let mut out = b"tripath:missing-vault-repair:v1\0".to_vec();
        out.push(self.version);
        for field in [
            &self.issuer,
            &self.recipient,
            &self.conversation,
            &self.invitation_id,
        ] {
            out.extend_from_slice(&(field.len() as u32).to_be_bytes());
            out.extend_from_slice(field.as_bytes());
        }
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out
    }

    pub fn to_json(&self) -> Result<String, Error> {
        serde_json::to_string(self).map_err(|_| Error("repair invitation JSON"))
    }

    pub fn parse(json: &str) -> Result<Self, Error> {
        if json.len() > MAX_INVITATION {
            return Err(Error("repair invitation size"));
        }
        serde_json::from_str(json).map_err(|_| Error("repair invitation JSON"))
    }

    pub fn verify(
        &self,
        expected_issuer: &str,
        expected_recipient: &str,
        now: u64,
    ) -> Result<VerifiedRepairInvitation, Error> {
        if self.version != 1
            || self.issuer != expected_issuer
            || self.recipient != expected_recipient
            || self.issuer == self.recipient
            || self.conversation.is_empty()
            || self.conversation.len() > 256
            || self.invitation_id.len() != 32
            || self.signature.len() != 128
            || self.expires_at.checked_sub(self.issued_at) != Some(REPAIR_INVITATION_TTL)
            || self.issued_at > now.saturating_add(300)
            || now >= self.expires_at
        {
            return Err(Error("repair invitation fields or expiry"));
        }
        let issuer = key(&self.issuer)?;
        key(&self.recipient)?;
        let conversation =
            hex::decode(&self.conversation).map_err(|_| Error("repair conversation encoding"))?;
        let id: [u8; 16] = hex::decode(&self.invitation_id)
            .map_err(|_| Error("repair invitation ID"))?
            .try_into()
            .map_err(|_| Error("repair invitation ID"))?;
        if hex::encode(&conversation) != self.conversation || hex::encode(id) != self.invitation_id
        {
            return Err(Error("repair invitation canonical form"));
        }
        let signature = Signature::from_slice(
            &hex::decode(&self.signature).map_err(|_| Error("repair signature encoding"))?,
        )
        .map_err(|_| Error("repair signature length"))?;
        issuer
            .verify_strict(&self.transcript(), &signature)
            .map_err(|_| Error("repair signature"))?;
        Ok(VerifiedRepairInvitation {
            issuer: self.issuer.clone(),
            recipient: self.recipient.clone(),
            conversation,
            invitation_id: id,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_binds_every_field_and_strict_parsing_rejects_oversize_input() {
        let a = LocalIdentity::generate();
        let b = LocalIdentity::generate();
        let invitation = a
            .repair_invitation(&b.id(), b"existing conversation", 1000)
            .unwrap();
        let json = invitation.to_json().unwrap();
        let parsed = RepairInvitation::parse(&json).unwrap();
        let verified = parsed.verify(&a.id(), &b.id(), 1000).unwrap();
        assert_eq!(verified.conversation_id(), b"existing conversation");
        for field in [
            "issuer",
            "recipient",
            "conversation",
            "invitation_id",
            "signature",
        ] {
            let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
            let mut text = value[field].as_str().unwrap().to_owned();
            let end = text.pop().unwrap();
            text.push(if end == '0' { '1' } else { '0' });
            value[field] = text.into();
            let altered = RepairInvitation::parse(&value.to_string()).unwrap();
            assert!(altered.verify(&a.id(), &b.id(), 1000).is_err());
        }
        for field in ["version", "issued_at", "expires_at"] {
            let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
            value[field] = (value[field].as_u64().unwrap() + 1).into();
            assert!(RepairInvitation::parse(&value.to_string())
                .unwrap()
                .verify(&a.id(), &b.id(), 1000)
                .is_err());
        }
        assert!(RepairInvitation::parse(&json.replacen('{', "{\"extra\":true,", 1)).is_err());
        assert!(RepairInvitation::parse(&"x".repeat(MAX_INVITATION + 1)).is_err());
        assert!(parsed.verify(&b.id(), &a.id(), 1000).is_err());
    }

    #[test]
    fn expiry_canonical_ids_and_independent_invitation_ids_are_enforced() {
        let a = LocalIdentity::generate();
        let b = LocalIdentity::generate();
        let first = a.repair_invitation(&b.id(), &[1; 128], 1000).unwrap();
        let verified = first.verify(&a.id(), &b.id(), 1000).unwrap();
        assert!(verified.valid_at(1000 + REPAIR_INVITATION_TTL - 1));
        assert!(!verified.valid_at(1000 + REPAIR_INVITATION_TTL));
        assert!(first.verify(&a.id(), &b.id(), 699).is_err());
        assert!(first
            .verify(&a.id(), &b.id(), 1000 + REPAIR_INVITATION_TTL)
            .is_err());
        let second = a
            .repair_invitation(&b.id(), &[1; 128], 1000)
            .unwrap()
            .verify(&a.id(), &b.id(), 1000)
            .unwrap();
        assert_ne!(verified.invitation_id(), second.invitation_id());
        for id in [
            a.id(),
            b.id().to_uppercase(),
            "tp1:".to_owned() + &"00".repeat(32),
        ] {
            assert!(a.repair_invitation(&id, b"id", 1000).is_err());
        }
        assert!(a.repair_invitation(&b.id(), &[], 1000).is_err());
        assert!(a.repair_invitation(&b.id(), &[1; 129], 1000).is_err());
        assert!(a.repair_invitation(&b.id(), b"id", u64::MAX).is_err());
    }
}
