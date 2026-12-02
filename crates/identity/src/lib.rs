use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

mod peer;
pub use peer::{PeerAdvertisement, VerifiedPeer, PEER_ADVERTISEMENT_TTL};
mod location;
pub use location::{
    PeerLocation, VerifiedLocation, LOCATION_TTL, MAX_LOCATION_ADDRESSES, MAX_LOCATION_BYTES,
};
mod repair;
pub use repair::{RepairInvitation, VerifiedRepairInvitation, REPAIR_INVITATION_TTL};

pub const CLAIM_TTL: u64 = 30 * 86400;
#[derive(Debug, thiserror::Error)]
#[error("Invalid contact card or username: {0}")]
pub struct Error(pub &'static str);

/// Validate the stable identifier's encoding and non-weak Ed25519 key only.
/// This does not verify a claim, ownership, or a local trust decision.
pub fn validate_identity_id(identity: &str) -> Result<(), Error> {
    if identity.len() != 68 || !identity.starts_with("tp1:") {
        return Err(Error("identity length or version"));
    }
    let bytes: [u8; 32] = hex::decode(&identity[4..])
        .map_err(|_| Error("identity encoding"))?
        .try_into()
        .map_err(|_| Error("identity length"))?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| Error("identity key"))?;
    if hex::encode(bytes) != identity[4..] || key.is_weak() {
        return Err(Error("identity canonical form or weak key"));
    }
    Ok(())
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct LocalIdentity {
    seed: [u8; 32],
    device_seed: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct ContactCard {
    pub version: u8,
    pub identity_id: String,
    pub device_key: String,
    pub username: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub signature: String,
}

pub fn normalize_name(name: &str) -> Result<String, Error> {
    let normalized = name.trim().to_ascii_lowercase();
    if !(3..=32).contains(&normalized.len())
        || !normalized
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return Err(Error("use 3–32 ASCII letters, numbers or underscores"));
    }
    if normalized == "guest_user" {
        return Err(Error("Guest_User is reserved"));
    }
    Ok(normalized)
}

impl Default for LocalIdentity {
    fn default() -> Self {
        Self::generate()
    }
}
impl LocalIdentity {
    pub fn generate() -> Self {
        // Ed25519 accepts a uniformly random 32-byte seed. Preserve the existing
        // serialized format and OS randomness source across dalek API versions.
        let mut identity = Self {
            seed: [0; 32],
            device_seed: [0; 32],
        };
        OsRng.fill_bytes(&mut identity.seed);
        OsRng.fill_bytes(&mut identity.device_seed);
        identity
    }
    pub fn id(&self) -> String {
        format!(
            "tp1:{}",
            hex::encode(
                SigningKey::from_bytes(&self.seed)
                    .verifying_key()
                    .as_bytes()
            )
        )
    }
    pub fn device_key(&self) -> String {
        hex::encode(
            SigningKey::from_bytes(&self.device_seed)
                .verifying_key()
                .as_bytes(),
        )
    }
    pub fn claim(&self, name: &str, now: u64) -> Result<ContactCard, Error> {
        let mut card = ContactCard {
            version: 1,
            identity_id: self.id(),
            device_key: self.device_key(),
            username: normalize_name(name)?,
            issued_at: now,
            expires_at: now.checked_add(CLAIM_TTL).ok_or(Error("time overflow"))?,
            signature: String::new(),
        };
        card.signature = hex::encode(
            SigningKey::from_bytes(&self.seed)
                .sign(&card.transcript())
                .to_bytes(),
        );
        Ok(card)
    }
}

impl ContactCard {
    fn transcript(&self) -> Vec<u8> {
        format!(
            "tripath:contact:v1\n{}\n{}\n{}\n{}\n{}",
            self.identity_id, self.device_key, self.username, self.issued_at, self.expires_at
        )
        .into_bytes()
    }
    pub fn verify(&self, now: u64) -> Result<(), Error> {
        if self.version != 1
            || normalize_name(&self.username)? != self.username
            || self.issued_at > now.saturating_add(300)
            || self.expires_at.checked_sub(self.issued_at) != Some(CLAIM_TTL)
        {
            return Err(Error("invalid claim fields"));
        }
        let id = self
            .identity_id
            .strip_prefix("tp1:")
            .ok_or(Error("identity version"))?;
        let public: [u8; 32] = hex::decode(id)
            .map_err(|_| Error("public key"))?
            .try_into()
            .map_err(|_| Error("public key length"))?;
        if hex::encode(public) != id {
            return Err(Error("noncanonical identity"));
        }
        let device: [u8; 32] = hex::decode(&self.device_key)
            .map_err(|_| Error("device key"))?
            .try_into()
            .map_err(|_| Error("device key length"))?;
        let device_key = VerifyingKey::from_bytes(&device).map_err(|_| Error("device key"))?;
        if device_key.is_weak() {
            return Err(Error("weak device key"));
        }
        let sig = Signature::from_slice(
            &hex::decode(&self.signature).map_err(|_| Error("signature encoding"))?,
        )
        .map_err(|_| Error("signature length"))?;
        VerifyingKey::from_bytes(&public)
            .map_err(|_| Error("public key"))?
            .verify_strict(&self.transcript(), &sig)
            .map_err(|_| Error("signature verification"))
    }
    pub fn display_name(&self, now: u64) -> &str {
        if now >= self.expires_at {
            "Guest_User"
        } else {
            &self.username
        }
    }
    pub fn parse(json: &str, now: u64) -> Result<Self, Error> {
        if json.len() > 8192 {
            return Err(Error("card exceeds 8 KiB"));
        }
        let card: Self = serde_json::from_str(json).map_err(|_| Error("card JSON"))?;
        card.verify(now)?;
        Ok(card)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_seed_card_signature_remains_compatible() {
        // Public RFC 8032 section 7.1 test-1 seed, never an application credential.
        let identity = LocalIdentity {
            seed: hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap()
                .try_into()
                .unwrap(),
            device_seed: [11; 32],
        };
        assert_eq!(
            identity.id(),
            "tp1:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let signature = SigningKey::from_bytes(&identity.seed).sign(b"");
        assert_eq!(
            hex::encode(signature.to_bytes()),
            concat!(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f",
                "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            )
        );
        let card = identity
            .claim("compatibility_fixture", 1_700_000_000)
            .unwrap();
        card.verify(1_700_000_000).unwrap();
        // Captured with ed25519-dalek 2.2.0 before upgrading. This protects both
        // existing contact verification and byte-for-byte signature compatibility.
        let legacy = r#"{"version":1,"identity_id":"tp1:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a","device_key":"66be7e332c7a453332bd9d0a7f7db055f5c5ef1a06ada66d98b39fb6810c473a","username":"compatibility_fixture","issued_at":1700000000,"expires_at":1702592000,"signature":"4590c01369ec798c5cc2166d8e845e2fa87e18afd0e7f5ccb4c1ff6c7792ffd36f6e9b83aa8e769488c43bbf5070ccf9679fd4ecded4d2a5ed4e38ae661d4f0c"}"#;
        let restored: LocalIdentity =
            serde_json::from_str(&serde_json::to_string(&identity).unwrap()).unwrap();
        assert_eq!(restored.id(), identity.id());
        assert_eq!(serde_json::to_string(&card).unwrap(), legacy);
        assert_eq!(
            ContactCard::parse(legacy, 1_700_000_000)
                .unwrap()
                .identity_id,
            restored.id()
        );
    }

    #[test]
    fn identities_claims_and_recycling() {
        let a = LocalIdentity::generate();
        let b = LocalIdentity::generate();
        assert_ne!(a.id(), b.id());
        assert_ne!(a.id()[4..], a.device_key());
        let card = a.claim("Alice", 100).unwrap();
        card.verify(100).unwrap();
        assert_eq!(card.display_name(100 + CLAIM_TTL), "Guest_User");
        let recycled = b.claim("alice", 100 + CLAIM_TTL).unwrap();
        assert_ne!(card.identity_id, recycled.identity_id);
        let mut forged = card.clone();
        forged.username = "mallory".into();
        assert!(forged.verify(100).is_err());
        assert!(card.verify(0).is_ok());
        assert!(a.claim("bad\nname", 100).is_err());
        assert!(ContactCard::parse(&"x".repeat(8193), 100).is_err());
    }
    #[test]
    fn rejects_future_claims_unknown_fields_and_all_signature_bit_flips() {
        let identity = LocalIdentity::generate();
        let card = identity.claim("alice", 1000).unwrap();
        assert!(card.verify(699).is_err());
        let json = serde_json::to_string(&card).unwrap();
        let extra = json.replacen('{', "{\"untrusted\":true,", 1);
        assert!(ContactCard::parse(&extra, 1000).is_err());
        let signature = hex::decode(&card.signature).unwrap();
        for byte in 0..64 {
            for bit in 0..8 {
                let mut changed = signature.clone();
                changed[byte] ^= 1 << bit;
                let mut forged = card.clone();
                forged.signature = hex::encode(changed);
                assert!(forged.verify(1000).is_err());
            }
        }
    }
}
