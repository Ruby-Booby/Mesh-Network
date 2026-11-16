//! Public, expiring bindings for the experimental native network adapter.
use super::*;

pub const PEER_ADVERTISEMENT_TTL: u64 = 86400;
const MAX_CERT: usize = 4096;
const MAX_PACKAGE: usize = 8192;
const MAX_ADVERTISEMENT: usize = 32768;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAdvertisement {
    version: u8,
    identity_id: String,
    certificate: String,
    key_package: String,
    issued_at: u64,
    expires_at: u64,
    signature: String,
}

/// Can only be constructed after signature, freshness and expected-ID checks.
/// Trust still requires independent verification of the expected identity ID.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedPeer {
    identity_id: String,
    certificate: Vec<u8>,
    key_package: Vec<u8>,
    issued_at: u64,
    expires_at: u64,
}

impl VerifiedPeer {
    pub fn identity_id(&self) -> &str {
        &self.identity_id
    }
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }
    pub fn key_package(&self) -> &[u8] {
        &self.key_package
    }
    pub fn valid_at(&self, now: u64) -> bool {
        self.issued_at <= now.saturating_add(300) && now < self.expires_at
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

impl LocalIdentity {
    pub fn advertise(
        &self,
        certificate: &[u8],
        key_package: &[u8],
        now: u64,
    ) -> Result<PeerAdvertisement, Error> {
        if certificate.is_empty()
            || certificate.len() > MAX_CERT
            || key_package.is_empty()
            || key_package.len() > MAX_PACKAGE
        {
            return Err(Error("peer binding size"));
        }
        let mut ad = PeerAdvertisement {
            version: 1,
            identity_id: self.id(),
            certificate: hex::encode(certificate),
            key_package: hex::encode(key_package),
            issued_at: now,
            expires_at: now
                .checked_add(PEER_ADVERTISEMENT_TTL)
                .ok_or(Error("time overflow"))?,
            signature: String::new(),
        };
        ad.signature = hex::encode(
            SigningKey::from_bytes(&self.seed)
                .sign(&ad.transcript())
                .to_bytes(),
        );
        Ok(ad)
    }
}

impl PeerAdvertisement {
    fn transcript(&self) -> Vec<u8> {
        let mut out = b"tripath:peer-advertisement:v1\0".to_vec();
        out.push(self.version);
        for field in [&self.identity_id, &self.certificate, &self.key_package] {
            out.extend_from_slice(&(field.len() as u32).to_be_bytes());
            out.extend_from_slice(field.as_bytes());
        }
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out
    }

    pub fn to_json(&self) -> Result<String, Error> {
        serde_json::to_string(self).map_err(|_| Error("peer advertisement JSON"))
    }

    pub fn parse(json: &str) -> Result<Self, Error> {
        if json.len() > MAX_ADVERTISEMENT {
            return Err(Error("peer advertisement size"));
        }
        serde_json::from_str(json).map_err(|_| Error("peer advertisement JSON"))
    }

    pub fn verify(&self, expected_identity: &str, now: u64) -> Result<VerifiedPeer, Error> {
        if self.version != 1
            || self.identity_id != expected_identity
            || self.identity_id.len() != 68
            || self.certificate.is_empty()
            || self.certificate.len() > 2 * MAX_CERT
            || self.key_package.is_empty()
            || self.key_package.len() > 2 * MAX_PACKAGE
            || self.signature.len() != 128
            || self.issued_at > now.saturating_add(300)
            || self.expires_at.checked_sub(self.issued_at) != Some(PEER_ADVERTISEMENT_TTL)
            || now >= self.expires_at
        {
            return Err(Error("peer binding fields, identity or freshness"));
        }
        let id = self
            .identity_id
            .strip_prefix("tp1:")
            .ok_or(Error("identity version"))?;
        let public: [u8; 32] = hex::decode(id)
            .map_err(|_| Error("identity encoding"))?
            .try_into()
            .map_err(|_| Error("identity length"))?;
        if hex::encode(public) != id {
            return Err(Error("noncanonical identity"));
        }
        let key = VerifyingKey::from_bytes(&public).map_err(|_| Error("identity key"))?;
        if key.is_weak() {
            return Err(Error("weak identity"));
        }
        let sig = Signature::from_slice(
            &hex::decode(&self.signature).map_err(|_| Error("signature encoding"))?,
        )
        .map_err(|_| Error("signature length"))?;
        key.verify_strict(&self.transcript(), &sig)
            .map_err(|_| Error("peer signature"))?;
        Ok(VerifiedPeer {
            identity_id: self.identity_id.clone(),
            certificate: hex::decode(&self.certificate)
                .map_err(|_| Error("certificate encoding"))?,
            key_package: hex::decode(&self.key_package).map_err(|_| Error("package encoding"))?,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binding_covers_keys_identity_time_and_exact_schema() {
        let alice = LocalIdentity::generate();
        let ad = alice.advertise(&[1; 32], &[2; 64], 1000).unwrap();
        let parsed = PeerAdvertisement::parse(&ad.to_json().unwrap()).unwrap();
        assert!(parsed.verify(&alice.id(), 1000).is_ok());
        assert!(parsed
            .verify(&LocalIdentity::generate().id(), 1000)
            .is_err());
        assert!(parsed.verify(&alice.id(), 699).is_err());
        assert!(parsed
            .verify(&alice.id(), 1000 + PEER_ADVERTISEMENT_TTL)
            .is_err());
        for change in 0..4 {
            let mut forged = parsed.clone();
            match change {
                0 => forged.certificate.replace_range(..2, "ff"),
                1 => forged.key_package.replace_range(..2, "ff"),
                2 => forged.issued_at += 1,
                _ => forged.expires_at += 1,
            }
            assert!(forged.verify(&alice.id(), 1000).is_err());
        }
        assert!(PeerAdvertisement::parse(&"x".repeat(MAX_ADVERTISEMENT + 1)).is_err());
        assert!(
            PeerAdvertisement::parse(&ad.to_json().unwrap().replacen('{', "{\"extra\":1,", 1))
                .is_err()
        );
        assert!(alice.advertise(&[0; MAX_CERT + 1], &[1], 0).is_err());
    }
}
