//! Root-signed address proposals. A signature never authorizes local dialing.
use super::*;
use std::{collections::BTreeSet, net::SocketAddr};

pub const LOCATION_TTL: u64 = 3600;
pub const MAX_LOCATION_ADDRESSES: usize = 8;
pub const MAX_LOCATION_BYTES: usize = 40000;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerLocation {
    version: u8,
    peer: PeerAdvertisement,
    addresses: Vec<String>,
    sequence: u64,
    issued_at: u64,
    expires_at: u64,
    signature: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedLocation {
    peer: VerifiedPeer,
    addresses: Vec<SocketAddr>,
    sequence: u64,
    issued_at: u64,
    expires_at: u64,
}
impl VerifiedLocation {
    pub fn peer(&self) -> &VerifiedPeer {
        &self.peer
    }
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn valid_at(&self, now: u64) -> bool {
        self.issued_at <= now.saturating_add(300)
            && now < self.expires_at
            && self.peer.valid_at(now)
    }
}

fn address(text: &str) -> Result<SocketAddr, Error> {
    if text.len() > 64 {
        return Err(Error("location address size"));
    }
    let address: SocketAddr = text
        .parse()
        .map_err(|_| Error("location literal address"))?;
    if address.to_string() != text
        || address.port() == 0
        || address.ip().is_unspecified()
        || address.ip().is_multicast()
    {
        return Err(Error("location address canonical form or type"));
    }
    match address {
        SocketAddr::V4(a) if a.ip().is_broadcast() => Err(Error("location broadcast address")),
        SocketAddr::V6(a)
            if a.scope_id() != 0 || a.flowinfo() != 0 || a.ip().to_ipv4_mapped().is_some() =>
        {
            Err(Error("location scoped or mapped address"))
        }
        _ => Ok(address),
    }
}

impl LocalIdentity {
    /// Caller must authorize disclosing these identity/address associations.
    /// Sequence must increase across this identity's records, including restarts.
    pub fn locate(
        &self,
        peer: &PeerAdvertisement,
        addresses: &[SocketAddr],
        sequence: u64,
        now: u64,
    ) -> Result<PeerLocation, Error> {
        if addresses.is_empty() || addresses.len() > MAX_LOCATION_ADDRESSES || sequence == 0 {
            return Err(Error("location bounds"));
        }
        // A nonzero flow label is not represented by SocketAddr's text format.
        if addresses
            .iter()
            .any(|a| matches!(a, SocketAddr::V6(v6) if v6.flowinfo() != 0))
        {
            return Err(Error("location flow label"));
        }
        let verified = peer.verify(&self.id(), now)?;
        let mut record = PeerLocation {
            version: 1,
            peer: peer.clone(),
            addresses: addresses.iter().map(ToString::to_string).collect(),
            sequence,
            issued_at: now,
            expires_at: now
                .checked_add(LOCATION_TTL)
                .ok_or(Error("location time overflow"))?
                .min(verified.expires_at()),
            signature: String::new(),
        };
        record.valid_addresses()?;
        record.signature = hex::encode(
            SigningKey::from_bytes(&self.seed)
                .sign(&record.transcript()?)
                .to_bytes(),
        );
        Ok(record)
    }
}

impl PeerLocation {
    fn transcript(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = b"tripath:peer-location:v1\0".to_vec();
        bytes.push(self.version);
        let peer = self.peer.to_json()?;
        bytes.extend_from_slice(&(peer.len() as u32).to_be_bytes());
        bytes.extend_from_slice(peer.as_bytes());
        bytes.extend_from_slice(&(self.addresses.len() as u32).to_be_bytes());
        for address in &self.addresses {
            bytes.extend_from_slice(&(address.len() as u32).to_be_bytes());
            bytes.extend_from_slice(address.as_bytes());
        }
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.issued_at.to_be_bytes());
        bytes.extend_from_slice(&self.expires_at.to_be_bytes());
        Ok(bytes)
    }
    fn valid_addresses(&self) -> Result<Vec<SocketAddr>, Error> {
        if self.addresses.is_empty() || self.addresses.len() > MAX_LOCATION_ADDRESSES {
            return Err(Error("location address count"));
        }
        let mut seen = BTreeSet::new();
        self.addresses
            .iter()
            .map(|text| {
                let value = address(text)?;
                if !seen.insert(value) {
                    return Err(Error("location duplicate address"));
                }
                Ok(value)
            })
            .collect()
    }
    pub fn to_json(&self) -> Result<String, Error> {
        serde_json::to_string(self).map_err(|_| Error("location JSON"))
    }
    pub fn parse(json: &str) -> Result<Self, Error> {
        if json.len() > MAX_LOCATION_BYTES {
            return Err(Error("location size"));
        }
        serde_json::from_str(json).map_err(|_| Error("location JSON"))
    }
    pub fn verify(&self, expected_identity: &str, now: u64) -> Result<VerifiedLocation, Error> {
        if self.version != 1
            || self.sequence == 0
            || self.signature.len() != 128
            || self.issued_at > now.saturating_add(300)
            || now >= self.expires_at
        {
            return Err(Error("location fields or freshness"));
        }
        let peer = self.peer.verify(expected_identity, now)?;
        let expected_expiry = self
            .issued_at
            .checked_add(LOCATION_TTL)
            .ok_or(Error("location time overflow"))?
            .min(peer.expires_at());
        if self.expires_at != expected_expiry || self.expires_at <= self.issued_at {
            return Err(Error("location lifetime"));
        }
        let addresses = self.valid_addresses()?;
        // The nested verification has already checked the expected canonical,
        // non-weak identity key. Reuse exactly that key for the outer signature.
        let public: [u8; 32] = hex::decode(&peer.identity_id()[4..])
            .map_err(|_| Error("location identity"))?
            .try_into()
            .map_err(|_| Error("location key"))?;
        let key = VerifyingKey::from_bytes(&public).map_err(|_| Error("location identity"))?;
        let signature = Signature::from_slice(
            &hex::decode(&self.signature).map_err(|_| Error("location signature encoding"))?,
        )
        .map_err(|_| Error("location signature"))?;
        key.verify_strict(&self.transcript()?, &signature)
            .map_err(|_| Error("location signature"))?;
        Ok(VerifiedLocation {
            peer,
            addresses,
            sequence: self.sequence,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (LocalIdentity, PeerLocation) {
        let identity = LocalIdentity::generate();
        let ad = identity.advertise(&[1], &[2], 1000).unwrap();
        let location = identity
            .locate(&ad, &["127.0.0.1:4000".parse().unwrap()], 1, 1000)
            .unwrap();
        (identity, location)
    }
    #[test]
    fn both_signatures_bind_the_entire_record_and_expected_identity() {
        let (identity, location) = fixture();
        let json = location.to_json().unwrap();
        assert!(PeerLocation::parse(&json)
            .unwrap()
            .verify(&identity.id(), 1000)
            .is_ok());
        assert!(location
            .verify(&LocalIdentity::generate().id(), 1000)
            .is_err());
        for field in ["version", "sequence", "issued_at", "expires_at"] {
            let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
            value[field] = (value[field].as_u64().unwrap() + 1).into();
            assert!(PeerLocation::parse(&value.to_string())
                .unwrap()
                .verify(&identity.id(), 1000)
                .is_err());
        }
        for field in ["certificate", "key_package", "signature"] {
            let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
            value["peer"][field] = "00".into();
            assert!(PeerLocation::parse(&value.to_string())
                .unwrap()
                .verify(&identity.id(), 1000)
                .is_err());
        }
        let mut altered = location.clone();
        altered.addresses[0] = "127.0.0.1:4001".into();
        assert!(altered.verify(&identity.id(), 1000).is_err());
        altered = location.clone();
        altered.signature = "00".repeat(64);
        assert!(altered.verify(&identity.id(), 1000).is_err());
        // Another valid nested advertisement still needs an outer signature.
        altered = location.clone();
        altered.peer = identity.advertise(&[3], &[4], 1000).unwrap();
        assert!(altered.verify(&identity.id(), 1000).is_err());
    }
    #[test]
    fn bounded_schema_and_canonical_literal_addresses_are_required() {
        let (identity, location) = fixture();
        for text in [
            "localhost:4",
            "0.0.0.0:4",
            "[::]:4",
            "224.0.0.1:4",
            "[ff02::1]:4",
            "255.255.255.255:4",
            "127.0.0.1:0",
            "[::ffff:127.0.0.1]:4",
            "[fe80::1%2]:4",
            "[0:0:0:0:0:0:0:1]:4",
            "127.0.0.1:0004",
        ] {
            let mut altered = location.clone();
            altered.addresses = vec![text.into()];
            assert!(altered.valid_addresses().is_err(), "{text}");
        }
        assert!(identity.locate(&location.peer, &[], 1, 1000).is_err());
        let a = "127.0.0.1:4".parse().unwrap();
        assert!(identity.locate(&location.peer, &[a, a], 1, 1000).is_err());
        assert!(identity.locate(&location.peer, &[a; 9], 1, 1000).is_err());
        assert!(identity.locate(&location.peer, &[a], 0, 1000).is_err());
        let mut v6 = "[::1]:4".parse::<SocketAddr>().unwrap();
        if let SocketAddr::V6(v6) = &mut v6 {
            v6.set_flowinfo(1);
        }
        assert!(identity.locate(&location.peer, &[v6], 1, 1000).is_err());
        let json = location.to_json().unwrap();
        assert!(PeerLocation::parse(&"x".repeat(MAX_LOCATION_BYTES + 1)).is_err());
        assert!(PeerLocation::parse(&json.replacen('{', "{\"extra\":1,", 1)).is_err());
        assert!(PeerLocation::parse(&json.replacen('{', "{\"version\":1,", 1)).is_err());
    }
    #[test]
    fn freshness_is_rechecked_and_never_outlives_nested_keys() {
        let (identity, location) = fixture();
        let verified = location.verify(&identity.id(), 1000).unwrap();
        assert!(verified.valid_at(1000 + LOCATION_TTL - 1));
        assert!(!verified.valid_at(1000 + LOCATION_TTL));
        assert!(!verified.valid_at(699));
        assert!(!verified.peer().valid_at(699));
        let now = 1000 + PEER_ADVERTISEMENT_TTL - 10;
        let short = identity
            .locate(&location.peer, &["[::1]:4".parse().unwrap()], 2, now)
            .unwrap();
        let verified = short.verify(&identity.id(), now).unwrap();
        assert_eq!(verified.expires_at(), now + 10);
        assert!(!verified.valid_at(now + 10));
        assert!(short.verify(&identity.id(), now + 10).is_err());
    }
}
