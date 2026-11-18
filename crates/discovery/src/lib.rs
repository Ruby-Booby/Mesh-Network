//! Bounded manual discovery for independently verified contacts. No listener,
//! DNS resolution, registry, DHT or automatic probing runs in this crate.
use std::{collections::BTreeMap, net::SocketAddr};
use tripath_identity::{PeerLocation, VerifiedLocation, VerifiedPeer, MAX_LOCATION_ADDRESSES};

mod authorization;
pub mod persistent;
use authorization::Grant;
pub use authorization::{DialAuthorization, RevocationHandle};

pub const MAX_DIRECTORY_ENTRIES: usize = 4096;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid local directory capacity or address approval")]
    Invalid,
    #[error("local peer directory capacity reached")]
    Capacity,
    #[error("peer is unknown to the local directory")]
    Unknown,
    #[error("peer is locally blocked")]
    Blocked,
    #[error("peer location has expired or requires a fresh record")]
    Expired,
    #[error("older peer location or stale success feedback")]
    Stale,
    #[error("conflicting signed records share a sequence")]
    Conflict,
    #[error("no signed destination has exact local approval")]
    Unapproved,
    #[error("local connection authorization was revoked or its owner was dropped")]
    Revoked,
    #[error(transparent)]
    Identity(#[from] tripath_identity::Error),
}
type Result<T> = std::result::Result<T, Error>;

/// Local authorization to probe these exact addresses for this identity.
/// Never infer it from a peer record, message or signature alone. This is a
/// host contract, not a GUI consent implementation or public agent permission.
pub struct DialApproval {
    identity: String,
    addresses: Vec<SocketAddr>,
}
impl DialApproval {
    pub fn approve_exact(identity: &str, addresses: &[SocketAddr]) -> Result<Self> {
        if identity.len() != 68
            || !identity.starts_with("tp1:")
            || addresses.is_empty()
            || addresses.len() > MAX_LOCATION_ADDRESSES
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            identity: identity.to_owned(),
            addresses: addresses.to_vec(),
        })
    }
}

/// Signed record intersected with local approval and its owner's revocable
/// lifetime. Keep the issuing directory/cache alive while using the plan/link.
pub struct DialPlan {
    location: VerifiedLocation,
    addresses: Vec<SocketAddr>,
    authorization: DialAuthorization,
}
impl DialPlan {
    pub fn peer(&self) -> &VerifiedPeer {
        self.location.peer()
    }
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }
    pub fn sequence(&self) -> u64 {
        self.location.sequence()
    }
    pub fn valid_at(&self, now: u64) -> bool {
        !self.authorization.is_revoked() && self.location.valid_at(now)
    }
    pub fn authorization(&self) -> DialAuthorization {
        self.authorization.clone()
    }
}

#[derive(
    Clone,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    zeroize::Zeroize,
    zeroize::ZeroizeOnDrop,
)]
#[serde(deny_unknown_fields)]
struct CachedLocation {
    json: String,
    verified_at: u64,
}

struct Entry {
    highest_sequence: u64,
    current: Option<VerifiedLocation>,
    signed: Option<CachedLocation>,
    last_good: Option<SocketAddr>,
    blocked: bool,
    grant: Grant,
}
impl Clone for Entry {
    fn clone(&self) -> Self {
        Self {
            highest_sequence: self.highest_sequence,
            current: self.current.clone(),
            signed: self.signed.clone(),
            last_good: self.last_good,
            blocked: self.blocked,
            grant: Grant::new(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ImportStatus {
    Inserted,
    Updated,
    Unchanged,
}

#[derive(Clone)]
/// Cloning copies records into a separate policy owner with independent grants.
pub struct PeerDirectory {
    capacity: usize,
    entries: BTreeMap<String, Entry>,
}
impl Drop for PeerDirectory {
    fn drop(&mut self) {
        self.revoke_all();
    }
}
impl PeerDirectory {
    fn revoke_all(&self) {
        for entry in self.entries.values() {
            entry.grant.revoke();
        }
    }

    // Only called after a successful encrypted commit. Staged clones have
    // independent signals, so rejected mutations cannot revoke live grants.
    fn retain_unchanged_grants(&mut self, previous: &mut Self) {
        for (identity, old) in &mut previous.entries {
            if let Some(next) = self.entries.get_mut(identity) {
                if old.highest_sequence == next.highest_sequence
                    && old.blocked == next.blocked
                    && old.current == next.current
                {
                    std::mem::swap(&mut old.grant, &mut next.grant);
                }
            }
        }
    }
    pub fn new(capacity: usize) -> Result<Self> {
        if capacity == 0 || capacity > MAX_DIRECTORY_ENTRIES {
            return Err(Error::Invalid);
        }
        Ok(Self {
            capacity,
            entries: BTreeMap::new(),
        })
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Expected identity must come from local contact verification, never from
    /// reading an untrusted record's own identity field and trusting it.
    pub fn import(
        &mut self,
        json: &str,
        expected_identity: &str,
        now: u64,
    ) -> Result<ImportStatus> {
        self.purge(now);
        let record = PeerLocation::parse(json)?;
        let location = record.verify(expected_identity, now)?;
        let signed = CachedLocation {
            json: record.to_json()?,
            verified_at: now,
        };
        if let Some(entry) = self.entries.get_mut(expected_identity) {
            if entry.blocked {
                return Err(Error::Blocked);
            }
            if location.sequence() < entry.highest_sequence {
                return Err(Error::Stale);
            }
            if location.sequence() == entry.highest_sequence {
                return match entry.current.as_ref() {
                    Some(current) if current == &location => Ok(ImportStatus::Unchanged),
                    Some(_) => Err(Error::Conflict),
                    None => Err(Error::Stale),
                };
            }
            if !entry
                .last_good
                .is_some_and(|a| location.addresses().contains(&a))
            {
                entry.last_good = None;
            }
            entry.highest_sequence = location.sequence();
            entry.grant.revoke();
            entry.grant = Grant::new();
            entry.current = Some(location);
            entry.signed = Some(signed);
            return Ok(ImportStatus::Updated);
        }
        if self.entries.len() >= self.capacity {
            return Err(Error::Capacity);
        }
        self.entries.insert(
            expected_identity.to_owned(),
            Entry {
                highest_sequence: location.sequence(),
                current: Some(location),
                signed: Some(signed),
                last_good: None,
                blocked: false,
                grant: Grant::new(),
            },
        );
        Ok(ImportStatus::Inserted)
    }
    /// Clears expired address/key metadata but retains bounded sequence and
    /// block records. This in-memory type has no background purge; use the
    /// persistent module to preserve trust state across normal restarts.
    pub fn purge(&mut self, now: u64) {
        for entry in self.entries.values_mut() {
            if entry.current.as_ref().is_some_and(|r| !r.valid_at(now)) {
                entry.grant.revoke();
                entry.current = None;
                entry.signed = None;
                entry.last_good = None;
            }
        }
    }
    pub fn block(&mut self, identity: &str) -> Result<()> {
        let entry = self.entries.get_mut(identity).ok_or(Error::Unknown)?;
        entry.grant.revoke();
        entry.blocked = true;
        entry.current = None;
        entry.signed = None;
        entry.last_good = None;
        Ok(())
    }
    pub fn unblock(&mut self, identity: &str) -> Result<()> {
        self.entries
            .get_mut(identity)
            .ok_or(Error::Unknown)?
            .blocked = false;
        Ok(())
    }
    /// Explicit local reset also removes anti-rollback/block information.
    pub fn forget(&mut self, identity: &str) {
        self.entries.remove(identity);
    }

    pub fn plan(&mut self, approval: DialApproval, now: u64) -> Result<DialPlan> {
        self.purge(now);
        let entry = self.entries.get(&approval.identity).ok_or(Error::Unknown)?;
        if entry.blocked {
            return Err(Error::Blocked);
        }
        let location = entry.current.as_ref().ok_or(Error::Expired)?;
        let mut addresses: Vec<_> = location
            .addresses()
            .iter()
            .copied()
            .filter(|a| approval.addresses.contains(a))
            .collect();
        if addresses.is_empty() {
            return Err(Error::Unapproved);
        }
        if let Some(index) = entry
            .last_good
            .and_then(|a| addresses.iter().position(|v| *v == a))
        {
            addresses.swap(0, index);
        }
        Ok(DialPlan {
            location: location.clone(),
            addresses,
            authorization: entry.grant.authorization(),
        })
    }
    /// Only call after an actual TLS-authenticated success. Caller is trusted
    /// local code; this is not a network command or peer-reported health claim.
    pub fn record_authenticated_success(
        &mut self,
        identity: &str,
        sequence: u64,
        address: SocketAddr,
        now: u64,
    ) -> Result<()> {
        self.purge(now);
        let entry = self.entries.get_mut(identity).ok_or(Error::Unknown)?;
        if entry.blocked {
            return Err(Error::Blocked);
        }
        let location = entry.current.as_ref().ok_or(Error::Expired)?;
        if sequence != location.sequence() {
            return Err(Error::Stale);
        }
        if !location.addresses().contains(&address) {
            return Err(Error::Unapproved);
        }
        entry.last_good = Some(address);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tripath_identity::{LocalIdentity, LOCATION_TTL};
    fn addresses() -> Vec<SocketAddr> {
        vec![
            "127.0.0.1:4001".parse().unwrap(),
            "192.168.1.2:4002".parse().unwrap(),
        ]
    }
    fn record(
        identity: &LocalIdentity,
        sequence: u64,
        now: u64,
        addresses: &[SocketAddr],
    ) -> String {
        let ad = identity.advertise(&[1], &[2], 1000).unwrap();
        identity
            .locate(&ad, addresses, sequence, now)
            .unwrap()
            .to_json()
            .unwrap()
    }
    fn approval(identity: &LocalIdentity) -> DialApproval {
        DialApproval::approve_exact(&identity.id(), &addresses()).unwrap()
    }

    #[test]
    fn grants_are_entry_specific_and_never_revived_by_unblocking() {
        let a = LocalIdentity::generate();
        let b = LocalIdentity::generate();
        let mut directory = PeerDirectory::new(2).unwrap();
        directory
            .import(&record(&a, 1, 1000, &addresses()), &a.id(), 1000)
            .unwrap();
        directory
            .import(&record(&b, 1, 1000, &addresses()), &b.id(), 1000)
            .unwrap();
        let first = directory.plan(approval(&a), 1000).unwrap();
        let other = directory.plan(approval(&b), 1000).unwrap();
        directory.block(&a.id()).unwrap();
        assert!(first.authorization().is_revoked());
        assert!(!first.valid_at(1000));
        assert!(other.valid_at(1000));
        directory.unblock(&a.id()).unwrap();
        directory
            .import(&record(&a, 2, 1000, &addresses()), &a.id(), 1000)
            .unwrap();
        let second = directory.plan(approval(&a), 1000).unwrap();
        assert!(second.valid_at(1000));
        assert!(first.authorization().is_revoked());
        directory.forget(&a.id());
        assert!(second.authorization().is_revoked());
        assert!(other.valid_at(1000));
        drop(directory);
        assert!(other.authorization().is_revoked());
    }

    #[test]
    fn changed_records_and_expiry_revoke_but_health_and_rejected_imports_do_not() {
        let a = LocalIdentity::generate();
        let mut directory = PeerDirectory::new(1).unwrap();
        let record_one = record(&a, 1, 1000, &addresses());
        directory.import(&record_one, &a.id(), 1000).unwrap();
        let first = directory.plan(approval(&a), 1000).unwrap();
        directory.import(&record_one, &a.id(), 1000).unwrap();
        directory
            .record_authenticated_success(&a.id(), 1, addresses()[1], 1000)
            .unwrap();
        assert!(directory.import("{}", &a.id(), 1000).is_err());
        assert!(first.valid_at(1000));
        directory
            .import(&record(&a, 2, 1000, &addresses()), &a.id(), 1000)
            .unwrap();
        assert!(first.authorization().is_revoked());
        let second = directory.plan(approval(&a), 1000).unwrap();
        directory.purge(1000 + LOCATION_TTL);
        assert!(second.authorization().is_revoked());
    }

    #[test]
    fn directory_clones_are_independent_local_policy_owners() {
        let a = LocalIdentity::generate();
        let mut original = PeerDirectory::new(1).unwrap();
        original
            .import(&record(&a, 1, 1000, &addresses()), &a.id(), 1000)
            .unwrap();
        let mut copy = original.clone();
        let original_plan = original.plan(approval(&a), 1000).unwrap();
        let copied_plan = copy.plan(approval(&a), 1000).unwrap();
        copy.block(&a.id()).unwrap();
        assert!(copied_plan.authorization().is_revoked());
        assert!(original_plan.valid_at(1000));
        drop(original);
        assert!(original_plan.authorization().is_revoked());
    }
    #[test]
    fn rollback_and_equal_sequence_equivocation_do_not_replace_known_records() {
        let a = LocalIdentity::generate();
        let mut directory = PeerDirectory::new(2).unwrap();
        let r = record(&a, 2, 1000, &addresses());
        assert_eq!(
            directory.import(&r, &a.id(), 1000).unwrap(),
            ImportStatus::Inserted
        );
        assert_eq!(
            directory.import(&r, &a.id(), 1000).unwrap(),
            ImportStatus::Unchanged
        );
        assert!(matches!(
            directory.import(&record(&a, 1, 1000, &addresses()), &a.id(), 1000),
            Err(Error::Stale)
        ));
        assert!(matches!(
            directory.import(&record(&a, 2, 1000, &addresses()[..1]), &a.id(), 1000),
            Err(Error::Conflict)
        ));
        assert_eq!(
            directory.plan(approval(&a), 1000).unwrap().addresses(),
            addresses()
        );
        assert_eq!(
            directory
                .import(&record(&a, 3, 1001, &addresses()[..1]), &a.id(), 1001)
                .unwrap(),
            ImportStatus::Updated
        );
    }
    #[test]
    fn expiry_and_blocking_preserve_watermarks_until_explicit_forgetting() {
        let a = LocalIdentity::generate();
        let mut directory = PeerDirectory::new(1).unwrap();
        directory
            .import(&record(&a, 3, 1000, &addresses()), &a.id(), 1000)
            .unwrap();
        assert!(matches!(
            directory.plan(approval(&a), 1000 + LOCATION_TTL),
            Err(Error::Expired)
        ));
        assert_eq!(directory.len(), 1);
        assert!(matches!(
            directory.import(&record(&a, 2, 4600, &addresses()), &a.id(), 4600),
            Err(Error::Stale)
        ));
        directory
            .import(&record(&a, 4, 4600, &addresses()), &a.id(), 4600)
            .unwrap();
        directory.block(&a.id()).unwrap();
        assert!(matches!(
            directory.plan(approval(&a), 4600),
            Err(Error::Blocked)
        ));
        assert!(matches!(
            directory.import(&record(&a, 5, 4600, &addresses()), &a.id(), 4600),
            Err(Error::Blocked)
        ));
        directory.unblock(&a.id()).unwrap();
        assert!(matches!(
            directory.plan(approval(&a), 4600),
            Err(Error::Expired)
        ));
        assert!(matches!(
            directory.import(&record(&a, 4, 4600, &addresses()), &a.id(), 4600),
            Err(Error::Stale)
        ));
        directory
            .import(&record(&a, 5, 4600, &addresses()), &a.id(), 4600)
            .unwrap();
        directory.forget(&a.id());
        assert!(directory.is_empty());
        // This limitation is deliberate and documented: resetting trust state
        // loses the memory-only watermark, so a still-valid old claim can enter.
        directory
            .import(&record(&a, 1, 4600, &addresses()), &a.id(), 4600)
            .unwrap();
    }
    #[test]
    fn exact_local_approval_and_fresh_authenticated_feedback_control_order() {
        let a = LocalIdentity::generate();
        let mut directory = PeerDirectory::new(1).unwrap();
        directory
            .import(&record(&a, 1, 1000, &addresses()), &a.id(), 1000)
            .unwrap();
        let unknown = "10.0.0.1:4003".parse().unwrap();
        assert!(matches!(
            directory.plan(
                DialApproval::approve_exact(&a.id(), &[unknown]).unwrap(),
                1000
            ),
            Err(Error::Unapproved)
        ));
        directory
            .record_authenticated_success(&a.id(), 1, addresses()[1], 1000)
            .unwrap();
        assert_eq!(
            directory.plan(approval(&a), 1000).unwrap().addresses()[0],
            addresses()[1]
        );
        let narrow = DialApproval::approve_exact(&a.id(), &addresses()[..1]).unwrap();
        assert_eq!(
            directory.plan(narrow, 1000).unwrap().addresses(),
            &addresses()[..1]
        );
        directory
            .import(&record(&a, 2, 1001, &addresses()), &a.id(), 1001)
            .unwrap();
        assert!(matches!(
            directory.record_authenticated_success(&a.id(), 1, addresses()[0], 1001),
            Err(Error::Stale)
        ));
        assert!(matches!(
            directory.record_authenticated_success(&a.id(), 2, unknown, 1001),
            Err(Error::Unapproved)
        ));
        let plan = directory.plan(approval(&a), 1001).unwrap();
        assert!(!plan.valid_at(699));
        assert!(!plan.valid_at(4601));
    }
    #[test]
    fn capacity_and_expected_identity_checks_do_not_evict_or_poison_entries() {
        let a = LocalIdentity::generate();
        let b = LocalIdentity::generate();
        let mut directory = PeerDirectory::new(1).unwrap();
        let r = record(&a, 1, 1000, &addresses());
        assert!(directory.import(&r, &b.id(), 1000).is_err());
        assert!(directory.is_empty());
        directory.import(&r, &a.id(), 1000).unwrap();
        assert!(matches!(
            directory.import(&record(&b, 1, 1000, &addresses()), &b.id(), 1000),
            Err(Error::Capacity)
        ));
        assert_eq!(
            directory
                .plan(approval(&a), 1000)
                .unwrap()
                .peer()
                .identity_id(),
            a.id()
        );
        assert!(PeerDirectory::new(0).is_err());
        assert!(PeerDirectory::new(MAX_DIRECTORY_ENTRIES + 1).is_err());
        assert!(DialApproval::approve_exact(&a.id(), &[]).is_err());
        assert!(DialApproval::approve_exact(&a.id(), &[addresses()[0]; 9]).is_err());
        assert!(DialApproval::approve_exact("username", &addresses()).is_err());
    }
}
