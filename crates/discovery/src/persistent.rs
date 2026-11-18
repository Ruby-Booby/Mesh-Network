//! Synchronous, owner-bound encrypted discovery state. Async hosts should use
//! tripath-network's bounded worker adapter. No sockets, private identity keys,
//! dial permissions, or live MLS ratchets are stored here.
use crate::{CachedLocation, DialApproval, DialPlan, Entry, ImportStatus, PeerDirectory};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::SocketAddr, path::Path};
use tripath_identity::{validate_identity_id, LocalIdentity, PeerAdvertisement, PeerLocation};
use tripath_storage::{Store, MAX_PLAINTEXT_BYTES};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("discovery vault is locked; reopen committed state")]
    Locked,
    #[error("invalid discovery vault, limits, or owner")]
    Invalid,
    #[error("local discovery snapshot byte quota reached")]
    Capacity,
    #[error("local clock predates committed discovery state")]
    Clock,
    #[error("publisher sequence exhausted; cannot issue a location")]
    Sequence,
    #[error(transparent)]
    Directory(#[from] crate::Error),
    #[error(transparent)]
    Identity(#[from] tripath_identity::Error),
    #[error(transparent)]
    Storage(#[from] tripath_storage::Error),
}
type Result<T> = std::result::Result<T, Error>;

/// Local snapshot limits, not network-wide quotas. Entry count includes expired
/// and blocked identities because their sequence watermarks remain significant.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheLimits {
    pub max_entries: usize,
    pub max_bytes: usize,
}
impl CacheLimits {
    fn validate(self) -> Result<()> {
        if !(1..=crate::MAX_DIRECTORY_ENTRIES).contains(&self.max_entries)
            || !(1024..=MAX_PLAINTEXT_BYTES).contains(&self.max_bytes)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct DiskEntry {
    identity: String,
    highest_sequence: u64,
    blocked: bool,
    signed: Option<CachedLocation>,
    last_good: Option<String>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    version: u8,
    owner: String,
    #[zeroize(skip)]
    limits: CacheLimits,
    publisher_sequence: u64,
    last_seen: u64,
    entries: Vec<DiskEntry>,
}

#[derive(Clone)]
struct State {
    owner: String,
    limits: CacheLimits,
    publisher_sequence: u64,
    last_seen: u64,
    directory: PeerDirectory,
}
impl State {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let snapshot = Snapshot {
            version: 1,
            owner: self.owner.clone(),
            limits: self.limits,
            publisher_sequence: self.publisher_sequence,
            last_seen: self.last_seen,
            entries: self
                .directory
                .entries
                .iter()
                .map(|(id, e)| DiskEntry {
                    identity: id.clone(),
                    highest_sequence: e.highest_sequence,
                    blocked: e.blocked,
                    signed: e.signed.clone(),
                    last_good: e.last_good.map(|a| a.to_string()),
                })
                .collect(),
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&snapshot).map_err(|_| Error::Invalid)?);
        if bytes.len() > self.limits.max_bytes {
            return Err(Error::Capacity);
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8], expected_owner: &str) -> Result<Self> {
        let snapshot: Snapshot = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
        snapshot.limits.validate()?;
        if snapshot.version != 1
            || snapshot.owner != expected_owner
            || bytes.len() > snapshot.limits.max_bytes
            || snapshot.entries.len() > snapshot.limits.max_entries
        {
            return Err(Error::Invalid);
        }
        validate_identity_id(&snapshot.owner)?;
        let mut entries = BTreeMap::new();
        for e in &snapshot.entries {
            validate_identity_id(&e.identity)?;
            if e.highest_sequence == 0 || (e.blocked && e.signed.is_some()) {
                return Err(Error::Invalid);
            }
            let current = match &e.signed {
                Some(signed) => {
                    if signed.verified_at > snapshot.last_seen {
                        return Err(Error::Invalid);
                    }
                    // Recheck both signatures at the saved successful verification
                    // time, then enforce *current* freshness before exposing a plan.
                    // No public bypass for expired signature validation is added.
                    let location = PeerLocation::parse(&signed.json)?
                        .verify(&e.identity, signed.verified_at)?;
                    if location.sequence() != e.highest_sequence {
                        return Err(Error::Invalid);
                    }
                    Some(location)
                }
                None => None,
            };
            let last_good = match &e.last_good {
                Some(text) => {
                    let address: SocketAddr = text.parse().map_err(|_| Error::Invalid)?;
                    if address.to_string() != *text
                        || !current
                            .as_ref()
                            .is_some_and(|r| r.addresses().contains(&address))
                    {
                        return Err(Error::Invalid);
                    }
                    Some(address)
                }
                None => None,
            };
            let entry = Entry {
                highest_sequence: e.highest_sequence,
                blocked: e.blocked,
                current,
                signed: e.signed.clone(),
                last_good,
                grant: crate::Grant::new(),
            };
            if entries.insert(e.identity.clone(), entry).is_some() {
                return Err(Error::Invalid);
            }
        }
        Ok(Self {
            owner: snapshot.owner.clone(),
            limits: snapshot.limits,
            publisher_sequence: snapshot.publisher_sequence,
            last_seen: snapshot.last_seen,
            directory: PeerDirectory {
                capacity: snapshot.limits.max_entries,
                entries,
            },
        })
    }
}

struct Active {
    store: Store,
    state: State,
}

/// Every operation authenticates the current disk row. Failed commits or stale
/// writers lock this instance. A complete, valid older backup remains
/// indistinguishable from current state without an external trusted anchor.
pub struct DiscoveryVault {
    active: Option<Active>,
    revocation: crate::Grant,
}
impl Drop for DiscoveryVault {
    fn drop(&mut self) {
        self.lock();
    }
}
impl DiscoveryVault {
    pub fn create(
        path: &Path,
        passphrase: &str,
        owner: &str,
        limits: CacheLimits,
        now: u64,
    ) -> Result<Self> {
        limits.validate()?;
        validate_identity_id(owner)?;
        let state = State {
            owner: owner.to_owned(),
            limits,
            publisher_sequence: 0,
            last_seen: now,
            directory: PeerDirectory::new(limits.max_entries)?,
        };
        let store = Store::create(path, passphrase, &state.encode()?)?;
        Ok(Self {
            active: Some(Active { store, state }),
            revocation: crate::Grant::new(),
        })
    }

    pub fn open(path: &Path, passphrase: &str, expected_owner: &str, now: u64) -> Result<Self> {
        validate_identity_id(expected_owner)?;
        let (store, bytes) = Store::unlock(path, passphrase)?;
        let state = State::decode(&bytes, expected_owner)?;
        let mut vault = Self {
            active: Some(Active { store, state }),
            revocation: crate::Grant::new(),
        };
        vault.prepare(now)?;
        Ok(vault)
    }

    pub fn is_unlocked(&self) -> bool {
        self.active.is_some() && !self.revocation.handle().is_revoked()
    }
    pub fn revocation_handle(&self) -> crate::RevocationHandle {
        self.revocation.handle()
    }
    pub fn lock(&mut self) {
        self.revocation.revoke();
        if let Some(active) = &self.active {
            active.state.directory.revoke_all();
        }
        self.active = None;
    }

    fn state(&self) -> Result<&State> {
        Ok(&self.active.as_ref().ok_or(Error::Locked)?.state)
    }

    fn commit(&mut self, mut next: State) -> Result<()> {
        let bytes = next.encode()?; // Quota refusal leaves existing state intact.
        let active = self.active.as_mut().ok_or(Error::Locked)?;
        if let Err(error) = active.store.save(&bytes) {
            self.lock();
            return Err(error.into());
        }
        if self.revocation.handle().is_revoked() {
            self.lock();
            return Err(Error::Locked);
        }
        next.directory
            .retain_unchanged_grants(&mut active.state.directory);
        active.state = next;
        Ok(())
    }

    fn prepare(&mut self, now: u64) -> Result<()> {
        if self.revocation.handle().is_revoked() {
            self.lock();
            return Err(Error::Locked);
        }
        let active = self.active.as_ref().ok_or(Error::Locked)?;
        if let Err(error) = active.store.check_current() {
            self.lock();
            return Err(error.into());
        }
        let state = self.state()?;
        if now < state.last_seen {
            return Err(Error::Clock);
        }
        let expired = state
            .directory
            .entries
            .values()
            .any(|e| e.current.as_ref().is_some_and(|r| !r.valid_at(now)));
        if expired || now != state.last_seen {
            let mut next = state.clone();
            next.last_seen = now;
            next.directory.purge(now);
            self.commit(next)?;
        }
        Ok(())
    }

    fn change<T>(&mut self, now: u64, f: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        self.prepare(now)?;
        let mut next = self.state()?.clone();
        let result = f(&mut next)?;
        self.commit(next)?;
        Ok(result)
    }

    /// Local expiry maintenance, also run on every read/write and reopen.
    /// Locked/offline files cannot be cleaned until reopened.
    pub fn purge(&mut self, now: u64) -> Result<()> {
        self.prepare(now)
    }
    pub fn len(&mut self, now: u64) -> Result<usize> {
        self.prepare(now)?;
        Ok(self.state()?.directory.len())
    }
    pub fn is_empty(&mut self, now: u64) -> Result<bool> {
        Ok(self.len(now)? == 0)
    }
    pub fn publisher_sequence(&mut self, now: u64) -> Result<u64> {
        self.prepare(now)?;
        Ok(self.state()?.publisher_sequence)
    }
    pub fn import(
        &mut self,
        json: &str,
        expected_identity: &str,
        now: u64,
    ) -> Result<ImportStatus> {
        self.change(now, |s| {
            Ok(s.directory.import(json, expected_identity, now)?)
        })
    }
    pub fn plan(&mut self, approval: DialApproval, now: u64) -> Result<DialPlan> {
        self.prepare(now)?;
        let mut plan = self
            .active
            .as_mut()
            .ok_or(Error::Locked)?
            .state
            .directory
            .plan(approval, now)?;
        plan.authorization = plan.authorization.clone().with_owner(&self.revocation);
        Ok(plan)
    }
    pub fn block(&mut self, identity: &str, now: u64) -> Result<()> {
        self.change(now, |s| Ok(s.directory.block(identity)?))
    }
    pub fn unblock(&mut self, identity: &str, now: u64) -> Result<()> {
        self.change(now, |s| Ok(s.directory.unblock(identity)?))
    }
    /// Explicit local trust reset. Removes the block and anti-replay watermark.
    pub fn forget(&mut self, identity: &str, now: u64) -> Result<()> {
        self.change(now, |s| {
            s.directory.forget(identity);
            Ok(())
        })
    }
    pub fn record_authenticated_success(
        &mut self,
        identity: &str,
        sequence: u64,
        address: SocketAddr,
        now: u64,
    ) -> Result<()> {
        self.change(now, |s| {
            Ok(s.directory
                .record_authenticated_success(identity, sequence, address, now)?)
        })
    }

    /// Sign only for this vault's owner and commit the counter before returning
    /// the record. Caller separately authorizes disclosing these addresses.
    /// Use one publisher vault per identity; independent copies do not coordinate.
    pub fn issue_location(
        &mut self,
        identity: &LocalIdentity,
        advertisement: &PeerAdvertisement,
        addresses: &[SocketAddr],
        now: u64,
    ) -> Result<PeerLocation> {
        self.change(now, |s| {
            if identity.id() != s.owner {
                return Err(Error::Invalid);
            }
            let next = s.publisher_sequence.checked_add(1).ok_or(Error::Sequence)?;
            let record = identity.locate(advertisement, addresses, next, now)?;
            s.publisher_sequence = next;
            Ok(record)
        })
    }
}

#[cfg(test)]
mod tests;
