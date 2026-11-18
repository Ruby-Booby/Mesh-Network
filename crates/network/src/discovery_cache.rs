//! Async host boundary for encrypted manual-discovery state. No networking is
//! performed here. Approval, address disclosure and lifecycle remain local
//! host responsibilities; cancellation requires reopening committed storage.
use crate::{
    secret,
    worker::{run, Owned},
    Error, Result,
};
use std::{net::SocketAddr, path::Path};
use tripath_discovery::{
    persistent::{CacheLimits, DiscoveryVault},
    DialApproval, DialPlan, ImportStatus, RevocationHandle,
};
use tripath_identity::{
    LocalIdentity, PeerAdvertisement, PeerLocation, MAX_LOCATION_ADDRESSES, MAX_LOCATION_BYTES,
};
use tripath_transport::unix_now;
use zeroize::Zeroizing;

pub struct DiscoveryCache {
    vault: Owned<DiscoveryVault>,
    revocation: RevocationHandle,
}
impl Drop for DiscoveryCache {
    fn drop(&mut self) {
        self.revocation.revoke();
    }
}

struct CancelRevocation {
    handle: RevocationHandle,
    completed: bool,
}
impl Drop for CancelRevocation {
    fn drop(&mut self) {
        if !self.completed {
            self.handle.revoke();
        }
    }
}

fn identity_text(identity: &str) -> Result<String> {
    if identity.len() != 68 {
        return Err(Error::Protocol);
    }
    Ok(identity.to_owned())
}

impl DiscoveryCache {
    async fn call<R: Send + 'static>(
        &mut self,
        operation: impl FnOnce(&mut DiscoveryVault) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        let mut guard = CancelRevocation {
            handle: self.revocation.clone(),
            completed: false,
        };
        let result = self.vault.call(operation).await;
        guard.completed = true;
        result
    }
    pub async fn create(
        path: &Path,
        passphrase: &str,
        owner: &str,
        limits: CacheLimits,
    ) -> Result<Self> {
        let owner = identity_text(owner)?;
        let passphrase = secret(passphrase)?;
        let path = path.to_owned();
        let vault = run(move || {
            Ok(DiscoveryVault::create(
                &path,
                &passphrase,
                &owner,
                limits,
                unix_now()?,
            )?)
        })
        .await?;
        Ok(Self {
            revocation: vault.revocation_handle(),
            vault: Owned::new(vault),
        })
    }

    pub async fn open(path: &Path, passphrase: &str, expected_owner: &str) -> Result<Self> {
        let owner = identity_text(expected_owner)?;
        let passphrase = secret(passphrase)?;
        let path = path.to_owned();
        let vault = run(move || {
            Ok(DiscoveryVault::open(
                &path,
                &passphrase,
                &owner,
                unix_now()?,
            )?)
        })
        .await?;
        Ok(Self {
            revocation: vault.revocation_handle(),
            vault: Owned::new(vault),
        })
    }

    /// Local ownership status only; reads below also authenticate current disk
    /// state. A cancelled in-flight operation cannot return ownership here.
    pub fn is_unlocked(&mut self) -> bool {
        self.vault.get_mut().is_some_and(|v| v.is_unlocked())
    }
    pub fn lock(&mut self) {
        self.revocation.revoke();
        if let Some(vault) = self.vault.get_mut() {
            vault.lock();
        }
    }
    pub async fn len(&mut self) -> Result<usize> {
        self.call(|v| Ok(v.len(unix_now()?)?)).await
    }
    pub async fn is_empty(&mut self) -> Result<bool> {
        Ok(self.len().await? == 0)
    }
    pub async fn publisher_sequence(&mut self) -> Result<u64> {
        self.call(|v| Ok(v.publisher_sequence(unix_now()?)?)).await
    }
    pub async fn purge(&mut self) -> Result<()> {
        self.call(|v| Ok(v.purge(unix_now()?)?)).await
    }
    pub async fn import(&mut self, json: &str, expected_identity: &str) -> Result<ImportStatus> {
        if json.len() > MAX_LOCATION_BYTES {
            return Err(Error::Protocol);
        }
        let owner = identity_text(expected_identity)?;
        let json = Zeroizing::new(json.to_owned());
        self.call(move |v| Ok(v.import(&json, &owner, unix_now()?)?))
            .await
    }
    pub async fn plan(&mut self, approval: DialApproval) -> Result<DialPlan> {
        self.call(move |v| Ok(v.plan(approval, unix_now()?)?)).await
    }
    pub async fn block(&mut self, identity: &str) -> Result<()> {
        let identity = identity_text(identity)?;
        self.call(move |v| Ok(v.block(&identity, unix_now()?)?))
            .await
    }
    pub async fn unblock(&mut self, identity: &str) -> Result<()> {
        let identity = identity_text(identity)?;
        self.call(move |v| Ok(v.unblock(&identity, unix_now()?)?))
            .await
    }
    pub async fn forget(&mut self, identity: &str) -> Result<()> {
        let identity = identity_text(identity)?;
        self.call(move |v| Ok(v.forget(&identity, unix_now()?)?))
            .await
    }
    pub async fn record_authenticated_success(
        &mut self,
        identity: &str,
        sequence: u64,
        address: SocketAddr,
    ) -> Result<()> {
        let identity = identity_text(identity)?;
        self.call(move |v| {
            Ok(v.record_authenticated_success(&identity, sequence, address, unix_now()?)?)
        })
        .await
    }
    pub async fn issue_location(
        &mut self,
        identity: &LocalIdentity,
        advertisement: &PeerAdvertisement,
        addresses: &[SocketAddr],
    ) -> Result<PeerLocation> {
        if addresses.is_empty() || addresses.len() > MAX_LOCATION_ADDRESSES {
            return Err(Error::Protocol);
        }
        let identity = identity.clone();
        let advertisement = advertisement.clone();
        let addresses = addresses.to_vec();
        self.call(move |v| {
            Ok(v.issue_location(&identity, &advertisement, &addresses, unix_now()?)?)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const PASS: &str = "synthetic async cache test only";
    fn limits() -> CacheLimits {
        CacheLimits {
            max_entries: 4,
            max_bytes: 64 * 1024,
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn publisher_restart_and_tamper_detection_use_async_boundary() {
        let _serial = crate::tests::SERIAL.lock().await;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.db");
        let identity = LocalIdentity::generate();
        let ad = identity.advertise(&[1], &[2], unix_now().unwrap()).unwrap();
        let addresses = ["127.0.0.1:4101".parse().unwrap()];
        let mut cache = DiscoveryCache::create(&path, PASS, &identity.id(), limits())
            .await
            .unwrap();
        assert!(cache.is_empty().await.unwrap());
        let record = cache
            .issue_location(&identity, &ad, &addresses)
            .await
            .unwrap();
        assert_eq!(
            record
                .verify(&identity.id(), unix_now().unwrap())
                .unwrap()
                .sequence(),
            1
        );
        cache
            .import(&record.to_json().unwrap(), &identity.id())
            .await
            .unwrap();
        drop(cache);
        let mut cache = DiscoveryCache::open(&path, PASS, &identity.id())
            .await
            .unwrap();
        assert_eq!(cache.publisher_sequence().await.unwrap(), 1);
        assert_eq!(cache.len().await.unwrap(), 1);
        assert_eq!(
            cache
                .plan(DialApproval::approve_exact(&identity.id(), &addresses).unwrap())
                .await
                .unwrap()
                .addresses(),
            addresses
        );
        assert!(cache
            .import(&"x".repeat(MAX_LOCATION_BYTES + 1), &identity.id())
            .await
            .is_err());
        assert!(cache.is_unlocked());
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute("UPDATE vault SET blob=zeroblob(60)", [])
            .unwrap();
        assert!(matches!(cache.len().await, Err(Error::DiscoveryVault(_))));
        assert!(!cache.is_unlocked());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancelled_cache_work_revokes_before_blocked_worker_finishes() {
        use std::{sync::mpsc, time::Duration};
        use tokio::sync::oneshot;
        let _serial = crate::tests::SERIAL.lock().await;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cancel.db");
        let identity = LocalIdentity::generate();
        let ad = identity.advertise(&[1], &[2], unix_now().unwrap()).unwrap();
        let mut cache = DiscoveryCache::create(&path, PASS, &identity.id(), limits())
            .await
            .unwrap();
        let addresses = ["127.0.0.1:4101".parse().unwrap()];
        let raw = identity
            .locate(&ad, &addresses, 1, unix_now().unwrap())
            .unwrap();
        cache
            .import(&raw.to_json().unwrap(), &identity.id())
            .await
            .unwrap();
        let plan = cache
            .plan(DialApproval::approve_exact(&identity.id(), &addresses).unwrap())
            .await
            .unwrap();
        assert!(!plan.authorization().is_revoked());
        let (started, has_started) = oneshot::channel();
        let (release, wait) = mpsc::channel();
        let (done, finished) = oneshot::channel();
        let owner = identity.clone();
        // Commit real state, then hold the result behind a test-only timing gate.
        // Cancellation must revoke existing grants before this worker can exit.
        let mut future = Box::pin(cache.call(move |v| {
            let result = v.issue_location(
                &owner,
                &ad,
                &["127.0.0.1:4101".parse().unwrap()],
                unix_now()?,
            );
            let _ = started.send(());
            wait.recv_timeout(Duration::from_secs(5)).unwrap();
            let _ = done.send(result.is_ok());
            Ok(result?)
        }));
        tokio::select! {
            _ = &mut future => panic!("test gate finished early"),
            result = has_started => result.unwrap(),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(future);
        assert!(plan.authorization().is_revoked());
        assert!(!cache.is_unlocked());
        assert!(matches!(
            cache.publisher_sequence().await,
            Err(Error::Worker)
        ));
        release.send(()).unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(5), finished)
            .await
            .unwrap()
            .unwrap());
        let mut reopened = DiscoveryCache::open(&path, PASS, &identity.id())
            .await
            .unwrap();
        assert_eq!(reopened.publisher_sequence().await.unwrap(), 1);
        assert!(plan.authorization().is_revoked());
        assert!(!reopened
            .plan(DialApproval::approve_exact(&identity.id(), &addresses).unwrap())
            .await
            .unwrap()
            .authorization()
            .is_revoked());
    }
}
