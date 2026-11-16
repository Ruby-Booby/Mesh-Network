use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tripath_identity::{ContactCard, LocalIdentity};
use tripath_storage::Store;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const RETENTIONS: [u64; 4] = [3600, 86400, 604800, 2592000];
pub const SESSION_IDLE_LIMIT: Duration = Duration::from_secs(300);
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Unlock the vault first")]
    Locked,
    #[error("{0}")]
    Input(&'static str),
    #[error(transparent)]
    Identity(#[from] tripath_identity::Error),
    #[error(transparent)]
    Storage(#[from] tripath_storage::Error),
    #[error("Invalid vault format")]
    Format(#[from] serde_json::Error),
}
type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Contact {
    card: ContactCard,
    blocked: bool,
}
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Draft {
    pub id: String,
    pub contact_id: String,
    pub text: String,
    pub created_at: u64,
}
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Vault {
    version: u8,
    identity: LocalIdentity,
    claim: ContactCard,
    history: Vec<String>,
    contacts: Vec<Contact>,
    drafts: Vec<Draft>,
    retention_seconds: u64,
    volunteer: bool,
}
#[derive(Serialize)]
pub struct Status {
    pub exists: bool,
    pub unlocked: bool,
}
#[derive(Serialize)]
pub struct ContactView {
    pub identity_id: String,
    pub display_name: String,
    pub blocked: bool,
    pub name_conflict: bool,
}
#[derive(Serialize)]
pub struct Snapshot {
    pub identity_id: String,
    pub device_key: String,
    pub display_name: String,
    pub claim_expires_at: u64,
    pub contact_card: String,
    pub history: Vec<String>,
    pub contacts: Vec<ContactView>,
    pub drafts: Vec<Draft>,
    pub retention_seconds: u64,
    pub volunteer: bool,
}

pub struct App {
    path: PathBuf,
    session: Option<(Store, Vault)>,
    last_activity: Option<Instant>,
}
impl App {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().into(),
            session: None,
            last_activity: None,
        }
    }
    pub fn status(&mut self) -> Status {
        self.expire_idle_session();
        Status {
            exists: Store::exists(&self.path),
            unlocked: self.session.is_some(),
        }
    }
    pub fn lock(&mut self) {
        self.session = None;
        self.last_activity = None;
    }
    fn expire_idle_session(&mut self) {
        if self
            .last_activity
            .is_some_and(|last| last.elapsed() >= SESSION_IDLE_LIMIT)
        {
            self.lock();
        }
    }
    fn require_session(&mut self) -> Result<()> {
        self.expire_idle_session();
        if self.session.is_none() {
            return Err(Error::Locked);
        }
        Ok(())
    }
    /// Explicit local interaction only. Reads/retention timers must not renew a session.
    pub fn touch_session(&mut self) -> Result<()> {
        self.require_session()?;
        self.last_activity = Some(Instant::now());
        Ok(())
    }
    pub fn create(
        &mut self,
        passphrase: &str,
        username: &str,
        retention: u64,
        volunteer: bool,
        now: u64,
    ) -> Result<Snapshot> {
        if self.status().exists || self.session.is_some() {
            return Err(Error::Input("An account already exists"));
        }
        validate_retention(retention)?;
        let identity = LocalIdentity::generate();
        let claim = identity.claim(username, now)?;
        let vault = Vault {
            version: 1,
            identity,
            claim,
            history: vec![],
            contacts: vec![],
            drafts: vec![],
            retention_seconds: retention,
            volunteer,
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&vault)?);
        let store = Store::create(&self.path, passphrase, &bytes)?;
        self.session = Some((store, vault));
        self.last_activity = Some(Instant::now());
        self.snapshot(now)
    }
    pub fn unlock(&mut self, passphrase: &str, now: u64) -> Result<Snapshot> {
        self.lock();
        let (store, plain) = Store::unlock(&self.path, passphrase)?;
        let vault: Vault = serde_json::from_slice(&plain)?;
        if vault.version != 1
            || vault.claim.identity_id != vault.identity.id()
            || vault.claim.device_key != vault.identity.device_key()
            || vault.contacts.len() > 500
            || vault.drafts.len() > 2000
            || vault.history.len() > 100
        {
            return Err(Error::Input("Invalid vault invariants"));
        }
        validate_retention(vault.retention_seconds)?;
        vault.claim.verify(now)?;
        for contact in &vault.contacts {
            contact.card.verify(now)?;
        }
        self.session = Some((store, vault));
        self.last_activity = Some(Instant::now());
        match self.snapshot(now) {
            Ok(view) => Ok(view),
            Err(e) => {
                self.lock();
                Err(e)
            }
        }
    }
    fn mutate(&mut self, f: impl FnOnce(&mut Vault) -> Result<()>) -> Result<()> {
        self.require_session()?;
        let (store, vault) = self.session.as_mut().ok_or(Error::Locked)?;
        let mut candidate = vault.clone();
        f(&mut candidate)?;
        let bytes = Zeroizing::new(serde_json::to_vec(&candidate)?);
        if bytes.len() > tripath_crypto::MAX_VAULT_BYTES {
            return Err(Error::Input("Vault exceeds the supported size"));
        }
        if let Err(error) = store.save(&bytes) {
            self.lock();
            return Err(Error::Storage(error));
        }
        *vault = candidate;
        Ok(())
    }
    pub fn purge(&mut self, now: u64) -> Result<()> {
        self.require_session()?;
        let (_, vault) = self.session.as_ref().ok_or(Error::Locked)?;
        if vault
            .drafts
            .iter()
            .any(|d| now.saturating_sub(d.created_at) >= vault.retention_seconds)
        {
            self.mutate(|v| {
                v.drafts
                    .retain(|d| now.saturating_sub(d.created_at) < v.retention_seconds);
                Ok(())
            })?;
        }
        Ok(())
    }
    pub fn snapshot(&mut self, now: u64) -> Result<Snapshot> {
        self.purge(now)?;
        let (_, v) = self.session.as_ref().ok_or(Error::Locked)?;
        let contacts = v
            .contacts
            .iter()
            .map(|c| {
                let name = c.card.display_name(now);
                ContactView {
                    identity_id: c.card.identity_id.clone(),
                    display_name: name.into(),
                    blocked: c.blocked,
                    name_conflict: name != "Guest_User"
                        && v.contacts.iter().any(|other| {
                            other.card.identity_id != c.card.identity_id
                                && other.card.display_name(now) == name
                        }),
                }
            })
            .collect();
        Ok(Snapshot {
            identity_id: v.identity.id(),
            device_key: v.identity.device_key(),
            display_name: v.claim.display_name(now).into(),
            claim_expires_at: v.claim.expires_at,
            contact_card: serde_json::to_string(&v.claim)?,
            history: v.history.clone(),
            contacts,
            drafts: v.drafts.clone(),
            retention_seconds: v.retention_seconds,
            volunteer: v.volunteer,
        })
    }
    pub fn rename(&mut self, username: &str, now: u64) -> Result<Snapshot> {
        self.purge(now)?;
        self.mutate(|v| {
            let next = v.identity.claim(username, now)?;
            if next.username != v.claim.username {
                v.history.retain(|s| s != &v.claim.username);
                v.history.insert(0, v.claim.username.clone());
                v.history.truncate(100);
            }
            v.claim = next;
            Ok(())
        })?;
        self.snapshot(now)
    }
    pub fn delete_name_history(&mut self, username: &str, now: u64) -> Result<Snapshot> {
        self.purge(now)?;
        self.mutate(|v| {
            v.history.retain(|s| s != username);
            Ok(())
        })?;
        self.snapshot(now)
    }
    pub fn import_contact(&mut self, json: &str, now: u64) -> Result<Snapshot> {
        self.purge(now)?;
        let card = ContactCard::parse(json, now)?;
        self.mutate(|v| {
            if card.identity_id == v.identity.id() {
                return Err(Error::Input("Cannot add your own identity as a contact"));
            }
            if let Some(c) = v
                .contacts
                .iter_mut()
                .find(|c| c.card.identity_id == card.identity_id)
            {
                if card.issued_at < c.card.issued_at {
                    return Err(Error::Input("Contact card is older than the saved claim"));
                }
                c.card = card;
            } else {
                if v.contacts.len() >= 500 {
                    return Err(Error::Input("Contact limit reached (500)"));
                }
                v.contacts.push(Contact {
                    card,
                    blocked: false,
                });
            }
            Ok(())
        })?;
        self.snapshot(now)
    }
    pub fn set_contact_blocked(&mut self, id: &str, blocked: bool, now: u64) -> Result<Snapshot> {
        self.purge(now)?;
        self.mutate(|v| {
            v.contacts
                .iter_mut()
                .find(|c| c.card.identity_id == id)
                .ok_or(Error::Input("Unknown contact"))?
                .blocked = blocked;
            Ok(())
        })?;
        self.snapshot(now)
    }
    pub fn remove_contact(&mut self, id: &str, now: u64) -> Result<Snapshot> {
        self.purge(now)?;
        self.mutate(|v| {
            v.contacts.retain(|c| c.card.identity_id != id);
            v.drafts.retain(|d| d.contact_id != id);
            Ok(())
        })?;
        self.snapshot(now)
    }
    pub fn save_draft(&mut self, id: &str, text: &str, now: u64) -> Result<Snapshot> {
        self.purge(now)?;
        if text.trim().is_empty() || text.len() > 16384 {
            return Err(Error::Input("Draft must contain 1–16384 UTF-8 bytes"));
        }
        self.mutate(|v| {
            let c = v
                .contacts
                .iter()
                .find(|c| c.card.identity_id == id)
                .ok_or(Error::Input("Unknown contact"))?;
            if c.blocked {
                return Err(Error::Input("Unblock this contact before composing"));
            }
            if v.drafts.len() >= 2000 {
                return Err(Error::Input("Draft limit reached (2000)"));
            }
            v.drafts.push(Draft {
                id: hex::encode(tripath_crypto::random::<16>()),
                contact_id: id.into(),
                text: text.into(),
                created_at: now,
            });
            Ok(())
        })?;
        self.snapshot(now)
    }
    pub fn delete_draft(&mut self, id: &str, now: u64) -> Result<Snapshot> {
        self.purge(now)?;
        self.mutate(|v| {
            v.drafts.retain(|d| d.id != id);
            Ok(())
        })?;
        self.snapshot(now)
    }
    pub fn set_retention(&mut self, seconds: u64, now: u64) -> Result<Snapshot> {
        validate_retention(seconds)?;
        self.purge(now)?;
        self.mutate(|v| {
            v.retention_seconds = seconds;
            v.drafts
                .retain(|d| now.saturating_sub(d.created_at) < seconds);
            Ok(())
        })?;
        self.snapshot(now)
    }
    pub fn set_volunteer(&mut self, volunteer: bool, now: u64) -> Result<Snapshot> {
        self.purge(now)?;
        self.mutate(|v| {
            v.volunteer = volunteer;
            Ok(())
        })?;
        self.snapshot(now)
    }
}
fn validate_retention(seconds: u64) -> Result<()> {
    if !RETENTIONS.contains(&seconds) {
        return Err(Error::Input("Unsupported retention period"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const PASS: &str = "test-only long passphrase";
    fn account(dir: &tempfile::TempDir) -> App {
        let mut app = App::new(dir.path().join("vault.db"));
        app.create(PASS, "alice", 86400, false, 1000).unwrap();
        app
    }
    fn add(app: &mut App) -> String {
        let card = LocalIdentity::generate().claim("bob", 1000).unwrap();
        app.import_contact(&serde_json::to_string(&card).unwrap(), 1000)
            .unwrap();
        card.identity_id
    }
    #[test]
    fn local_workflow_lock_reopen_retention_and_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = account(&dir);
        let id = add(&mut app);
        app.save_draft(&id, "private local draft", 1000).unwrap();
        app.set_contact_blocked(&id, true, 1001).unwrap();
        assert!(app.save_draft(&id, "blocked", 1001).is_err());
        app.lock();
        assert!(app.snapshot(1001).is_err());
        assert!(app.unlock("incorrect passphrase", 1001).is_err());
        let v = app.unlock(PASS, 1001).unwrap();
        assert_eq!(v.drafts.len(), 1);
        assert!(!v.volunteer);
        assert_eq!(app.snapshot(87399).unwrap().drafts.len(), 1);
        assert!(app.snapshot(87400).unwrap().drafts.is_empty());
        app.lock();
        assert!(app.unlock(PASS, 87400).unwrap().drafts.is_empty());
    }
    #[test]
    fn usernames_remain_bound_to_id_and_history_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = account(&dir);
        let id = add(&mut app);
        let before = app.snapshot(1000).unwrap();
        let after = app.rename("alicia", 1001).unwrap();
        assert_eq!(before.identity_id, after.identity_id);
        assert_eq!(after.history, ["alice"]);
        assert!(!after.contact_card.contains("alice"));
        assert!(app
            .delete_name_history("alice", 1002)
            .unwrap()
            .history
            .is_empty());
        let expiry = 1000 + tripath_identity::CLAIM_TTL;
        let expired = app.snapshot(expiry).unwrap();
        assert_eq!(expired.contacts[0].identity_id, id);
        assert_eq!(expired.contacts[0].display_name, "Guest_User");
        let newcomer = LocalIdentity::generate().claim("bob", expiry).unwrap();
        let view = app
            .import_contact(&serde_json::to_string(&newcomer).unwrap(), expiry)
            .unwrap();
        assert_eq!(view.contacts.len(), 2);
        assert_ne!(view.contacts[0].identity_id, view.contacts[1].identity_id);
    }
    #[test]
    fn shortening_retention_and_removing_contacts_delete_drafts() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = account(&dir);
        let id = add(&mut app);
        app.save_draft(&id, "expires", 1000).unwrap();
        assert!(app.set_retention(3600, 4600).unwrap().drafts.is_empty());
        app.save_draft(&id, "remove", 4600).unwrap();
        let view = app.remove_contact(&id, 4601).unwrap();
        assert!(view.contacts.is_empty());
        assert!(view.drafts.is_empty());
    }
    #[test]
    fn invalid_inputs_do_not_change_state() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = account(&dir);
        let id = add(&mut app);
        assert!(app.rename("bad/name", 1001).is_err());
        assert!(app.set_retention(0, 1001).is_err());
        assert!(app.save_draft(&id, &"x".repeat(16385), 1001).is_err());
        assert!(app.import_contact("{}", 1001).is_err());
        assert!(app.save_draft("unknown", "hello", 1001).is_err());
        assert_eq!(app.snapshot(1001).unwrap().display_name, "alice");
        assert!(app.snapshot(1001).unwrap().drafts.is_empty());
    }
    #[test]
    fn failed_persistence_does_not_publish_changes() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = account(&dir);
        let mut second = App::new(dir.path().join("vault.db"));
        second.unlock(PASS, 1000).unwrap();
        first.rename("alice_new", 1001).unwrap();
        assert!(second.rename("stale_name", 1001).is_err());
        assert!(!second.status().unlocked);
        assert!(second.snapshot(1001).is_err());
        assert_eq!(second.unlock(PASS, 1001).unwrap().display_name, "alice_new");
    }
    #[test]
    fn name_conflicts_and_updates_never_rebind_contacts() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = account(&dir);
        let bob = LocalIdentity::generate();
        let imposter = LocalIdentity::generate();
        let old_card = serde_json::to_string(&bob.claim("bob", 1000).unwrap()).unwrap();
        app.import_contact(&old_card, 1000).unwrap();
        let conflict = serde_json::to_string(&imposter.claim("bob", 1000).unwrap()).unwrap();
        let view = app.import_contact(&conflict, 1000).unwrap();
        assert!(view.contacts.iter().all(|c| c.name_conflict));
        app.set_contact_blocked(&bob.id(), true, 1001).unwrap();
        let renamed = serde_json::to_string(&bob.claim("robert", 1002).unwrap()).unwrap();
        let view = app.import_contact(&renamed, 1002).unwrap();
        assert_eq!(view.contacts.len(), 2);
        assert!(view.contacts[0].blocked);
        assert_eq!(view.contacts[0].identity_id, bob.id());
        assert!(!view.contacts[0].name_conflict);
        assert!(app.import_contact(&old_card, 1003).is_err());
    }
    #[test]
    fn unlock_purges_before_exposing_drafts() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = account(&dir);
        let id = add(&mut app);
        app.save_draft(&id, "expired while closed", 1000).unwrap();
        app.lock();
        let view = app.unlock(PASS, 87400).unwrap();
        assert!(view.drafts.is_empty());
        assert_eq!(view.contacts.len(), 1);
    }
    #[test]
    fn draft_capacity_and_total_vault_size_fail_without_state_change() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = account(&dir);
        let id = add(&mut app);
        // Explicit test fixture to reach the limit without 2,000 database writes.
        app.mutate(|v| {
            v.drafts = (0..2000)
                .map(|i| Draft {
                    id: i.to_string(),
                    contact_id: id.clone(),
                    text: "bounded".into(),
                    created_at: 1000,
                })
                .collect();
            Ok(())
        })
        .unwrap();
        assert!(app.save_draft(&id, "over quota", 1001).is_err());
        assert_eq!(app.snapshot(1001).unwrap().drafts.len(), 2000);
        assert!(app
            .mutate(|v| {
                v.drafts[0].text = "x".repeat(tripath_crypto::MAX_VAULT_BYTES);
                Ok(())
            })
            .is_err());
        assert_eq!(app.snapshot(1001).unwrap().drafts[0].text, "bounded");
    }
    #[test]
    fn backend_expiry_rejects_access_without_a_renderer_timer() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = account(&dir);
        app.last_activity = Some(Instant::now() - SESSION_IDLE_LIMIT);
        assert!(app.snapshot(1000).is_err());
        assert!(!app.status().unlocked);
        assert!(app.touch_session().is_err());
        assert!(app.rename("must_not_succeed", 1000).is_err());
        assert_eq!(app.unlock(PASS, 1000).unwrap().display_name, "alice");
    }
    #[test]
    fn reads_do_not_extend_session_but_local_activity_does() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = account(&dir);
        let last = Instant::now() - Duration::from_secs(100);
        app.last_activity = Some(last);
        app.snapshot(1000).unwrap();
        app.purge(1000).unwrap();
        app.status();
        assert_eq!(app.last_activity, Some(last));
        app.touch_session().unwrap();
        assert!(app.last_activity.unwrap() > last);
    }
    #[test]
    fn owned_sensitive_records_support_explicit_zeroization() {
        let mut draft = Draft {
            id: "id".into(),
            contact_id: "contact".into(),
            text: "private text".into(),
            created_at: 42,
        };
        draft.zeroize();
        assert!(draft.text.is_empty());
        assert!(draft.contact_id.is_empty());
        assert_eq!(draft.created_at, 0);
    }
}
