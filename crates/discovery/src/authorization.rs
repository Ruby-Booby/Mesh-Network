use tokio::sync::watch;

/// Read-only process-local authorization lifetime. Cannot create, renew or
/// deserialize a grant. A dropped owner is treated as revoked.
#[derive(Clone)]
pub struct DialAuthorization {
    state: watch::Receiver<bool>,
    owner: watch::Receiver<bool>,
}
impl DialAuthorization {
    pub fn is_revoked(&self) -> bool {
        let revoked = *self.state.borrow();
        let owner_revoked = *self.owner.borrow();
        revoked
            || owner_revoked
            || self.state.has_changed().is_err()
            || self.owner.has_changed().is_err()
    }

    pub async fn revoked(&self) {
        tokio::select! {
            _ = wait(self.state.clone()) => {},
            _ = wait(self.owner.clone()) => {},
        }
    }

    pub(crate) fn with_owner(mut self, owner: &Grant) -> Self {
        self.owner = owner.0.subscribe();
        self
    }
}

async fn wait(mut state: watch::Receiver<bool>) {
    loop {
        if *state.borrow_and_update() {
            return;
        }
        if state.changed().await.is_err() {
            return;
        }
    }
}

/// Irreversible, local-only cancellation capability. Cannot grant permission,
/// reopen a vault, delete data, or be constructed from a remote message.
#[derive(Clone)]
pub struct RevocationHandle(watch::Sender<bool>);
impl RevocationHandle {
    pub fn revoke(&self) {
        self.0.send_replace(true);
    }
    pub fn is_revoked(&self) -> bool {
        *self.0.borrow()
    }
}

pub(crate) struct Grant(watch::Sender<bool>);
impl Grant {
    pub(crate) fn new() -> Self {
        Self(watch::channel(false).0)
    }
    pub(crate) fn authorization(&self) -> DialAuthorization {
        DialAuthorization {
            state: self.0.subscribe(),
            owner: self.0.subscribe(),
        }
    }
    pub(crate) fn handle(&self) -> RevocationHandle {
        RevocationHandle(self.0.clone())
    }
    pub(crate) fn revoke(&self) {
        self.0.send_replace(true);
    }
}
