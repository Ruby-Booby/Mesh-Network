//! Local incoming admission. No peer-indexed ledger or remote configuration.
use crate::Error;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    time::{Duration, Instant},
};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

/// Resource choices for endpoints sharing a local controller.
#[derive(Clone, Copy, Debug)]
pub struct InboundLimits {
    pub concurrent_handshakes: usize,
    /// Includes pending TLS handshakes and established incoming connections.
    pub connections: usize,
    /// Counts every admitted incoming arrival, including unvalidated fragments
    /// surfaced separately by QUIC and the validated request after Retry.
    pub requests_per_window: usize,
    pub request_window: Duration,
}
impl Default for InboundLimits {
    fn default() -> Self {
        Self {
            concurrent_handshakes: 8,
            connections: 32,
            requests_per_window: 128,
            request_window: Duration::from_secs(60),
        }
    }
}
impl InboundLimits {
    pub fn validate(&self) -> Result<(), Error> {
        if !(1..=256).contains(&self.concurrent_handshakes)
            || !(1..=4096).contains(&self.connections)
            || self.concurrent_handshakes > self.connections
            || !(1..=65536).contains(&self.requests_per_window)
            || !(Duration::from_secs(1)..=Duration::from_secs(3600)).contains(&self.request_window)
        {
            return Err(Error("invalid local inbound limits"));
        }
        Ok(())
    }
}

/// Aggregate observations only; concurrent reads are not an atomic snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InboundUsage {
    pub handshakes: usize,
    pub reserved_connections: usize,
    pub requests_in_window: usize,
    pub stopped: bool,
}

pub struct InboundController {
    limits: InboundLimits,
    handshakes: Arc<Semaphore>,
    connections: Arc<Semaphore>,
    requests: Mutex<VecDeque<Instant>>,
    stopped: watch::Sender<bool>,
}
impl Default for InboundController {
    fn default() -> Self {
        Self::new(InboundLimits::default()).expect("valid built-in inbound limits")
    }
}
impl Drop for InboundController {
    fn drop(&mut self) {
        self.shutdown();
    }
}
impl InboundController {
    pub fn new(limits: InboundLimits) -> Result<Self, Error> {
        limits.validate()?;
        Ok(Self {
            limits,
            handshakes: Arc::new(Semaphore::new(limits.concurrent_handshakes)),
            connections: Arc::new(Semaphore::new(limits.connections)),
            requests: Mutex::new(VecDeque::new()),
            stopped: watch::channel(false).0,
        })
    }
    pub fn limits(&self) -> InboundLimits {
        self.limits
    }
    pub fn is_stopped(&self) -> bool {
        *self.stopped.borrow()
    }
    /// Irreversible local shutdown. Leaves stored messages and files untouched.
    pub fn shutdown(&self) {
        self.stopped.send_replace(true);
        self.handshakes.close();
        self.connections.close();
    }
    pub fn usage(&self) -> Result<InboundUsage, Error> {
        let mut requests = self.requests()?;
        self.prune(&mut requests, Instant::now());
        Ok(InboundUsage {
            handshakes: self.limits.concurrent_handshakes - self.handshakes.available_permits(),
            reserved_connections: self.limits.connections - self.connections.available_permits(),
            requests_in_window: requests.len(),
            stopped: self.is_stopped(),
        })
    }
    pub(crate) fn ensure_running(&self) -> Result<(), Error> {
        if self.is_stopped() {
            Err(Error("inbound controller stopped"))
        } else {
            Ok(())
        }
    }
    pub(crate) fn subscribe(&self) -> watch::Receiver<bool> {
        self.stopped.subscribe()
    }
    pub(crate) fn reserve(&self) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit), Error> {
        self.ensure_running()?;
        let connection = self
            .connections
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error("inbound capacity or shutdown"))?;
        let handshake = self
            .handshakes
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error("inbound capacity or shutdown"))?;
        Ok((handshake, connection))
    }
    pub(crate) fn consume_request(&self) -> Result<(), Error> {
        let mut requests = self.requests()?;
        self.consume_locked(&mut requests, Instant::now())
    }
    fn consume_locked(&self, requests: &mut VecDeque<Instant>, now: Instant) -> Result<(), Error> {
        self.ensure_running()?;
        self.prune(requests, now);
        if requests.len() >= self.limits.requests_per_window {
            return Err(Error("inbound request rate limit"));
        }
        requests.push_back(now);
        Ok(())
    }
    fn requests(&self) -> Result<MutexGuard<'_, VecDeque<Instant>>, Error> {
        self.requests.lock().map_err(|_| {
            self.shutdown();
            Error("inbound controller stopped")
        })
    }
    fn prune(&self, requests: &mut VecDeque<Instant>, now: Instant) {
        while requests
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= self.limits.request_window)
        {
            requests.pop_front();
        }
    }
}

pub(crate) fn default_controller() -> Arc<InboundController> {
    static DEFAULT: OnceLock<Arc<InboundController>> = OnceLock::new();
    DEFAULT
        .get_or_init(|| Arc::new(InboundController::default()))
        .clone()
}

pub(crate) async fn stopped(mut receiver: watch::Receiver<bool>) {
    loop {
        if *receiver.borrow_and_update() {
            return;
        }
        if receiver.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
#[path = "inbound_tests.rs"]
mod tests;
