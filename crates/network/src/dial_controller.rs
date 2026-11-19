//! Local outbound admission only. No remote configuration, queue or service.
use crate::{dial, DialPolicy, DialedPeer, Error, Result};
use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    time::{Duration, Instant},
};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore, TryAcquireError};
use tripath_discovery::DialPlan;
use tripath_transport::{Credentials, RoutingMode};

/// Trusted local resource settings. Separate controllers are independent pools.
#[derive(Clone, Copy, Debug)]
pub struct DialLimits {
    pub concurrent_dials: usize,
    /// Includes pending dials and established connections.
    pub connections: usize,
    pub attempts_per_window: usize,
    pub attempt_window: Duration,
}
impl Default for DialLimits {
    fn default() -> Self {
        Self {
            concurrent_dials: 8,
            connections: 32,
            attempts_per_window: 128,
            attempt_window: Duration::from_secs(60),
        }
    }
}
impl DialLimits {
    pub fn validate(&self) -> Result<()> {
        if !(1..=256).contains(&self.concurrent_dials)
            || !(1..=4096).contains(&self.connections)
            || self.concurrent_dials > self.connections
            || !(1..=65536).contains(&self.attempts_per_window)
            || !(Duration::from_secs(1)..=Duration::from_secs(3600)).contains(&self.attempt_window)
        {
            return Err(Error::DialLimits);
        }
        Ok(())
    }
}

/// Aggregate local observations; concurrent reads are not an atomic snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DialUsage {
    pub dial_calls: usize,
    pub reserved_connections: usize,
    pub attempts_in_window: usize,
    pub stopped: bool,
}

pub struct DialController {
    limits: DialLimits,
    dials: Arc<Semaphore>,
    connections: Arc<Semaphore>,
    attempts: Mutex<VecDeque<Instant>>,
    stopped: watch::Sender<bool>,
}
impl Default for DialController {
    fn default() -> Self {
        Self::new(DialLimits::default()).expect("valid built-in dial limits")
    }
}
impl Drop for DialController {
    fn drop(&mut self) {
        self.shutdown();
    }
}
impl DialController {
    pub fn new(limits: DialLimits) -> Result<Self> {
        limits.validate()?;
        Ok(Self {
            limits,
            dials: Arc::new(Semaphore::new(limits.concurrent_dials)),
            connections: Arc::new(Semaphore::new(limits.connections)),
            attempts: Mutex::new(VecDeque::new()),
            stopped: watch::channel(false).0,
        })
    }
    pub fn limits(&self) -> DialLimits {
        self.limits
    }
    pub fn is_stopped(&self) -> bool {
        *self.stopped.borrow()
    }
    /// Irreversible local shutdown. Does not delete queued messages or files.
    pub fn shutdown(&self) {
        self.stopped.send_replace(true);
        self.dials.close();
        self.connections.close();
    }
    pub fn usage(&self) -> Result<DialUsage> {
        let mut attempts = self.attempts()?;
        self.prune(&mut attempts, Instant::now());
        Ok(DialUsage {
            dial_calls: self.limits.concurrent_dials - self.dials.available_permits(),
            reserved_connections: self.limits.connections - self.connections.available_permits(),
            attempts_in_window: attempts.len(),
            stopped: self.is_stopped(),
        })
    }
    pub async fn connect_plan(
        &self,
        plan: DialPlan,
        local_address: SocketAddr,
        mode: RoutingMode,
        credentials: &Credentials,
        policy: DialPolicy,
    ) -> Result<DialedPeer> {
        dial::connect_controlled(self, plan, local_address, mode, credentials, policy).await
    }

    pub(crate) fn reserve(&self) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        self.ensure_running()?;
        let connection = self
            .connections
            .clone()
            .try_acquire_owned()
            .map_err(admission)?;
        let dial = self.dials.clone().try_acquire_owned().map_err(admission)?;
        Ok((dial, connection))
    }
    pub(crate) fn subscribe(&self) -> watch::Receiver<bool> {
        self.stopped.subscribe()
    }
    pub(crate) fn consume_attempt(&self) -> Result<()> {
        let mut attempts = self.attempts()?;
        self.consume_locked(&mut attempts, Instant::now())
    }
    #[cfg(test)]
    fn consume_at(&self, now: Instant) -> Result<()> {
        let mut attempts = self.attempts()?;
        self.consume_locked(&mut attempts, now)
    }
    fn consume_locked(&self, attempts: &mut VecDeque<Instant>, now: Instant) -> Result<()> {
        self.ensure_running()?;
        self.prune(attempts, now);
        if attempts.len() >= self.limits.attempts_per_window {
            return Err(Error::DialRateLimited);
        }
        attempts.push_back(now);
        Ok(())
    }
    fn ensure_running(&self) -> Result<()> {
        if self.is_stopped() {
            Err(Error::DialStopped)
        } else {
            Ok(())
        }
    }
    fn attempts(&self) -> Result<MutexGuard<'_, VecDeque<Instant>>> {
        self.attempts.lock().map_err(|_| {
            self.shutdown();
            Error::DialStopped
        })
    }
    fn prune(&self, attempts: &mut VecDeque<Instant>, now: Instant) {
        while attempts
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= self.limits.attempt_window)
        {
            attempts.pop_front();
        }
    }
}
fn admission(error: TryAcquireError) -> Error {
    match error {
        TryAcquireError::Closed => Error::DialStopped,
        TryAcquireError::NoPermits => Error::DialCapacity,
    }
}

pub(crate) fn default_controller() -> &'static DialController {
    static DEFAULT: OnceLock<DialController> = OnceLock::new();
    DEFAULT.get_or_init(DialController::default)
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
#[path = "dial_controller_tests.rs"]
mod tests;
