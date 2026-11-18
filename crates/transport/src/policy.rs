use crate::Error;
use std::time::Duration;

/// Local resource choices. Keepalive requires host/operator authorization and
/// is disabled by default. These are prototype per-endpoint limits, not rules
/// imposed on the network. Frame deadlines and memory windows remain separate.
#[derive(Clone, Copy, Debug)]
pub struct ConnectionPolicy {
    pub handshake_timeout: Duration,
    pub idle_timeout: Duration,
    pub keep_alive_interval: Option<Duration>,
}
impl Default for ConnectionPolicy {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(30),
            keep_alive_interval: None,
        }
    }
}
impl ConnectionPolicy {
    pub fn validate(&self) -> Result<(), Error> {
        if !(Duration::from_millis(100)..=Duration::from_secs(60)).contains(&self.handshake_timeout)
            || !(Duration::from_secs(1)..=Duration::from_secs(3600)).contains(&self.idle_timeout)
            || self
                .keep_alive_interval
                .is_some_and(|d| d < Duration::from_millis(250) || d >= self.idle_timeout)
        {
            return Err(Error("invalid local connection policy"));
        }
        Ok(())
    }
}
