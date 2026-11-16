//! Three logical tracks. No claim of independent paths or adaptive cover traffic.
use rand::{rngs::OsRng, Rng};

pub const FRAME_BYTES: usize = 32768;
const HEADER_BYTES: usize = 17;
pub const MAX_PAYLOAD: usize = FRAME_BYTES - HEADER_BYTES;
const WINDOW: u64 = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Track {
    A,
    B,
    C,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("no enabled track")]
    Unavailable,
    #[error("sequence exhausted; reconnect required")]
    Exhausted,
    #[error("invalid or oversized frame")]
    Frame,
    #[error("duplicate or stale sequence")]
    Replay,
}

pub struct Scheduler {
    enabled: [bool; 3],
    next: u64,
}

impl Default for Scheduler {
    fn default() -> Self {
        Self {
            enabled: [true; 3],
            next: 0,
        }
    }
}

impl Scheduler {
    pub fn set_enabled(&mut self, track: Track, enabled: bool) {
        self.enabled[track as usize] = enabled;
    }
    pub fn frame(&mut self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        if payload.is_empty() || payload.len() > MAX_PAYLOAD {
            return Err(Error::Frame);
        }
        let tracks: Vec<_> = [Track::A, Track::B, Track::C]
            .into_iter()
            .filter(|t| self.enabled[*t as usize])
            .collect();
        if tracks.is_empty() {
            return Err(Error::Unavailable);
        }
        let track = tracks[OsRng.gen_range(0..tracks.len())];
        let sequence = self.next;
        self.next = self.next.checked_add(1).ok_or(Error::Exhausted)?;
        let mut out = vec![0; FRAME_BYTES];
        out[..4].copy_from_slice(b"TPF1");
        out[4] = track as u8;
        out[5..13].copy_from_slice(&sequence.to_be_bytes());
        out[13..17].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        out[17..17 + payload.len()].copy_from_slice(payload);
        Ok(out)
    }
}

pub struct Frame<'a> {
    pub track: Track,
    pub sequence: u64,
    pub payload: &'a [u8],
}

/// One instance per authenticated QUIC connection. TLS authenticates the frame;
/// MLS supplies end-to-end message authentication and independent replay checks.
#[derive(Default)]
pub struct Receiver {
    highest: Option<u64>,
    seen: u128,
}

impl Receiver {
    pub fn decode<'a>(&mut self, bytes: &'a [u8]) -> Result<Frame<'a>, Error> {
        if bytes.len() != FRAME_BYTES || &bytes[..4] != b"TPF1" {
            return Err(Error::Frame);
        }
        let track = match bytes[4] {
            0 => Track::A,
            1 => Track::B,
            2 => Track::C,
            _ => return Err(Error::Frame),
        };
        let sequence = u64::from_be_bytes(bytes[5..13].try_into().map_err(|_| Error::Frame)?);
        let len = u32::from_be_bytes(bytes[13..17].try_into().map_err(|_| Error::Frame)?) as usize;
        if len == 0 || len > MAX_PAYLOAD || bytes[17 + len..].iter().any(|b| *b != 0) {
            return Err(Error::Frame);
        }
        match self.highest {
            None => {
                self.highest = Some(sequence);
                self.seen = 1;
            }
            Some(high) if sequence > high => {
                let distance = sequence - high;
                self.seen = if distance >= WINDOW {
                    1
                } else {
                    (self.seen << distance) | 1
                };
                self.highest = Some(sequence);
            }
            Some(high) => {
                let age = high - sequence;
                if age >= WINDOW || self.seen & (1u128 << age) != 0 {
                    return Err(Error::Replay);
                }
                self.seen |= 1u128 << age;
            }
        }
        Ok(Frame {
            track,
            sequence,
            payload: &bytes[17..17 + len],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reordering_replay_and_failure_are_bounded() {
        let mut tx = Scheduler::default();
        tx.set_enabled(Track::A, false);
        tx.set_enabled(Track::B, false);
        let packets: Vec<_> = (0..140)
            .map(|_| tx.frame(b"encrypted payload").unwrap())
            .collect();
        let mut rx = Receiver::default();
        assert_eq!(rx.decode(&packets[139]).unwrap().track, Track::C);
        for packet in packets[12..139].iter().rev() {
            assert!(rx.decode(packet).is_ok());
        }
        assert!(matches!(rx.decode(&packets[139]), Err(Error::Replay)));
        assert!(matches!(rx.decode(&packets[11]), Err(Error::Replay)));
        tx.set_enabled(Track::C, false);
        assert_eq!(tx.frame(b"x").unwrap_err(), Error::Unavailable);
    }
    #[test]
    fn rejects_lengths_padding_and_unknown_protocol_without_advancing_state() {
        let mut tx = Scheduler::default();
        let packet = tx.frame(b"x").unwrap();
        assert_eq!(packet.len(), tx.frame(&vec![1; MAX_PAYLOAD]).unwrap().len());
        let mut rx = Receiver::default();
        for offset in [0, 4, 13, FRAME_BYTES - 1] {
            let mut broken = packet.clone();
            broken[offset] = 255;
            assert!(matches!(rx.decode(&broken), Err(Error::Frame)));
        }
        assert!(rx.decode(&packet).is_ok());
        assert!(tx.frame(&[]).is_err());
        assert!(tx.frame(&vec![0; MAX_PAYLOAD + 1]).is_err());
        assert!(rx.decode(&[0; 10]).is_err());
        tx.next = u64::MAX;
        assert_eq!(tx.frame(b"x").unwrap_err(), Error::Exhausted);
    }
}
