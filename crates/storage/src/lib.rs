use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use tripath_crypto::{self as crypto, Key};
use zeroize::Zeroizing;

/// Shared plaintext limit for each authenticated local vault snapshot.
pub const MAX_PLAINTEXT_BYTES: usize = crypto::MAX_VAULT_BYTES;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Local database operation failed")]
    Database(#[from] rusqlite::Error),
    #[error(transparent)]
    Crypto(#[from] crypto::Error),
    #[error("Vault changed externally; lock and unlock before retrying")]
    Conflict,
    #[error("Vault already exists or is malformed")]
    Invalid,
    #[error("Unable to create the local vault file")]
    Io(#[from] std::io::Error),
}

pub struct Store {
    conn: Connection,
    key: Key,
    salt: [u8; 16],
    revision: i64,
}

fn connect(path: &Path) -> Result<Connection, Error> {
    let conn = Connection::open(path)?;
    conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON; PRAGMA trusted_schema=OFF; CREATE TABLE IF NOT EXISTS vault (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, salt BLOB NOT NULL, revision INTEGER NOT NULL, blob BLOB NOT NULL);")?;
    Ok(conn)
}

impl Store {
    pub fn exists(path: &Path) -> bool {
        path.exists()
    }
    pub fn create(path: &Path, passphrase: &str, plaintext: &[u8]) -> Result<Self, Error> {
        let salt = crypto::random();
        let key = crypto::derive_key(passphrase, &salt)?;
        let blob = crypto::seal(&key, &salt, 1, plaintext)?;
        // Build a complete vault beside its destination, then publish without clobbering.
        let temp = tempfile::NamedTempFile::new_in(path.parent().ok_or(Error::Invalid)?)?;
        let conn = connect(temp.path())?;
        conn.execute(
            "INSERT INTO vault (id,version,salt,revision,blob) VALUES (1,1,?1,1,?2)",
            params![salt.as_slice(), blob],
        )
        .map_err(|_| Error::Invalid)?;
        drop(conn);
        temp.persist_noclobber(path).map_err(|_| Error::Invalid)?;
        let conn = connect(path)?;
        Ok(Self {
            conn,
            key,
            salt,
            revision: 1,
        })
    }
    pub fn unlock(path: &Path, passphrase: &str) -> Result<(Self, Zeroizing<Vec<u8>>), Error> {
        if !path.exists() {
            return Err(Error::Invalid);
        }
        let conn = connect(path)?;
        let (version, salt, revision, len): (u32, Vec<u8>, i64, i64) = conn.query_row(
            "SELECT version,salt,revision,length(blob) FROM vault WHERE id=1 AND length(salt)=16",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
        if version != 1 || len > (crypto::MAX_VAULT_BYTES + 40) as i64 || revision <= 0 {
            return Err(Error::Invalid);
        }
        let salt: [u8; 16] = salt.try_into().map_err(|_| Error::Invalid)?;
        let key = crypto::derive_key(passphrase, &salt)?;
        let blob: Vec<u8> = conn.query_row(
            "SELECT blob FROM vault WHERE id=1 AND revision=?1 AND length(blob)<=?2 AND salt=?3",
            params![
                revision,
                (crypto::MAX_VAULT_BYTES + 40) as i64,
                salt.as_slice()
            ],
            |r| r.get(0),
        )?;
        let plain = crypto::open(&key, &salt, revision as u64, &blob)?;
        Ok((
            Self {
                conn,
                key,
                salt,
                revision,
            },
            plain,
        ))
    }
    pub fn save(&mut self, plaintext: &[u8]) -> Result<(), Error> {
        let next = self.revision.checked_add(1).ok_or(Error::Invalid)?;
        let blob = crypto::seal(&self.key, &self.salt, next as u64, plaintext)?;
        let tx = self.conn.transaction()?;
        let current: Option<(i64, Vec<u8>)> = tx
            .query_row(
                "SELECT revision,salt FROM vault WHERE id=1 AND length(salt)=16 AND version=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if current != Some((self.revision, self.salt.to_vec())) {
            return Err(Error::Conflict);
        }
        let previous: Vec<u8> = tx.query_row(
            "SELECT blob FROM vault WHERE id=1 AND length(blob)<=?1",
            [(crypto::MAX_VAULT_BYTES + 40) as i64],
            |r| r.get(0),
        )?;
        // Never overwrite a corrupted queued vault just because its revision matches.
        let _authenticated = crypto::open(&self.key, &self.salt, self.revision as u64, &previous)?;
        if tx.execute(
            "UPDATE vault SET revision=?1,blob=?2 WHERE id=1 AND revision=?3",
            params![next, blob, self.revision],
        )? != 1
        {
            return Err(Error::Conflict);
        }
        tx.commit()?;
        self.revision = next;
        Ok(())
    }

    /// Authenticate the current row before exposing cached queued data.
    /// A single SELECT keeps metadata and ciphertext from the same read snapshot.
    pub fn check_current(&self) -> Result<(), Error> {
        let current: Option<(i64, Vec<u8>, Vec<u8>)> = self.conn.query_row(
            "SELECT revision,salt,blob FROM vault WHERE id=1 AND version=1 AND length(salt)=16 AND length(blob)<=?1",
            [(crypto::MAX_VAULT_BYTES + 40) as i64],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).optional()?;
        let (revision, salt, blob) = current.ok_or(Error::Invalid)?;
        if revision != self.revision || salt != self.salt {
            return Err(Error::Conflict);
        }
        let _authenticated = crypto::open(&self.key, &self.salt, revision as u64, &blob)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_persistence_authentication_and_stale_writer() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("vault.db");
        let pass = "a long unique test passphrase";
        let mut store = Store::create(&p, pass, b"secret-message-marker").unwrap();
        assert!(!std::fs::read(&p)
            .unwrap()
            .windows(21)
            .any(|w| w == b"secret-message-marker"));
        assert!(Store::unlock(&p, "wrong long passphrase").is_err());
        let (mut stale, plain) = Store::unlock(&p, pass).unwrap();
        assert_eq!(&**plain, b"secret-message-marker");
        store.save(b"new").unwrap();
        assert!(matches!(stale.save(b"stale"), Err(Error::Conflict)));
        assert_eq!(&**Store::unlock(&p, pass).unwrap().1, b"new");
        assert!(Store::create(&p, pass, b"overwrite").is_err());
        let conn = connect(&p).unwrap();
        conn.execute("UPDATE vault SET blob=zeroblob(50)", [])
            .unwrap();
        assert!(store.save(b"must not overwrite tampering").is_err());
        assert!(Store::unlock(&p, pass).is_err());
    }
}
