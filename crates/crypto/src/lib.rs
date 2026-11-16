use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroizing;

pub const MAX_VAULT_BYTES: usize = 8 * 1024 * 1024;
pub type Key = Zeroizing<[u8; 32]>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Passphrase must contain 12–256 UTF-8 bytes")]
    Passphrase,
    #[error("Vault authentication failed: wrong passphrase or damaged data")]
    Authentication,
    #[error("Vault exceeds the supported size")]
    Size,
    #[error("Cryptographic operation failed")]
    Crypto,
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

pub fn derive_key(passphrase: &str, salt: &[u8; 16]) -> Result<Key, Error> {
    if !(12..=256).contains(&passphrase.len()) {
        return Err(Error::Passphrase);
    }
    let params = Params::new(65536, 3, 1, Some(32)).map_err(|_| Error::Crypto)?;
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|_| Error::Crypto)?;
    Ok(key)
}

fn associated_data(salt: &[u8; 16], revision: u64) -> Vec<u8> {
    let mut aad = b"tripath:vault:v1".to_vec();
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&revision.to_be_bytes());
    aad
}

pub fn seal(key: &Key, salt: &[u8; 16], revision: u64, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    if plaintext.len() > MAX_VAULT_BYTES {
        return Err(Error::Size);
    }
    let nonce = random::<24>();
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| Error::Crypto)?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &associated_data(salt, revision),
            },
        )
        .map_err(|_| Error::Crypto)?;
    let mut blob = nonce.to_vec();
    blob.extend(ciphertext);
    Ok(blob)
}

pub fn open(
    key: &Key,
    salt: &[u8; 16],
    revision: u64,
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if blob.len() < 40 || blob.len() > MAX_VAULT_BYTES + 40 {
        return Err(Error::Size);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| Error::Crypto)?;
    cipher
        .decrypt(
            XNonce::from_slice(&blob[..24]),
            Payload {
                msg: &blob[24..],
                aad: &associated_data(salt, revision),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Authentication)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authentication_nonce_and_header_binding() {
        let key = Zeroizing::new(random());
        let salt = random();
        let a = seal(&key, &salt, 1, b"private").unwrap();
        let b = seal(&key, &salt, 1, b"private").unwrap();
        assert_ne!(a, b);
        assert_eq!(&**open(&key, &salt, 1, &a).unwrap(), b"private");
        assert!(open(&key, &salt, 2, &a).is_err());
        assert!(open(&key, &random(), 1, &a).is_err());
        let mut changed = a.clone();
        changed[30] ^= 1;
        assert!(open(&key, &salt, 1, &changed).is_err());
        assert!(open(&Zeroizing::new(random()), &salt, 1, &a).is_err());
        assert!(open(&key, &salt, 1, &[0; 2]).is_err());
    }
}
