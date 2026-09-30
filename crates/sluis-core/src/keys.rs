//! The server's signing key (ADR-0001, ADR-0012; spec 002, Req 17): Ed25519
//! through `ring`. E3 has one key, generated on first start and kept
//! user-only; management and rotation follow in E7.
//!
//! The key file holds the PKCS #8 document `ring` writes. Next to it,
//! `server.pub` holds the public key in hex, for whatever needs to verify
//! what the server signed.

use crate::fsutil::{create_private_dir, write_atomic};
use crate::hash::{Sha256, from_hex_bytes, to_hex};
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;

/// The server's signing key. Cloning shares the one key.
#[derive(Clone)]
pub struct ServerKey {
    pair: Arc<Ed25519KeyPair>,
    public_hex: String,
}

impl std::fmt::Debug for ServerKey {
    // Never prints the key; only which one it is.
    #[mvl::total]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ServerKey({})", self.key_id())
    }
}

impl ServerKey {
    /// The key in `dir`, generated (user-only) if there is none yet.
    #[mvl::partial]
    #[mvl::effect(Fs)]
    pub fn load_or_create(dir: &Path) -> io::Result<ServerKey> {
        create_private_dir(dir)?;
        let path = dir.join("server.key");
        let document = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let generated = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                    .map_err(|_| io::Error::other("no system randomness for the server key"))?;
                write_atomic(&path, generated.as_ref())?;
                generated.as_ref().to_vec()
            }
            Err(e) => return Err(e),
        };
        let pair = Ed25519KeyPair::from_pkcs8(&document).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} is not an Ed25519 key", path.display()),
            )
        })?;
        let public_hex = to_hex(pair.public_key().as_ref());
        write_atomic(
            &dir.join("server.pub"),
            format!("{public_hex}\n").as_bytes(),
        )?;
        Ok(ServerKey {
            pair: Arc::new(pair),
            public_hex,
        })
    }

    /// A short, stable name for this key: the first 16 hex digits of the
    /// SHA-256 of its public key.
    #[mvl::total]
    pub fn key_id(&self) -> String {
        Sha256::of(self.public_hex.as_bytes())
            .hex()
            .get(..16)
            .unwrap_or("")
            .to_string()
    }

    /// The public key, in hex.
    #[mvl::total]
    pub fn public_hex(&self) -> &str {
        &self.public_hex
    }

    /// The signature over `message`, in hex.
    #[mvl::total]
    pub fn sign(&self, message: &[u8]) -> String {
        to_hex(self.pair.sign(message).as_ref())
    }

    /// Whether `signature_hex` is a signature over `message` by the key whose
    /// public half is `public_hex`.
    #[mvl::total]
    pub fn verify(public_hex: &str, message: &[u8], signature_hex: &str) -> bool {
        let (Some(public), Some(signature)) =
            (from_hex_bytes(public_hex), from_hex_bytes(signature_hex))
        else {
            return false;
        };
        UnparsedPublicKey::new(&ED25519, public)
            .verify(message, &signature)
            .is_ok()
    }
}
