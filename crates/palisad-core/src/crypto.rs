use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid key material")]
    InvalidKey,
    #[error("unknown signing key_id: {0}")]
    UnknownKey(String),
    #[error("signature verification failed")]
    BadSignature,
    #[error("serialize: {0}")]
    Serde(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedEnvelope<T> {
    pub payload: T,
    pub key_id: String,
    pub signature: String,
    pub signed_at: DateTime<Utc>,
}

pub struct SigningIdentity {
    pub key_id: String,
    signing: SigningKey,
}

impl SigningIdentity {
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        let key_id = hex::encode(&Sha256::digest(signing.verifying_key().as_bytes())[..8]);
        Self { key_id, signing }
    }

    pub fn from_secret_bytes(secret: &[u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(secret);
        let key_id = hex::encode(&Sha256::digest(signing.verifying_key().as_bytes())[..8]);
        Self { key_id, signing }
    }

    pub fn verifying_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().as_bytes())
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    pub fn sign<T: Serialize + Clone>(
        &self,
        payload: &T,
    ) -> Result<SignedEnvelope<T>, CryptoError> {
        let signed_at = Utc::now();
        let payload_json = serde_json::to_vec(payload)?;
        let msg = envelope_message(&self.key_id, &signed_at.to_rfc3339(), &payload_json);
        let signature = hex::encode(self.signing.sign(&msg).to_bytes());
        Ok(SignedEnvelope {
            payload: payload.clone(),
            key_id: self.key_id.clone(),
            signature,
            signed_at,
        })
    }

    pub fn load_or_create(dir: impl AsRef<Path>) -> Result<Self, CryptoError> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir)?;
        let priv_path = dir.join("ed25519.key");
        let pub_path = dir.join("ed25519.pub");
        let opened = {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                opts.mode(0o600);
            }
            opts.open(&priv_path)
        };
        match opened {
            Ok(mut f) => {
                let id = Self::generate();
                f.write_all(&id.signing.to_bytes())?;
                f.sync_all()?;
                atomic_write_mode(
                    &pub_path,
                    format!("{}\n{}", id.key_id, id.verifying_hex()).as_bytes(),
                    0o644,
                )?;
                Ok(id)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Self::load(&priv_path),
            Err(e) => Err(e.into()),
        }
    }

    pub fn load(priv_path: impl AsRef<Path>) -> Result<Self, CryptoError> {
        let bytes = fs::read(priv_path)?;
        if bytes.len() < 32 {
            return Err(CryptoError::InvalidKey);
        }
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&bytes[..32]);
        Ok(Self::from_secret_bytes(&secret))
    }

    pub fn public_path(dir: impl AsRef<Path>) -> PathBuf {
        dir.as_ref().join("ed25519.pub")
    }
}

pub fn load_trusted_keys(
    keys_dir: impl AsRef<Path>,
) -> Result<HashMap<String, VerifyingKey>, CryptoError> {
    let mut out = HashMap::new();
    let dir = keys_dir.as_ref();
    if !dir.exists() {
        return Ok(out);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !name.ends_with(".pub") {
            continue;
        }
        let text = fs::read_to_string(&path)?;
        if let Some((key_id, vk)) = parse_pub_file(&text) {
            out.insert(key_id, vk);
        }
    }
    Ok(out)
}

pub fn verify_envelope<T: Serialize + DeserializeOwned>(
    env: &SignedEnvelope<T>,
    trusted: &HashMap<String, VerifyingKey>,
) -> Result<(), CryptoError> {
    let vk = trusted
        .get(&env.key_id)
        .ok_or_else(|| CryptoError::UnknownKey(env.key_id.clone()))?;
    let payload_json = serde_json::to_vec(&env.payload)?;
    let msg = envelope_message(&env.key_id, &env.signed_at.to_rfc3339(), &payload_json);
    let sig_bytes = hex::decode(&env.signature).map_err(|_| CryptoError::BadSignature)?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| CryptoError::BadSignature)?;
    vk.verify(&msg, &sig)
        .map_err(|_| CryptoError::BadSignature)?;
    Ok(())
}

fn parse_pub_file(text: &str) -> Option<(String, VerifyingKey)> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let key_id = lines.next()?.trim().to_string();
    let hex_key = lines.next()?.trim();
    let bytes = hex::decode(hex_key).ok()?;
    let vk = VerifyingKey::from_bytes(bytes.as_slice().try_into().ok()?).ok()?;
    Some((key_id, vk))
}

fn envelope_message(key_id: &str, signed_at: &str, payload_json: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(key_id.len() + signed_at.len() + 40);
    msg.extend_from_slice(key_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(signed_at.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&Sha256::digest(payload_json));
    msg
}

fn atomic_write_mode(
    path: &Path,
    data: &[u8],
    #[allow(unused_variables)] mode: u32,
) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            opts.mode(mode);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(tmp, path)?;
    Ok(())
}

pub fn hash_secret(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}
