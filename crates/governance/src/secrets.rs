//! Encrypted secrets management for sensitive configuration.

use async_trait::async_trait;
use multi_agent_core::Result;

use serde::{Deserialize, Serialize};

/// A secret value that is encrypted at rest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedSecret {
    /// The encrypted data (base64 encoded).
    pub ciphertext: String,
    /// Nonce used for encryption (base64 encoded).
    pub nonce: String,
}

/// Trait for secrets management with encryption.
#[async_trait]
pub trait SecretsManager: Send + Sync {
    /// Store a secret with encryption.
    async fn store(&self, key: &str, plaintext: &str) -> Result<()>;

    /// Retrieve and decrypt a secret.
    async fn retrieve(&self, key: &str) -> Result<Option<String>>;

    /// Delete a secret.
    async fn delete(&self, key: &str) -> Result<()>;

    /// List all secret keys (not values).
    async fn list_keys(&self) -> Result<Vec<String>>;

    /// Rotate the encryption key (if supported).
    async fn rotate_key(&self, new_key: Vec<u8>) -> Result<()>;
}

use aes_gcm::{
    aead::{Aead, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use rand::RngCore;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::AsyncWriteExt;

/// Secrets manager using AES-256-GCM encryption.
pub struct AesGcmSecretsManager {
    /// In-memory storage for encrypted values (for now, could be file/DB backed).
    storage: Arc<Mutex<HashMap<String, EncryptedSecret>>>,
    /// Encryption key.
    key: std::sync::RwLock<[u8; 32]>,
}

impl AesGcmSecretsManager {
    /// Create a new manager with a random key (for testing) or provided key.
    pub fn new(key: Option<[u8; 32]>) -> Self {
        let key = key.unwrap_or_else(|| {
            let mut k = [0u8; 32];
            OsRng.fill_bytes(&mut k);
            k
        });

        Self {
            storage: Arc::new(Mutex::new(HashMap::new())),
            key: std::sync::RwLock::new(key),
        }
    }

    /// Rotate the encryption key, re-encrypting all secrets.
    pub fn rotate_key(&self, new_key: [u8; 32]) -> Result<()> {
        let mut key_guard = self.key.write().unwrap();
        let mut storage = self.storage.lock().unwrap();

        let old_cipher = Aes256Gcm::new(&(*key_guard).into());
        let new_cipher = Aes256Gcm::new(&new_key.into());

        for (k, v) in storage.iter_mut() {
            // Decrypt with old key
            let nonce_bytes = BASE64.decode(&v.nonce).map_err(|e| {
                multi_agent_core::error::Error::SecurityViolation(format!(
                    "Invalid nonce for {}: {}",
                    k, e
                ))
            })?;
            let ciphertext_bytes = BASE64.decode(&v.ciphertext).map_err(|e| {
                multi_agent_core::error::Error::SecurityViolation(format!(
                    "Invalid ciphertext for {}: {}",
                    k, e
                ))
            })?;
            let nonce = Nonce::from_slice(&nonce_bytes);

            let plaintext_bytes = old_cipher
                .decrypt(nonce, ciphertext_bytes.as_ref())
                .map_err(|e| {
                    multi_agent_core::error::Error::SecurityViolation(format!(
                        "Decryption failed during rotation for {}: {}",
                        k, e
                    ))
                })?;

            // Encrypt with new key
            let mut new_nonce_bytes = [0u8; 12];
            OsRng.fill_bytes(&mut new_nonce_bytes);
            let new_nonce = Nonce::from_slice(&new_nonce_bytes);

            let new_ciphertext = new_cipher
                .encrypt(new_nonce, plaintext_bytes.as_ref())
                .map_err(|e| {
                    multi_agent_core::error::Error::SecurityViolation(format!(
                        "Encryption failed during rotation for {}: {}",
                        k, e
                    ))
                })?;

            v.ciphertext = BASE64.encode(new_ciphertext);
            v.nonce = BASE64.encode(new_nonce_bytes);
        }

        *key_guard = new_key;
        Ok(())
    }
}

#[async_trait]
impl SecretsManager for AesGcmSecretsManager {
    async fn store(&self, key: &str, plaintext: &str) -> Result<()> {
        let key_guard = self.key.read().unwrap();
        let cipher = Aes256Gcm::new(&(*key_guard).into());
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        // Encrypt
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|e| multi_agent_core::error::Error::SecurityViolation(e.to_string()))?;

        let secret = EncryptedSecret {
            ciphertext: BASE64.encode(ciphertext),
            nonce: BASE64.encode(nonce_bytes),
        };

        self.storage.lock().unwrap().insert(key.to_string(), secret);
        Ok(())
    }

    async fn retrieve(&self, key: &str) -> Result<Option<String>> {
        let storage = self.storage.lock().unwrap();
        if let Some(secret) = storage.get(key) {
            let key_guard = self.key.read().unwrap();
            let cipher = Aes256Gcm::new(&(*key_guard).into());

            let nonce_bytes = BASE64.decode(&secret.nonce).map_err(|e| {
                multi_agent_core::error::Error::SecurityViolation(format!("Invalid nonce: {}", e))
            })?;
            if nonce_bytes.len() != 12 {
                return Err(multi_agent_core::error::Error::SecurityViolation(
                    "Invalid nonce length".into(),
                ));
            }
            let ciphertext_bytes = BASE64.decode(&secret.ciphertext).map_err(|e| {
                multi_agent_core::error::Error::SecurityViolation(format!(
                    "Invalid ciphertext: {}",
                    e
                ))
            })?;

            let nonce = Nonce::from_slice(&nonce_bytes);

            let plaintext_bytes =
                cipher
                    .decrypt(nonce, ciphertext_bytes.as_ref())
                    .map_err(|e| {
                        multi_agent_core::error::Error::SecurityViolation(format!(
                            "Decryption failed: {}",
                            e
                        ))
                    })?;

            let plaintext = String::from_utf8(plaintext_bytes).map_err(|e| {
                multi_agent_core::error::Error::SecurityViolation(format!("Invalid UTF-8: {}", e))
            })?;

            Ok(Some(plaintext))
        } else {
            Ok(None)
        }
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.storage.lock().unwrap().remove(key);
        Ok(())
    }

    async fn list_keys(&self) -> Result<Vec<String>> {
        Ok(self.storage.lock().unwrap().keys().cloned().collect())
    }

    async fn rotate_key(&self, new_key: Vec<u8>) -> Result<()> {
        let key: [u8; 32] = new_key.try_into().map_err(|_| {
            multi_agent_core::error::Error::SecurityViolation("Key must be 32 bytes".into())
        })?;
        self.rotate_key(key)
    }
}

/// Secrets manager that persists to an encrypted file.
pub struct FilePersistentSecretsManager {
    inner: AesGcmSecretsManager,
    path: std::path::PathBuf,
}

impl FilePersistentSecretsManager {
    /// Load the configured key, migrating legacy padded-key entries before use.
    pub async fn from_configured_key(
        path: impl Into<std::path::PathBuf>,
        key: Option<&str>,
    ) -> Result<Self> {
        use sha2::Digest;

        let Some(key) = key else {
            return Self::new(path, None).await;
        };
        let manager = Self::new(path, Some(sha2::Sha256::digest(key.as_bytes()).into())).await?;
        let mut legacy_key = [0u8; 32];
        let len = key.len().min(legacy_key.len());
        legacy_key[..len].copy_from_slice(&key.as_bytes()[..len]);
        let legacy = AesGcmSecretsManager::new(Some(legacy_key));
        *legacy.storage.lock().unwrap() = manager.inner.storage.lock().unwrap().clone();
        let mut migrated = false;

        // Validate every entry before replacing anything on disk.
        for name in manager.inner.list_keys().await? {
            if manager.inner.retrieve(&name).await.is_err() {
                let plaintext = legacy.retrieve(&name).await?.ok_or_else(|| {
                    multi_agent_core::error::Error::SecurityViolation(
                        "Missing legacy secret during migration".into(),
                    )
                })?;
                manager.inner.store(&name, &plaintext).await?;
                migrated = true;
            }
        }
        if migrated {
            manager.flush().await?;
            tracing::info!("Migrated legacy secrets encryption key derivation");
        }
        Ok(manager)
    }

    pub async fn new(path: impl Into<std::path::PathBuf>, key: Option<[u8; 32]>) -> Result<Self> {
        let path = path.into();
        let inner = AesGcmSecretsManager::new(key);

        // Load existing if available
        if path.exists() {
            let encoded = tokio::fs::read_to_string(&path).await.map_err(|e| {
                multi_agent_core::error::Error::storage(format!(
                    "Failed to read secrets file: {}",
                    e
                ))
            })?;

            // Decrypt the whole file content if needed, but here we store as JSON of EncryptedSecret
            // For simplicity in this iteration, we store the HashMap directly in the AesGcmSecretsManager
            // In a real system, the file itself would be encrypted with a master key.
            let storage: HashMap<String, EncryptedSecret> = serde_json::from_str(&encoded)
                .map_err(|e| {
                    multi_agent_core::error::Error::storage(format!(
                        "Failed to parse secrets: {}",
                        e
                    ))
                })?;

            *inner.storage.lock().unwrap() = storage;
        }

        Ok(Self { inner, path })
    }

    async fn flush(&self) -> Result<()> {
        let encoded = {
            let storage = self.inner.storage.lock().unwrap();
            serde_json::to_string(&*storage).map_err(|e| {
                multi_agent_core::error::Error::storage(format!(
                    "Failed to serialize secrets: {}",
                    e
                ))
            })?
        };

        let pending = self
            .path
            .with_file_name(format!(".secrets-{}.tmp", uuid::Uuid::new_v4()));
        let result = async {
            let mut options = tokio::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            options.mode(0o600);
            let mut file = options.open(&pending).await?;
            file.write_all(encoded.as_bytes()).await?;
            file.sync_all().await?;
            drop(file);
            tokio::fs::rename(&pending, &self.path).await?;
            #[cfg(unix)]
            {
                let parent = self
                    .path
                    .parent()
                    .filter(|path| !path.as_os_str().is_empty())
                    .unwrap_or_else(|| std::path::Path::new("."));
                tokio::fs::File::open(parent).await?.sync_all().await?;
            }
            Ok::<(), std::io::Error>(())
        }
        .await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(&pending).await;
        }
        result.map_err(|e| {
            multi_agent_core::error::Error::storage(format!("Failed to write secrets file: {}", e))
        })
    }

    /// Rotate the encryption key and persist changes.
    pub async fn rotate_key(&self, new_key: [u8; 32]) -> Result<()> {
        self.inner.rotate_key(new_key)?;
        self.flush().await
    }
}

#[async_trait]
impl SecretsManager for FilePersistentSecretsManager {
    async fn store(&self, key: &str, plaintext: &str) -> Result<()> {
        self.inner.store(key, plaintext).await?;
        self.flush().await
    }

    async fn retrieve(&self, key: &str) -> Result<Option<String>> {
        self.inner.retrieve(key).await
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key).await?;
        self.flush().await
    }

    async fn list_keys(&self) -> Result<Vec<String>> {
        self.inner.list_keys().await
    }

    async fn rotate_key(&self, new_key: Vec<u8>) -> Result<()> {
        let key: [u8; 32] = new_key.try_into().map_err(|_| {
            multi_agent_core::error::Error::SecurityViolation("Key must be 32 bytes".into())
        })?;
        self.inner.rotate_key(key)?;
        self.flush().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_configured_key_migrates_legacy_secrets() {
        use sha2::Digest;

        for key in [
            "short-test-key",
            "long-test-key-that-exceeds-thirty-two-bytes",
        ] {
            let dir = tempdir().unwrap();
            let path = dir.path().join("secrets.json");
            let mut padded = [0u8; 32];
            let len = key.len().min(32);
            padded[..len].copy_from_slice(&key.as_bytes()[..len]);
            let legacy = FilePersistentSecretsManager::new(&path, Some(padded))
                .await
                .unwrap();
            legacy
                .store("provider-one", "first-test-value")
                .await
                .unwrap();
            legacy
                .store("provider-two", "second-test-value")
                .await
                .unwrap();
            let modern =
                AesGcmSecretsManager::new(Some(sha2::Sha256::digest(key.as_bytes()).into()));
            modern
                .store("provider-modern", "modern-test-value")
                .await
                .unwrap();
            let mut entries = legacy.inner.storage.lock().unwrap().clone();
            entries.extend(modern.storage.lock().unwrap().clone());
            tokio::fs::write(&path, serde_json::to_vec(&entries).unwrap())
                .await
                .unwrap();
            let before = tokio::fs::read(&path).await.unwrap();

            let migrated = FilePersistentSecretsManager::from_configured_key(&path, Some(key))
                .await
                .unwrap();
            assert_eq!(
                migrated.retrieve("provider-one").await.unwrap().as_deref(),
                Some("first-test-value")
            );
            assert_eq!(
                migrated.retrieve("provider-two").await.unwrap().as_deref(),
                Some("second-test-value")
            );
            assert_eq!(
                migrated
                    .retrieve("provider-modern")
                    .await
                    .unwrap()
                    .as_deref(),
                Some("modern-test-value")
            );
            let after = tokio::fs::read(&path).await.unwrap();
            assert_ne!(before, after);
            assert!(!String::from_utf8_lossy(&after).contains("test-value"));

            let derived = FilePersistentSecretsManager::new(
                &path,
                Some(sha2::Sha256::digest(key.as_bytes()).into()),
            )
            .await
            .unwrap();
            assert_eq!(
                derived.retrieve("provider-one").await.unwrap().as_deref(),
                Some("first-test-value")
            );
            FilePersistentSecretsManager::from_configured_key(&path, Some(key))
                .await
                .unwrap();
            assert_eq!(tokio::fs::read(&path).await.unwrap(), after);

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = tokio::fs::metadata(&path)
                    .await
                    .unwrap()
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o600);
            }
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        }
    }

    #[tokio::test]
    async fn test_configured_key_rejects_wrong_key_without_rewriting() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("secrets.json");
        let original = FilePersistentSecretsManager::from_configured_key(&path, Some("right-key"))
            .await
            .unwrap();
        original.store("provider", "test-secret").await.unwrap();
        let before = tokio::fs::read(&path).await.unwrap();
        assert!(
            FilePersistentSecretsManager::from_configured_key(&path, Some("wrong-key"))
                .await
                .is_err()
        );
        assert_eq!(tokio::fs::read(&path).await.unwrap(), before);
        assert_eq!(
            original.retrieve("provider").await.unwrap().as_deref(),
            Some("test-secret")
        );
    }

    #[tokio::test]
    async fn test_migration_preserves_file_on_corrupt_entry() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("secrets.json");
        let mut padded = [0u8; 32];
        padded[..8].copy_from_slice(b"test-key");
        let legacy = FilePersistentSecretsManager::new(&path, Some(padded))
            .await
            .unwrap();
        legacy.store("provider", "test-secret").await.unwrap();
        for nonce in [vec![0u8; 11], vec![0u8; 12]] {
            let mut entries = legacy.inner.storage.lock().unwrap().clone();
            entries.insert(
                "corrupt".into(),
                EncryptedSecret {
                    nonce: BASE64.encode(nonce),
                    ciphertext: BASE64.encode([0u8; 16]),
                },
            );
            let before = serde_json::to_vec(&entries).unwrap();
            tokio::fs::write(&path, &before).await.unwrap();
            assert!(
                FilePersistentSecretsManager::from_configured_key(&path, Some("test-key"))
                    .await
                    .is_err()
            );
            assert_eq!(tokio::fs::read(&path).await.unwrap(), before);
        }
    }

    #[tokio::test]
    async fn test_file_persistence() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("secrets.json");
        let key = [0u8; 32];

        {
            let manager = FilePersistentSecretsManager::new(path.clone(), Some(key))
                .await
                .unwrap();
            let _: () = manager.store("test_key", "secret_value").await.unwrap();
        }

        // New manager, same file
        {
            let manager = FilePersistentSecretsManager::new(path, Some(key))
                .await
                .unwrap();
            let val: Option<String> = manager.retrieve("test_key").await.unwrap();
            assert_eq!(val, Some("secret_value".to_string()));
        }
    }

    #[tokio::test]
    async fn test_rotate_key() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("secrets_rotate.json");
        let key1 = [1u8; 32];
        let key2 = [2u8; 32];

        // 1. Store with key1
        {
            let manager = FilePersistentSecretsManager::new(path.clone(), Some(key1))
                .await
                .unwrap();
            manager.store("my_secret", "top_secret_data").await.unwrap();
        }

        // 2. Load with key1, rotate to key2
        {
            let manager = FilePersistentSecretsManager::new(path.clone(), Some(key1))
                .await
                .unwrap();
            manager.rotate_key(key2).await.unwrap();
        }

        // 3. Load with key2, retrieve
        {
            let manager = FilePersistentSecretsManager::new(path.clone(), Some(key2))
                .await
                .unwrap();
            let val = manager.retrieve("my_secret").await.unwrap();
            assert_eq!(val, Some("top_secret_data".to_string()));
        }

        // 4. Load with key1, should fail (or return garbage/error)
        {
            // Note: AesGcm decryption with wrong key usually fails due to auth tag mismatch
            let manager = FilePersistentSecretsManager::new(path.clone(), Some(key1))
                .await
                .unwrap();
            let result = manager.retrieve("my_secret").await;
            assert!(result.is_err());
        }
    }
}
