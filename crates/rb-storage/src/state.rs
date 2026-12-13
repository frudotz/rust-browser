//! HMAC-SHA256-authenticated, `File::lock()`-serialized per-profile bookmarks and secret-sanitized
//! browsing history store with instant origin-level and full privacy wipe.

use crate::vault::{
    MasterKey, MasterKeyProvider, OriginKey, StorageLockGuard, VaultError, open_regular_nofollow,
    profile_binding_string, write_file_atomic_0600,
};
use rb_core::crypto::{ct_eq, hmac_sha256_hex};
use rb_core::net_policy::NetworkPolicy;
use rb_core::profile::{ProfileHandle, ProfileKind};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use url::Url;
use zeroize::Zeroize;

pub const STATE_VERSION: u32 = 1;
pub const MAX_BOOKMARKS: usize = 2000;
pub const MAX_HISTORY_ENTRIES: usize = 2000;
pub const MAX_STATE_FILE_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB
const MAX_TITLE_BYTES: usize = 512;
const MAX_FOLDER_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredBookmark {
    pub id: u64,
    pub origin: String,
    pub url: String,
    pub title: String,
    pub folder: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredHistoryEntry {
    pub origin: String,
    pub url: String,
    pub title: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowsingStateData {
    pub next_bookmark_id: u64,
    pub bookmarks: Vec<StoredBookmark>,
    pub history: VecDeque<StoredHistoryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedStateEnvelope {
    version: u32,
    profile_binding: String,
    salt_hex: String,
    data: BrowsingStateData,
    hmac_sha256_hex: String,
}

fn compute_state_hmac(
    mac_key: &[u8; 32],
    version: u32,
    profile_binding: &str,
    salt_hex: &str,
    data: &BrowsingStateData,
) -> String {
    let data_json = serde_json::to_vec(data).expect("browsing state serializable");
    let mut payload =
        Vec::with_capacity(32 + profile_binding.len() + salt_hex.len() + data_json.len());
    payload.extend_from_slice(b"rb-browsing-state-hmac-v1:");
    payload.extend_from_slice(&version.to_le_bytes());
    payload.extend_from_slice(&(profile_binding.len() as u64).to_le_bytes());
    payload.extend_from_slice(profile_binding.as_bytes());
    payload.extend_from_slice(&(salt_hex.len() as u64).to_le_bytes());
    payload.extend_from_slice(salt_hex.as_bytes());
    payload.extend_from_slice(&data_json);
    hmac_sha256_hex(mac_key, &payload)
}

fn sanitize_browsing_url(raw: &str) -> Result<(String, String), VaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(VaultError::InvalidOrigin(raw.to_string()));
    }
    let parsed = Url::parse(trimmed).map_err(|_| VaultError::InvalidOrigin(raw.to_string()))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(VaultError::InvalidOrigin(raw.to_string()));
    }
    let Some(host) = parsed.host_str() else {
        return Err(VaultError::InvalidOrigin(raw.to_string()));
    };
    let Some(port) = parsed.port_or_known_default() else {
        return Err(VaultError::InvalidOrigin(raw.to_string()));
    };
    let canonical_origin = format!(
        "{}://{}:{port}",
        parsed.scheme(),
        host.trim_end_matches('.').to_ascii_lowercase()
    );
    // Strip userinfo, fragments, and query secrets/tokens before persisting to disk!
    let sanitized = NetworkPolicy::default().sanitize_url_for_log(trimmed);
    Ok((canonical_origin, sanitized))
}

fn sanitize_text(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = raw.chars().filter(|&c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    let mut end = max_bytes;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_string()
}

/// Per-profile authenticated bookmarks & history store (`ProfileKind::Human` only; `Ephemeral`
/// and `Agent` profiles cannot persist browsing history/bookmarks to disk).
pub struct BrowsingStateStore {
    profile: ProfileHandle,
    state_path: PathBuf,
    master_key: MasterKey,
}

impl BrowsingStateStore {
    pub fn open(
        profile: ProfileHandle,
        provider: &dyn MasterKeyProvider,
    ) -> Result<Self, VaultError> {
        if profile.kind() != ProfileKind::Human {
            return Err(VaultError::ForbiddenProfileKind(profile.kind()));
        }
        profile.verify_directory_identity()?;
        let master_key = provider.load_or_create(&profile)?;
        let state_path = profile.data_dir().join("browsing_state.json");
        let store = Self {
            profile,
            state_path,
            master_key,
        };
        let _lock = StorageLockGuard::acquire(&store.profile, ".browsing_state.lock")?;
        let _ = store.load_locked()?;
        Ok(store)
    }

    fn load_locked(&self) -> Result<([u8; 32], BrowsingStateData), VaultError> {
        let binding = profile_binding_string(&self.profile);
        match fs::symlink_metadata(&self.state_path) {
            Ok(md) => {
                if md.file_type().is_symlink() || !md.is_file() {
                    return Err(VaultError::IntegrityCheckFailed);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut salt = [0u8; 32];
                getrandom::fill(&mut salt).map_err(|_| VaultError::RngFailed)?;
                return Ok((
                    salt,
                    BrowsingStateData {
                        next_bookmark_id: 1,
                        bookmarks: Vec::new(),
                        history: VecDeque::new(),
                    },
                ));
            }
            Err(e) => return Err(VaultError::Io(e)),
        }
        let f = open_regular_nofollow(&self.state_path)?;
        let mut raw = Vec::new();
        f.take(MAX_STATE_FILE_BYTES + 1).read_to_end(&mut raw)?;
        if (raw.len() as u64) > MAX_STATE_FILE_BYTES {
            return Err(VaultError::QuotaExceeded);
        }
        let env: SignedStateEnvelope = serde_json::from_slice(&raw)?;
        if env.version != STATE_VERSION {
            return Err(VaultError::UnsupportedVersion(env.version));
        }
        if env.profile_binding != binding {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let salt_vec = hex::decode(&env.salt_hex).map_err(|_| VaultError::IntegrityCheckFailed)?;
        if salt_vec.len() != 32 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&salt_vec);
        let mut mac_key = self
            .master_key
            .derive_subkey(&salt, b"rb-storage-browsing-hmac-v1");
        let expected =
            compute_state_hmac(&mac_key, env.version, &binding, &env.salt_hex, &env.data);
        mac_key.zeroize();
        if !ct_eq(expected.as_bytes(), env.hmac_sha256_hex.as_bytes()) {
            return Err(VaultError::IntegrityCheckFailed);
        }
        Ok((salt, env.data))
    }

    fn persist_locked(&self, salt: &[u8; 32], data: &BrowsingStateData) -> Result<(), VaultError> {
        self.profile.verify_directory_identity()?;
        if data.bookmarks.len() > MAX_BOOKMARKS || data.history.len() > MAX_HISTORY_ENTRIES {
            return Err(VaultError::QuotaExceeded);
        }
        let binding = profile_binding_string(&self.profile);
        let salt_hex = hex::encode(salt);
        let mut mac_key = self
            .master_key
            .derive_subkey(salt, b"rb-storage-browsing-hmac-v1");
        let hmac_sha256_hex =
            compute_state_hmac(&mac_key, STATE_VERSION, &binding, &salt_hex, data);
        mac_key.zeroize();
        let env = SignedStateEnvelope {
            version: STATE_VERSION,
            profile_binding: binding,
            salt_hex,
            data: data.clone(),
            hmac_sha256_hex,
        };
        let bytes = serde_json::to_vec_pretty(&env)?;
        if (bytes.len() as u64) > MAX_STATE_FILE_BYTES {
            return Err(VaultError::QuotaExceeded);
        }
        write_file_atomic_0600(&self.state_path, &bytes)
    }

    pub fn snapshot(&self) -> Result<BrowsingStateData, VaultError> {
        let _lock = StorageLockGuard::acquire(&self.profile, ".browsing_state.lock")?;
        self.load_locked().map(|(_, d)| d)
    }

    pub fn add_bookmark(
        &self,
        url: &str,
        title: &str,
        folder: &str,
    ) -> Result<StoredBookmark, VaultError> {
        let (origin, sanitized_url) = sanitize_browsing_url(url)?;
        let _lock = StorageLockGuard::acquire(&self.profile, ".browsing_state.lock")?;
        let (salt, mut data) = self.load_locked()?;
        if data.bookmarks.len() >= MAX_BOOKMARKS {
            return Err(VaultError::QuotaExceeded);
        }
        let max_existing = data.bookmarks.iter().map(|b| b.id).max().unwrap_or(0);
        let id = data
            .next_bookmark_id
            .max(max_existing.saturating_add(1))
            .max(1);
        data.next_bookmark_id = id.saturating_add(1);
        let entry = StoredBookmark {
            id,
            origin,
            url: sanitized_url,
            title: sanitize_text(title, MAX_TITLE_BYTES),
            folder: sanitize_text(folder, MAX_FOLDER_BYTES),
        };
        data.bookmarks.push(entry.clone());
        self.persist_locked(&salt, &data)?;
        Ok(entry)
    }

    pub fn record_visit(&self, url: &str, title: &str) -> Result<StoredHistoryEntry, VaultError> {
        let (origin, sanitized_url) = sanitize_browsing_url(url)?;
        let _lock = StorageLockGuard::acquire(&self.profile, ".browsing_state.lock")?;
        let (salt, mut data) = self.load_locked()?;
        if data.history.len() >= MAX_HISTORY_ENTRIES {
            data.history.pop_front();
        }
        let entry = StoredHistoryEntry {
            origin,
            url: sanitized_url,
            title: sanitize_text(title, MAX_TITLE_BYTES),
        };
        data.history.push_back(entry.clone());
        self.persist_locked(&salt, &data)?;
        Ok(entry)
    }

    /// Privacy wipe: remove ALL history entries matching `origin`.
    pub fn clear_history_for_origin(&self, origin: &OriginKey) -> Result<usize, VaultError> {
        let _lock = StorageLockGuard::acquire(&self.profile, ".browsing_state.lock")?;
        let (salt, mut data) = self.load_locked()?;
        let before = data.history.len();
        data.history.retain(|h| h.origin != origin.as_str());
        let removed = before - data.history.len();
        if removed > 0 {
            self.persist_locked(&salt, &data)?;
        }
        Ok(removed)
    }

    /// Privacy wipe: clear ALL browsing history.
    pub fn clear_all_history(&self) -> Result<(), VaultError> {
        let _lock = StorageLockGuard::acquire(&self.profile, ".browsing_state.lock")?;
        let (salt, mut data) = self.load_locked()?;
        data.history.clear();
        self.persist_locked(&salt, &data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::ProfileKeyFileProvider;
    use rb_core::profile::ProfileManager;

    #[test]
    fn authenticates_bookmarks_sanitizes_history_secrets_and_wipes_by_origin() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = ProfileManager::new(tmp.path()).unwrap();

        let eph = mgr.open_or_create(ProfileKind::Ephemeral, "s1").unwrap();
        assert!(matches!(
            BrowsingStateStore::open(eph, &ProfileKeyFileProvider),
            Err(VaultError::ForbiddenProfileKind(ProfileKind::Ephemeral))
        ));

        let human = mgr.open_or_create(ProfileKind::Human, "h1").unwrap();
        let store = BrowsingStateStore::open(human.clone(), &ProfileKeyFileProvider).unwrap();

        let bm = store
            .add_bookmark(
                "https://user:pass@docs.example/page?token=supersecret#frag",
                "Docs",
                "Work",
            )
            .unwrap();
        assert!(!bm.url.contains("supersecret"));
        assert!(!bm.url.contains("pass"));

        store
            .record_visit("https://docs.example/a?api_key=leak123", "A")
            .unwrap();
        store.record_visit("https://other.example/b", "B").unwrap();
        let snap = store.snapshot().unwrap();
        assert_eq!(snap.history.len(), 2);
        assert!(!snap.history[0].url.contains("leak123"));

        let docs_origin = OriginKey::parse_https("https://docs.example/").unwrap();
        assert_eq!(store.clear_history_for_origin(&docs_origin).unwrap(), 1);
        assert_eq!(store.snapshot().unwrap().history.len(), 1);

        // Tampering with persisted state fails HMAC verification!
        let state_path = human.data_dir().join("browsing_state.json");
        let tampered = fs::read_to_string(&state_path)
            .unwrap()
            .replace("Docs", "Evil");
        fs::write(&state_path, tampered).unwrap();
        assert!(matches!(
            store.snapshot(),
            Err(VaultError::IntegrityCheckFailed)
        ));
    }
}
