use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vault_crypto::blob_hash;
use vault_protocol::{Account, Bytes, Emergency, Fixed, Hash, Id, OrgInvitation, User};

use crate::{Error, PasswordKind};

const ACCOUNT: &str = "account.json";
const PENDING: &str = "pending";
const FORMAT: u32 = 1;

/// The only file with state. It is always replaced as a whole.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Profile {
    format: u32,
    pub server: String,
    pub email: String,
    pub user_id: Id,
    pub device_id: Id,
    pub secret_key: Fixed<16>,
    pub level: u64,
    pub local_salt: Fixed<16>,
    /// The `account_key`, encrypted with the master password.
    pub local_wrap: Bytes,
    #[serde(default)]
    pub password_kind: PasswordKind,
    /// The `account_key`, encrypted with a key from the system's key store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quick_wrap: Option<Bytes>,
    /// [`State`], encrypted with the `account_key`.
    pub state: Bytes,
}

impl Profile {
    pub fn new(server: String, email: String, user_id: Id, device_id: Id) -> Self {
        Profile {
            format: FORMAT,
            server,
            email,
            user_id,
            device_id,
            secret_key: Fixed([0; 16]),
            level: 0,
            local_salt: Fixed([0; 16]),
            local_wrap: Bytes::default(),
            password_kind: PasswordKind::Master,
            quick_wrap: None,
            state: Bytes::default(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct State {
    pub token: Option<Hash>,
    /// The password of the account, if the user does not know it.
    #[serde(default)]
    pub account_password: Option<String>,
    /// Whether the server refused it. Nobody should lock the account by trying
    /// again and again.
    #[serde(default)]
    pub password_refused: bool,
    /// New credentials that the server may or may not have accepted.
    #[serde(default)]
    pub next_login: Option<NextLogin>,
    pub device_key: Bytes,
    /// The newest verified account.
    pub account: Account,
    pub vaults: BTreeMap<Hash, VaultData>,
    /// From the last sync.
    #[serde(default)]
    pub emergency: Emergency,
    /// Whether the server may have lost something that this device has.
    #[serde(default)]
    pub offer_files: bool,
    #[serde(default)]
    pub organizations: BTreeMap<Hash, OrgData>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct NextLogin {
    pub kind: PasswordKind,
    pub password: String,
    pub secret_key: Fixed<16>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct OrgData {
    pub genesis: Bytes,
    /// All verified states.
    pub states: Vec<Bytes>,
    pub approvals: Vec<Bytes>,
    /// From the last sync, like the following ones.
    pub users: Vec<User>,
    pub invitations: Vec<OrgInvitation>,
    pub proposal: Option<Bytes>,
    pub version: Option<Hash>,
    pub available: bool,
    #[serde(default)]
    pub login_required: bool,
    #[serde(default)]
    pub deactivated: Vec<Id>,
    #[serde(default)]
    pub expected: Vec<String>,
    #[serde(default)]
    pub provisioning: bool,
    /// Names of the people behind requests, by user, as verified with the
    /// identity provider. Missing if it could not be reached.
    #[serde(default)]
    pub logins: Option<BTreeMap<Id, String>>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct VaultData {
    pub genesis: Bytes,
    pub lists: Vec<Bytes>,
    /// The last verified manifest with its signature.
    pub manifest: Bytes,
    /// Payloads of all verified manifests.
    pub headers: Vec<Bytes>,
    pub item_list: Bytes,
    /// Vault keys by epoch.
    pub keys: BTreeMap<u64, Hash>,
    /// Encoded item list with local changes.
    pub working: Bytes,
    /// Whether the server still offers the vault.
    pub available: bool,
}

/// Directory with the data of one account. Only one process can change it.
pub(crate) struct Store {
    directory: PathBuf,
    /// Missing if the store was opened for reading.
    lock: Option<File>,
}

fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(options, 0o600);
    options
}

fn lock_path(directory: &Path) -> PathBuf {
    if cfg!(target_os = "ios") {
        // The directory is shared with the AutoFill extension, and iOS ends
        // apps that hold a lock there while they are suspended. The extension
        // only reads, so a lock inside of the app is enough.
        std::env::temp_dir().join("vault.lock")
    } else {
        directory.join("lock")
    }
}

fn hex(hash: &vault_state::Hash) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

impl Store {
    pub fn open(directory: &Path) -> Result<Store, Error> {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.recursive(true).create(directory.join("blobs"))?;
        let lock = private(OpenOptions::new().write(true).create(true).truncate(false))
            .open(lock_path(directory))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Error::InUse),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        Ok(Store {
            directory: directory.to_owned(),
            lock: Some(lock),
        })
    }

    /// Reads while another process may be changing the data. This can fail if a
    /// file is replaced in between.
    pub fn open_for_reading(directory: &Path) -> Store {
        Store {
            directory: directory.to_owned(),
            lock: None,
        }
    }

    pub fn is_writable(&self) -> bool {
        self.lock.is_some()
    }

    fn require_lock(&self) -> Result<(), Error> {
        if self.is_writable() {
            Ok(())
        } else {
            Err(Error::InUse)
        }
    }

    /// Writes to a temporary file first, so that a crash leaves either the old
    /// or the new contents.
    fn write(&self, path: &Path, contents: &[u8]) -> Result<(), Error> {
        self.require_lock()?;
        let temporary = self.directory.join("new.tmp");
        let mut file =
            private(OpenOptions::new().write(true).create(true).truncate(true)).open(&temporary)?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        Ok(())
    }

    pub fn profile_path(directory: &Path) -> PathBuf {
        directory.join(ACCOUNT)
    }

    pub fn has_profile(&self) -> bool {
        Self::profile_path(&self.directory).exists()
    }

    pub fn load(&self) -> Result<Profile, Error> {
        let contents = match fs::read(self.directory.join(ACCOUNT)) {
            Ok(contents) => contents,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Error::NoAccount),
            Err(e) => return Err(e.into()),
        };
        let profile: Profile =
            serde_json::from_slice(&contents).map_err(|_| Error::DamagedStorage)?;
        if profile.format != FORMAT {
            return Err(Error::DamagedStorage);
        }
        Ok(profile)
    }

    pub fn save(&self, profile: &Profile) -> Result<(), Error> {
        let contents = serde_json::to_vec(profile).map_err(|_| Error::DamagedStorage)?;
        self.write(&self.directory.join(ACCOUNT), &contents)?;
        // Makes the renamed files durable as well.
        #[cfg(unix)]
        for directory in [self.directory.join("blobs"), self.directory.clone()] {
            File::open(directory)?.sync_all()?;
        }
        Ok(())
    }

    /// Removes all data of the account.
    pub fn clear(&self) -> Result<(), Error> {
        self.require_lock()?;
        match fs::remove_file(self.directory.join(ACCOUNT)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        for (path, _) in self.pending()? {
            fs::remove_file(path)?;
        }
        self.retain_blobs(&HashSet::new())
    }

    /// Leaves an encrypted item for the process that holds the lock. This is
    /// the only thing that can be written without it.
    pub fn put_pending(&self, contents: &[u8]) -> Result<(), Error> {
        let directory = self.directory.join(PENDING);
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.recursive(true).create(&directory)?;
        let name = hex(&vault_crypto::random()?);
        let temporary = directory.join(format!("{name}.tmp"));
        let mut file = private(OpenOptions::new().write(true).create_new(true)).open(&temporary)?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temporary, directory.join(name))?;
        #[cfg(unix)]
        File::open(&directory)?.sync_all()?;
        Ok(())
    }

    /// Contents and paths of all files from [`Self::put_pending`].
    pub fn pending(&self) -> Result<Vec<(PathBuf, Vec<u8>)>, Error> {
        let entries = match fs::read_dir(self.directory.join(PENDING)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            entries => entries?,
        };
        let mut files = Vec::new();
        for entry in entries {
            let path = entry?.path();
            if path.extension().is_some() {
                continue;
            }
            match fs::read(&path) {
                Ok(contents) => files.push((path, contents)),
                // The other process has just taken it.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(files)
    }

    pub fn remove_pending(&self, path: &Path) -> Result<(), Error> {
        self.require_lock()?;
        Ok(fs::remove_file(path)?)
    }

    fn blob_path(&self, hash: &vault_state::Hash) -> PathBuf {
        self.directory.join("blobs").join(hex(hash))
    }

    pub fn has_blob(&self, hash: &vault_state::Hash) -> bool {
        self.blob_path(hash).exists()
    }

    pub fn blob(&self, hash: &vault_state::Hash) -> Result<Vec<u8>, Error> {
        let blob = fs::read(self.blob_path(hash))?;
        if blob_hash(&blob) == *hash {
            Ok(blob)
        } else {
            Err(Error::DamagedStorage)
        }
    }

    pub fn put_blob(&self, blob: &[u8]) -> Result<vault_state::Hash, Error> {
        let hash = blob_hash(blob);
        if !self.has_blob(&hash) {
            self.write(&self.blob_path(&hash), blob)?;
        }
        Ok(hash)
    }

    pub fn retain_blobs(&self, keep: &HashSet<vault_state::Hash>) -> Result<(), Error> {
        self.require_lock()?;
        let keep: HashSet<String> = keep.iter().map(hex).collect();
        for entry in fs::read_dir(self.directory.join("blobs"))? {
            let entry = entry?;
            if !keep.contains(entry.file_name().to_string_lossy().as_ref()) {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }
}
