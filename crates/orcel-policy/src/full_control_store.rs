//! SG-000095 protected Full User authority store.
//!
//! The store is local-only policy state. It never exposes grant material to
//! MCP, donor, relay, browser, or remote callers. The persisted lease is
//! authenticated with a per-install 256-bit key kept under Orcel protected
//! state. Missing, corrupt, or mismatched state fails closed.

use crate::full_control::{
    check_full_control, issue_full_control, AuthorityContext, AuthorityMode, ElevationState,
    ExecutorClass, FullControlLease, FullControlLeaseRequest, LocalGrantProof,
};
use crate::{PolicyError, POLICY_REVISION};
use orcel_contracts::FailureCode;
use orcel_platform::{files, paths, PlatformError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub const AUTHORITY_STORE_SCHEMA: &str = "orcel-full-control-store/1";
pub const AUTHORITY_KEY_BYTES: usize = 32;
pub const INITIAL_AUTHORITY_EPOCH: u64 = 1;
const KEY_FILE_NAME: &str = "authority.key";
const STORE_FILE_NAME: &str = "full_control.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredBody {
    schema: String,
    authority_epoch: u64,
    lease: Option<FullControlLease>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredEnvelope {
    body: StoredBody,
    mac: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityStatus {
    pub authority_epoch: u64,
    pub lease: Option<FullControlLease>,
}

fn invalid(message: impl Into<String>) -> PolicyError {
    PolicyError {
        code: FailureCode::InvalidRequest,
        message: message.into(),
    }
}

fn denied(message: impl Into<String>) -> PolicyError {
    PolicyError {
        code: FailureCode::CapabilityDenied,
        message: message.into(),
    }
}

fn unavailable(message: impl Into<String>) -> PolicyError {
    PolicyError {
        code: FailureCode::ProviderUnavailable,
        message: message.into(),
    }
}

pub fn authority_dir(root: &Path) -> PathBuf {
    orcel_platform::stores::AUTHORITY.path(root)
}

pub fn authority_key_path(root: &Path) -> PathBuf {
    authority_dir(root).join(KEY_FILE_NAME)
}

pub fn authority_store_path(root: &Path) -> PathBuf {
    authority_dir(root).join(STORE_FILE_NAME)
}

/// The authority directory under the private per-user Orcel state root
/// (XP-01B). Fails closed when the root cannot be resolved or is not
/// private; it never falls back to the shared temp directory.
pub fn default_authority_dir() -> Result<PathBuf, PolicyError> {
    default_authority_dir_from(&|name| std::env::var_os(name))
}

/// [`default_authority_dir`] with the environment read through `lookup`.
pub fn default_authority_dir_from(
    lookup: &dyn Fn(&str) -> Option<OsString>,
) -> Result<PathBuf, PolicyError> {
    let root = paths::state_root_from(lookup).map_err(state_unavailable)?;
    paths::ensure_private_dir(&root).map_err(state_unavailable)?;
    Ok(authority_dir(&root))
}

pub fn default_key_path() -> Result<PathBuf, PolicyError> {
    Ok(default_authority_dir()?.join(KEY_FILE_NAME))
}

pub fn default_store_path() -> Result<PathBuf, PolicyError> {
    Ok(default_authority_dir()?.join(STORE_FILE_NAME))
}

fn state_unavailable(error: PlatformError) -> PolicyError {
    unavailable(format!("Full User authority state is unavailable: {error}"))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

fn hmac_sha256(key: &[u8; AUTHORITY_KEY_BYTES], body: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for (index, byte) in key.iter().enumerate() {
        ipad[index] ^= *byte;
        opad[index] ^= *byte;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(body);
    let inner = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner);
    outer.finalize().into()
}

fn body_mac(key: &[u8; AUTHORITY_KEY_BYTES], body: &StoredBody) -> Result<String, PolicyError> {
    let bytes = serde_json::to_vec(body)
        .map_err(|error| invalid(format!("serialize full-control state: {error}")))?;
    Ok(hex_lower(&hmac_sha256(key, &bytes)))
}

pub fn derive_device_id(key: &[u8; AUTHORITY_KEY_BYTES]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"orcel/sg000095/local-device/v1");
    hasher.update(key);
    let digest = hex_lower(&hasher.finalize());
    format!("device-local-{}", &digest[..32])
}

fn validate_key(key: &[u8; AUTHORITY_KEY_BYTES]) -> Result<(), PolicyError> {
    if key.iter().all(|byte| *byte == 0) {
        return Err(denied("full-control authority key is invalid"));
    }
    Ok(())
}

/// Reads a Full User state file through [`files::read_private`]: never
/// through a link at its name, and only when its owner alone can use it
/// (mode exactly 0600 on Unix, an owner-only DACL on Windows). `Ok(None)`
/// when nothing is there; a link, a FIFO or a file others can use is
/// refused, never read.
fn read_state_file(path: &Path, what: &str) -> Result<Option<Vec<u8>>, PolicyError> {
    match files::read_private(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => Err(denied(format!(
            "{what} is not private, so it was not used: {error}. {NOT_PRIVATE_RECOVERY}"
        ))),
        Err(error) => Err(unavailable(format!("read {what}: {error}"))),
    }
}

/// What a person does when the authority key or store is refused as not
/// private (#883 review). Desktop control stays off (Safe) until then.
pub const NOT_PRIVATE_RECOVERY: &str = "Desktop control stays Safe. To recover, run `orcel full-control grant`, which resets the authority folder to owner-only and asks for your approval again, or reinstall Orcel; on macOS, `chmod 600` the file. A link, a file with a second name, or a file owned by another account is not repaired by either: remove it, or repair its owner, by hand";

/// How long [`ensure_key`] waits for a key another process is creating to
/// finish: [`files::write_private_new`] can leave it with two names for a
/// moment, which [`files::read_private`] refuses.
const KEY_RACE_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// [`read_key`] for a creator that lost the race to another: while the
/// winner's key still has its temporary second name, wait for it.
fn read_raced_key(path: &Path) -> Result<[u8; AUTHORITY_KEY_BYTES], PolicyError> {
    let deadline = std::time::Instant::now() + KEY_RACE_WAIT;
    loop {
        match read_key(path) {
            Err(error)
                if error.message.contains(files::SECOND_NAME_REASON)
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            other => return other,
        }
    }
}

pub fn read_key(path: &Path) -> Result<[u8; AUTHORITY_KEY_BYTES], PolicyError> {
    read_key_if_present(path)?
        .ok_or_else(|| unavailable("read full-control authority key: it does not exist"))
}

/// [`read_key`], with `Ok(None)` when no key exists. A link or a file
/// others can use at the key's name is refused, not taken for "no key".
pub fn read_key_if_present(path: &Path) -> Result<Option<[u8; AUTHORITY_KEY_BYTES]>, PolicyError> {
    let Some(bytes) = read_state_file(path, "full-control authority key")? else {
        return Ok(None);
    };
    if bytes.len() != AUTHORITY_KEY_BYTES {
        return Err(denied("full-control authority key has an invalid length"));
    }
    let mut key = [0u8; AUTHORITY_KEY_BYTES];
    key.copy_from_slice(&bytes);
    validate_key(&key)?;
    Ok(Some(key))
}

#[cfg(windows)]
fn random_key() -> Result<[u8; AUTHORITY_KEY_BYTES], PolicyError> {
    use windows_sys::Win32::Security::Cryptography::{
        BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    };
    let mut key = [0u8; AUTHORITY_KEY_BYTES];
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            key.as_mut_ptr(),
            key.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(unavailable(
            "Windows CSPRNG could not create the full-control authority key",
        ));
    }
    validate_key(&key)?;
    Ok(key)
}

/// MAC-M2-01: the macOS authority key comes from `getentropy(2)`, the
/// kernel CSPRNG (at most 256 bytes per call; the key is 32).
#[cfg(target_os = "macos")]
fn random_key() -> Result<[u8; AUTHORITY_KEY_BYTES], PolicyError> {
    let mut key = [0u8; AUTHORITY_KEY_BYTES];
    // SAFETY: `key` is a live, writable buffer of exactly the length passed,
    // which is within getentropy's 256-byte limit.
    let status = unsafe { libc::getentropy(key.as_mut_ptr().cast(), key.len()) };
    if status != 0 {
        return Err(unavailable(format!(
            "macOS getentropy could not create the full-control authority key: {}",
            std::io::Error::last_os_error()
        )));
    }
    validate_key(&key)?;
    Ok(key)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn random_key() -> Result<[u8; AUTHORITY_KEY_BYTES], PolicyError> {
    Err(unavailable(
        "full-control authority key creation is available only on Windows and macOS",
    ))
}

pub fn ensure_key(path: &Path) -> Result<[u8; AUTHORITY_KEY_BYTES], PolicyError> {
    match read_key_if_present(path) {
        Ok(Some(key)) => return Ok(key),
        Ok(None) => {}
        // Another process is creating the key right now.
        Err(error) if error.message.contains(files::SECOND_NAME_REASON) => {
            return read_raced_key(path)
        }
        Err(error) => return Err(error),
    }
    let key = random_key()?;
    let parent = path
        .parent()
        .ok_or_else(|| invalid("full-control authority key path has no parent"))?;
    std::fs::create_dir_all(parent).map_err(|error| {
        unavailable(format!("create full-control authority directory: {error}"))
    })?;
    // #358 item 4: never replace a key another process created meanwhile;
    // whoever loses the race adopts the winner's key.
    match files::write_private_new(path, &key) {
        Ok(()) => Ok(key),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => read_raced_key(path),
        Err(error) => Err(unavailable(format!(
            "install full-control authority key: {error}"
        ))),
    }
}

fn initial_status() -> AuthorityStatus {
    AuthorityStatus {
        authority_epoch: INITIAL_AUTHORITY_EPOCH,
        lease: None,
    }
}

pub fn load_store(
    path: &Path,
    key: &[u8; AUTHORITY_KEY_BYTES],
) -> Result<AuthorityStatus, PolicyError> {
    validate_key(key)?;
    let Some(bytes) = read_state_file(path, "full-control authority state")? else {
        return Ok(initial_status());
    };
    let stored: StoredEnvelope = serde_json::from_slice(&bytes)
        .map_err(|_| denied("full-control authority state is corrupt"))?;
    if stored.body.schema != AUTHORITY_STORE_SCHEMA || stored.body.authority_epoch == 0 {
        return Err(denied(
            "full-control authority state schema or epoch is invalid",
        ));
    }
    let expected = body_mac(key, &stored.body)?;
    if !constant_time_eq(expected.as_bytes(), stored.mac.as_bytes()) {
        return Err(denied("full-control authority state authentication failed"));
    }
    if let Some(lease) = &stored.body.lease {
        if lease.authority_epoch != stored.body.authority_epoch {
            return Err(denied(
                "full-control lease epoch does not match the authority store",
            ));
        }
    }
    Ok(AuthorityStatus {
        authority_epoch: stored.body.authority_epoch,
        lease: stored.body.lease,
    })
}

pub fn save_store(
    path: &Path,
    key: &[u8; AUTHORITY_KEY_BYTES],
    status: &AuthorityStatus,
) -> Result<(), PolicyError> {
    validate_key(key)?;
    if status.authority_epoch == 0 {
        return Err(invalid("authority epoch must be non-zero"));
    }
    if let Some(lease) = &status.lease {
        if lease.authority_epoch != status.authority_epoch {
            return Err(invalid(
                "full-control lease epoch does not match authority state",
            ));
        }
    }
    let body = StoredBody {
        schema: AUTHORITY_STORE_SCHEMA.into(),
        authority_epoch: status.authority_epoch,
        lease: status.lease.clone(),
    };
    let envelope = StoredEnvelope {
        mac: body_mac(key, &body)?,
        body,
    };
    let bytes = serde_json::to_vec_pretty(&envelope)
        .map_err(|error| invalid(format!("serialize full-control authority state: {error}")))?;
    let parent = path
        .parent()
        .ok_or_else(|| invalid("full-control authority state path has no parent"))?;
    std::fs::create_dir_all(parent).map_err(|error| {
        unavailable(format!("create full-control authority directory: {error}"))
    })?;
    files::write_private_atomic(path, &bytes)
        .map_err(|error| unavailable(format!("write full-control authority state: {error}")))
}

fn advance_epoch(value: u64) -> Result<u64, PolicyError> {
    value
        .checked_add(1)
        .ok_or_else(|| invalid("full-control authority epoch overflow"))
}

/// The store's own lock, held for one read-modify-write and released when dropped,
/// including when the process dies. Every change to the store takes it, so a revoke and a
/// grant can't interleave and lose one of the two. It is held for microseconds, never across
/// a person's approval, so a revoke never waits behind a Windows Hello prompt.
struct StoreLock {
    _file: std::fs::File,
}

/// How long a change waits for another change to the store to finish.
const STORE_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

fn lock_store(path: &Path) -> Result<StoreLock, PolicyError> {
    let file_name = path
        .file_name()
        .ok_or_else(|| invalid("full-control authority state path has no file name"))?;
    let mut lock_name = file_name.to_os_string();
    lock_name.push(".lock");
    let lock_path = path.with_file_name(lock_name);
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            unavailable(format!("create full-control authority directory: {error}"))
        })?;
    }
    let deadline = std::time::Instant::now() + STORE_LOCK_WAIT;
    loop {
        if let Some(file) = try_lock_file(&lock_path)? {
            return Ok(StoreLock { _file: file });
        }
        if std::time::Instant::now() >= deadline {
            return Err(unavailable(
                "full-control authority state is busy with another change; try again",
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Windows: an open that shares nothing, so a second open fails with a sharing violation
/// until this handle closes.
#[cfg(windows)]
fn try_lock_file(path: &Path) -> Result<Option<std::fs::File>, PolicyError> {
    use std::os::windows::fs::OpenOptionsExt;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(path)
    {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => Ok(None),
        Err(error) => Err(unavailable(format!(
            "lock full-control authority state: {error}"
        ))),
    }
}

/// Unix: an exclusive advisory `flock` on an owner-only lock file, never
/// opened through a link at its name.
#[cfg(unix)]
fn try_lock_file(path: &Path) -> Result<Option<std::fs::File>, PolicyError> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| unavailable(format!("lock full-control authority state: {error}")))?;
    match paths::try_lock_exclusive(&file) {
        Ok(true) => Ok(Some(file)),
        Ok(false) => Ok(None),
        Err(error) => Err(unavailable(format!(
            "lock full-control authority state: {error}"
        ))),
    }
}

/// Authority-reducing invalidation used on runtime restart and emergency stop.
pub fn invalidate(path: &Path, key: &[u8; AUTHORITY_KEY_BYTES]) -> Result<u64, PolicyError> {
    let _lock = lock_store(path)?;
    let current = load_store(path, key)?;
    let epoch = advance_epoch(current.authority_epoch)?;
    save_store(
        path,
        key,
        &AuthorityStatus {
            authority_epoch: epoch,
            lease: None,
        },
    )?;
    Ok(epoch)
}

/// Grants without checking the epoch a person approved at. Production grants use
/// [`grant_local_at_epoch`], so a revoke made while the approval prompt was open isn't
/// overwritten; this form is for tests and for callers that hold no approval prompt open.
#[allow(clippy::too_many_arguments)]
pub fn grant_local(
    path: &Path,
    key: &[u8; AUTHORITY_KEY_BYTES],
    mode: AuthorityMode,
    duration_ms: u64,
    windows_user_sid: String,
    logon_session_id: u64,
    orcel_session_id: String,
    now_ms: u64,
) -> Result<FullControlLease, PolicyError> {
    grant(
        path,
        key,
        None,
        mode,
        duration_ms,
        windows_user_sid,
        logon_session_id,
        orcel_session_id,
        now_ms,
    )
}

/// [`grant_local`] for a grant a person approved after reading the store at
/// `approved_at_epoch`: it is refused if anything changed the epoch since, such as a revoke,
/// an emergency stop or a runtime restart while the approval prompt was open. Without this,
/// a grant approved slowly would overwrite a revoke made in the meantime.
#[allow(clippy::too_many_arguments)]
pub fn grant_local_at_epoch(
    path: &Path,
    key: &[u8; AUTHORITY_KEY_BYTES],
    approved_at_epoch: u64,
    mode: AuthorityMode,
    duration_ms: u64,
    windows_user_sid: String,
    logon_session_id: u64,
    orcel_session_id: String,
    now_ms: u64,
) -> Result<FullControlLease, PolicyError> {
    grant(
        path,
        key,
        Some(approved_at_epoch),
        mode,
        duration_ms,
        windows_user_sid,
        logon_session_id,
        orcel_session_id,
        now_ms,
    )
}

#[allow(clippy::too_many_arguments)]
fn grant(
    path: &Path,
    key: &[u8; AUTHORITY_KEY_BYTES],
    approved_at_epoch: Option<u64>,
    mode: AuthorityMode,
    duration_ms: u64,
    windows_user_sid: String,
    logon_session_id: u64,
    orcel_session_id: String,
    now_ms: u64,
) -> Result<FullControlLease, PolicyError> {
    if mode != AuthorityMode::FullUser {
        return Err(denied(
            "SG-000095 grants DesktopInput only under Full User; Full Admin remains successor-only",
        ));
    }
    let _lock = lock_store(path)?;
    let current = load_store(path, key)?;
    if let Some(approved) = approved_at_epoch {
        if current.authority_epoch != approved {
            return Err(denied(
                "desktop control was revoked or reset while this grant was being approved; nothing was granted, request it again",
            ));
        }
    }
    let authority_epoch = advance_epoch(current.authority_epoch)?;
    let proof = LocalGrantProof::from_secret(*key)?;
    let request = FullControlLeaseRequest {
        mode,
        windows_user_sid,
        logon_session_id,
        device_id: derive_device_id(key),
        orcel_session_id,
        policy_revision: POLICY_REVISION.into(),
        authority_epoch,
        issued_at_ms: now_ms,
        duration_ms,
    };
    let lease = issue_full_control(&proof, request)?;
    save_store(
        path,
        key,
        &AuthorityStatus {
            authority_epoch,
            lease: Some(lease.clone()),
        },
    )?;
    Ok(lease)
}

pub fn revoke(path: &Path, key: &[u8; AUTHORITY_KEY_BYTES]) -> Result<u64, PolicyError> {
    invalidate(path, key)
}

pub fn revoke_default_if_present() -> Result<Option<u64>, PolicyError> {
    let dir = default_authority_dir()?;
    let Some(key) = read_key_if_present(&dir.join(KEY_FILE_NAME))? else {
        return Ok(None);
    };
    revoke(&dir.join(STORE_FILE_NAME), &key).map(Some)
}

pub fn check_desktop_input(
    path: &Path,
    key: &[u8; AUTHORITY_KEY_BYTES],
    windows_user_sid: &str,
    logon_session_id: u64,
    orcel_session_id: &str,
    now_ms: u64,
) -> Result<FullControlLease, PolicyError> {
    let status = load_store(path, key)?;
    let lease = status.lease.ok_or_else(|| {
        denied("Safe mode has no DesktopInput authority; grant Full User locally")
    })?;
    if !crate::full_control::executor_enabled_now(lease.mode, ExecutorClass::DesktopInput) {
        return Err(denied(
            "the active authority mode does not permit DesktopInput",
        ));
    }
    let device_id = derive_device_id(key);
    let context = AuthorityContext {
        windows_user_sid,
        logon_session_id,
        device_id: &device_id,
        orcel_session_id,
        policy_revision: POLICY_REVISION,
        authority_epoch: status.authority_epoch,
        now_ms,
        elevation_state: ElevationState::Standard,
        elevation_proof_id: None,
    };
    check_full_control(&lease, &context)?;
    Ok(lease)
}

/// The owner pid and creation time a runtime session id names
/// (`orcel-session-<pid>-<creation:016x>-<32 hex nonce>`).
fn parse_runtime_session(session_id: &str) -> Result<(u32, u64), PolicyError> {
    let rest = session_id
        .strip_prefix("orcel-session-")
        .ok_or_else(|| denied("Orcel runtime session binding is malformed"))?;
    let mut parts = rest.splitn(3, '-');
    let pid = parts
        .next()
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|value| *value != 0)
        .ok_or_else(|| denied("Orcel runtime session owner PID is malformed"))?;
    let creation = parts
        .next()
        .and_then(|value| u64::from_str_radix(value, 16).ok())
        .filter(|value| *value != 0)
        .ok_or_else(|| denied("Orcel runtime session creation time is malformed"))?;
    parts
        .next()
        .filter(|value| {
            value.len() == 32
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .ok_or_else(|| denied("Orcel runtime session nonce is malformed"))?;
    Ok((pid, creation))
}

/// MAC-M2-01: the runtime session's owner must still be the same process
/// instance: its pid with the start time (`proc_pidinfo` `pbi_start`, in
/// microseconds since the epoch) the session id recorded, so a reused pid
/// or an exited owner voids the session, as on Windows.
#[cfg(target_os = "macos")]
pub fn validate_runtime_session(session_id: &str) -> Result<(), PolicyError> {
    let (pid, creation) = parse_runtime_session(session_id)?;
    match orcel_platform::process::start_generation(pid) {
        Ok(observed) if observed.generation == creation => Ok(()),
        Ok(_) => Err(denied(
            "Orcel runtime session owner PID was reused; the lease is stale",
        )),
        Err(PlatformError::ProcessGone(_)) => {
            Err(denied("Orcel runtime session owner is no longer running"))
        }
        Err(_) => Err(unavailable(
            "Orcel runtime session owner identity could not be verified",
        )),
    }
}

#[cfg(windows)]
pub fn validate_runtime_session(session_id: &str) -> Result<(), PolicyError> {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE,
    };

    let (pid, creation) = parse_runtime_session(session_id)?;

    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if handle == 0 {
        return Err(denied("Orcel runtime session owner is no longer running"));
    }
    struct Handle(isize);
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }
    let handle = Handle(handle);
    if unsafe { WaitForSingleObject(handle.0, 0) } != WAIT_TIMEOUT {
        return Err(denied("Orcel runtime session owner already exited"));
    }
    let mut created = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit = created;
    let mut kernel = created;
    let mut user = created;
    if unsafe { GetProcessTimes(handle.0, &mut created, &mut exit, &mut kernel, &mut user) } == 0 {
        return Err(unavailable(
            "Orcel runtime session owner identity could not be verified",
        ));
    }
    let observed = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    if observed != creation {
        return Err(denied(
            "Orcel runtime session owner PID was reused; the lease is stale",
        ));
    }
    Ok(())
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn validate_runtime_session(session_id: &str) -> Result<(), PolicyError> {
    parse_runtime_session(session_id)?;
    Err(unavailable(
        "Orcel runtime session validation is available only on Windows and macOS",
    ))
}

/// The DesktopInput check orceld's desktop path uses. It binds the Windows
/// identity only: on macOS desktop input through orceld stays refused until
/// it is wired under the macOS lease (MAC-M3-02), even when a macOS lease
/// (MAC-M2-01) is in force.
pub fn check_current_desktop_input() -> Result<FullControlLease, PolicyError> {
    let identity = crate::full_control::current_windows_identity()?;
    let session_id = std::env::var("ORCEL_ORCEL_SESSION_ID")
        .map_err(|_| denied("DesktopInput requires an active Orcel runtime session binding"))?;
    validate_runtime_session(&session_id)?;
    let dir = default_authority_dir()?;
    let key = read_key(&dir.join(KEY_FILE_NAME))?;
    check_desktop_input(
        &dir.join(STORE_FILE_NAME),
        &key,
        &identity.windows_user_sid,
        identity.logon_session_id,
        &session_id,
        orcel_approval::now_ms(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("orcel-full-control-{label}-{}", std::process::id()))
    }

    fn key() -> [u8; 32] {
        [0xA5; 32]
    }

    #[test]
    fn runtime_session_ids_parse_exactly() {
        let nonce = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            parse_runtime_session(&format!("orcel-session-42-0000000000001234-{nonce}")).unwrap(),
            (42, 0x1234)
        );
        for bad in [
            format!("orcel-session-0-0000000000001234-{nonce}"),
            format!("orcel-session-42-0000000000000000-{nonce}"),
            format!("orcel-session-42-0000000000001234-{}", &nonce[1..]),
            format!("orcel-session-42-0000000000001234-{}", nonce.to_uppercase()),
            format!("session-42-0000000000001234-{nonce}"),
            "orcel-session-test".to_owned(),
        ] {
            let error = parse_runtime_session(&bad).unwrap_err();
            assert_eq!(error.code, FailureCode::CapabilityDenied, "{bad}");
        }
    }

    /// MAC-M2-01: on macOS the key comes from getentropy, is 32 non-zero
    /// bytes in an owner-only file, and is created once.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_key_comes_from_getentropy_and_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp("mac-key");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(KEY_FILE_NAME);
        let first = ensure_key(&path).unwrap();
        assert!(first.iter().any(|byte| *byte != 0));
        assert_eq!(ensure_key(&path).unwrap(), first);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600, "key mode {mode:o}");
        let other = dir.join("other.key");
        assert_ne!(ensure_key(&other).unwrap(), first);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// MAC-M2-01: a runtime session names a live process instance; the
    /// current process validates, a recycled start time and an exited owner
    /// do not.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_runtime_session_binds_the_live_owner_instance() {
        let nonce = "0123456789abcdef0123456789abcdef";
        let me = orcel_platform::process::current_instance().unwrap();
        let live = format!("orcel-session-{}-{:016x}-{nonce}", me.pid, me.generation);
        validate_runtime_session(&live).unwrap();
        let drifted = format!(
            "orcel-session-{}-{:016x}-{nonce}",
            me.pid,
            me.generation + 1
        );
        assert_eq!(
            validate_runtime_session(&drifted).unwrap_err().code,
            FailureCode::CapabilityDenied
        );
        // An exited owner: the child's real start time is read while it
        // runs, and the id validates; once the child is reaped the same id
        // is refused as no longer running, not as a reused pid.
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let child_pid = child.id();
        let child_gen = orcel_platform::process::start_generation(child_pid)
            .expect("the running child's start time")
            .generation;
        let gone = format!("orcel-session-{child_pid}-{child_gen:016x}-{nonce}");
        validate_runtime_session(&gone).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        let error = validate_runtime_session(&gone).unwrap_err();
        assert_eq!(error.code, FailureCode::CapabilityDenied);
        assert!(
            error.message.contains("no longer running"),
            "{}",
            error.message
        );
    }

    /// #358 item 4: processes racing to create the authority key all end up
    /// with the one key on disk; none overwrites another's.
    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn concurrent_key_creation_yields_one_key() {
        let dir = temp("key-race");
        std::fs::create_dir_all(&dir).unwrap();
        for round in 0..10 {
            let path = dir.join(format!("authority-{round}.key"));
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
            let keys: Vec<_> = (0..8)
                .map(|_| {
                    let path = path.clone();
                    let barrier = barrier.clone();
                    std::thread::spawn(move || {
                        barrier.wait();
                        ensure_key(&path).unwrap()
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .collect();
            let on_disk = read_key(&path).unwrap();
            assert!(keys.iter().all(|key| *key == on_disk), "round {round}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_state_is_safe_and_grant_is_exactly_bound() {
        let dir = temp("grant");
        let path = dir.join("state.json");
        let key = key();
        let initial = load_store(&path, &key).unwrap();
        assert_eq!(initial.authority_epoch, 1);
        assert!(initial.lease.is_none());
        assert!(check_desktop_input(&path, &key, "S-1-5-21-1", 42, "session-a", 10).is_err());
        let lease = grant_local(
            &path,
            &key,
            AuthorityMode::FullUser,
            60_000,
            "S-1-5-21-1".into(),
            42,
            "session-a".into(),
            1_000,
        )
        .unwrap();
        assert_eq!(lease.authority_epoch, 2);
        assert!(check_desktop_input(&path, &key, "S-1-5-21-1", 42, "session-a", 2_000).is_ok());
        assert!(check_desktop_input(&path, &key, "S-1-5-21-2", 42, "session-a", 2_000).is_err());
        assert!(check_desktop_input(&path, &key, "S-1-5-21-1", 43, "session-a", 2_000).is_err());
        assert!(check_desktop_input(&path, &key, "S-1-5-21-1", 42, "session-b", 2_000).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn revoke_expiry_and_new_epoch_fail_closed() {
        let dir = temp("revoke");
        let path = dir.join("state.json");
        let key = key();
        grant_local(
            &path,
            &key,
            AuthorityMode::FullUser,
            60_000,
            "S-1-5-21-1".into(),
            42,
            "session-a".into(),
            1_000,
        )
        .unwrap();
        assert!(check_desktop_input(&path, &key, "S-1-5-21-1", 42, "session-a", 61_000).is_err());
        let epoch = revoke(&path, &key).unwrap();
        assert_eq!(epoch, 3);
        assert!(check_desktop_input(&path, &key, "S-1-5-21-1", 42, "session-a", 2_000).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A grant approved after a revoke must not undo it: the grant read the store before
    /// its approval prompt, a revoke advanced the epoch meanwhile, so the grant is refused
    /// and the store keeps the revoke.
    #[test]
    fn a_grant_approved_after_a_revoke_is_refused() {
        let dir = temp("revoke-race");
        let path = dir.join("state.json");
        let key = key();
        let approved_at = load_store(&path, &key).unwrap().authority_epoch;
        let revoked = revoke(&path, &key).unwrap();
        let refused = grant_local_at_epoch(
            &path,
            &key,
            approved_at,
            AuthorityMode::FullUser,
            60_000,
            "S-1-5-21-1".into(),
            42,
            "session-a".into(),
            1_000,
        );
        assert_eq!(
            refused.map(|_| ()).map_err(|error| error.code),
            Err(FailureCode::CapabilityDenied)
        );
        let status = load_store(&path, &key).unwrap();
        assert_eq!(status.authority_epoch, revoked);
        assert!(status.lease.is_none());
        // Approved at the current epoch, the same grant goes through.
        let lease = grant_local_at_epoch(
            &path,
            &key,
            revoked,
            AuthorityMode::FullUser,
            60_000,
            "S-1-5-21-1".into(),
            42,
            "session-a".into(),
            1_000,
        )
        .unwrap();
        assert_eq!(lease.authority_epoch, revoked + 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Changes to the store hold its lock, so concurrent revokes lose no update: each one
    /// advances the epoch.
    #[test]
    fn concurrent_revokes_each_advance_the_epoch() {
        let dir = temp("revoke-concurrent");
        let path = dir.join("state.json");
        let key = key();
        let start = load_store(&path, &key).unwrap().authority_epoch;
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || revoke(&path, &key).unwrap())
            })
            .collect();
        let mut epochs: Vec<u64> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        epochs.sort_unstable();
        assert_eq!(epochs, (start + 1..=start + 8).collect::<Vec<_>>());
        assert_eq!(load_store(&path, &key).unwrap().authority_epoch, start + 8);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tamper_and_wrong_key_are_denied() {
        let dir = temp("tamper");
        let path = dir.join("state.json");
        let key = key();
        grant_local(
            &path,
            &key,
            AuthorityMode::FullUser,
            60_000,
            "S-1-5-21-1".into(),
            42,
            "session-a".into(),
            1_000,
        )
        .unwrap();
        assert!(load_store(&path, &[0x5A; 32]).is_err());
        let mut bytes = std::fs::read(&path).unwrap();
        let index = bytes.iter().position(|byte| *byte == b'2').unwrap_or(0);
        bytes[index] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(load_store(&path, &key).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// MAC-M2-01 review: a link at the key's or the store's name, or a
    /// store others can read, is refused on every path (status, check,
    /// revoke, grant), never followed, and the file it names is untouched.
    #[cfg(unix)]
    #[test]
    fn linked_or_shared_state_files_are_refused_on_every_path() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp("links");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = key();
        let elsewhere = dir.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let real_store = elsewhere.join("state.json");
        grant_local(
            &real_store,
            &key,
            AuthorityMode::FullUser,
            60_000,
            "S-1-5-21-1".into(),
            42,
            "session-a".into(),
            1_000,
        )
        .unwrap();
        let real_key = elsewhere.join("authority.key");
        files::write_private_atomic(&real_key, &key).unwrap();
        let before = std::fs::read(&real_store).unwrap();

        let store = dir.join("state.json");
        std::os::unix::fs::symlink(&real_store, &store).unwrap();
        let key_path = dir.join("authority.key");
        std::os::unix::fs::symlink(&real_key, &key_path).unwrap();
        let denied_code = |result: Result<(), PolicyError>| result.unwrap_err().code;
        assert_eq!(
            denied_code(load_store(&store, &key).map(|_| ())),
            FailureCode::CapabilityDenied
        );
        assert_eq!(
            denied_code(
                check_desktop_input(&store, &key, "S-1-5-21-1", 42, "session-a", 2_000).map(|_| ())
            ),
            FailureCode::CapabilityDenied
        );
        assert_eq!(
            denied_code(revoke(&store, &key).map(|_| ())),
            FailureCode::CapabilityDenied
        );
        assert_eq!(
            denied_code(
                grant_local(
                    &store,
                    &key,
                    AuthorityMode::FullUser,
                    60_000,
                    "S-1-5-21-1".into(),
                    42,
                    "session-a".into(),
                    1_000,
                )
                .map(|_| ())
            ),
            FailureCode::CapabilityDenied
        );
        assert_eq!(std::fs::read(&real_store).unwrap(), before);
        for result in [
            read_key(&key_path).map(|_| ()),
            read_key_if_present(&key_path).map(|_| ()),
            ensure_key(&key_path).map(|_| ()),
        ] {
            assert_eq!(denied_code(result), FailureCode::CapabilityDenied);
        }
        // A dangling link is not "no key": it is refused, and no key is made
        // through it.
        let dangling = dir.join("dangling.key");
        std::os::unix::fs::symlink(dir.join("nothing"), &dangling).unwrap();
        assert_eq!(
            denied_code(ensure_key(&dangling).map(|_| ())),
            FailureCode::CapabilityDenied
        );
        assert!(!dir.join("nothing").exists());
        // A real store others can read is refused too.
        std::fs::set_permissions(&real_store, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            denied_code(load_store(&real_store, &key).map(|_| ())),
            FailureCode::CapabilityDenied
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// #883 review, Windows: a key or store with a second name (a hard
    /// link, which needs no privilege), a symbolic link (where the runner
    /// may make one), or a DACL that lets others read it is refused on
    /// status, check, revoke and grant, and the refusal says how to recover.
    #[cfg(windows)]
    #[test]
    fn windows_linked_or_shared_state_files_are_refused() {
        let dir = temp("win-links");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("state.json");
        let key_path = dir.join("authority.key");
        let key = ensure_key(&key_path).unwrap();
        grant_local(
            &store,
            &key,
            AuthorityMode::FullUser,
            60_000,
            "S-1-5-21-1".into(),
            42,
            "session-a".into(),
            1_000,
        )
        .unwrap();
        check_desktop_input(&store, &key, "S-1-5-21-1", 42, "session-a", 2_000).unwrap();
        let code = |result: Result<(), PolicyError>| result.unwrap_err().code;

        // A second name on the key and on the store.
        let key_alias = dir.join("alias.key");
        std::fs::hard_link(&key_path, &key_alias).unwrap();
        let refused = read_key(&key_path).unwrap_err();
        assert_eq!(refused.code, FailureCode::CapabilityDenied);
        assert!(
            refused.message.contains("orcel full-control grant"),
            "{}",
            refused.message
        );
        assert_eq!(
            code(ensure_key(&key_path).map(|_| ())),
            FailureCode::CapabilityDenied
        );
        std::fs::remove_file(&key_alias).unwrap();
        assert_eq!(read_key(&key_path).unwrap(), key);
        let store_alias = dir.join("alias.json");
        std::fs::hard_link(&store, &store_alias).unwrap();
        let before = std::fs::read(&store).unwrap();
        for result in [
            load_store(&store, &key).map(|_| ()),
            check_desktop_input(&store, &key, "S-1-5-21-1", 42, "session-a", 2_000).map(|_| ()),
            revoke(&store, &key).map(|_| ()),
            grant_local(
                &store,
                &key,
                AuthorityMode::FullUser,
                60_000,
                "S-1-5-21-1".into(),
                42,
                "session-a".into(),
                1_000,
            )
            .map(|_| ()),
        ] {
            assert_eq!(code(result), FailureCode::CapabilityDenied);
        }
        assert_eq!(std::fs::read(&store).unwrap(), before);
        std::fs::remove_file(&store_alias).unwrap();
        load_store(&store, &key).unwrap();

        // A symbolic link at the store's name.
        let linked = dir.join("linked.json");
        match std::os::windows::fs::symlink_file(&store, &linked) {
            Ok(()) => {
                assert_eq!(code(load_store(&linked, &key).map(|_| ())), FailureCode::CapabilityDenied);
                println!("windows store symlink case: refused");
            }
            Err(error) => println!(
                "windows store symlink case SKIPPED: this account cannot create a symbolic link ({error}); the hard link cases ran"
            ),
        }

        // A store others can read.
        let shared = std::process::Command::new("icacls")
            .arg(&store)
            .args(["/grant", "*S-1-1-0:(R)"])
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(shared.success());
        let refused = load_store(&store, &key).unwrap_err();
        assert_eq!(refused.code, FailureCode::CapabilityDenied);
        assert!(
            refused.message.contains("orcel full-control grant"),
            "{}",
            refused.message
        );
        assert_eq!(
            code(
                check_desktop_input(&store, &key, "S-1-5-21-1", 42, "session-a", 2_000).map(|_| ())
            ),
            FailureCode::CapabilityDenied
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn only_desktop_input_is_enabled_by_sg95() {
        assert!(crate::full_control::executor_enabled_now(
            AuthorityMode::FullUser,
            ExecutorClass::DesktopInput
        ));
        assert!(!crate::full_control::executor_enabled_now(
            AuthorityMode::Safe,
            ExecutorClass::DesktopInput
        ));
        assert!(!crate::full_control::executor_enabled_now(
            AuthorityMode::FullUser,
            ExecutorClass::ShellProcess
        ));
    }
}
