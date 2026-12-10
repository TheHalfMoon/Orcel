//! WPB-01a (Windows): whether an engine sits in a protected location, the
//! rule an engine chosen by falling back past another engine must meet
//! (`super::protected_location`).
//!
//! Protected means:
//! - the path is an absolute local drive-letter path below Program Files or
//!   Program Files (x86), as the shell resolves those known folders from the
//!   machine's settings (never this process's environment);
//! - the engine file (and, checked the same way, its main library), and
//!   every folder above it up to the volume root, is not a reparse point,
//!   is owned by SYSTEM, Administrators or TrustedInstaller, and grants
//!   nobody else a right that changes it: any write right on the file and
//!   on every folder up to and including the Program Files root, and above
//!   that root any right that deletes, renames or re-points an entry
//!   (`super::folder_forbidden_rights`).
//!
//! Any failure to read fails closed (not protected). Nothing here changes a
//! permission; it only reads them.
//!
//! The owner and rights rule is the one `orcel-authority` applies to what an
//! elevated install consumes (`crates/orcel-authority/src/win/install_os.rs`,
//! `location_problems` and `rights_problems`; ACE reading from
//! `crates/orcel-authority/src/win/acl.rs`), copied here because this crate
//! does not depend on the authority.

use super::{folder_forbidden_rights, rights_allow_change, Path, PathBuf, CONTENT_CHANGE_RIGHTS};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, GetAce, GetAclInformation, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
    ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, SHGetKnownFolderPath,
};

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
/// A conditional allow (for example one that applies only to packaged
/// apps). Its header, mask and SID are laid out as a plain allow's.
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
const INHERIT_ONLY_ACE: u8 = 0x08;

/// # Safety
/// `ptr` points to a NUL-terminated UTF-16 string.
unsafe fn from_wide_ptr(ptr: *const u16) -> String {
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

fn known_folder(id: &windows_sys::core::GUID) -> Option<PathBuf> {
    let mut raw: *mut u16 = std::ptr::null_mut();
    // SAFETY: `raw` receives a CoTaskMem string, freed below; flags 0 and a
    // null token ask for the folder as the machine defines it.
    let hr = unsafe { SHGetKnownFolderPath(id, 0, 0, &mut raw) };
    if raw.is_null() {
        return None;
    }
    // SAFETY: on success a NUL-terminated string from the shell.
    let path = (hr >= 0).then(|| unsafe { from_wide_ptr(raw) });
    // SAFETY: allocated by SHGetKnownFolderPath (even on failure); freed once.
    unsafe { CoTaskMemFree(raw as *const std::ffi::c_void) };
    path.filter(|path| !path.is_empty()).map(PathBuf::from)
}

/// Program Files and Program Files (x86), from the shell.
pub(super) fn protected_roots() -> Vec<PathBuf> {
    [&FOLDERID_ProgramFiles, &FOLDERID_ProgramFilesX86]
        .into_iter()
        .filter_map(known_folder)
        .collect()
}

/// The owner SID and the effective allow ACEs (SID, mask) of one object,
/// or `None` when they cannot be read or hold an ACE type this check does
/// not evaluate.
fn read_security(path: &Path) -> Option<(String, Vec<(String, u32)>)> {
    let wide_path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    if wide_path[..wide_path.len() - 1].contains(&0) {
        return None;
    }
    let mut owner: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `wide_path` is NUL-terminated; `owner` and `dacl` point into
    // `descriptor`, freed below.
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 || descriptor.is_null() {
        return None;
    }
    // SAFETY: `descriptor` is live; `owner` and `dacl` point into it.
    let result = unsafe {
        let owner = if owner.is_null() {
            None
        } else {
            sid_to_string(owner)
        };
        match (owner, effective_allow_aces(dacl)) {
            (Some(owner), Some(aces)) => Some((owner, aces)),
            _ => None,
        }
    };
    // SAFETY: allocated by GetNamedSecurityInfoW; freed once.
    unsafe { LocalFree(descriptor) };
    result
}

/// # Safety
/// `sid` is a valid SID pointer for the duration of the call.
unsafe fn sid_to_string(sid: *mut std::ffi::c_void) -> Option<String> {
    let mut text: *mut u16 = std::ptr::null_mut();
    if ConvertSidToStringSidW(sid, &mut text) == 0 || text.is_null() {
        return None;
    }
    let out = from_wide_ptr(text);
    LocalFree(text as *mut std::ffi::c_void);
    Some(out)
}

/// The allow ACEs that apply to the object itself. A conditional allow is
/// counted as an unconditional one, which can only overstate what its
/// holder may do. A null DACL (everyone, full access) and any other ACE
/// type than allow, conditional allow and deny give `None` (deny ACEs only
/// take access away).
///
/// # Safety
/// `dacl` is null or points to a valid ACL for the duration of the call.
unsafe fn effective_allow_aces(dacl: *mut ACL) -> Option<Vec<(String, u32)>> {
    if dacl.is_null() {
        return None;
    }
    let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
    if GetAclInformation(
        dacl,
        (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
        std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
        AclSizeInformation,
    ) == 0
    {
        return None;
    }
    let mut out = Vec::new();
    for index in 0..info.AceCount {
        let mut ace: *mut std::ffi::c_void = std::ptr::null_mut();
        if GetAce(dacl, index, &mut ace) == 0 || ace.is_null() {
            return None;
        }
        let header = &*(ace as *const ACE_HEADER);
        match header.AceType {
            ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {}
            ACCESS_DENIED_ACE_TYPE => continue,
            _ => return None,
        }
        if header.AceFlags & INHERIT_ONLY_ACE != 0 {
            continue;
        }
        let allowed = ace as *mut ACCESS_ALLOWED_ACE;
        let sid = std::ptr::addr_of_mut!((*allowed).SidStart).cast();
        out.push((sid_to_string(sid)?, (*allowed).Mask));
    }
    Some(out)
}

/// One object: not a reparse point, and nobody but SYSTEM, Administrators
/// or TrustedInstaller owns it or holds any of `forbidden` on it.
fn object_protected(path: &Path, forbidden: u32) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return false;
    }
    match read_security(path) {
        Some((owner, aces)) => !rights_allow_change(&owner, &aces, forbidden),
        None => false,
    }
}

/// `path` (every right that changes it) and each folder above it up to the
/// volume root (`folder_forbidden_rights` for a location below `root`).
pub(super) fn location_admin_only(path: &Path, root: &Path) -> bool {
    let Some(root) = root.to_str() else {
        return false;
    };
    if !object_protected(path, CONTENT_CHANGE_RIGHTS) {
        return false;
    }
    let mut current = path.parent();
    while let Some(parent) = current {
        let Some(folder) = parent.to_str() else {
            return false;
        };
        if folder.is_empty() || !object_protected(parent, folder_forbidden_rights(folder, root)) {
            return false;
        }
        current = parent.parent();
    }
    true
}
