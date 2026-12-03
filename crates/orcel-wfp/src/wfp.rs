//! WFP feasibility prototype: one dynamic WFP session that confines the
//! processes of one executable path.
//!
//! What it adds, all inside one transaction, all owned by a provider and a
//! sublayer whose keys the caller chooses:
//!
//! - a block filter for the executable's app ID at `ALE_AUTH_CONNECT_V4/V6`
//!   (outbound TCP connections and the first UDP send to each remote),
//!   `ALE_AUTH_LISTEN_V4/V6` (TCP listen) and `ALE_AUTH_RECV_ACCEPT_V4/V6`
//!   (inbound connections and datagrams);
//! - a block filter for the app ID at `ALE_RESOURCE_ASSIGNMENT_V4/V6` for
//!   every protocol except TCP, so the process cannot bind a UDP socket at
//!   all (wildcard `0.0.0.0` / `[::]` binds included);
//! - one higher-weight permit at `ALE_AUTH_CONNECT_V4` for TCP to
//!   `127.0.0.1:<port>`, the stand-in for the broker's loopback port.
//!
//! The session is opened with `FWPM_SESSION_FLAG_DYNAMIC`, so the base
//! filtering engine deletes every object it added when the engine handle is
//! closed or the owning process ends. The CI test proves both.
//!
//! Attribution is `FWPM_CONDITION_ALE_APP_ID`, which is per executable path:
//! every process started from that path is confined, and no process started
//! from any other path is, including a child of a confined process. The
//! design document explains why that alone is not a browser boundary.
//!
//! Test builds only: this module exists only with the non-default
//! `wfp-prototype` feature, and nothing in Orcel depends on this crate.

use std::ffi::c_void;
use std::fmt;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

pub use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
    FwpmProviderAdd0, FwpmProviderGetByKey0, FwpmSubLayerAdd0, FwpmSubLayerGetByKey0,
    FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_ACTION0,
    FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_LISTEN_V4,
    FWPM_LAYER_ALE_AUTH_LISTEN_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
    FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6, FWPM_PROVIDER0, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
    FWP_ACTION_TYPE, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_MATCH_EQUAL,
    FWP_MATCH_NOT_EQUAL, FWP_MATCH_TYPE, FWP_UINT16, FWP_UINT32, FWP_UINT8,
};

/// `RPC_C_AUTHN_WINNT`: local NTLM authentication to the base filtering
/// engine, the value every WFP sample passes.
const RPC_C_AUTHN_WINNT: u32 = 10;
/// `FWP_E_PROVIDER_NOT_FOUND`.
pub const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
/// `FWP_E_SUBLAYER_NOT_FOUND`.
pub const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
/// `IPPROTO_TCP`.
const IPPROTO_TCP: u8 = 6;
/// 127.0.0.1 in host byte order, as `FWP_UINT32` address conditions take it.
const LOOPBACK_V4: u32 = 0x7F00_0001;
/// How many filters one `FwpmFilterEnum0` call asks for.
const ENUM_PAGE: u32 = 512;
/// The sublayer's weight among other sublayers. Arbitration across
/// sublayers lets any hard block win, so the value only orders evaluation.
const SUBLAYER_WEIGHT: u16 = 0x8000;
/// Filter weights inside the sublayer: the loopback permit outranks the
/// blocks, so it decides the one flow it matches.
const BLOCK_WEIGHT: u8 = 1;
const PERMIT_WEIGHT: u8 = 10;

/// A failed WFP management call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WfpError {
    /// The API that failed.
    pub call: &'static str,
    /// Its Win32 or `FWP_E_*` return code.
    pub code: u32,
}

impl WfpError {
    /// A single-token form (`Call-0xCODE`) for evidence lines.
    pub fn tag(&self) -> String {
        format!("{}-0x{:08X}", self.call, self.code)
    }
}

impl fmt::Display for WfpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} failed with 0x{:08X}", self.call, self.code)
    }
}

impl std::error::Error for WfpError {}

fn check(call: &'static str, code: u32) -> Result<(), WfpError> {
    if code == 0 {
        Ok(())
    } else {
        Err(WfpError { call, code })
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(once(0)).collect()
}

/// Field-wise GUID equality (windows-sys GUIDs do not implement `PartialEq`).
pub fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// The GUID as one `u128`, the inverse of `GUID::from_u128`.
pub fn guid_to_u128(guid: &GUID) -> u128 {
    (u128::from(guid.data1) << 96)
        | (u128::from(guid.data2) << 80)
        | (u128::from(guid.data3) << 64)
        | u128::from(u64::from_be_bytes(guid.data4))
}

/// A fresh random (version 4) GUID, so concurrent or repeated runs never
/// share a provider or sublayer key. Randomness comes from the standard
/// library's per-instance hasher keys; no new crate.
pub fn random_guid() -> GUID {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let mut value: u128 = 0;
    for round in 0..2u32 {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u128(nanos);
        hasher.write_u32(std::process::id());
        hasher.write_u32(round);
        value = (value << 64) | u128::from(hasher.finish());
    }
    value = (value & !(0xFu128 << 76)) | (0x4u128 << 76);
    value = (value & !(0x3u128 << 62)) | (0x2u128 << 62);
    GUID::from_u128(value)
}

/// The WFP app ID (the NT device path of the image) of one executable,
/// allocated by `FwpmGetAppIdFromFileName0` and freed on drop.
pub struct AppId {
    blob: *mut FWP_BYTE_BLOB,
}

impl AppId {
    /// The app ID of `path`, which must exist.
    pub fn for_path(path: &Path) -> Result<Self, WfpError> {
        let name: Vec<u16> = path.as_os_str().encode_wide().chain(once(0)).collect();
        let mut blob: *mut FWP_BYTE_BLOB = ptr::null_mut();
        // SAFETY: `name` is NUL-terminated and outlives the call; `blob`
        // receives a buffer the engine allocates, freed in `Drop`.
        let code = unsafe { FwpmGetAppIdFromFileName0(name.as_ptr(), &mut blob) };
        check("FwpmGetAppIdFromFileName0", code)?;
        if blob.is_null() {
            return Err(WfpError {
                call: "FwpmGetAppIdFromFileName0",
                code: u32::MAX,
            });
        }
        Ok(Self { blob })
    }

    fn condition(&self) -> FWPM_FILTER_CONDITION0 {
        // SAFETY: an all-zero condition is a valid empty value; every field
        // the engine reads is set below.
        let mut value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
        value.r#type = FWP_BYTE_BLOB_TYPE;
        value.Anonymous.byteBlob = self.blob;
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: value,
        }
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        let mut memory = self.blob.cast::<c_void>();
        // SAFETY: `blob` came from `FwpmGetAppIdFromFileName0` and is freed
        // once, here.
        unsafe { FwpmFreeMemory0(&mut memory) };
    }
}

fn protocol_condition(match_type: FWP_MATCH_TYPE, protocol: u8) -> FWPM_FILTER_CONDITION0 {
    // SAFETY: as in `AppId::condition`.
    let mut value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
    value.r#type = FWP_UINT8;
    value.Anonymous.uint8 = protocol;
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_PROTOCOL,
        matchType: match_type,
        conditionValue: value,
    }
}

fn remote_v4_condition(address: u32) -> FWPM_FILTER_CONDITION0 {
    // SAFETY: as in `AppId::condition`.
    let mut value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
    value.r#type = FWP_UINT32;
    value.Anonymous.uint32 = address;
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: value,
    }
}

fn remote_port_condition(port: u16) -> FWPM_FILTER_CONDITION0 {
    // SAFETY: as in `AppId::condition`.
    let mut value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
    value.r#type = FWP_UINT16;
    value.Anonymous.uint16 = port;
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: value,
    }
}

/// What to confine, and under which keys.
pub struct ConfinementSpec<'a> {
    /// The provider that owns every object added.
    pub provider: GUID,
    /// The sublayer every filter is added to.
    pub sublayer: GUID,
    /// The executable whose processes are confined.
    pub app_path: &'a Path,
    /// The one loopback TCP port (on 127.0.0.1) the processes may reach.
    pub permitted_loopback_tcp_port: u16,
}

/// How a session is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    /// `FWPM_SESSION_FLAG_DYNAMIC`: everything added goes away with the
    /// session.
    Dynamic,
    /// A plain session the test only reads through (enumeration and
    /// lookups); it adds nothing.
    Observer,
}

/// An open base filtering engine session, closed on drop.
pub struct Engine {
    handle: HANDLE,
}

impl Engine {
    /// Opens a local session. Adding objects needs administrator rights
    /// (the elevated CI runner); reading may not.
    pub fn open(kind: SessionKind) -> Result<Self, WfpError> {
        let mut name = wide("Orcel WFP prototype session (test)");
        // SAFETY: an all-zero session asks for defaults; the fields below
        // are the only ones set.
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.displayData.name = name.as_mut_ptr();
        session.flags = match kind {
            SessionKind::Dynamic => FWPM_SESSION_FLAG_DYNAMIC,
            SessionKind::Observer => 0,
        };
        session.txnWaitTimeoutInMSec = 10_000;
        let mut handle: HANDLE = 0;
        // SAFETY: local server (null name), no explicit identity; `session`
        // and `name` outlive the call, which copies them.
        let code = unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut handle,
            )
        };
        check("FwpmEngineOpen0", code)?;
        Ok(Self { handle })
    }

    /// Adds the provider, the sublayer and the filters in one transaction.
    /// Returns how many filters were added.
    pub fn add_confinement(&self, spec: &ConfinementSpec<'_>) -> Result<usize, WfpError> {
        let app = AppId::for_path(spec.app_path)?;
        // SAFETY: an open engine handle; flags 0 is a read-write transaction.
        check("FwpmTransactionBegin0", unsafe {
            FwpmTransactionBegin0(self.handle, 0)
        })?;
        match self.add_objects(spec, &app) {
            Ok(count) => {
                // SAFETY: the transaction begun above.
                check("FwpmTransactionCommit0", unsafe {
                    FwpmTransactionCommit0(self.handle)
                })?;
                Ok(count)
            }
            Err(error) => {
                // SAFETY: the transaction begun above; its result is moot,
                // the first error is the one reported.
                unsafe { FwpmTransactionAbort0(self.handle) };
                Err(error)
            }
        }
    }

    fn add_objects(&self, spec: &ConfinementSpec<'_>, app: &AppId) -> Result<usize, WfpError> {
        let mut provider_name = wide("Orcel WFP prototype provider (test)");
        // SAFETY: an all-zero provider is valid; non-persistent, no data.
        let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
        provider.providerKey = spec.provider;
        provider.displayData.name = provider_name.as_mut_ptr();
        // SAFETY: `provider` and its name outlive the call; default
        // security descriptor.
        check("FwpmProviderAdd0", unsafe {
            FwpmProviderAdd0(self.handle, &provider, ptr::null_mut())
        })?;

        let mut provider_key = spec.provider;
        let mut sublayer_name = wide("Orcel WFP prototype sublayer (test)");
        // SAFETY: as above.
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sublayer.subLayerKey = spec.sublayer;
        sublayer.displayData.name = sublayer_name.as_mut_ptr();
        sublayer.providerKey = ptr::addr_of_mut!(provider_key);
        sublayer.weight = SUBLAYER_WEIGHT;
        // SAFETY: `sublayer`, its name and `provider_key` outlive the call.
        check("FwpmSubLayerAdd0", unsafe {
            FwpmSubLayerAdd0(self.handle, &sublayer, ptr::null_mut())
        })?;

        let mut count = 0;
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_LISTEN_V4,
            FWPM_LAYER_ALE_AUTH_LISTEN_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ] {
            let mut conditions = [app.condition()];
            self.add_filter(
                spec,
                &mut provider_key,
                layer,
                &mut conditions,
                FWP_ACTION_BLOCK,
                BLOCK_WEIGHT,
            )?;
            count += 1;
        }
        for layer in [
            FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
            FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
        ] {
            let mut conditions = [
                app.condition(),
                protocol_condition(FWP_MATCH_NOT_EQUAL, IPPROTO_TCP),
            ];
            self.add_filter(
                spec,
                &mut provider_key,
                layer,
                &mut conditions,
                FWP_ACTION_BLOCK,
                BLOCK_WEIGHT,
            )?;
            count += 1;
        }
        let mut conditions = [
            app.condition(),
            protocol_condition(FWP_MATCH_EQUAL, IPPROTO_TCP),
            remote_v4_condition(LOOPBACK_V4),
            remote_port_condition(spec.permitted_loopback_tcp_port),
        ];
        self.add_filter(
            spec,
            &mut provider_key,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            &mut conditions,
            FWP_ACTION_PERMIT,
            PERMIT_WEIGHT,
        )?;
        count += 1;
        Ok(count)
    }

    fn add_filter(
        &self,
        spec: &ConfinementSpec<'_>,
        provider_key: &mut GUID,
        layer: GUID,
        conditions: &mut [FWPM_FILTER_CONDITION0],
        action: FWP_ACTION_TYPE,
        weight: u8,
    ) -> Result<(), WfpError> {
        let mut name = wide("Orcel WFP prototype filter (test)");
        // SAFETY: an all-zero filter is valid: a zero key asks the engine to
        // generate one, flags none, no provider context.
        let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        filter.displayData.name = name.as_mut_ptr();
        filter.providerKey = provider_key as *mut GUID;
        filter.layerKey = layer;
        filter.subLayerKey = spec.sublayer;
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = weight;
        filter.numFilterConditions = conditions.len() as u32;
        filter.filterCondition = conditions.as_mut_ptr();
        // SAFETY: an all-zero action union is valid for block and permit,
        // which read no filter type or callout key.
        let mut filter_action: FWPM_ACTION0 = unsafe { std::mem::zeroed() };
        filter_action.r#type = action;
        filter.action = filter_action;
        let mut id: u64 = 0;
        // SAFETY: `filter`, its name, `provider_key` and `conditions` (and
        // the app ID blob they point to) outlive the call; default security.
        check("FwpmFilterAdd0", unsafe {
            FwpmFilterAdd0(self.handle, &filter, ptr::null_mut(), &mut id)
        })
    }

    /// How many filters, at any layer, belong to `provider`.
    pub fn count_provider_filters(&self, provider: &GUID) -> Result<usize, WfpError> {
        let mut enum_handle: HANDLE = 0;
        // SAFETY: an open engine; a null template enumerates every filter.
        check("FwpmFilterCreateEnumHandle0", unsafe {
            FwpmFilterCreateEnumHandle0(self.handle, ptr::null(), &mut enum_handle)
        })?;
        let result = self.count_in(enum_handle, provider);
        // SAFETY: the enumeration handle created above, destroyed once.
        unsafe { FwpmFilterDestroyEnumHandle0(self.handle, enum_handle) };
        result
    }

    fn count_in(&self, enum_handle: HANDLE, provider: &GUID) -> Result<usize, WfpError> {
        let mut total = 0;
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = ptr::null_mut();
            let mut returned: u32 = 0;
            // SAFETY: the engine allocates `entries`, freed below.
            check("FwpmFilterEnum0", unsafe {
                FwpmFilterEnum0(
                    self.handle,
                    enum_handle,
                    ENUM_PAGE,
                    &mut entries,
                    &mut returned,
                )
            })?;
            if entries.is_null() {
                break;
            }
            // SAFETY: the engine returned `returned` filter pointers.
            let filters = unsafe { std::slice::from_raw_parts(entries, returned as usize) };
            for &filter in filters {
                if filter.is_null() {
                    continue;
                }
                // SAFETY: a filter the engine returned, valid until freed.
                let key = unsafe { (*filter).providerKey };
                // SAFETY: a non-null provider key of that filter.
                if !key.is_null() && guid_eq(unsafe { &*key }, provider) {
                    total += 1;
                }
            }
            let mut memory = entries.cast::<c_void>();
            // SAFETY: the array from `FwpmFilterEnum0`, freed once.
            unsafe { FwpmFreeMemory0(&mut memory) };
            if returned < ENUM_PAGE {
                break;
            }
        }
        Ok(total)
    }

    /// Whether a provider with this key exists.
    pub fn provider_exists(&self, key: &GUID) -> Result<bool, WfpError> {
        let mut found: *mut FWPM_PROVIDER0 = ptr::null_mut();
        // SAFETY: an open engine; `found` is freed below when set.
        let code = unsafe { FwpmProviderGetByKey0(self.handle, key, &mut found) };
        if !found.is_null() {
            let mut memory = found.cast::<c_void>();
            // SAFETY: allocated by the engine, freed once.
            unsafe { FwpmFreeMemory0(&mut memory) };
        }
        match code {
            0 => Ok(true),
            FWP_E_PROVIDER_NOT_FOUND => Ok(false),
            other => Err(WfpError {
                call: "FwpmProviderGetByKey0",
                code: other,
            }),
        }
    }

    /// Whether a sublayer with this key exists.
    pub fn sublayer_exists(&self, key: &GUID) -> Result<bool, WfpError> {
        let mut found: *mut FWPM_SUBLAYER0 = ptr::null_mut();
        // SAFETY: as in `provider_exists`.
        let code = unsafe { FwpmSubLayerGetByKey0(self.handle, key, &mut found) };
        if !found.is_null() {
            let mut memory = found.cast::<c_void>();
            // SAFETY: allocated by the engine, freed once.
            unsafe { FwpmFreeMemory0(&mut memory) };
        }
        match code {
            0 => Ok(true),
            FWP_E_SUBLAYER_NOT_FOUND => Ok(false),
            other => Err(WfpError {
                call: "FwpmSubLayerGetByKey0",
                code: other,
            }),
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: the handle from `FwpmEngineOpen0`, closed once. For a
        // dynamic session this deletes every object the session added.
        unsafe { FwpmEngineClose0(self.handle) };
    }
}
