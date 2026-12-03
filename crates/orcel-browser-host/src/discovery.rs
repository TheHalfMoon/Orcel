//! SG-000074 engine discovery and verification.
//!
//! Orcel never bundles a browser and never downloads one. Discovery finds
//! an installed Chromium-family engine, verifies its kind, version, and
//! publisher signature (Authenticode on Windows; on macOS, XP-14, the app
//! bundle's code signature against the vendor's designated requirement),
//! and refuses everything else with typed unavailable. There is no
//! personal-browser fallback.

use crate::error::{HostError, UnavailableReason};
use serde::{Deserialize, Serialize};
#[cfg(all(not(windows), not(target_os = "macos")))]
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;
#[cfg(all(not(windows), not(target_os = "macos")))]
use std::time::Instant;

#[cfg(target_os = "macos")]
#[path = "discovery_macos.rs"]
mod macos;

#[cfg(windows)]
#[path = "discovery_protected_windows.rs"]
mod protected_windows;

/// Supported engine kinds. Anything else is unsupported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineKind {
    Edge,
    Chromium,
}

impl EngineKind {
    /// The name a report gives this kind: `edge` or `chromium` (Google
    /// Chrome and Chromium both run as `chromium`, as the web contract's
    /// engine names them).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Edge => "edge",
            Self::Chromium => "chromium",
        }
    }

    fn executable_names(&self) -> &'static [&'static str] {
        match self {
            Self::Edge => &["msedge.exe", "msedge", "Microsoft Edge"],
            Self::Chromium => &[
                "chrome.exe",
                "chrome",
                "chromium",
                "chromium-browser",
                "Google Chrome",
            ],
        }
    }
}

/// SG-000108 A10: the engine major versions the live worker
/// (playwright-core 1.63.0) is qualified on. Qualified means that the full
/// native suite (`npm run browser-launcher:native`) passed on that engine:
/// every confinement, policy and network-endpoint probe re-runs per
/// version, because a new engine can change how it honours a flag.
/// - Edge 155: the evidence host, with the #324 leak control required.
/// - Edge 156: the evidence host after its update to 156.0.4314.x: full
///   native-suite passes with the #324 leak control required, after the
///   profile-cleanup race (#483) was fixed by #497 (runs recorded in the
///   engine-attachment decision, A10).
/// - Edge 157: the evidence host after its update to 157.0.4341.60: the
///   native suite passes with the #324 leak control required, after an
///   argv amendment (msForceOneAuthWAM, HttpsFirstBalancedModeAutoEnable);
///   three tests that change machine state were skipped and are unverified
///   on 157 (runs recorded in the engine-attachment decision, A10).
/// - Chrome 154: qualified by earlier CI evidence.
/// - Chrome 155: qualified by earlier CI evidence.
/// - Chrome 156: windows-latest image 20261021 (Chromium 156.0.8078.48):
///   four full native-suite passes with the endpoint probes on #431's head
///   (runs recorded in the engine-attachment decision, A10).
/// - Chrome 157: windows-latest image 20261116 (Chromium 157.0.8103.79):
///   a full native-suite pass with the endpoint probes on #819's head
///   (run recorded in the engine-attachment decision, A10).
/// - Chrome 158: windows-latest image 20261123 (Chromium 158.0.8127.89):
///   the native suite with the endpoint probes on the qualifying PR's own
///   head (run recorded in the engine-attachment decision, A10).
///
/// A new major is added only by a PR whose own native-suite run passes on
/// it. Any other kind or major is refused at launch with a typed error.
pub const QUALIFIED_WORKER_ENGINES: &[(EngineKind, u32)] = &[
    (EngineKind::Edge, 155),
    (EngineKind::Edge, 156),
    (EngineKind::Edge, 157),
    (EngineKind::Chromium, 154),
    (EngineKind::Chromium, 155),
    (EngineKind::Chromium, 156),
    (EngineKind::Chromium, 157),
    (EngineKind::Chromium, 158),
];

/// A verified engine executable.
#[derive(Debug, Clone)]
pub struct Engine {
    path: PathBuf,
    kind: EngineKind,
    version: String,
    publisher_verified: bool,
    /// WPB-01a: selection fell back past another verified engine to choose
    /// this one, so it must also stand in a protected location
    /// (`protected_location`), checked again by `reverify` before launch.
    fallback: bool,
    /// A unit-test stand-in, which `reverify` does not re-read.
    #[cfg(test)]
    stand_in: bool,
}

impl Engine {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn kind(&self) -> EngineKind {
        self.kind
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    /// The major version, if the version starts with one.
    pub fn major(&self) -> Option<u32> {
        self.version.split('.').next()?.parse().ok()
    }

    /// A10: verify the engine file again, now, exactly as discovery did
    /// (name, presence, version and the publisher signature: Authenticode on
    /// Windows, the bundle's code signature on macOS), and
    /// require the same kind and version. An engine updated or replaced in
    /// place since discovery is refused, so the window and the signature
    /// are checked against the file that is about to run. An engine chosen
    /// by falling back (WPB-01a) must also still stand in a protected
    /// location (`protected_location`).
    pub fn reverify(&self) -> Result<(), HostError> {
        #[cfg(test)]
        if self.stand_in {
            return Ok(());
        }
        let fresh = verify_candidate(&self.path)?;
        self.matches_fresh(&fresh, protected_location)
    }

    /// `reverify`'s judgement of a fresh verification of the same file: the
    /// same kind and version and, for an engine chosen by falling back
    /// (WPB-01a), still in a protected location (`protected`).
    fn matches_fresh(
        &self,
        fresh: &Engine,
        protected: impl Fn(&Engine) -> bool,
    ) -> Result<(), HostError> {
        if fresh.kind != self.kind || fresh.version != self.version {
            return Err(HostError::Unavailable(UnavailableReason::UnsupportedEngine));
        }
        // WPB-01a: an engine chosen by falling back must still stand in a
        // protected location now, just before it runs.
        if self.fallback && !protected(fresh) {
            return Err(HostError::Unavailable(UnavailableReason::UnsupportedEngine));
        }
        Ok(())
    }

    /// Whether the live worker is qualified on this engine (A10): its kind
    /// and major are in `QUALIFIED_WORKER_ENGINES`.
    pub fn worker_qualified(&self) -> bool {
        self.major().is_some_and(|major| {
            QUALIFIED_WORKER_ENGINES
                .iter()
                .any(|&(kind, qualified)| kind == self.kind && qualified == major)
        })
    }

    /// Whether the OS publisher check passed. Always true on Windows
    /// (WinVerifyTrust is mandatory there) and on macOS (the bundle's code
    /// signature must satisfy the vendor's designated requirement); on
    /// Linux the path and version checks apply and this reports false.
    pub fn publisher_verified(&self) -> bool {
        self.publisher_verified
    }

    /// Unit-test stand-in for a verified engine (never constructed in
    /// production code).
    #[cfg(test)]
    pub(crate) fn for_tests(path: PathBuf, kind: EngineKind) -> Self {
        Self::for_tests_at(path, kind, "0.0.0.0")
    }

    /// As `for_tests`, with a given version.
    #[cfg(test)]
    pub(crate) fn for_tests_at(path: PathBuf, kind: EngineKind, version: &str) -> Self {
        Self {
            path,
            kind,
            version: version.into(),
            publisher_verified: false,
            fallback: false,
            stand_in: true,
        }
    }

    /// Short fingerprint binding kind, version, and path for identities.
    pub fn fingerprint(&self) -> String {
        format!(
            "{:?}:{}:{}",
            self.kind,
            self.version,
            self.path.to_string_lossy()
        )
    }

    /// SG-000135 OB-04: what a persistent Orcel-managed profile's marker
    /// binds: the engine family and its verified path, without the version,
    /// so an engine update (which upgrades the profile in place, as the
    /// engine does for any profile) keeps the profile usable; another
    /// engine, or the same family at another path, is still refused.
    pub fn profile_family(&self) -> String {
        profile_family_of(self.kind, &self.path)
    }
}

/// [`Engine::profile_family`] for an engine kind at `path`, also for a
/// candidate whose verification did not finish.
fn profile_family_of(kind: EngineKind, path: &Path) -> String {
    format!("{:?}:{}", kind, path.to_string_lossy())
}

/// Where to look. Production scans isolated extra roots (none) plus the
/// machine. Tests disable the machine scan for deterministic unavailability.
pub struct SearchConfig {
    extra_roots: Vec<PathBuf>,
    system: bool,
}

impl SearchConfig {
    pub fn production() -> Self {
        Self {
            extra_roots: Vec::new(),
            system: true,
        }
    }

    pub fn with_extra_roots(roots: Vec<PathBuf>) -> Self {
        Self {
            extra_roots: roots,
            system: true,
        }
    }

    /// Test-only scope: extra roots alone, never the machine.
    pub fn isolated(roots: Vec<PathBuf>) -> Self {
        Self {
            extra_roots: roots,
            system: false,
        }
    }
}

/// Discover, probe, and verify one engine. Fails closed with
/// [`UnavailableReason`] when nothing suitable exists.
pub fn discover_engine(search: &SearchConfig) -> Result<Engine, HostError> {
    first_verified(candidates(search), verify_candidate)
}

/// Every candidate path `search` names, in discovery order.
fn candidates(search: &SearchConfig) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    candidates.extend(
        search
            .extra_roots
            .iter()
            .flat_map(|root| candidate_executables(root)),
    );
    if search.system {
        candidates.extend(platform_candidates());
    }
    candidates
}

/// WPB-01a: the most engines one report names as passed over. Discovery
/// has at most a handful of candidates; the cap only bounds the reply.
pub const MAX_PASSED_OVER: usize = 8;

/// Why engine selection passed over an installed engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassOverReason {
    /// The live worker is not qualified on this engine's kind and major
    /// (A10, `QUALIFIED_WORKER_ENGINES`).
    NotQualified,
    /// The worker is qualified on this engine, but it came after an engine
    /// that was passed over and it does not stand in a protected location,
    /// which a fallback requires (`protected_location`).
    NotProtected,
    /// WPB-01b: the session's persistent profile was made with another
    /// engine (family and path), so this one was not used while a usable
    /// engine of the profile's own might follow.
    ProfileEngine,
    /// WPB-01b: verifying this engine ran out of time (#503), so it was
    /// skipped; it might have been usable. Its version is not known.
    VerificationTimedOut,
}

/// An installed engine that selection did not choose: its kind and version,
/// never its path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassedOver {
    /// `edge` or `chromium` (`EngineKind::as_str`).
    pub engine: String,
    /// `null` when it was never read (a verification that timed out).
    pub version: Option<String>,
    pub reason: PassOverReason,
}

/// WPB-01a: the engine a lifetime runs on, and the installed engines passed
/// over before it (verified but not chosen, or skipped because verifying
/// them timed out), so a fallback is reported and never silent (C-08). It
/// names kinds and versions only, never a path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineReport {
    /// `edge` or `chromium` (`EngineKind::as_str`).
    pub engine: String,
    pub version: String,
    /// In discovery order, at most `MAX_PASSED_OVER`.
    pub passed_over: Vec<PassedOver>,
}

impl EngineReport {
    /// Whether selection fell back past another installed engine.
    pub fn fell_back(&self) -> bool {
        !self.passed_over.is_empty()
    }
}

/// The engine selection chose, with its report.
#[derive(Debug, Clone)]
pub struct EngineChoice {
    pub engine: Engine,
    pub report: EngineReport,
}

/// WPB-01a engine selection for the live worker: the first candidate, in
/// discovery order, that verifies exactly as `discover_engine` verifies it
/// and that the worker is qualified on. A verified engine the worker is not
/// qualified on is passed over and named in the report, so one installed
/// browser that updated past the qualified majors no longer stops a session
/// while another qualified browser is installed. When the first verified
/// engine is qualified, the choice is the engine `discover_engine` returns,
/// wherever it is installed, exactly as before.
///
/// A fallback is narrower than that first choice. Once an engine has been
/// passed over, for any reason (not qualified, not protected, made for
/// another profile's engine, or a verification that timed out), a later
/// engine is chosen only when it also stands in a
/// protected location (`protected_location`: on Windows below Program Files
/// with an administrators-only owner and permissions on the file and every
/// folder above it; on Linux the vendor package's root-owned tree that
/// publisher verification already requires; never on macOS). A qualified
/// engine elsewhere is passed over as `NotProtected`; the launch re-checks
/// the location of a fallback engine just before it runs (`reverify`). An
/// engine is marked as a fallback exactly when its report names an engine
/// passed over, so the report (and the session's audit chain) says
/// truthfully which choices were held to the protected-location rule.
///
/// Nothing is widened: the launch still re-verifies the chosen engine and
/// refuses one the worker is not qualified on (A10), and a candidate that
/// fails verification is never chosen. With no qualified engine the answer
/// is typed: a verification that ran out of time first (#503: it might have
/// been usable), then `UnsupportedEngine` when an engine verified but is not
/// qualified (or not protected, after a fallback), else `NoEngine`.
///
/// The idea of naming the engine that ran is agent-browser's
/// (`cli/src/native/actions.rs`, the session's `engine` field, Apache-2.0,
/// at `b06e2533`); no code is copied, and agent-browser's engine launchers,
/// which use a debugging port, are not used.
pub fn select_worker_engine(search: &SearchConfig) -> Result<EngineChoice, HostError> {
    select_worker_engine_for(search, None)
}

/// WPB-01b: as [`select_worker_engine`], for a lifetime in a persistent
/// Orcel-managed profile marked for `profile_family`
/// ([`Engine::profile_family`]): a qualified engine of that family wins
/// over an earlier qualified engine of another one, which is passed over
/// with [`PassOverReason::ProfileEngine`], so the profile keeps the engine
/// it was made with. Passing an engine over for the profile starts a
/// fallback like any other (WPB-01a): the profile's engine is then chosen
/// only in a protected location, is marked as a fallback and has its
/// location re-checked by `reverify` before launch, so a profile marker
/// never steers selection past an engine to one outside a protected
/// location. With no usable engine of that family, the first qualified
/// engine is chosen as without a profile (the same location rule applies
/// to it), and the profile check refuses it as before (a profile is never
/// re-marked for another engine). When the profile's own engine is
/// installed but verifying it ran out of time, the answer is
/// `VerificationTimedOut` (#503), not another engine.
pub fn select_worker_engine_for(
    search: &SearchConfig,
    profile_family: Option<&str>,
) -> Result<EngineChoice, HostError> {
    first_qualified_for(
        candidates(search),
        verify_candidate,
        protected_location,
        profile_family,
    )
}

#[cfg(test)]
fn first_qualified(
    candidates: Vec<PathBuf>,
    verify: impl Fn(&Path) -> Result<Engine, HostError>,
    protected: impl Fn(&Engine) -> bool,
) -> Result<EngineChoice, HostError> {
    first_qualified_for(candidates, verify, protected, None)
}

fn first_qualified_for(
    candidates: Vec<PathBuf>,
    verify: impl Fn(&Path) -> Result<Engine, HostError>,
    protected: impl Fn(&Engine) -> bool,
    profile_family: Option<&str>,
) -> Result<EngineChoice, HostError> {
    let mut timed_out = false;
    let mut unqualified = false;
    // Whether any installed engine has been passed over (for any reason): a
    // later choice is then a fallback, held to the protected-location rule.
    let mut fell_back = false;
    let mut passed_over = Vec::new();
    // The first usable qualified engine of another family than the
    // profile's, with what was passed over before it: the choice if no
    // engine of the profile's family is usable.
    let mut other_family: Option<EngineChoice> = None;
    // Whether verifying the profile's own engine ran out of time.
    let mut profile_timed_out = false;
    for path in candidates {
        match verify(&path) {
            // A fallback: only to an engine in a protected location.
            Ok(engine) if engine.worker_qualified() && fell_back && !protected(&engine) => {
                pass_over(&mut passed_over, &engine, PassOverReason::NotProtected);
            }
            Ok(mut engine) if engine.worker_qualified() => {
                // Before any engine is passed over this is the first verified
                // engine, as `discover_engine` chooses it, wherever it is.
                engine.fallback = fell_back;
                if profile_family.is_some_and(|family| engine.profile_family() != family) {
                    if other_family.is_none() {
                        other_family = Some(chosen(engine.clone(), passed_over.clone()));
                    }
                    pass_over(&mut passed_over, &engine, PassOverReason::ProfileEngine);
                    fell_back = true;
                    continue;
                }
                return Ok(chosen(engine, passed_over));
            }
            Ok(engine) => {
                unqualified = true;
                fell_back = true;
                pass_over(&mut passed_over, &engine, PassOverReason::NotQualified);
            }
            Err(HostError::Unavailable(UnavailableReason::VerificationTimedOut)) => {
                timed_out = true;
                fell_back = true;
                // WPB-01b: a skip that may have passed over a usable engine
                // is reported too (C-08). Verification names the kind from
                // the file name before anything that can time out, so a
                // candidate that timed out always has one.
                if let Some(kind) = candidate_kind(&path) {
                    if profile_family.is_some_and(|family| profile_family_of(kind, &path) == family)
                    {
                        profile_timed_out = true;
                    }
                    if passed_over.len() < MAX_PASSED_OVER {
                        passed_over.push(PassedOver {
                            engine: kind.as_str().to_owned(),
                            version: None,
                            reason: PassOverReason::VerificationTimedOut,
                        });
                    }
                }
            }
            Err(HostError::Unavailable(_)) => continue,
            Err(other) => return Err(other),
        }
    }
    // WPB-01b review: the profile's own engine is installed but verifying it
    // ran out of time. That is the answer (#503: it might have been usable),
    // never another engine the profile check would refuse as a mismatch.
    if profile_timed_out {
        return Err(HostError::Unavailable(
            UnavailableReason::VerificationTimedOut,
        ));
    }
    if let Some(choice) = other_family {
        return Ok(choice);
    }
    Err(HostError::Unavailable(if timed_out {
        UnavailableReason::VerificationTimedOut
    } else if unqualified {
        UnavailableReason::UnsupportedEngine
    } else {
        UnavailableReason::NoEngine
    }))
}

/// Names `engine` in the report, up to `MAX_PASSED_OVER`.
fn pass_over(passed_over: &mut Vec<PassedOver>, engine: &Engine, reason: PassOverReason) {
    if passed_over.len() < MAX_PASSED_OVER {
        passed_over.push(PassedOver {
            engine: engine.kind.as_str().to_owned(),
            version: Some(engine.version.clone()),
            reason,
        });
    }
}

fn chosen(engine: Engine, passed_over: Vec<PassedOver>) -> EngineChoice {
    let report = EngineReport {
        engine: engine.kind.as_str().to_owned(),
        version: engine.version.clone(),
        passed_over,
    };
    EngineChoice { engine, report }
}

/// WPB-01a: whether `engine` stands in a location only the machine's
/// administrators can change, the rule an engine chosen by falling back
/// must meet (docs/canonical/UNIVERSAL_AI_ACCESS_PLAN.md, the executable
/// registry's protected-path and ACL rule). Re-checked by `reverify` just
/// before launch.
///
/// - Windows: below Program Files or Program Files (x86), resolved as known
///   folders (never from the environment). The engine file, its main
///   library in the folder named for its version (`engine_library`), and
///   every folder above them are owned by SYSTEM, Administrators or
///   TrustedInstaller, and nobody else may change them: no write right at
///   all on the files and on every folder up to and including the
///   Program Files root, and no right that deletes, renames or re-points an
///   entry above it (`folder_forbidden_rights`, `protected_windows`). A path
///   that is not valid Unicode is never protected.
/// - Linux: publisher verification passed, which requires the vendor
///   package and a root-owned install tree that neither group nor others
///   can write (`install_tree_trusted`).
/// - macOS: never. Bundles in /Applications and ~/Applications can be
///   replaced without elevation, so there is no fallback there.
#[cfg(windows)]
fn protected_location(engine: &Engine) -> bool {
    let Some(text) = engine.path.to_str() else {
        return false;
    };
    let Some(library) = engine_library(&engine.path, engine.kind, &engine.version) else {
        return false;
    };
    protected_windows::protected_roots().iter().any(|root| {
        root.to_str()
            .is_some_and(|root_text| windows_path_below(text, root_text))
            && protected_windows::location_admin_only(&engine.path, root)
            && protected_windows::location_admin_only(&library, root)
    })
}

/// The engine's main library, which the executable loads from the folder
/// beside it named for its version: `<version>\msedge.dll` for Edge,
/// `<version>\chrome.dll` for Chrome and Chromium. `None` for a version that
/// is not dotted digits (no empty part).
#[cfg_attr(not(windows), allow(dead_code))]
fn engine_library(engine: &Path, kind: EngineKind, version: &str) -> Option<PathBuf> {
    let dotted = version
        .split('.')
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    if !dotted {
        return None;
    }
    let name = match kind {
        EngineKind::Edge => "msedge.dll",
        EngineKind::Chromium => "chrome.dll",
    };
    Some(engine.parent()?.join(version).join(name))
}

/// As the Windows rule, for Linux: see above.
#[cfg(all(not(windows), not(target_os = "macos")))]
fn protected_location(engine: &Engine) -> bool {
    engine.publisher_verified
}

/// As the Windows rule, for macOS: see above.
#[cfg(target_os = "macos")]
fn protected_location(_engine: &Engine) -> bool {
    false
}

/// Whether `path` is strictly below `root`, compared as Windows compares
/// paths (case-insensitively, `/` and `\` alike). A path that is not on a
/// drive letter, or that has an empty, `.` or `..` component or a stream
/// name, never is.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_path_below(path: &str, root: &str) -> bool {
    let (path, root) = (windows_normal(path), windows_normal(root));
    let root = root.trim_end_matches('\\');
    let bytes = path.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || &bytes[1..3] != b":\\" {
        return false;
    }
    if path[2..].contains(':')
        || path[3..]
            .split('\\')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return false;
    }
    root.len() >= 3
        && path
            .strip_prefix(root)
            .is_some_and(|rest| rest.len() > 1 && rest.starts_with('\\'))
}

/// A Windows path as Windows compares it: lower case, `/` as `\`.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_normal(text: &str) -> String {
    text.replace('/', "\\").to_lowercase()
}

/// The rights nobody but SYSTEM, Administrators or TrustedInstaller may
/// hold on `folder`, a folder above a protected engine below `root`: every
/// write right on each folder from the engine's own up to and including
/// `root` (nobody else may add a file or folder there), and above `root`
/// only the rights that delete, rename or re-point an entry (a volume root
/// lets users create folders, which cannot change an existing path).
#[cfg_attr(not(windows), allow(dead_code))]
fn folder_forbidden_rights(folder: &str, root: &str) -> u32 {
    let trimmed = |text: &str| windows_normal(text).trim_end_matches('\\').to_owned();
    let is_root = !trimmed(root).is_empty() && trimmed(folder) == trimmed(root);
    if is_root || windows_path_below(folder, root) {
        CONTENT_CHANGE_RIGHTS
    } else {
        ENTRY_CHANGE_RIGHTS
    }
}

/// SYSTEM, Administrators and TrustedInstaller: the accounts that may own
/// and change a protected engine location.
#[cfg_attr(not(windows), allow(dead_code))]
const PRIVILEGED_SIDS: [&str; 3] = [
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];
/// `OWNER RIGHTS`: what the (separately checked) owner holds.
#[cfg_attr(not(windows), allow(dead_code))]
const OWNER_RIGHTS_SID: &str = "S-1-3-4";

/// On a folder above the engine: delete or rename an entry, delete or rename
/// the folder, change its permissions or owner (creating a new entry cannot
/// change an existing path).
#[cfg_attr(not(windows), allow(dead_code))]
const ENTRY_CHANGE_RIGHTS: u32 = 0x0000_0040 // FILE_DELETE_CHILD
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE
/// On the engine file itself, and on each folder from the engine's own up
/// to the protected root: every right that changes it or adds to it.
#[cfg_attr(not(windows), allow(dead_code))]
const CONTENT_CHANGE_RIGHTS: u32 = ENTRY_CHANGE_RIGHTS
    | 0x0000_0002 // FILE_WRITE_DATA
    | 0x0000_0004 // FILE_APPEND_DATA
    | 0x0000_0010 // FILE_WRITE_EA
    | 0x0000_0100; // FILE_WRITE_ATTRIBUTES

/// Whether anyone but SYSTEM, Administrators or TrustedInstaller can change
/// an object: its owner is someone else, or an effective allow ACE grants
/// another SID any of `forbidden` (the rule of `orcel-authority`'s
/// `rights_problems`).
#[cfg_attr(not(windows), allow(dead_code))]
fn rights_allow_change(owner: &str, effective_aces: &[(String, u32)], forbidden: u32) -> bool {
    let privileged = |sid: &str| {
        PRIVILEGED_SIDS
            .iter()
            .any(|ok| ok.eq_ignore_ascii_case(sid))
    };
    !privileged(owner)
        || effective_aces.iter().any(|(sid, mask)| {
            !privileged(sid) && !sid.eq_ignore_ascii_case(OWNER_RIGHTS_SID) && mask & forbidden != 0
        })
}

/// The first candidate that verifies. A candidate refused as unavailable is
/// skipped; if none verifies and one ran out of time being verified, that
/// is the answer (#503: a timeout is never reported as "no engine").
fn first_verified(
    candidates: Vec<PathBuf>,
    verify: impl Fn(&Path) -> Result<Engine, HostError>,
) -> Result<Engine, HostError> {
    let mut timed_out = false;
    for path in candidates {
        match verify(&path) {
            Ok(engine) => return Ok(engine),
            Err(HostError::Unavailable(UnavailableReason::VerificationTimedOut)) => {
                timed_out = true;
            }
            Err(HostError::Unavailable(_)) => continue,
            Err(other) => return Err(other),
        }
    }
    Err(HostError::Unavailable(if timed_out {
        UnavailableReason::VerificationTimedOut
    } else {
        UnavailableReason::NoEngine
    }))
}

fn candidate_executables(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for kind in [EngineKind::Edge, EngineKind::Chromium] {
        for name in kind.executable_names() {
            out.push(root.join(name));
        }
    }
    out.sort();
    out
}

/// The engine kind a candidate's file name names, if any.
fn candidate_kind(path: &Path) -> Option<EngineKind> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if ["msedge.exe", "msedge", "microsoft edge"].contains(&file_name.as_str()) {
        Some(EngineKind::Edge)
    } else if [
        "chrome.exe",
        "chrome",
        "chromium",
        "chromium-browser",
        "google chrome",
    ]
    .contains(&file_name.as_str())
    {
        Some(EngineKind::Chromium)
    } else {
        None
    }
}

fn verify_candidate(path: &Path) -> Result<Engine, HostError> {
    let Some(kind) = candidate_kind(path) else {
        return Err(HostError::Unavailable(UnavailableReason::UnsupportedEngine));
    };
    if !path.is_file() {
        return Err(HostError::Unavailable(UnavailableReason::NoEngine));
    }
    let version = probe_version(path)?;
    let publisher_verified = verify_publisher(path)?;
    Ok(Engine {
        path: path.to_path_buf(),
        kind,
        version,
        publisher_verified,
        fallback: false,
        #[cfg(test)]
        stand_in: false,
    })
}

/// The engine's version. On Windows it is read from the executable's
/// version resource without running anything: Chromium-family engines print
/// no version for `--version` on Windows and instead hand the command to an
/// already-running browser session, which would touch the user's personal
/// profile. Elsewhere `<engine> --version` runs with a bounded wait and a
/// scrubbed environment.
#[cfg(windows)]
pub fn probe_version(engine: &Path) -> Result<String, HostError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO,
    };
    let path: Vec<u16> = engine.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut ignored = 0u32;
    // SAFETY: NUL-terminated path; the out-parameter is valid.
    let size = unsafe { GetFileVersionInfoSizeW(path.as_ptr(), &mut ignored) };
    if size == 0 || size > 1 << 20 {
        return Err(HostError::Unavailable(UnavailableReason::UnsupportedEngine));
    }
    let mut block = vec![0u8; size as usize];
    // SAFETY: the buffer holds `size` bytes.
    if unsafe { GetFileVersionInfoW(path.as_ptr(), 0, size, block.as_mut_ptr().cast()) } == 0 {
        return Err(HostError::Unavailable(UnavailableReason::UnsupportedEngine));
    }
    let root: Vec<u16> = "\\".encode_utf16().chain(Some(0)).collect();
    let mut info: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut len = 0u32;
    // SAFETY: `block` is a version resource; the result points into it.
    if unsafe { VerQueryValueW(block.as_ptr().cast(), root.as_ptr(), &mut info, &mut len) } == 0
        || info.is_null()
        || (len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>()
    {
        return Err(HostError::Unavailable(UnavailableReason::UnsupportedEngine));
    }
    // SAFETY: VerQueryValueW returned a VS_FIXEDFILEINFO inside `block`.
    let fixed = unsafe { std::ptr::read_unaligned(info as *const VS_FIXEDFILEINFO) };
    if fixed.dwSignature != 0xFEEF_04BD {
        return Err(HostError::Unavailable(UnavailableReason::UnsupportedEngine));
    }
    let version = format!(
        "{}.{}.{}.{}",
        fixed.dwProductVersionMS >> 16,
        fixed.dwProductVersionMS & 0xFFFF,
        fixed.dwProductVersionLS >> 16,
        fixed.dwProductVersionLS & 0xFFFF
    );
    parse_version(&version).ok_or(HostError::Unavailable(UnavailableReason::UnsupportedEngine))
}

/// XP-14: on macOS the version comes from the app bundle's Info.plist,
/// which must name the expected bundle; nothing is run.
#[cfg(target_os = "macos")]
pub fn probe_version(engine: &Path) -> Result<String, HostError> {
    macos::bundle_version(engine)
}

/// Run `<engine> --version` with a bounded wait and parse the version.
/// The probe inherits only a scrubbed environment.
#[cfg(all(not(windows), not(target_os = "macos")))]
pub fn probe_version(engine: &Path) -> Result<String, HostError> {
    let mut child = std::process::Command::new(engine)
        .arg("--version")
        .env_clear()
        .envs(probe_env())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|_| HostError::Unavailable(UnavailableReason::NoEngine))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return Err(HostError::Unavailable(UnavailableReason::UnsupportedEngine));
                }
                let output = child
                    .wait_with_output()
                    .map_err(|_| HostError::Unavailable(UnavailableReason::LaunchFailed))?;
                let text = String::from_utf8_lossy(&output.stdout);
                return parse_version(&text)
                    .ok_or(HostError::Unavailable(UnavailableReason::UnsupportedEngine));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    return Err(HostError::Unavailable(UnavailableReason::LaunchFailed));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => return Err(HostError::Unavailable(UnavailableReason::LaunchFailed)),
        }
    }
}

/// XP-14: the string value of `key` in an XML property list (the first
/// `<key>` with that exact text, followed by a `<string>`). Binary or
/// malformed lists give `None`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn plist_string(xml: &str, key: &str) -> Option<String> {
    if !xml.trim_start().starts_with("<?xml") {
        return None;
    }
    let marker = format!("<key>{key}</key>");
    let after = &xml[xml.find(&marker)? + marker.len()..];
    let after = after.trim_start();
    let value = after.strip_prefix("<string>")?;
    let end = value.find("</string>")?;
    let value = &value[..end];
    // Entities and nested markup are not expected in these values.
    (!value.contains(['<', '&']) && !value.is_empty() && value.len() <= 256)
        .then(|| value.to_owned())
}

fn parse_version(text: &str) -> Option<String> {
    let mut run = String::new();
    let mut runs = Vec::new();
    for ch in text.chars().chain(std::iter::once(' ')) {
        if ch.is_ascii_digit() || (ch == '.' && !run.is_empty()) {
            run.push(ch);
        } else if !run.is_empty() {
            runs.push(std::mem::take(&mut run));
        }
    }
    runs.into_iter().find(|run| run.matches('.').count() >= 2)
}

/// Minimal scrubbed environment for the non-Windows version probe. No
/// caller, user, or Orcel secret variable is inherited.
#[cfg(all(not(windows), not(target_os = "macos")))]
fn probe_env() -> Vec<(OsString, OsString)> {
    platform_probe_env()
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn platform_probe_env() -> Vec<(OsString, OsString)> {
    vec![
        (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
        (OsString::from("LANG"), OsString::from("C")),
    ]
}

#[cfg(windows)]
fn platform_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for name in ["msedge.exe", "chrome.exe"] {
        if let Some(path) = app_paths_executable(name) {
            out.push(path);
        }
    }
    if let Some(program_files) = std::env::var_os("ProgramFiles") {
        out.push(Path::new(&program_files).join("Microsoft/Edge/Application/msedge.exe"));
        out.push(Path::new(&program_files).join("Google/Chrome/Application/chrome.exe"));
    }
    if let Some(program_files_x86) = std::env::var_os("ProgramFiles(x86)") {
        out.push(Path::new(&program_files_x86).join("Microsoft/Edge/Application/msedge.exe"));
        out.push(Path::new(&program_files_x86).join("Google/Chrome/Application/chrome.exe"));
    }
    out.sort();
    // One file spelled twice (Windows paths ignore case, and `/` is `\`) is
    // one candidate; the first spelling in that order is kept.
    let mut seen = std::collections::HashSet::new();
    out.retain(|path| seen.insert(path.to_string_lossy().replace('/', "\\").to_lowercase()));
    out
}

/// XP-14: stable-channel app bundles in /Applications and ~/Applications.
#[cfg(target_os = "macos")]
fn platform_candidates() -> Vec<PathBuf> {
    macos::candidates()
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn platform_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in [
        "/usr/bin",
        "/usr/local/bin",
        "/opt/google/chrome",
        "/snap/bin",
    ] {
        out.extend(candidate_executables(Path::new(dir)));
    }
    // PATH lookup for the known names.
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for kind in [EngineKind::Edge, EngineKind::Chromium] {
                for name in kind.executable_names() {
                    let candidate = dir.join(name);
                    if candidate.is_file() {
                        out.push(candidate);
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
        WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
        WTD_UI_NONE,
    };
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ,
    };

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    pub(super) fn app_paths_executable(file_name: &str) -> Option<PathBuf> {
        let subkey =
            format!("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\{file_name}");
        for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
            let mut size: u32 = 0;
            // SAFETY: query the size first with a null buffer.
            let status = unsafe {
                RegGetValueW(
                    hive,
                    wide(&subkey).as_ptr(),
                    std::ptr::null(),
                    RRF_RT_REG_SZ,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut size,
                )
            };
            if status != ERROR_SUCCESS || size == 0 || size > 32_768 {
                continue;
            }
            let mut buffer = vec![0u16; (size as usize).div_ceil(2)];
            let mut actual = (buffer.len() * 2) as u32;
            // SAFETY: buffer length is passed in `actual`.
            let status = unsafe {
                RegGetValueW(
                    hive,
                    wide(&subkey).as_ptr(),
                    std::ptr::null(),
                    RRF_RT_REG_SZ,
                    std::ptr::null_mut(),
                    buffer.as_mut_ptr() as *mut _,
                    &mut actual,
                )
            };
            if status != ERROR_SUCCESS {
                continue;
            }
            let path = String::from_utf16_lossy(&buffer)
                .trim_matches('\0')
                .trim()
                .trim_matches('"')
                .to_owned();
            if !path.is_empty() {
                return Some(PathBuf::from(path));
            }
        }
        None
    }

    pub(super) fn verify_publisher(path: &Path) -> Result<bool, HostError> {
        let wide_path = wide(&path.to_string_lossy());
        // SAFETY: all structures are zeroed then fully initialized below;
        // `data.u.pFile` matches `dwUnionChoice`, and every borrow outlives
        // the verification call, which performs no mutation.
        unsafe {
            let mut file_info: WINTRUST_FILE_INFO = std::mem::zeroed();
            file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
            file_info.pcwszFilePath = wide_path.as_ptr();
            let mut data: WINTRUST_DATA = std::mem::zeroed();
            data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
            data.dwUIChoice = WTD_UI_NONE;
            data.fdwRevocationChecks = WTD_REVOKE_NONE;
            data.dwUnionChoice = WTD_CHOICE_FILE;
            data.dwStateAction = WTD_STATEACTION_VERIFY;
            data.hWVTStateData = 0 as HANDLE;
            data.Anonymous.pFile = &mut file_info;
            let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            let verified =
                WinVerifyTrust(0 as HANDLE, &mut action, &mut data as *mut _ as *mut c_void) == 0;
            // A verify keeps state until it is closed; without this each check leaked it.
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(0 as HANDLE, &mut action, &mut data as *mut _ as *mut c_void);
            Ok(verified)
        }
    }
}

#[cfg(windows)]
fn verify_publisher(path: &Path) -> Result<bool, HostError> {
    if !windows::verify_publisher(path)? {
        return Err(HostError::Unavailable(UnavailableReason::UnsupportedEngine));
    }
    Ok(true)
}

/// XP-14: the app bundle's code signature must satisfy the vendor's
/// designated requirement (Apple-anchored, the vendor's team, the bundle's
/// identifier); otherwise the engine is refused.
#[cfg(target_os = "macos")]
fn verify_publisher(path: &Path) -> Result<bool, HostError> {
    if !macos::verify_signature(path)? {
        return Err(HostError::Unavailable(UnavailableReason::UnsupportedEngine));
    }
    Ok(true)
}

/// XP-14 (Linux): the engine is verified when its path is its own real path
/// (not a link to it), belongs to the vendor's own package
/// (`google-chrome-stable` or `microsoft-edge-stable`, from `dpkg -S`, else
/// `rpm -qf`), and that package's installed files are unmodified against
/// the package database (`dpkg --verify`, else `rpm -V`; changed conffiles
/// are configuration and allowed). A vendor package whose files fail that
/// check is refused. Anything else (another package, no package manager,
/// an unowned file, a link) stays unverified, as before: weaker than
/// Authenticode or a macOS code signature, because the database records
/// only file digests (md5 for dpkg) and is only as trustworthy as the root
/// account that wrote it (recorded in the SG-000074 note).
///
/// SG-000115 S-07 hardening: the engine, every directory above it and
/// everything in its install directory must also be owned by root and
/// writable by no one else (`install_tree_trusted`). The package check is a
/// moment in time; a file or directory another account can write could be
/// swapped after it. The tree check can only turn a pass into "unverified":
/// a refusal stays a refusal.
#[cfg(all(not(windows), not(target_os = "macos")))]
fn verify_publisher(path: &Path) -> Result<bool, HostError> {
    verify_publisher_in(path, &PackageDb::production())
}

/// Where the Linux verification looks: the system's package database and
/// root ownership in production; a private dpkg root (`--root`) and the
/// test account in the fixture tests.
#[cfg(all(not(windows), not(target_os = "macos")))]
struct PackageDb {
    /// `None` in production. In tests, a private dpkg root: paths are
    /// queried relative to it, and the ownership walk stops at it.
    #[cfg(test)]
    root: Option<PathBuf>,
    /// The account that must own the install tree: root (0) in production.
    owner: u32,
}

#[cfg(all(not(windows), not(target_os = "macos")))]
impl PackageDb {
    /// The fixture tests' private dpkg root; always `None` outside tests,
    /// where the field does not exist.
    fn test_root(&self) -> Option<&PathBuf> {
        #[cfg(test)]
        {
            self.root.as_ref()
        }
        #[cfg(not(test))]
        {
            None
        }
    }

    fn production() -> Self {
        Self {
            #[cfg(test)]
            root: None,
            owner: 0,
        }
    }
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn verify_publisher_in(path: &Path, db: &PackageDb) -> Result<bool, HostError> {
    let Ok(real) = path.canonicalize() else {
        return Ok(false);
    };
    // A link (say a `chrome` in a writable PATH directory) can be swapped
    // after the check, so only the real file itself can be verified.
    if real != path {
        return Ok(false);
    }
    // The engine's own install directory: what it runs is there.
    let Some(code_path) = real.parent() else {
        return Ok(false);
    };
    // Computed first, applied last: it can only turn a verified engine into
    // an unverified one. A vendor package whose files fail the package check
    // is still refused (`UnsupportedEngine`), exactly as before.
    let tree_ok = install_tree_trusted(&real, code_path, db);
    // The paths as the package database records them.
    let (real_text, code_dir) = match db.test_root() {
        None => (
            real.to_string_lossy().into_owned(),
            code_path.to_string_lossy().into_owned(),
        ),
        Some(root) => {
            let Ok(root) = root.canonicalize() else {
                return Ok(false);
            };
            let (Ok(file), Ok(dir)) = (real.strip_prefix(&root), code_path.strip_prefix(&root))
            else {
                return Ok(false);
            };
            (
                format!("/{}", file.to_string_lossy()),
                format!("/{}", dir.to_string_lossy()),
            )
        }
    };
    let root_flag = db
        .test_root()
        .map(|root| format!("--root={}", root.display()));
    let admin_flag = db
        .test_root()
        .map(|root| format!("--admindir={}", root.join("var/lib/dpkg").display()));
    let query: Vec<&str> = admin_flag
        .iter()
        .map(String::as_str)
        .chain(["-S", real_text.as_str()])
        .collect();
    // #503: an ownership query that runs out of time is reported as such,
    // never as "not owned" (which would quietly mean unverified).
    match run_package_tool("dpkg-query", &query, QUERY_DEADLINE) {
        PackageRun::Finished {
            success: true,
            output,
        } => {
            let Some(package) = dpkg_owner(&output, &real_text) else {
                return Ok(false);
            };
            if vendor_package(&package).is_none() {
                return Ok(false);
            }
            let verify: Vec<&str> = root_flag
                .iter()
                .map(String::as_str)
                .chain(["--verify", package.as_str()])
                .collect();
            return dpkg_verdict(
                run_package_tool("dpkg", &verify, VERIFY_DEADLINE),
                &code_dir,
            )
            .map(|verified| verified && tree_ok);
        }
        PackageRun::TimedOut => return Err(verification_timed_out()),
        PackageRun::Finished { .. } | PackageRun::Unavailable => {}
    }
    // The fixture tests use a private dpkg root only; rpm is never asked
    // about one.
    if db.test_root().is_some() {
        return Ok(false);
    }
    match run_package_tool(
        "rpm",
        &["-qf", "--queryformat", "%{NAME}\\n", &real_text],
        QUERY_DEADLINE,
    ) {
        PackageRun::Finished {
            success: true,
            output,
        } => {
            let package = output.trim();
            if output.lines().count() != 1 || vendor_package(package).is_none() {
                return Ok(false);
            }
            rpm_verdict(
                run_package_tool("rpm", &["-V", package], VERIFY_DEADLINE),
                &code_dir,
            )
            .map(|verified| verified && tree_ok)
        }
        PackageRun::TimedOut => Err(verification_timed_out()),
        PackageRun::Finished { .. } | PackageRun::Unavailable => Ok(false),
    }
}

/// At most this many entries are walked in an install directory; more
/// fails closed (Chrome's has about 1,500).
#[cfg(all(not(windows), not(target_os = "macos")))]
const MAX_INSTALL_ENTRIES: usize = 20_000;

/// SG-000115 S-07: whether the engine can only have been placed, and can
/// only be changed, by `db.owner` (root in production).
/// - The engine and every directory above it, up to `/` (or the fixture
///   root), are owned by `db.owner`, are not links, and are writable by
///   neither group nor others.
/// - Every entry in the install directory, walked without following links
///   and bounded, is owned by `db.owner` and writable by neither group nor
///   others; a link there must stay inside the install directory.
///
/// Any failure to read fails closed.
#[cfg(all(not(windows), not(target_os = "macos")))]
fn install_tree_trusted(engine: &Path, code_dir: &Path, db: &PackageDb) -> bool {
    install_tree_problem(engine, code_dir, db).is_none()
}

/// The first reason the install tree is not trusted (the path and what is
/// wrong with it), or `None`. Kept separate so tests and CI can say which
/// entry failed.
#[cfg(all(not(windows), not(target_os = "macos")))]
fn install_tree_problem(engine: &Path, code_dir: &Path, db: &PackageDb) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let describe = |path: &Path, meta: &std::fs::Metadata| {
        format!(
            "{}: uid {} mode {:o}{}",
            path.display(),
            meta.uid(),
            meta.mode() & 0o7777,
            if meta.file_type().is_symlink() {
                " (link)"
            } else {
                ""
            }
        )
    };
    let safe = |meta: &std::fs::Metadata| meta.uid() == db.owner && meta.mode() & 0o022 == 0;
    let stop = db.test_root().and_then(|root| root.canonicalize().ok());
    let mut current = Some(engine);
    while let Some(path) = current {
        if stop.as_deref() == Some(path) {
            break;
        }
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return Some(format!("{}: unreadable", path.display()));
        };
        if meta.file_type().is_symlink() || !safe(&meta) {
            return Some(format!("ancestor {}", describe(path, &meta)));
        }
        current = path.parent();
    }
    let mut stack = vec![code_dir.to_path_buf()];
    let mut walked = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Some(format!("{}: unreadable directory", dir.display()));
        };
        for entry in entries {
            walked += 1;
            if walked > MAX_INSTALL_ENTRIES {
                return Some(format!("more than {MAX_INSTALL_ENTRIES} entries"));
            }
            let Ok(entry) = entry else {
                return Some(format!("{}: unreadable entry", dir.display()));
            };
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                return Some(format!("{}: unreadable", path.display()));
            };
            if meta.file_type().is_symlink() {
                // The link itself must be ours, and every hop of its chain
                // must stay inside the install directory (each target is
                // then walked too).
                if meta.uid() != db.owner || !link_stays_inside(&path, code_dir) {
                    let target = std::fs::read_link(&path)
                        .map(|t| t.display().to_string())
                        .unwrap_or_default();
                    return Some(format!("{} -> {target}", describe(&path, &meta)));
                }
                continue;
            }
            if !safe(&meta) {
                return Some(describe(&path, &meta));
            }
            if meta.is_dir() {
                stack.push(path);
            }
        }
    }
    None
}

/// Whether every hop of the link chain starting at `link` stays inside
/// `code_dir`: each target must be relative and made only of plain names
/// (no `/` root, no `..`), and the chain must end within a few hops at an
/// existing entry. A chain through any outside path could be re-pointed
/// after the check.
#[cfg(all(not(windows), not(target_os = "macos")))]
fn link_stays_inside(link: &Path, code_dir: &Path) -> bool {
    use std::path::Component;
    let mut current = link.to_path_buf();
    for _ in 0..8 {
        let Ok(target) = std::fs::read_link(&current) else {
            return false;
        };
        if !target
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        {
            return false;
        }
        let Some(dir) = current.parent() else {
            return false;
        };
        current = dir.join(target);
        if !current.starts_with(code_dir) {
            return false;
        }
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => continue,
            Ok(_) => return true,
            Err(_) => return false,
        }
    }
    false
}

/// #503: how long a package ownership query (`dpkg-query -S`, `rpm -qf`)
/// may take. It reads only the package database's file lists.
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
const QUERY_DEADLINE: Duration = Duration::from_secs(15);
/// #503: how long a full package verification (`dpkg --verify`, `rpm -V`)
/// may take. It hashes every installed file of the package (hundreds of MB
/// for Chrome or Edge). Measured on a local NVMe disk for a 292 MB,
/// 1519-file package: 0.7 s warm, 1.3-1.9 s with a cold page cache, 2.2-2.5
/// s cold under heavy CPU and I/O load; on a hosted CI runner's network disk
/// under parallel tests it once ran past 15 s. The check itself is never
/// shortened or skipped to fit a deadline.
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
const VERIFY_DEADLINE: Duration = Duration::from_secs(120);

/// One package tool run.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
enum PackageRun {
    /// It exited; `success` is its exit status, `output` its stdout.
    Finished { success: bool, output: String },
    /// It ran past its deadline and was killed.
    TimedOut,
    /// It is not installed, could not start, or printed more than the
    /// output bound.
    Unavailable,
}

#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn verification_timed_out() -> HostError {
    HostError::Unavailable(UnavailableReason::VerificationTimedOut)
}

/// The verdict of `dpkg --verify` for a vendor package. It exits 0 even
/// when it reports changes, so its report decides; a nonzero exit is a real
/// error. Anything but a clean report is refused as an untrusted engine; a
/// timeout is reported as a timeout.
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn dpkg_verdict(run: PackageRun, code_dir: &str) -> Result<bool, HostError> {
    match run {
        PackageRun::Finished {
            success: true,
            output,
        } if verify_report_clean(&output, code_dir) => Ok(true),
        PackageRun::TimedOut => Err(verification_timed_out()),
        _ => Err(HostError::Unavailable(UnavailableReason::UnsupportedEngine)),
    }
}

/// The verdict of `rpm -V` for a vendor package. It exits nonzero whenever
/// it reports any change, conffiles included, so its output decides; a
/// nonzero exit with nothing reported is a real error (refused).
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn rpm_verdict(run: PackageRun, code_dir: &str) -> Result<bool, HostError> {
    match run {
        PackageRun::Finished {
            success: true,
            output,
        } if output.trim().is_empty() => Ok(true),
        PackageRun::Finished {
            success: false,
            output,
        } if !output.trim().is_empty() && verify_report_clean(&output, code_dir) => Ok(true),
        PackageRun::TimedOut => Err(verification_timed_out()),
        _ => Err(HostError::Unavailable(UnavailableReason::UnsupportedEngine)),
    }
}

/// XP-14 (Linux): the vendor packages whose files may be a verified engine.
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn vendor_package(name: &str) -> Option<EngineKind> {
    match name {
        "google-chrome-stable" => Some(EngineKind::Chromium),
        "microsoft-edge-stable" => Some(EngineKind::Edge),
        _ => None,
    }
}

/// The single package `dpkg -S` names for exactly `path` (`pkg: path`, or
/// `pkg:arch: path`); diversions and several owners give `None`.
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn dpkg_owner(output: &str, path: &str) -> Option<String> {
    let mut owners = output
        .lines()
        .filter_map(|line| line.strip_suffix(path)?.strip_suffix(": "));
    let owner = owners.next()?;
    if owners.next().is_some() || owner.contains(',') || owner.starts_with("diversion") {
        return None;
    }
    let name = owner.split(':').next()?.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

/// Whether a `dpkg --verify` or `rpm -V` report leaves the engine's code
/// intact. Each line names one changed or missing file (`??5?????? c
/// /etc/x`, `missing     /etc/y`, `S.5....T.  c /etc/z`). A file outside
/// the engine's install directory `code_dir` (a conffile, a cron job, a
/// menu entry) is not what the engine runs (CI images, for one, delete
/// Chrome's `/etc/cron.daily` repository job). Any change inside
/// `code_dir`, conffile or not, or a line that names no absolute path, is
/// not clean.
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn verify_report_clean(output: &str, code_dir: &str) -> bool {
    let inside = format!("{}/", code_dir.trim_end_matches('/'));
    output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .all(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let Some(path) = fields.last().filter(|path| path.starts_with('/')) else {
                return false;
            };
            // Inside the install directory nothing may change, conffile or
            // not. This relies on the vendor packages keeping everything the
            // engine runs in that one directory (true for Chrome and Edge);
            // an engine in a shared directory such as /usr/bin would make
            // the rule weaker.
            !(path.starts_with(&inside) || *path == code_dir)
        })
}

/// Run a package-database tool with the scrubbed probe environment and a
/// bounded wait: `TimedOut` past `deadline` (the child is killed),
/// `Unavailable` when it is absent or prints too much.
/// Stdout is drained on its own thread (so a large answer never blocks the
/// tool), at most 1 MiB is kept, and the child is always reaped.
#[cfg(all(not(windows), not(target_os = "macos")))]
fn run_package_tool(program: &str, args: &[&str], deadline: Duration) -> PackageRun {
    use std::io::Read;
    use std::os::unix::process::CommandExt;
    const MAX_OUTPUT: u64 = 1 << 20;
    // Its own process group, so a deadline kills everything it started: a
    // helper still holding stdout would otherwise keep the wait open past
    // the deadline (#503).
    let Ok(mut child) = std::process::Command::new(program)
        .args(args)
        .env_clear()
        .envs(probe_env())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .process_group(0)
        .spawn()
    else {
        return PackageRun::Unavailable;
    };
    let Some(stdout) = child.stdout.take() else {
        kill_tool_group(&mut child);
        return PackageRun::Unavailable;
    };
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut limited = stdout.take(MAX_OUTPUT + 1);
        let _ = limited.read_to_end(&mut kept);
        // Keep draining past the cap so the tool can finish.
        let _ = std::io::copy(&mut limited.into_inner(), &mut std::io::sink());
        let _ = sender.send(kept);
    });
    let deadline = Instant::now() + deadline;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Ok(None) => {
                kill_tool_group(&mut child);
                return PackageRun::TimedOut;
            }
            Err(_) => {
                kill_tool_group(&mut child);
                return PackageRun::Unavailable;
            }
        }
    };
    // The tool exited; its output must also end by the deadline (a helper
    // it left behind may hold the pipe). The leader is reaped, so its group
    // id is no longer ours to signal: the reader thread is left to end with
    // the pipe.
    let wait = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(500));
    let Ok(kept) = receiver.recv_timeout(wait) else {
        return PackageRun::TimedOut;
    };
    if kept.len() as u64 > MAX_OUTPUT {
        return PackageRun::Unavailable;
    }
    PackageRun::Finished {
        success: status.success(),
        output: String::from_utf8_lossy(&kept).into_owned(),
    }
}

/// Kill a package tool and everything in its process group, then reap it.
#[cfg(all(not(windows), not(target_os = "macos")))]
fn kill_tool_group(child: &mut std::process::Child) {
    extern "C" {
        fn kill(pid: i32, signal: i32) -> i32;
    }
    const SIGKILL: i32 = 9;
    if let Ok(pgid) = i32::try_from(child.id()) {
        // SAFETY: kill takes two integers. A negative pid addresses the
        // process group whose leader is our own child, still unreaped here,
        // so the group id cannot belong to anyone else.
        let _ = unsafe { kill(-pgid, SIGKILL) };
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(windows)]
fn app_paths_executable(name: &str) -> Option<PathBuf> {
    windows::app_paths_executable(name)
}

/// SG-000115 S-07: the Linux verifier against a real dpkg (fixture
/// packages; test builds only).
#[cfg(all(test, not(windows), not(target_os = "macos")))]
#[path = "discovery_linux_tests.rs"]
mod linux_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xp14_linux_package_answers_are_read_strictly() {
        let chrome = "/opt/google/chrome/chrome";
        assert_eq!(
            dpkg_owner("google-chrome-stable: /opt/google/chrome/chrome\n", chrome).as_deref(),
            Some("google-chrome-stable")
        );
        assert_eq!(
            dpkg_owner(
                "google-chrome-stable:amd64: /opt/google/chrome/chrome\n",
                chrome
            )
            .as_deref(),
            Some("google-chrome-stable")
        );
        // Another path, several owners, a diversion: no owner.
        assert_eq!(
            dpkg_owner(
                "google-chrome-stable: /opt/google/chrome/chrome-sandbox\n",
                chrome
            ),
            None
        );
        assert_eq!(
            dpkg_owner("a, b: /opt/google/chrome/chrome\n", chrome),
            None
        );
        assert_eq!(
            dpkg_owner("diversion by x from: /opt/google/chrome/chrome\n", chrome),
            None
        );
        assert_eq!(
            vendor_package("google-chrome-stable"),
            Some(EngineKind::Chromium)
        );
        assert_eq!(
            vendor_package("microsoft-edge-stable"),
            Some(EngineKind::Edge)
        );
        assert_eq!(vendor_package("chromium-browser"), None);
        let dir = "/opt/google/chrome";
        assert!(verify_report_clean("", dir));
        // Configuration and files outside the install directory are not code.
        assert!(verify_report_clean(
            "??5?????? c /etc/default/google-chrome\n",
            dir
        ));
        assert!(verify_report_clean(
            "missing     /etc/cron.daily/google-chrome\n",
            dir
        ));
        assert!(verify_report_clean("S.5....T.  c /etc/x.conf\n", dir));
        // Any change to the engine's own files is not clean.
        assert!(!verify_report_clean(
            "??5??????   /opt/google/chrome/chrome\n",
            dir
        ));
        assert!(!verify_report_clean(
            "missing     /opt/google/chrome/libEGL.so\n",
            dir
        ));
        assert!(!verify_report_clean(
            "S.5....T.    /opt/google/chrome/chrome\n",
            dir
        ));
        assert!(!verify_report_clean(
            "missing     /opt/google/chrome\n",
            dir
        ));
        // Even a conffile inside the install directory is a change to the engine.
        assert!(!verify_report_clean(
            "??5?????? c /opt/google/chrome/default.conf\n",
            dir
        ));
        // A prefix that is not the directory is outside it.
        assert!(verify_report_clean(
            "missing     /opt/google/chrome-beta/chrome\n",
            dir
        ));
        // A line naming no absolute path is not understood.
        assert!(!verify_report_clean("error: something\n", dir));
        verdicts_keep_a_timeout_apart_from_an_untrusted_engine(dir);
    }

    /// #503: a verification that ran out of time is `VerificationTimedOut`,
    /// never `UnsupportedEngine` (untrusted) and never `Ok(false)`
    /// (unverified); a clean report verifies and a dirty one is refused.
    fn verdicts_keep_a_timeout_apart_from_an_untrusted_engine(dir: &str) {
        fn reason(verdict: Result<bool, HostError>) -> Option<UnavailableReason> {
            match verdict {
                Err(HostError::Unavailable(reason)) => Some(reason),
                _ => None,
            }
        }
        let finished = |success: bool, output: &str| PackageRun::Finished {
            success,
            output: output.into(),
        };
        let changed = "??5??????   /opt/google/chrome/chrome\n";
        // dpkg --verify
        assert!(matches!(dpkg_verdict(finished(true, ""), dir), Ok(true)));
        assert_eq!(
            reason(dpkg_verdict(PackageRun::TimedOut, dir)),
            Some(UnavailableReason::VerificationTimedOut)
        );
        for refused in [
            finished(true, changed),
            finished(false, ""),
            PackageRun::Unavailable,
        ] {
            assert_eq!(
                reason(dpkg_verdict(refused, dir)),
                Some(UnavailableReason::UnsupportedEngine)
            );
        }
        // rpm -V
        assert!(matches!(rpm_verdict(finished(true, ""), dir), Ok(true)));
        assert!(matches!(
            rpm_verdict(finished(false, "S.5....T.  c /etc/x.conf\n"), dir),
            Ok(true)
        ));
        assert_eq!(
            reason(rpm_verdict(PackageRun::TimedOut, dir)),
            Some(UnavailableReason::VerificationTimedOut)
        );
        for refused in [
            finished(false, changed),
            finished(false, ""),
            PackageRun::Unavailable,
        ] {
            assert_eq!(
                reason(rpm_verdict(refused, dir)),
                Some(UnavailableReason::UnsupportedEngine)
            );
        }
        // The two deadlines stay distinct, and verification gets the longer.
        assert!(VERIFY_DEADLINE > QUERY_DEADLINE);
    }

    /// #503: the tool runner itself kills a tool that runs past its deadline
    /// and says so, and tells an absent tool apart from a slow one.
    #[cfg(target_os = "linux")]
    #[test]
    fn package_tools_that_run_too_long_are_reported_as_timed_out() {
        let started = Instant::now();
        assert_eq!(
            run_package_tool("sh", &["-c", "sleep 30"], Duration::from_millis(300)),
            PackageRun::TimedOut
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the slow tool was not killed"
        );
        // A tool that exits but leaves a helper holding stdout: the output
        // wait ends at the deadline too.
        let started = Instant::now();
        assert_eq!(
            run_package_tool(
                "sh",
                &["-c", "setsid sleep 30 & exit 0"],
                Duration::from_millis(300)
            ),
            PackageRun::TimedOut
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "a helper holding the output kept the wait open"
        );
        assert_eq!(
            run_package_tool("orcel-no-such-package-tool", &[], QUERY_DEADLINE),
            PackageRun::Unavailable
        );
        assert_eq!(
            run_package_tool("sh", &["-c", "echo ok"], QUERY_DEADLINE),
            PackageRun::Finished {
                success: true,
                output: "ok\n".into()
            }
        );
        // More than the 1 MiB output bound is refused, not truncated.
        assert_eq!(
            run_package_tool("sh", &["-c", "head -c 2000000 /dev/zero"], QUERY_DEADLINE),
            PackageRun::Unavailable
        );
    }

    /// On a Linux machine with Chrome installed from Google's package (the
    /// ubuntu CI image), the engine verifies; a byte-identical copy outside
    /// the package does not.
    #[cfg(target_os = "linux")]
    #[test]
    fn xp14_linux_the_vendor_package_verifies_and_a_copy_does_not() {
        let installed = Path::new("/opt/google/chrome/chrome");
        let owned = matches!(
            run_package_tool("dpkg-query", &["-S", "/opt/google/chrome/chrome"], QUERY_DEADLINE),
            PackageRun::Finished { success: true, output }
                if dpkg_owner(&output, "/opt/google/chrome/chrome").as_deref() == Some("google-chrome-stable")
        );
        if !installed.is_file() || !owned {
            assert!(
                std::env::var_os("CI").is_none(),
                "google-chrome-stable is expected on the CI runner"
            );
            return;
        }
        let started = Instant::now();
        let verify = run_package_tool(
            "dpkg",
            &["--verify", "google-chrome-stable"],
            VERIFY_DEADLINE,
        );
        // #503: how long the full verification took on this runner.
        eprintln!(
            "XP14-EVIDENCE dpkg --verify google-chrome-stable took {:?}",
            started.elapsed()
        );
        let verdict = verify_publisher(installed);
        // SG-000115 S-07: the package check must pass on its own (only
        // changes outside the install directory), and the verdict must then
        // follow the install tree. The hosted image leaves the tree
        // world-writable (prep/SG-000115.md), so there it is unverified,
        // never refused and never verified.
        let tree = install_tree_problem(
            installed,
            Path::new("/opt/google/chrome"),
            &PackageDb::production(),
        );
        eprintln!("SG115-EVIDENCE real Chrome install tree: {tree:?}");
        assert!(
            matches!(&verify, PackageRun::Finished { success: true, output } if verify_report_clean(output, "/opt/google/chrome")),
            "dpkg --verify google-chrome-stable: {verify:?}"
        );
        assert!(
            matches!(verdict, Ok(verified) if verified == tree.is_none()),
            "{verdict:?}; install tree: {tree:?}"
        );
        let copy_dir =
            std::env::temp_dir().join(format!("orcel-xp14-linux-{}", std::process::id()));
        std::fs::create_dir_all(&copy_dir).unwrap();
        let copy = copy_dir.join("chrome");
        std::fs::copy(installed, &copy).unwrap();
        assert!(!verify_publisher(&copy).unwrap());
        // A link to the real binary is not the binary: it stays unverified.
        let link = copy_dir.join("chrome-link");
        std::os::unix::fs::symlink(installed, &link).unwrap();
        assert!(!verify_publisher(&link).unwrap());
        let _ = std::fs::remove_dir_all(&copy_dir);
    }

    #[test]
    fn xp14_plist_strings_are_read_exactly_and_nothing_else() {
        let xml = "<?xml version=\"1.0\"?>
<plist><dict>
<key>CFBundleIdentifier</key>
  <string>com.google.Chrome</string>
<key>CFBundleShortVersionString</key><string>156.0.7000.1</string>
<key>Odd</key><string>a&amp;b</string>
<key>Num</key><integer>3</integer>
</dict></plist>";
        assert_eq!(
            plist_string(xml, "CFBundleIdentifier").as_deref(),
            Some("com.google.Chrome")
        );
        assert_eq!(
            plist_string(xml, "CFBundleShortVersionString").as_deref(),
            Some("156.0.7000.1")
        );
        assert_eq!(plist_string(xml, "Odd"), None);
        assert_eq!(plist_string(xml, "Num"), None);
        assert_eq!(plist_string(xml, "Missing"), None);
        assert_eq!(plist_string("bplist00binary", "CFBundleIdentifier"), None);
    }
    use std::fs;

    #[test]
    fn only_qualified_engine_versions_run_the_worker() {
        let engine = |kind, version| Engine::for_tests_at(PathBuf::from("x"), kind, version);
        assert!(engine(EngineKind::Edge, "155.0.4283.45").worker_qualified());
        assert_eq!(engine(EngineKind::Edge, "155.0.4283.45").major(), Some(155));
        assert!(engine(EngineKind::Chromium, "154.0.8037.58").worker_qualified());
        assert!(engine(EngineKind::Chromium, "155.0.8059.40").worker_qualified());
        assert!(engine(EngineKind::Chromium, "156.0.8078.48").worker_qualified());
        assert!(engine(EngineKind::Chromium, "157.0.8103.79").worker_qualified());
        assert!(engine(EngineKind::Chromium, "158.0.8127.89").worker_qualified());
        assert!(engine(EngineKind::Edge, "156.0.4314.42").worker_qualified());
        assert!(engine(EngineKind::Edge, "157.0.4341.60").worker_qualified());
        for (kind, version) in [
            // Each kind has its own qualified majors: Chromium 154 is
            // qualified, Edge 154 is not.
            (EngineKind::Edge, "154.0.1.2"),
            (EngineKind::Edge, "158.0.1.2"),
            (EngineKind::Edge, "1550.0.1.2"),
            (EngineKind::Edge, "0.0.0.0"),
            (EngineKind::Edge, ""),
            (EngineKind::Edge, "x155.0"),
            // The next Chromium major is not qualified.
            (EngineKind::Chromium, "159.0.4283.45"),
            (EngineKind::Chromium, "153.0.1.2"),
            (EngineKind::Edge, "154.0.8037.58"),
        ] {
            assert!(
                !engine(kind, version).worker_qualified(),
                "{kind:?} {version}"
            );
        }
    }

    #[test]
    fn version_parsing_accepts_dotted_runs() {
        assert_eq!(
            parse_version("Microsoft Edge 120.0.2210.61").as_deref(),
            Some("120.0.2210.61")
        );
        assert_eq!(
            parse_version("Chromium 131.0.6778.0").as_deref(),
            Some("131.0.6778.0")
        );
        assert!(parse_version("no version here").is_none());
        assert!(parse_version("v2").is_none());
    }

    #[test]
    fn unknown_executables_are_unsupported() {
        let dir = std::env::temp_dir().join(format!("orcel-host-disc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("firefox.exe"), b"fake").unwrap();
        // Isolated scope: the machine may ship a real engine, which must
        // not satisfy this test either way.
        let search = SearchConfig::isolated(vec![dir.clone()]);
        assert!(matches!(
            discover_engine(&search),
            Err(HostError::Unavailable(
                UnavailableReason::NoEngine | UnavailableReason::UnsupportedEngine
            ))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_verification_timeout_is_not_reported_as_no_engine() {
        // #503: discovery reports why it found nothing usable.
        let unavailable = |reason| Err(HostError::Unavailable(reason));
        let reason_of = |result: Result<Engine, HostError>| match result {
            Err(HostError::Unavailable(reason)) => Some(reason),
            _ => None,
        };
        let paths = || vec![PathBuf::from("a"), PathBuf::from("b")];
        // Nothing usable at all: no engine.
        assert_eq!(
            reason_of(first_verified(paths(), |_| unavailable(
                UnavailableReason::UnsupportedEngine
            ))),
            Some(UnavailableReason::NoEngine)
        );
        // One candidate timed out and none verified: the timeout, whatever
        // the order.
        for timed_out in ["a", "b"] {
            assert_eq!(
                reason_of(first_verified(paths(), |path| {
                    if path == Path::new(timed_out) {
                        unavailable(UnavailableReason::VerificationTimedOut)
                    } else {
                        unavailable(UnavailableReason::UnsupportedEngine)
                    }
                })),
                Some(UnavailableReason::VerificationTimedOut)
            );
        }
        // A later candidate that verifies still wins over an earlier timeout.
        let found = first_verified(paths(), |path| {
            if path == Path::new("a") {
                unavailable(UnavailableReason::VerificationTimedOut)
            } else {
                Ok(Engine::for_tests(path.to_path_buf(), EngineKind::Chromium))
            }
        })
        .expect("the verified candidate");
        assert_eq!(found.path, PathBuf::from("b"));
    }

    #[test]
    fn empty_roots_report_no_engine_without_touching_the_machine() {
        // Extra roots only: a scratch empty directory proves the typed
        // unavailable path without depending on installed software.
        let dir = std::env::temp_dir().join(format!("orcel-host-empty-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Point PATH-less discovery at the empty root by direct candidate
        // verification of a missing file.
        assert!(matches!(
            verify_candidate(&dir.join("chrome.exe")),
            Err(HostError::Unavailable(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    /// WPB-01a: a deterministic stand-in for verification, by path name:
    /// `edge-<version>` and `chrome-<version>` verify as that kind and
    /// version; `timeout/<engine file>` (such as `timeout/msedge.exe`) and
    /// `io` fail as named; anything else is refused. A `user:` prefix marks
    /// an engine outside a protected location (`stand_in_protected`).
    fn stand_in_verify(path: &Path) -> Result<Engine, HostError> {
        let full = path.to_string_lossy().into_owned();
        let name = full.strip_prefix(USER_WRITABLE).unwrap_or(&full);
        let (kind, version) = match name.split_once('-') {
            Some(("edge", version)) => (EngineKind::Edge, version),
            Some(("chrome", version)) => (EngineKind::Chromium, version),
            _ => {
                return Err(match name {
                    _ if name.starts_with("timeout/") => {
                        HostError::Unavailable(UnavailableReason::VerificationTimedOut)
                    }
                    "io" => HostError::Platform("stand-in platform failure".into()),
                    _ => HostError::Unavailable(UnavailableReason::UnsupportedEngine),
                })
            }
        };
        Ok(Engine::for_tests_at(path.to_path_buf(), kind, version))
    }

    const USER_WRITABLE: &str = "user:";

    fn stand_in_protected(engine: &Engine) -> bool {
        !engine.path.to_string_lossy().starts_with(USER_WRITABLE)
    }

    fn paths_of(names: &[&str]) -> Vec<PathBuf> {
        names.iter().map(PathBuf::from).collect()
    }

    fn select(names: &[&str]) -> Result<EngineChoice, HostError> {
        first_qualified(paths_of(names), stand_in_verify, stand_in_protected)
    }

    fn unavailable_reason(result: Result<EngineChoice, HostError>) -> Option<UnavailableReason> {
        match result {
            Err(HostError::Unavailable(reason)) => Some(reason),
            _ => None,
        }
    }

    #[test]
    fn wpb01a_a_qualified_first_engine_is_chosen_as_before_with_no_fallback() {
        let names = ["edge-157.0.4341.60", "chrome-158.0.8127.89"];
        let choice = select(&names).expect("a qualified engine");
        assert_eq!(choice.engine.path, PathBuf::from(names[0]));
        assert_eq!(
            choice.report,
            EngineReport {
                engine: "edge".into(),
                version: "157.0.4341.60".into(),
                passed_over: Vec::new(),
            }
        );
        assert!(!choice.report.fell_back());
        assert!(!choice.engine.fallback);
        // The engine `discover_engine` returns for the same candidates.
        let discovered =
            first_verified(paths_of(&names), stand_in_verify).expect("the first verified engine");
        assert_eq!(discovered.path, choice.engine.path);
    }

    #[test]
    fn wpb01a_an_engine_past_the_qualified_majors_is_passed_over_and_reported() {
        // Edge updated past the qualified majors and a qualified Chrome is
        // installed: discovery alone returns Edge, which the launch refuses.
        let names = ["edge-158.0.4400.10", "chrome-158.0.8127.89"];
        let first =
            first_verified(paths_of(&names), stand_in_verify).expect("the first verified engine");
        assert!(!first.worker_qualified());
        let choice = select(&names).expect("the qualified Chrome");
        assert_eq!(choice.engine.path, PathBuf::from(names[1]));
        assert!(choice.engine.worker_qualified());
        assert!(choice.report.fell_back());
        // Chosen by falling back: its location is re-checked before launch.
        assert!(choice.engine.fallback);
        assert_eq!(
            choice.report,
            EngineReport {
                engine: "chromium".into(),
                version: "158.0.8127.89".into(),
                passed_over: vec![PassedOver {
                    engine: "edge".into(),
                    version: Some("158.0.4400.10".into()),
                    reason: PassOverReason::NotQualified,
                }],
            }
        );
    }

    #[test]
    fn wpb01a_candidates_that_fail_verification_are_never_chosen_or_reported() {
        let choice = select(&["bad", "chrome-157.0.8103.79"]).expect("the qualified Chrome");
        assert_eq!(choice.report.engine, "chromium");
        assert!(choice.report.passed_over.is_empty());
        // A later candidate that verifies still wins over an earlier
        // timeout, and the skipped engine is reported (C-08: it might have
        // been usable), by kind, with no version read.
        let choice =
            select(&["timeout/chrome.exe", "edge-156.0.4314.42"]).expect("the qualified Edge");
        assert_eq!(choice.report.engine, "edge");
        assert!(choice.report.fell_back());
        // A skip is a fallback like any other: the engine chosen after it is
        // held to the protected-location rule and re-checked before launch.
        assert!(choice.engine.fallback);
        assert_eq!(
            choice.report.passed_over,
            vec![PassedOver {
                engine: "chromium".into(),
                version: None,
                reason: PassOverReason::VerificationTimedOut,
            }]
        );
        assert_eq!(
            serde_json::to_value(&choice.report.passed_over[0]).expect("serializes"),
            serde_json::json!({"engine": "chromium", "version": null, "reason": "verification_timed_out"})
        );
    }

    #[test]
    fn wpb01a_with_no_qualified_engine_the_refusal_stays_typed() {
        // Only unqualified engines: unsupported, as the launch refuses them.
        assert_eq!(
            unavailable_reason(select(&["edge-158.0.1.2", "chrome-159.0.1.2"])),
            Some(UnavailableReason::UnsupportedEngine)
        );
        // A timeout outranks an unqualified engine (#503: it might have been
        // usable), in either order.
        for names in [
            ["timeout/msedge.exe", "edge-158.0.1.2"],
            ["edge-158.0.1.2", "timeout/msedge.exe"],
        ] {
            assert_eq!(
                unavailable_reason(select(&names)),
                Some(UnavailableReason::VerificationTimedOut)
            );
        }
        // Nothing usable at all: no engine.
        assert_eq!(
            unavailable_reason(select(&["bad", "bad"])),
            Some(UnavailableReason::NoEngine)
        );
        assert_eq!(
            unavailable_reason(select(&[])),
            Some(UnavailableReason::NoEngine)
        );
        // A failure that is not "unavailable" stops selection, as in
        // discovery.
        assert!(matches!(
            select(&["io", "chrome-158.0.8127.89"]),
            Err(HostError::Platform(_))
        ));
    }

    /// WPB-01b: a persistent profile keeps the engine it was made with.
    #[test]
    fn wpb01b_a_persistent_profile_prefers_the_engine_it_was_made_with() {
        let names = ["edge-157.0.4341.60", "chrome-158.0.8127.89"];
        let select_for = |family: Option<&'static str>| {
            first_qualified_for(
                paths_of(&names),
                stand_in_verify,
                stand_in_protected,
                family,
            )
        };
        // Made with Chrome: Chrome is chosen, and the earlier qualified Edge
        // is named as passed over for the profile.
        let choice = select_for(Some("Chromium:chrome-158.0.8127.89")).expect("Chrome");
        assert_eq!(choice.engine.path, PathBuf::from(names[1]));
        // Chosen past another engine: a fallback (WPB-01a), so its location
        // is re-checked before launch.
        assert!(choice.engine.fallback);
        assert_eq!(
            choice.report.passed_over,
            vec![PassedOver {
                engine: "edge".into(),
                version: Some("157.0.4341.60".into()),
                reason: PassOverReason::ProfileEngine,
            }]
        );
        // Made with Edge, or no profile: the first qualified engine, as
        // before, with nothing passed over.
        for family in [Some("Edge:edge-157.0.4341.60"), None] {
            let choice = select_for(family).expect("Edge");
            assert_eq!(choice.engine.path, PathBuf::from(names[0]));
            assert!(!choice.report.fell_back());
            assert!(!choice.engine.fallback);
        }
        // Made with an engine that is gone or no longer qualified: the first
        // qualified engine, exactly as without a profile (the profile check
        // then refuses it; a profile is never re-marked).
        let choice = select_for(Some("Chromium:elsewhere/chrome")).expect("first qualified");
        assert_eq!(choice.engine.path, PathBuf::from(names[0]));
        assert!(!choice.report.fell_back());
        assert!(!choice.engine.fallback);
        let gone = first_qualified_for(
            paths_of(&["edge-157.0.4341.60", "chrome-159.0.1.2"]),
            stand_in_verify,
            stand_in_protected,
            Some("Chromium:chrome-159.0.1.2"),
        )
        .expect("the qualified Edge");
        assert_eq!(gone.report.engine, "edge");
        assert!(!gone.report.fell_back());
        assert!(!gone.engine.fallback);
        // With no qualified engine at all, the refusal is unchanged.
        assert_eq!(
            unavailable_reason(first_qualified_for(
                paths_of(&["edge-158.0.1.2"]),
                stand_in_verify,
                stand_in_protected,
                Some("Edge:edge-158.0.1.2"),
            )),
            Some(UnavailableReason::UnsupportedEngine)
        );
        assert_eq!(
            serde_json::to_value(PassOverReason::ProfileEngine).expect("serializes"),
            serde_json::json!("profile_engine")
        );
    }

    /// WPB-01b review: when the profile's own engine timed out being
    /// verified, the timeout is the answer, never another engine that the
    /// profile check would refuse as a mismatch.
    #[test]
    fn wpb01b_a_timed_out_profile_engine_is_reported_as_a_timeout() {
        let select_for = |names: &[&str], family: &str| {
            first_qualified_for(
                paths_of(names),
                stand_in_verify,
                stand_in_protected,
                Some(family),
            )
        };
        // Another family's qualified engine comes first: not the substitute.
        assert_eq!(
            unavailable_reason(select_for(
                &["edge-157.0.4341.60", "timeout/chrome.exe"],
                "Chromium:timeout/chrome.exe",
            )),
            Some(UnavailableReason::VerificationTimedOut)
        );
        // In either order.
        assert_eq!(
            unavailable_reason(select_for(
                &["timeout/chrome.exe", "edge-157.0.4341.60"],
                "Chromium:timeout/chrome.exe",
            )),
            Some(UnavailableReason::VerificationTimedOut)
        );
        // A timeout of another engine leaves the substitute as before (the
        // profile check then refuses it as a mismatch).
        let choice = select_for(
            &["edge-157.0.4341.60", "timeout/msedge.exe"],
            "Chromium:elsewhere/chrome.exe",
        )
        .expect("the substitute Edge");
        assert_eq!(choice.report.engine, "edge");
        assert!(!choice.engine.fallback);
        // Same file name, another installation: not the profile's engine.
        assert!(select_for(
            &["edge-157.0.4341.60", "timeout/chrome.exe"],
            "Chromium:other/chrome.exe",
        )
        .is_ok());
    }

    /// WPB-01b with WPB-01a: a profile's preference is a fallback like any
    /// other. It never steers selection past an engine to one outside a
    /// protected location, the engine it reaches is re-checked before
    /// launch, and the report says what was passed over and why.
    #[test]
    fn wpb01b_a_profile_engine_is_held_to_the_fallback_location_rule() {
        let select_for = |names: &[&str], family: &str| {
            first_qualified_for(
                paths_of(names),
                stand_in_verify,
                stand_in_protected,
                Some(family),
            )
        };
        // The profile's engine comes after another qualified engine and is
        // outside a protected location: not chosen. The first qualified
        // engine is, as without a profile (the profile check then refuses
        // it as a mismatch), and it is no fallback.
        let names = ["edge-157.0.4341.60", "user:chrome-158.0.8127.89"];
        let choice =
            select_for(&names, "Chromium:user:chrome-158.0.8127.89").expect("the first qualified");
        assert_eq!(choice.engine.path, PathBuf::from(names[0]));
        assert!(!choice.engine.fallback);
        assert!(!choice.report.fell_back());
        // The profile's engine first, nothing passed over: chosen wherever
        // it is, exactly as before.
        let names = ["user:chrome-158.0.8127.89", "edge-157.0.4341.60"];
        let choice = select_for(&names, "Chromium:user:chrome-158.0.8127.89").expect("Chrome");
        assert_eq!(choice.engine.path, PathBuf::from(names[0]));
        assert!(!choice.engine.fallback);
        // Past an unqualified and an unprotected engine to the profile's
        // protected one: a fallback, reported in full.
        let names = [
            "edge-158.0.4400.10",
            "user:chrome-158.0.8127.89",
            "chrome-157.0.8103.79",
        ];
        let choice = select_for(&names, "Chromium:chrome-157.0.8103.79").expect("Chrome 157");
        assert_eq!(choice.engine.path, PathBuf::from(names[2]));
        assert!(choice.engine.fallback);
        assert_eq!(
            choice.report.passed_over,
            vec![
                PassedOver {
                    engine: "edge".into(),
                    version: Some("158.0.4400.10".into()),
                    reason: PassOverReason::NotQualified,
                },
                PassedOver {
                    engine: "chromium".into(),
                    version: Some("158.0.8127.89".into()),
                    reason: PassOverReason::NotProtected,
                },
            ]
        );
        // Its location is re-checked just before launch.
        let fresh = Engine::for_tests_at(
            PathBuf::from(names[2]),
            EngineKind::Chromium,
            "157.0.8103.79",
        );
        assert!(choice.engine.matches_fresh(&fresh, |_| true).is_ok());
        assert!(matches!(
            choice.engine.matches_fresh(&fresh, |_| false),
            Err(HostError::Unavailable(UnavailableReason::UnsupportedEngine))
        ));
        // The engine chosen when the profile's own is not usable is held to
        // the same rule: after a fallback, an unprotected one is not chosen.
        assert_eq!(
            unavailable_reason(select_for(
                &["edge-158.0.4400.10", "user:chrome-158.0.8127.89"],
                "Edge:elsewhere/msedge.exe",
            )),
            Some(UnavailableReason::UnsupportedEngine)
        );
        // After a skipped verification, the profile's unprotected engine is
        // not chosen either, and the timeout is the answer (#503).
        assert_eq!(
            unavailable_reason(select_for(
                &["timeout/msedge.exe", "user:chrome-158.0.8127.89"],
                "Chromium:user:chrome-158.0.8127.89",
            )),
            Some(UnavailableReason::VerificationTimedOut)
        );
        // An unprotected engine after a skip is refused with no profile too.
        assert_eq!(
            unavailable_reason(select(&["timeout/msedge.exe", "user:chrome-158.0.8127.89"])),
            Some(UnavailableReason::VerificationTimedOut)
        );
    }

    #[test]
    fn wpb01a_the_report_is_bounded_and_names_no_path() {
        let mut names: Vec<String> = (0..12).map(|n| format!("edge-158.0.{n}.1")).collect();
        names.push("chrome-158.0.8127.89".into());
        let choice = first_qualified(
            names.iter().map(PathBuf::from).collect(),
            stand_in_verify,
            stand_in_protected,
        )
        .expect("the qualified Chrome");
        assert_eq!(choice.report.passed_over.len(), MAX_PASSED_OVER);
        assert_eq!(
            choice.report.passed_over[0].version.as_deref(),
            Some("158.0.0.1")
        );
        let wire = serde_json::to_value(&choice.report).expect("serializes");
        assert_eq!(
            wire["passed_over"][0],
            serde_json::json!({"engine": "edge", "version": "158.0.0.1", "reason": "not_qualified"})
        );
        // Only the three named fields cross, never a path, and an unknown
        // field is refused on the way back.
        assert_eq!(wire.as_object().map(|map| map.len()), Some(3));
        assert!(!wire.to_string().contains("chrome-"));
        let mut extra = wire.clone();
        extra["path"] = serde_json::json!("C:/x");
        assert!(serde_json::from_value::<EngineReport>(extra).is_err());
        assert_eq!(
            serde_json::from_value::<EngineReport>(wire).expect("round trip"),
            choice.report
        );
    }

    #[test]
    fn wpb01a_a_fallback_is_only_to_an_engine_in_a_protected_location() {
        // A qualified engine outside a protected location, after an engine
        // that was passed over: not chosen, and the refusal is typed.
        assert_eq!(
            unavailable_reason(select(&["edge-158.0.4400.10", "user:chrome-158.0.8127.89"])),
            Some(UnavailableReason::UnsupportedEngine)
        );
        // Whichever kind is first.
        assert_eq!(
            unavailable_reason(select(&["chrome-159.0.1.2", "user:edge-157.0.4341.60"])),
            Some(UnavailableReason::UnsupportedEngine)
        );
        // An unqualified engine outside a protected location also starts a
        // fallback, which still reaches a protected engine.
        let choice = select(&["user:edge-158.0.4400.10", "chrome-158.0.8127.89"])
            .expect("the protected Chrome");
        assert_eq!(choice.report.engine, "chromium");
        assert!(choice.engine.fallback);
    }

    #[test]
    fn wpb01a_the_first_verified_engine_is_chosen_wherever_it_is_as_before() {
        // No engine passed over: the first verified engine, as
        // `discover_engine` chooses it, whatever its location.
        let names = ["user:chrome-158.0.8127.89", "edge-157.0.4341.60"];
        let choice = select(&names).expect("the first verified engine");
        assert_eq!(choice.engine.path, PathBuf::from(names[0]));
        assert!(!choice.engine.fallback);
        assert!(!choice.report.fell_back());
        let discovered =
            first_verified(paths_of(&names), stand_in_verify).expect("the first verified engine");
        assert_eq!(discovered.path, choice.engine.path);
    }

    #[test]
    fn wpb01a_an_unprotected_engine_passed_over_is_reported_truthfully() {
        let choice = select(&[
            "edge-158.0.4400.10",
            "user:chrome-158.0.8127.89",
            "chrome-157.0.8103.79",
        ])
        .expect("the protected Chrome");
        assert_eq!(
            choice.report,
            EngineReport {
                engine: "chromium".into(),
                version: "157.0.8103.79".into(),
                passed_over: vec![
                    PassedOver {
                        engine: "edge".into(),
                        version: Some("158.0.4400.10".into()),
                        reason: PassOverReason::NotQualified,
                    },
                    PassedOver {
                        engine: "chromium".into(),
                        version: Some("158.0.8127.89".into()),
                        reason: PassOverReason::NotProtected,
                    },
                ],
            }
        );
        let wire = serde_json::to_value(&choice.report).expect("serializes");
        assert_eq!(wire["passed_over"][1]["reason"], "not_protected");
        assert!(!wire.to_string().contains("user:"));
    }

    #[test]
    fn wpb01a_windows_paths_below_a_root_are_compared_strictly() {
        let root = r"C:\Program Files";
        for path in [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files/Microsoft/Edge/Application/msedge.exe",
            r"c:\program files\x\msedge.exe",
        ] {
            assert!(windows_path_below(path, root), "{path}");
        }
        assert!(windows_path_below(
            r"C:\Program Files\x\chrome.exe",
            r"C:\Program Files\"
        ));
        for path in [
            r"C:\Program Files",
            r"C:\Program Files\",
            r"C:\Program Files Evil\chrome.exe",
            r"C:\Program Files (x86)\chrome.exe",
            r"C:\Program Files\..\Users\x\chrome.exe",
            r"C:\Program Files\.\x\chrome.exe",
            r"C:\Program Files\\x\chrome.exe",
            r"C:\Program Files\x\chrome.exe:stream",
            r"\\?\C:\Program Files\x\chrome.exe",
            r"\\server\share\Program Files\x\chrome.exe",
            r"D:\Program Files\x\chrome.exe",
            "",
        ] {
            assert!(!windows_path_below(path, root), "{path}");
        }
        assert!(!windows_path_below(r"C:\x\chrome.exe", ""));
    }

    #[test]
    fn wpb01a_only_administrators_may_be_able_to_change_a_protected_location() {
        let system = PRIVILEGED_SIDS[0];
        let admins = PRIVILEGED_SIDS[1];
        let users = "S-1-5-32-545";
        // The usual Program Files permissions: full control for the
        // privileged accounts, read and execute for Users.
        let usual = [
            (system.to_owned(), 0x001f_01ff),
            (admins.to_owned(), 0x001f_01ff),
            (PRIVILEGED_SIDS[2].to_owned(), 0x001f_01ff),
            (users.to_owned(), 0x0012_00a9),
            (OWNER_RIGHTS_SID.to_owned(), 0x001f_01ff),
        ];
        assert!(!rights_allow_change(admins, &usual, CONTENT_CHANGE_RIGHTS));
        assert!(!rights_allow_change(
            &PRIVILEGED_SIDS[2].to_lowercase(),
            &usual,
            ENTRY_CHANGE_RIGHTS
        ));
        // A user owner can always change the permissions.
        assert!(rights_allow_change(
            "S-1-5-21-1-2-3-1001",
            &usual,
            ENTRY_CHANGE_RIGHTS
        ));
        // Modify for Authenticated Users.
        let modify = [("S-1-5-11".to_owned(), 0x0013_01bf)];
        assert!(rights_allow_change(system, &modify, CONTENT_CHANGE_RIGHTS));
        assert!(rights_allow_change(system, &modify, ENTRY_CHANGE_RIGHTS));
        // Adding entries to a folder above is allowed; to the file is not.
        let add_only = [(users.to_owned(), 0x0000_0004)];
        assert!(!rights_allow_change(system, &add_only, ENTRY_CHANGE_RIGHTS));
        assert!(rights_allow_change(
            system,
            &add_only,
            CONTENT_CHANGE_RIGHTS
        ));
        // Generic rights count.
        let generic = [("S-1-1-0".to_owned(), 0x4000_0000)];
        assert!(rights_allow_change(system, &generic, ENTRY_CHANGE_RIGHTS));
    }

    #[cfg(windows)]
    #[test]
    fn wpb01a_program_files_is_protected_and_a_temporary_file_is_not() {
        let roots = protected_windows::protected_roots();
        assert!(!roots.is_empty());
        let mut installed = 0;
        for root in &roots {
            assert!(root.is_dir(), "{}", root.display());
            assert!(
                protected_windows::location_admin_only(root, root),
                "{}",
                root.display()
            );
            // An engine installed for the machine (CI runners have Edge) is
            // in a protected location, its library included.
            for engine in [
                root.join(r"Microsoft\Edge\Application\msedge.exe"),
                root.join(r"Google\Chrome\Application\chrome.exe"),
            ] {
                if !engine.is_file() {
                    continue;
                }
                installed += 1;
                assert!(
                    protected_windows::location_admin_only(&engine, root),
                    "{}",
                    engine.display()
                );
                let verified = verify_candidate(&engine).expect("an installed engine verifies");
                assert!(protected_location(&verified), "{}", engine.display());
            }
        }
        eprintln!("WPB01A-EVIDENCE installed engines checked as protected: {installed}");
        let dir = std::env::temp_dir().join(format!("orcel-host-protected-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("chrome.exe");
        fs::write(&file, b"fake").unwrap();
        assert!(!protected_windows::location_admin_only(&file, &roots[0]));
        // Not below Program Files, whatever its permissions.
        let engine = Engine::for_tests_at(file, EngineKind::Chromium, "158.0.8127.89");
        assert!(!protected_location(&engine));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wpb01a_folders_up_to_the_protected_root_allow_no_writes_at_all() {
        let root = r"C:\Program Files (x86)";
        for folder in [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\157.0.4341.60",
            r"C:\Program Files (x86)\Microsoft\Edge\Application",
            r"C:\Program Files (x86)\Microsoft",
            r"C:\Program Files (x86)",
            r"c:\program files (x86)\",
            r"C:/Program Files (x86)/Microsoft",
        ] {
            assert_eq!(
                folder_forbidden_rights(folder, root),
                CONTENT_CHANGE_RIGHTS,
                "{folder}"
            );
        }
        for folder in [r"C:\", "C:", r"C:\Program Files", ""] {
            assert_eq!(
                folder_forbidden_rights(folder, root),
                ENTRY_CHANGE_RIGHTS,
                "{folder}"
            );
        }
        // Adding a file is a write right below and at the root, not above it.
        let add_file = [("S-1-5-32-545".to_owned(), 0x0000_0002)];
        let system = PRIVILEGED_SIDS[0];
        assert!(rights_allow_change(
            system,
            &add_file,
            folder_forbidden_rights(r"C:\Program Files (x86)\Microsoft\Edge\Application", root)
        ));
        assert!(rights_allow_change(
            system,
            &add_file,
            folder_forbidden_rights(root, root)
        ));
        assert!(!rights_allow_change(
            system,
            &add_file,
            folder_forbidden_rights(r"C:\", root)
        ));
        // FILE_WRITE_EA and FILE_WRITE_ATTRIBUTES count on those folders too.
        for mask in [0x0000_0004, 0x0000_0010, 0x0000_0100] {
            assert_ne!(CONTENT_CHANGE_RIGHTS & mask, 0);
            assert_eq!(ENTRY_CHANGE_RIGHTS & mask, 0);
        }
    }

    #[test]
    fn wpb01a_the_engine_library_is_named_for_its_version() {
        let exe = Path::new(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe");
        assert_eq!(
            engine_library(exe, EngineKind::Edge, "157.0.4341.60"),
            Some(
                exe.parent()
                    .unwrap()
                    .join("157.0.4341.60")
                    .join("msedge.dll")
            )
        );
        let exe = Path::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe");
        assert_eq!(
            engine_library(exe, EngineKind::Chromium, "158.0.8127.89"),
            Some(
                exe.parent()
                    .unwrap()
                    .join("158.0.8127.89")
                    .join("chrome.dll")
            )
        );
        for version in [
            "", ".", "..", "158..1", ".158", r"158\..", "158.0/x", "a.b.c",
        ] {
            assert_eq!(
                engine_library(exe, EngineKind::Chromium, version),
                None,
                "{version}"
            );
        }
    }

    #[test]
    fn wpb01a_reverify_requires_a_fallback_engine_to_stay_protected() {
        let engine = |version: &str, fallback| {
            let mut engine =
                Engine::for_tests_at(PathBuf::from("chrome"), EngineKind::Chromium, version);
            engine.fallback = fallback;
            engine
        };
        let fresh = engine("158.0.8127.89", false);
        let refused = |result: Result<(), HostError>| {
            matches!(
                result,
                Err(HostError::Unavailable(UnavailableReason::UnsupportedEngine))
            )
        };
        // A fallback engine: still protected passes, no longer protected is
        // refused.
        assert!(engine("158.0.8127.89", true)
            .matches_fresh(&fresh, |_| true)
            .is_ok());
        assert!(refused(
            engine("158.0.8127.89", true).matches_fresh(&fresh, |_| false)
        ));
        // The first verified engine: its location is not part of the check,
        // as before.
        assert!(engine("158.0.8127.89", false)
            .matches_fresh(&fresh, |_| false)
            .is_ok());
        // Another version is refused either way.
        let updated = engine("158.0.8127.90", false);
        assert!(refused(
            engine("158.0.8127.89", false).matches_fresh(&updated, |_| true)
        ));
        assert!(refused(
            engine("158.0.8127.89", true).matches_fresh(&updated, |_| true)
        ));
    }
}
