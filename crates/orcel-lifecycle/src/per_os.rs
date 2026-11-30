//! Per-OS executable names and presence wording for the `orcel` CLI
//! (MAC-M1-02).
//!
//! Every value is a function of [`Os`], so each OS's value is tested on
//! every host; [`Os::CURRENT`] picks this build's. The Windows values are
//! the exact strings the CLI used before this module existed (`orceld.exe`,
//! "Windows Hello"), pinned by tests.
//!
//! This module only names things. It grants nothing and makes no command
//! reachable on another OS: a command that needs the verified per-user
//! install fails closed where there is none, and on Linux, where
//! `host_platform()` is unsupported. The payload names here are the names the install manifest
//! requires on each OS (MAC-M1-03, [`crate::manifest::REQUIRED_FILES`]), so
//! every launched binary is a hash-checked payload file.

/// The OS family whose names and wording the CLI uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Windows,
    MacOs,
    Linux,
    /// Any other OS; Orcel ships nothing there.
    Other,
}

impl Os {
    /// The OS this binary was built for.
    pub const CURRENT: Os = if cfg!(windows) {
        Os::Windows
    } else if cfg!(target_os = "macos") {
        Os::MacOs
    } else if cfg!(target_os = "linux") {
        Os::Linux
    } else {
        Os::Other
    };

    /// The suffix of an executable file name: `.exe` on Windows, none on
    /// macOS and Linux.
    pub fn executable_suffix(self) -> &'static str {
        match self {
            Os::Windows => ".exe",
            Os::MacOs | Os::Linux | Os::Other => "",
        }
    }

    /// The file name of the executable `stem` on this OS.
    pub fn executable_name(self, stem: &str) -> String {
        format!("{stem}{}", self.executable_suffix())
    }

    /// What the person uses to prove presence for a STRONG approval, as
    /// shown in "Confirm with ... when prompted".
    pub fn presence_method(self) -> &'static str {
        match self {
            Os::Windows => "Windows Hello",
            Os::MacOs => "Touch ID or your password (LocalAuthentication)",
            Os::Linux => "your password (polkit)",
            Os::Other => "your operating system's authentication",
        }
    }

    /// What makes the tunnel client run with the setup saved now. Only Windows
    /// has a supervisor, so no other OS is told to run a command that refuses.
    pub fn restart_tunnel(self) -> &'static str {
        match self {
            Os::Windows => "run `orcel stop`, then `orcel start`",
            Os::MacOs | Os::Linux | Os::Other => {
                "Orcel supervises the tunnel client on Windows only, so it does not run here"
            }
        }
    }

    /// How the tunnel is started again, for a command that left it stopped.
    pub fn start_tunnel(self) -> &'static str {
        match self {
            Os::Windows => "Start it with `orcel start` if you use it.",
            Os::MacOs | Os::Linux | Os::Other => {
                "Orcel supervises the tunnel client on Windows only."
            }
        }
    }

    /// What `orcel help` says of a setup while the tunnel runs.
    pub fn setup_while_running(self) -> &'static str {
        match self {
            Os::Windows => "Changing the tunnel id, profile or key is refused while the tunnel runs (usually `orcel stop` first).",
            Os::MacOs | Os::Linux | Os::Other => {
                "Orcel supervises the tunnel client on Windows only."
            }
        }
    }

    /// What a setup that changed something says last.
    pub fn after_setup(self) -> &'static str {
        match self {
            Os::Windows => "Next: `orcel start`, then `orcel status` or `orcel doctor`.\n",
            Os::MacOs | Os::Linux | Os::Other => {
                "Saved. Orcel supervises the tunnel client on Windows only, so nothing starts it here.\n"
            }
        }
    }

    /// What a setup that changed nothing says last.
    pub fn after_unchanged_setup(self) -> &'static str {
        match self {
            Os::Windows => "The tunnel id, profile and runtime key are unchanged. A running tunnel keeps its client until `orcel stop`; `orcel start` starts it with this one.\n",
            Os::MacOs | Os::Linux | Os::Other => {
                "The tunnel id, profile and runtime key are unchanged.\n"
            }
        }
    }

    /// Why `orcel <command>` is refused on this OS before it does anything,
    /// or `None` when this OS runs it. Nothing is refused on Windows or
    /// Linux here.
    ///
    /// On macOS only the commands the macOS M1 activation (SG-000136)
    /// names run ([`MACOS_COMMANDS`]): an explicit allowlist, so a command
    /// added later stays refused there until a grain says otherwise. Every
    /// other command (the ChatGPT tunnel and its supervisor, the desktop
    /// app, remote sessions, protected executables, web search keys, Full
    /// User control, the authority service, the audit anchors, the browser,
    /// legacy state) is refused, and says macOS doesn't support it yet.
    pub fn unsupported_command(self, command: &str) -> Option<String> {
        if self != Os::MacOs || MACOS_COMMANDS.contains(&command) {
            return None;
        }
        let what = match command {
            "start" | "stop" | "status" | "supervise" | "tunnel" => {
                "the ChatGPT tunnel and its supervised client run on Windows only for now"
            }
            "app" => "the Orcel desktop app is on Windows only for now",
            "remote" => "remote sessions through a relay are not part of the macOS install yet",
            "full-control" | "authority" | "browser" => {
                "Full User desktop control and the Orcel authority service that grants its \
                 leases are Windows only for now"
            }
            _ => "it is not part of the macOS install yet",
        };
        Some(format!(
            "macOS doesn't support `orcel {command}` yet: {what}. Local MCP clients use \
             `orcel mcp stdio`, and `orcel doctor` checks the install"
        ))
    }

    /// What a workspace change says last: how running sessions pick it up.
    /// Windows (and Linux, unchanged) restart the supervised runtime; macOS
    /// has none, and its launchd agent is rewritten by the change itself.
    pub fn restart_hint(self) -> &'static str {
        match self {
            Os::MacOs => {
                "Restart AI clients that run `orcel mcp stdio` for their running sessions to \
                 pick up the change.\n"
            }
            Os::Windows | Os::Linux | Os::Other => {
                "Restart Orcel (`orcel stop` then `orcel start`) for running sessions to pick up the change.\n"
            }
        }
    }

    /// What a saved approval-previews change says about who picks it up.
    pub fn previews_changed(self) -> &'static str {
        match self {
            Os::MacOs => {
                "Sessions started from now on use it. Restart AI clients that run `orcel mcp \
                 stdio`, and reconnect `orcel remote connect`.\n"
            }
            Os::Windows | Os::Linux | Os::Other => {
                "Sessions started from now on use it. Restart AI clients that run `orcel mcp stdio`, \
                 run `orcel stop` then `orcel start` for the tunnel, and reconnect `orcel remote connect`.\n"
            }
        }
    }

    /// Where an `orceld` that this CLI does not start reads the previews
    /// from, or `None` (Windows: every `orceld` is started by Orcel).
    pub fn previews_environment_note(self) -> Option<&'static str> {
        match self {
            Os::Windows => None,
            Os::MacOs => Some(
                "On macOS, an orceld started from the dev tarball reads only its own \
                 environment: add ORCEL_APPROVAL_PREVIEWS=sizes there.\n",
            ),
            Os::Linux | Os::Other => Some(
                "On Linux and macOS, an orceld started by systemd or the dev tarball reads only its \
                 own environment: add ORCEL_APPROVAL_PREVIEWS=sizes there (for systemd, in \
                 ~/.config/orcel/orceld.env).\n",
            ),
        }
    }

    /// What `orcel install` says when it left `PATH` alone.
    pub fn path_not_modified(self, bin_cli: &std::path::Path) -> String {
        match self {
            Os::MacOs => format!(
                "  PATH: not modified (Orcel never edits PATH on macOS; run {} by its full path, \
                 or add its folder to PATH yourself)\n",
                bin_cli.display()
            ),
            Os::Windows | Os::Linux | Os::Other => "  PATH: not modified\n".to_owned(),
        }
    }

    /// The file names that run `orcel` from a `PATH` folder: on Windows each
    /// `PATHEXT` extension and `.ps1` (PowerShell runs scripts by name),
    /// elsewhere the executable itself.
    pub fn cli_names_on_path(self, pathext: &str) -> Vec<String> {
        match self {
            Os::Windows => pathext
                .split(';')
                .filter(|ext| !ext.is_empty())
                .chain([".ps1"])
                .map(|ext| format!("orcel{}", ext.to_ascii_lowercase()))
                .collect(),
            Os::MacOs | Os::Linux | Os::Other => vec![self.executable_name("orcel")],
        }
    }

    /// The line printed before a request that needs STRONG presence:
    /// "Confirm with <presence method> when prompted. <then>".
    pub fn confirm_when_prompted(self, then: &str) -> String {
        format!(
            "Confirm with {} when prompted. {then}",
            self.presence_method()
        )
    }
}

/// The `orcel` commands that run on macOS: exactly the lifecycle and MCP
/// commands the macOS M1 activation (SG-000136) names. Everything else is
/// refused there before it reads or creates anything
/// ([`Os::unsupported_command`]).
pub const MACOS_COMMANDS: &[&str] = &[
    "help",
    "--help",
    "-h",
    "version",
    "--version",
    "install",
    "uninstall",
    "update",
    "rollback",
    "self-check",
    "doctor",
    "mcp",
    "workspace",
    "approvals",
    "emergency-revoke",
];

/// `orceld`'s file name on this OS (`orceld.exe` on Windows).
pub fn orceld_file_name() -> String {
    Os::CURRENT.executable_name("orceld")
}

/// The `orcel` CLI's file name on this OS (`orcel.exe` on Windows).
pub fn cli_file_name() -> String {
    Os::CURRENT.executable_name("orcel")
}

/// The MCP host's file name on this OS (`orcel-mcp-host.exe` on Windows).
pub fn mcp_host_file_name() -> String {
    Os::CURRENT.executable_name("orcel-mcp-host")
}

/// [`Os::confirm_when_prompted`] for this OS.
pub fn confirm_when_prompted(then: &str) -> String {
    Os::CURRENT.confirm_when_prompted(then)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SG-000135 OB-09: no OS without a supervisor is told to start or stop
    /// one, and only an unchanged setup is called unchanged.
    #[test]
    fn ob09_tunnel_advice_names_commands_on_windows_only() {
        for os in [Os::Windows, Os::MacOs, Os::Linux, Os::Other] {
            for text in [
                os.restart_tunnel(),
                os.after_setup(),
                os.after_unchanged_setup(),
                os.start_tunnel(),
                os.setup_while_running(),
            ] {
                let names = text.contains("`orcel start`") || text.contains("`orcel stop`");
                assert_eq!(names, os == Os::Windows, "{os:?}: {text}");
            }
            assert!(!os.after_setup().contains("unchanged"));
            assert!(os.after_unchanged_setup().contains("are unchanged"));
        }
    }

    /// macOS runs only the SG-000136 allowlist and refuses everything else,
    /// and says so without naming an internal grain id; no other OS refuses
    /// anything here.
    #[test]
    fn macos_refuses_every_command_outside_the_activation() {
        for command in [
            "start",
            "stop",
            "status",
            "supervise",
            "tunnel",
            "app",
            "remote",
            "exec",
            "search",
            "full-control",
            "authority",
            "audit",
            "browser",
            "state",
            "a-command-added-later",
        ] {
            let refusal = Os::MacOs.unsupported_command(command).unwrap_or_default();
            assert!(
                refusal.starts_with(&format!("macOS doesn't support `orcel {command}` yet")),
                "{refusal}"
            );
            assert!(refusal.contains("orcel mcp stdio"), "{refusal}");
            assert!(!refusal.contains("SG-"), "{refusal}");
            for os in [Os::Windows, Os::Linux, Os::Other] {
                assert_eq!(os.unsupported_command(command), None, "{os:?} {command}");
            }
        }
        for command in MACOS_COMMANDS {
            assert_eq!(Os::MacOs.unsupported_command(command), None, "{command}");
        }
        assert_eq!(
            MACOS_COMMANDS,
            [
                "help",
                "--help",
                "-h",
                "version",
                "--version",
                "install",
                "uninstall",
                "update",
                "rollback",
                "self-check",
                "doctor",
                "mcp",
                "workspace",
                "approvals",
                "emergency-revoke",
            ]
        );
    }

    /// The Windows (and Linux) messages are the exact earlier strings; the
    /// macOS ones name no Windows-only command or file.
    #[test]
    fn messages_are_per_os_and_windows_is_unchanged() {
        assert_eq!(
            Os::Windows.restart_hint(),
            "Restart Orcel (`orcel stop` then `orcel start`) for running sessions to pick up the change.\n"
        );
        assert_eq!(Os::Linux.restart_hint(), Os::Windows.restart_hint());
        assert_eq!(
            Os::Windows.previews_changed(),
            "Sessions started from now on use it. Restart AI clients that run `orcel mcp stdio`, run `orcel stop` then `orcel start` for the tunnel, and reconnect `orcel remote connect`.\n"
        );
        assert_eq!(Os::Windows.previews_environment_note(), None);
        assert_eq!(
            Os::Linux.previews_environment_note(),
            Some("On Linux and macOS, an orceld started by systemd or the dev tarball reads only its own environment: add ORCEL_APPROVAL_PREVIEWS=sizes there (for systemd, in ~/.config/orcel/orceld.env).\n")
        );
        let cli = std::path::Path::new("/Users/ana/Library/Application Support/Orcel/bin/orcel");
        assert_eq!(Os::Windows.path_not_modified(cli), "  PATH: not modified\n");
        assert_eq!(
            Os::Windows.cli_names_on_path(".COM;.EXE;.BAT;.CMD"),
            [
                "orcel.com",
                "orcel.exe",
                "orcel.bat",
                "orcel.cmd",
                "orcel.ps1"
            ]
        );
        assert_eq!(Os::MacOs.cli_names_on_path(".COM;.EXE"), ["orcel"]);
        assert!(Os::MacOs
            .path_not_modified(cli)
            .contains(&cli.display().to_string()));
        let macos = [
            Os::MacOs.restart_hint().to_owned(),
            Os::MacOs.previews_changed().to_owned(),
            Os::MacOs
                .previews_environment_note()
                .unwrap_or_default()
                .to_owned(),
            Os::MacOs.path_not_modified(cli),
        ];
        for text in macos {
            for windows_only in [
                "`orcel start`",
                "`orcel stop`",
                "systemd",
                ".exe",
                "Windows",
                "Start Menu",
            ] {
                assert!(!text.contains(windows_only), "{windows_only}: {text}");
            }
        }
    }

    #[test]
    fn windows_names_and_wording_are_the_exact_earlier_strings() {
        assert_eq!(Os::Windows.executable_name("orceld"), "orceld.exe");
        assert_eq!(Os::Windows.presence_method(), "Windows Hello");
        assert_eq!(
            Os::Windows.confirm_when_prompted("Every pending approval will be invalidated."),
            "Confirm with Windows Hello when prompted. Every pending approval will be invalidated."
        );
    }

    #[test]
    fn macos_names_orceld_without_a_suffix_and_says_touch_id_or_password() {
        assert_eq!(Os::MacOs.executable_name("orceld"), "orceld");
        assert_eq!(
            Os::MacOs.confirm_when_prompted("Every pending approval will be invalidated."),
            "Confirm with Touch ID or your password (LocalAuthentication) when prompted. Every pending approval will be invalidated."
        );
        assert!(!Os::MacOs.presence_method().contains("Windows"));
    }

    #[test]
    fn linux_names_orceld_without_a_suffix_and_says_polkit() {
        assert_eq!(Os::Linux.executable_name("orceld"), "orceld");
        assert_eq!(Os::Linux.presence_method(), "your password (polkit)");
        assert!(!Os::Linux.presence_method().contains("Windows"));
    }

    #[test]
    fn the_current_os_matches_the_build_target() {
        if cfg!(any(windows, target_os = "macos", target_os = "linux")) {
            assert_eq!(
                Os::CURRENT.executable_suffix(),
                std::env::consts::EXE_SUFFIX
            );
            assert_eq!(
                orceld_file_name(),
                format!("orceld{}", std::env::consts::EXE_SUFFIX)
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn this_windows_build_keeps_orceld_exe_and_windows_hello() {
        assert_eq!(Os::CURRENT, Os::Windows);
        assert_eq!(orceld_file_name(), "orceld.exe");
        assert_eq!(
            confirm_when_prompted("x"),
            "Confirm with Windows Hello when prompted. x"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn this_macos_build_names_orceld_and_local_authentication() {
        assert_eq!(Os::CURRENT, Os::MacOs);
        assert_eq!(orceld_file_name(), "orceld");
        assert_eq!(
            confirm_when_prompted("x"),
            "Confirm with Touch ID or your password (LocalAuthentication) when prompted. x"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_linux_build_names_orceld_and_polkit() {
        assert_eq!(Os::CURRENT, Os::Linux);
        assert_eq!(orceld_file_name(), "orceld");
        assert_eq!(
            confirm_when_prompted("x"),
            "Confirm with your password (polkit) when prompted. x"
        );
    }

    /// Every binary the CLI launches from the install must be a file the
    /// install manifest requires, so a launch never reaches an unverified
    /// binary. Runs on every OS (MAC-M1-03).
    #[test]
    fn the_launched_orceld_is_a_required_payload_file() {
        for name in [orceld_file_name(), cli_file_name(), mcp_host_file_name()] {
            assert!(
                crate::manifest::REQUIRED_FILES.contains(&name.as_str()),
                "{name} is launched but not a required payload file"
            );
        }
    }

    #[test]
    fn payload_names_are_pinned_per_os() {
        assert_eq!(Os::Windows.executable_name("orcel"), "orcel.exe");
        assert_eq!(
            Os::Windows.executable_name("orcel-mcp-host"),
            "orcel-mcp-host.exe"
        );
        assert_eq!(Os::MacOs.executable_name("orcel"), "orcel");
        assert_eq!(
            Os::MacOs.executable_name("orcel-mcp-host"),
            "orcel-mcp-host"
        );
        if cfg!(windows) {
            assert_eq!(cli_file_name(), "orcel.exe");
            assert_eq!(mcp_host_file_name(), "orcel-mcp-host.exe");
        }
    }
}
