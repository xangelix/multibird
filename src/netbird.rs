//! Running NetBird's own `netbird` command against one network's daemon, and reading what
//! the daemon reports and keeps.
//!
//! Two traps are handled here, once, for every call:
//!
//! - `NB_*` and `WT_*` variables override the CLI's flags (NetBird 0.85.0,
//!   `client/cmd/root.go:252-306`), so the child never sees the caller's.
//! - The CLI keeps per-user state (the active profile and the last SSO email per profile)
//!   in `~/.config/netbird`, shared by every daemon. The email is sent as a login hint, and
//!   a mismatch makes the daemon refuse the first login ("log in twice"). Each network gets
//!   a CLI state directory of its own through `XDG_CONFIG_HOME`; as root, `SUDO_*` is
//!   dropped so the CLI doesn't read the sudo user's home instead.

use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::error::{Error, Result};
use crate::mgmt_url::MgmtUrl;
use crate::names::{self, TOOL};
use crate::registry::Network;
use crate::system::{Cmd, Sys};

/// What `netbird status --json` reports (only the fields multibird reads; the rest is
/// ignored, and missing fields read as empty).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Status {
    /// `Idle`, `Connecting`, `Connected`, `NeedsLogin`, `LoginFailed`, `SessionExpired`.
    #[serde(rename = "daemonStatus")]
    pub(crate) state: String,
    /// The daemon's version.
    pub(crate) daemon_version: String,
    /// The CLI's version.
    pub(crate) cli_version: String,
    /// The management connection.
    pub(crate) management: Link,
    /// The signal connection.
    pub(crate) signal: Link,
    /// This peer's address with its prefix, like `100.90.1.2/16`.
    pub(crate) netbird_ip: String,
    /// This peer's DNS name.
    pub(crate) fqdn: String,
    /// Peer counts.
    pub(crate) peers: Peers,
    /// The WireGuard port in use.
    pub(crate) wireguard_port: u32,
    /// The active profile's name.
    pub(crate) profile_name: String,
    /// The nameserver groups the network pushed.
    pub(crate) dns_servers: Vec<NsGroup>,
}

/// A connection to management or signal.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub(crate) struct Link {
    /// The server's URL.
    pub(crate) url: String,
    /// Whether it is connected.
    pub(crate) connected: bool,
    /// The last error.
    pub(crate) error: String,
}

/// Peer counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub(crate) struct Peers {
    /// Peers this peer may reach.
    pub(crate) total: u32,
    /// Of those, connected.
    pub(crate) connected: u32,
}

/// A nameserver group.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub(crate) struct NsGroup {
    /// Its servers.
    pub(crate) servers: Vec<String>,
    /// The domains it serves; none means every domain.
    pub(crate) domains: Vec<String>,
    /// Whether it is on.
    pub(crate) enabled: bool,
}

impl Status {
    /// The daemon is connected to its network.
    pub(crate) fn connected(&self) -> bool {
        self.state == "Connected"
    }

    /// The daemon waits for a login.
    pub(crate) fn needs_login(&self) -> bool {
        matches!(
            self.state.as_str(),
            "NeedsLogin" | "LoginFailed" | "SessionExpired"
        )
    }

    /// The peer DNS domain: the FQDN without its first label.
    pub(crate) fn dns_domain(&self) -> Option<&str> {
        let fqdn = self.fqdn.trim_end_matches('.');
        fqdn.split_once('.')
            .map(|(_, d)| d)
            .filter(|d| !d.is_empty())
    }

    /// Whether a nameserver group answers for every domain.
    pub(crate) fn has_match_all_dns(&self) -> bool {
        self.dns_servers
            .iter()
            .any(|g| g.enabled && g.domains.is_empty() && !g.servers.is_empty())
    }
}

/// What the daemon keeps in its default profile (`default.json`), as far as multibird
/// checks it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Config {
    /// `WgIface`.
    pub(crate) interface: Option<String>,
    /// `WgPort`.
    pub(crate) port: Option<u16>,
    /// `ServerSSHAllowed` (`None` when missing).
    pub(crate) ssh_server: Option<bool>,
    /// `DisableClientRoutes`.
    pub(crate) client_routes_off: bool,
    /// `DisableAutoConnect`.
    pub(crate) auto_connect_off: bool,
    /// `ManagementURL`, as `scheme://host:port`.
    pub(crate) management_url: Option<String>,
    /// Whether the peer has its key yet.
    pub(crate) has_key: bool,
}

/// Reads a NetBird profile config file. `None` if it doesn't exist.
pub(crate) fn read_config(sys: &Sys, file: &str) -> Result<Option<Config>> {
    let Some(text) = sys.read_opt(file)? else {
        return Ok(None);
    };
    let v: Value = serde_json::from_str(&text)
        .map_err(|e| Error::new(format!("{file} isn't a NetBird config (JSON): {e}")))?;
    let url = v.get("ManagementURL").and_then(|u| {
        let scheme = u.get("Scheme")?.as_str()?;
        let host = u.get("Host")?.as_str()?;
        (!scheme.is_empty() && !host.is_empty()).then(|| format!("{scheme}://{host}"))
    });
    Ok(Some(Config {
        interface: v.get("WgIface").and_then(Value::as_str).map(str::to_owned),
        port: v
            .get("WgPort")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok()),
        ssh_server: v.get("ServerSSHAllowed").and_then(Value::as_bool),
        client_routes_off: v.get("DisableClientRoutes").and_then(Value::as_bool) == Some(true),
        auto_connect_off: v.get("DisableAutoConnect").and_then(Value::as_bool) == Some(true),
        management_url: url,
        has_key: v
            .get("PrivateKey")
            .and_then(Value::as_str)
            .is_some_and(|k| !k.is_empty()),
    }))
}

/// Sets one boolean in a NetBird profile config file, keeping everything else.
pub(crate) fn set_config_flag(sys: &Sys, file: &str, key: &str, value: bool) -> Result<()> {
    let text = sys
        .read_opt(file)?
        .ok_or_else(|| Error::new(format!("there is no NetBird config at {file}")))?;
    let mut v: Value = serde_json::from_str(&text)
        .map_err(|e| Error::new(format!("{file} isn't a NetBird config (JSON): {e}")))?;
    let Some(obj) = v.as_object_mut() else {
        return Err(Error::new(format!(
            "{file} isn't a NetBird config (not a JSON object)"
        )));
    };
    obj.insert(key.to_owned(), Value::Bool(value));
    let mut out = serde_json::to_string_pretty(&v).unwrap_or_default();
    out.push('\n');
    sys.write(file, &out, 0o600)
}

/// The seed `default.json` for a new managed network, written before the daemon's first
/// start (see DESIGN.md, "The seed config").
pub(crate) fn seed(url: &MgmtUrl, interface: &str, port: u16, routes: bool) -> String {
    let v = json!({
        // Go's url.URL, as NetBird's encoding/json writes it.
        "ManagementURL": { "Scheme": url.scheme, "Host": url.host_port() },
        "WgIface": interface,
        "WgPort": port,
        "ServerSSHAllowed": false,
        "DisableClientRoutes": !routes,
        "DisableAutoConnect": false,
    });
    let mut s = serde_json::to_string_pretty(&v).unwrap_or_default();
    s.push('\n');
    s
}

/// The `netbird` CLI's state directory for this network and this caller.
pub(crate) fn cli_dir(sys: &Sys, net: &Network) -> Result<String> {
    if sys.is_root() {
        return Ok(names::root_cli_dir(&net.name));
    }
    let base = if let Some(x) = sys.env.nonempty("XDG_STATE_HOME") {
        x.trim_end_matches('/').to_owned()
    } else if let Some(home) = sys.env.nonempty("HOME") {
        format!("{}/.local/state", home.trim_end_matches('/'))
    } else {
        return Err(Error::new(
            "neither HOME nor XDG_STATE_HOME is set, so there is nowhere to keep this network's NetBird CLI state",
        ));
    };
    Ok(format!("{base}/{TOOL}/{}", net.name))
}

/// Whether a variable would reach NetBird's CLI as a flag.
pub(crate) fn is_netbird_var(name: &str) -> bool {
    name.starts_with("NB_") || name.starts_with("WT_")
}

/// The environment a `netbird` child gets (see the module documentation).
pub(crate) fn child_env(sys: &Sys, cli_dir: &str) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = sys
        .env
        .vars
        .iter()
        .filter(|(k, _)| {
            !is_netbird_var(k)
                && k != "XDG_CONFIG_HOME"
                && !(sys.is_root() && k.starts_with("SUDO_"))
        })
        .cloned()
        .collect();
    env.push(("XDG_CONFIG_HOME".to_owned(), cli_dir.to_owned()));
    env
}

/// A `netbird` command against this network's daemon, with the clean environment. Creates
/// the CLI state directory.
pub(crate) fn command<S: AsRef<str>>(sys: &Sys, net: &Network, args: &[S]) -> Result<Cmd> {
    let dir = cli_dir(sys, net)?;
    if sys.is_root() {
        sys.create_dir(&format!("{}/_cli", names::STATE_ROOT), 0o700)?;
    }
    sys.create_dir(&dir, 0o700)?;
    let mut all = vec!["--daemon-addr".to_owned(), net.daemon_addr.clone()];
    all.extend(args.iter().map(|a| a.as_ref().to_owned()));
    let mut cmd = Cmd::new(&net.netbird, all);
    cmd.env = Some(child_env(sys, &dir));
    Ok(cmd)
}

/// Asks the daemon for its state.
pub(crate) fn status(sys: &Sys, net: &Network) -> Result<Status> {
    let mut cmd = command(sys, net, &["status", "--json"])?;
    cmd.timeout = Some(Duration::from_secs(20));
    let out = sys.run(&cmd)?;
    if !out.success() {
        return Err(Error::new(format!(
            "the '{}' daemon doesn't answer on {}: {}",
            net.name,
            net.daemon_addr,
            out.reason()
        ))
        .fix(format!("Is it running? systemctl status {}", net.unit))
        .fix(format!("Its log: journalctl -u {} -n 50", net.unit)));
    }
    parse_status(&out.stdout).map_err(|e| {
        Error::new(format!(
            "the '{}' daemon's status isn't the JSON this {TOOL} expects: {e}",
            net.name
        ))
    })
}

/// Parses `netbird status --json`.
pub(crate) fn parse_status(text: &str) -> std::result::Result<Status, serde_json::Error> {
    serde_json::from_str(text.trim())
}

/// The version a `netbird` binary reports.
pub(crate) fn version(sys: &Sys, netbird: &str) -> Result<String> {
    let mut cmd = Cmd::new(netbird, ["version"]);
    cmd.env = Some(
        sys.env
            .vars
            .iter()
            .filter(|(k, _)| !is_netbird_var(k))
            .cloned()
            .collect(),
    );
    cmd.timeout = Some(Duration::from_secs(10));
    let out = sys.run_ok(&cmd)?;
    let v = out.lines().next().unwrap_or("").trim().to_owned();
    if v.is_empty() {
        return Err(Error::new(format!("'{netbird} version' printed nothing")));
    }
    Ok(v)
}

/// How a login brings the network up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LoginOptions {
    /// A file holding a setup key.
    pub(crate) setup_key_file: Option<String>,
    /// Print the SSO URL instead of opening a browser.
    pub(crate) no_browser: bool,
    /// Also show the SSO URL as a QR code.
    pub(crate) qr: bool,
    /// The peer's name in the network.
    pub(crate) hostname: Option<String>,
}

/// The settings a managed network's daemon must have, as `netbird up` flags. An adopted
/// daemon's settings are its own, so it gets none.
pub(crate) fn setting_flags(net: &Network) -> Vec<String> {
    if !net.is_managed() {
        return Vec::new();
    }
    let mut a = Vec::new();
    if let Some(url) = &net.management_url {
        a.push("--management-url".to_owned());
        a.push(url.clone());
    }
    a.extend([
        "--interface-name".to_owned(),
        net.interface.clone(),
        "--wireguard-port".to_owned(),
        net.port.to_string(),
        "--allow-server-ssh=false".to_owned(),
        format!("--disable-client-routes={}", !net.routes),
        "--disable-auto-connect=false".to_owned(),
    ]);
    a
}

/// The arguments of the one-step login: settings, the login itself, and the connection.
pub(crate) fn up_args(net: &Network, opts: &LoginOptions) -> Vec<String> {
    let mut a = vec!["up".to_owned()];
    a.extend(setting_flags(net));
    if let Some(f) = &opts.setup_key_file {
        a.push("--setup-key-file".to_owned());
        a.push(f.clone());
    }
    if let Some(h) = &opts.hostname {
        a.push("--hostname".to_owned());
        a.push(h.clone());
    }
    if opts.no_browser {
        a.push("--no-browser".to_owned());
    }
    if opts.qr {
        a.push("--qr".to_owned());
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::fake;

    fn work() -> Network {
        Network::managed(
            "work",
            "https://net.example.com:443",
            51821,
            "/usr/bin/netbird",
        )
    }

    const CONNECTED: &str = r#"{
      "peers": {"total": 3, "connected": 2, "details": []},
      "cliVersion": "0.85.0", "daemonVersion": "0.85.0", "daemonStatus": "Connected",
      "management": {"url": "https://net.example.com:443", "connected": true, "error": ""},
      "signal": {"url": "https://net.example.com:443", "connected": true, "error": ""},
      "relays": {"total": 1, "available": 1, "details": []},
      "netbirdIp": "100.90.1.2/16", "publicKey": "k", "usesKernelInterface": true,
      "wireguardPort": 51821, "fqdn": "laptop.corp.internal", "quantumResistance": false,
      "networks": [], "dnsServers": [{"servers": ["10.0.0.1:53"], "domains": [], "enabled": true, "error": ""}],
      "events": [], "lazyConnectionEnabled": true, "profileName": "default",
      "sshServer": {"enabled": false, "sessions": []}, "aNewField": {"x": 1}
    }"#;

    #[test]
    fn status_reads_what_matters_and_ignores_the_rest() {
        let s = parse_status(CONNECTED).unwrap();
        assert!(s.connected());
        assert!(!s.needs_login());
        assert_eq!(s.netbird_ip, "100.90.1.2/16");
        assert_eq!(s.dns_domain(), Some("corp.internal"));
        assert_eq!(
            s.peers,
            Peers {
                total: 3,
                connected: 2
            }
        );
        assert!(s.has_match_all_dns());
        assert_eq!(s.wireguard_port, 51821);
    }

    #[test]
    fn status_of_a_daemon_that_needs_a_login() {
        // What the CLI prints when the session belongs to another user, or before a login.
        let s = parse_status(
            r#"{"cliVersion":"0.85.0","daemonVersion":"0.85.0","daemonStatus":"NeedsLogin"}"#,
        )
        .unwrap();
        assert!(s.needs_login());
        assert_eq!(s.dns_domain(), None);
        assert!(!s.has_match_all_dns());
    }

    #[test]
    fn the_seed_is_netbirds_format() {
        let url = MgmtUrl::parse("https://net.example.com").unwrap();
        let text = seed(&url, "wt-work", 51821, false);
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["ManagementURL"]["Scheme"], "https");
        assert_eq!(v["ManagementURL"]["Host"], "net.example.com:443");
        assert_eq!(v["WgIface"], "wt-work");
        assert_eq!(v["WgPort"], 51821);
        assert_eq!(v["ServerSSHAllowed"], false);
        assert_eq!(v["DisableClientRoutes"], true);
        assert_eq!(v["DisableAutoConnect"], false);
        assert!(
            v.get("PrivateKey").is_none(),
            "the daemon makes its own keys"
        );
    }

    #[test]
    fn configs_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let (sys, _) = fake::sys(dir.path(), 0, &[], |_| fake::ok(""));
        let url = MgmtUrl::parse("https://net.example.com").unwrap();
        sys.write(
            "/s/default.json",
            &seed(&url, "wt-work", 51821, true),
            0o600,
        )
        .unwrap();
        let c = read_config(&sys, "/s/default.json").unwrap().unwrap();
        assert_eq!(c.interface.as_deref(), Some("wt-work"));
        assert_eq!(c.port, Some(51821));
        assert_eq!(c.ssh_server, Some(false));
        assert!(!c.client_routes_off);
        assert_eq!(
            c.management_url.as_deref(),
            Some("https://net.example.com:443")
        );
        assert!(!c.has_key);
        assert_eq!(read_config(&sys, "/s/none.json").unwrap(), None);
        sys.write("/s/bad.json", "not json", 0o600).unwrap();
        assert!(read_config(&sys, "/s/bad.json").is_err());
    }

    #[test]
    fn the_child_environment_is_scrubbed_and_isolated() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let vars = [
            ("PATH", "/usr/bin"),
            ("HOME", "/home/alice"),
            ("NB_DAEMON_ADDR", "unix:///elsewhere.sock"),
            ("NB_MANAGEMENT_URL", "https://other"),
            ("WT_SETUP_KEY", "secret"),
            ("XDG_CONFIG_HOME", "/home/alice/.config"),
            ("SUDO_USER", "alice"),
            ("DISPLAY", ":0"),
        ];
        // As a user: the network's own state directory under XDG state, sudo variables kept.
        let (user, _) = fake::sys(dir.path(), 1000, &vars, |_| fake::ok(""));
        let cmd = command(&user, &work(), &["status"]).unwrap();
        let env = cmd.env.unwrap();
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(
            get("XDG_CONFIG_HOME"),
            Some("/home/alice/.local/state/multibird/work")
        );
        assert_eq!(get("NB_DAEMON_ADDR"), None);
        assert_eq!(get("NB_MANAGEMENT_URL"), None);
        assert_eq!(get("WT_SETUP_KEY"), None);
        assert_eq!(get("DISPLAY"), Some(":0"));
        assert_eq!(
            env.iter().filter(|(k, _)| k == "XDG_CONFIG_HOME").count(),
            1
        );
        assert_eq!(
            cmd.args[..3],
            [
                "--daemon-addr",
                "unix:///run/multibird/work/daemon.sock",
                "status"
            ]
        );
        assert!(
            dir.path()
                .join("home/alice/.local/state/multibird/work")
                .is_dir()
        );
        // As root: root's own directory, and no SUDO_* so the CLI doesn't read alice's files.
        let (root, _) = fake::sys(dir.path(), 0, &vars, |_| fake::ok(""));
        let env = command(&root, &work(), &["status"]).unwrap().env.unwrap();
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("XDG_CONFIG_HOME"), Some("/var/lib/multibird/_cli/work"));
        assert_eq!(get("SUDO_USER"), None);
        let mode = std::fs::metadata(dir.path().join("var/lib/multibird/_cli/work"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn xdg_state_home_wins_and_a_missing_home_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let (sys, _) = fake::sys(dir.path(), 1000, &[("XDG_STATE_HOME", "/st/")], |_| {
            fake::ok("")
        });
        assert_eq!(cli_dir(&sys, &work()).unwrap(), "/st/multibird/work");
        let (sys, _) = fake::sys(dir.path(), 1000, &[], |_| fake::ok(""));
        assert!(cli_dir(&sys, &work()).is_err());
    }

    #[test]
    fn the_login_restates_the_settings() {
        let opts = LoginOptions {
            setup_key_file: Some("/run/k".into()),
            no_browser: true,
            qr: false,
            hostname: Some("laptop".into()),
        };
        assert_eq!(
            up_args(&work(), &opts),
            [
                "up",
                "--management-url",
                "https://net.example.com:443",
                "--interface-name",
                "wt-work",
                "--wireguard-port",
                "51821",
                "--allow-server-ssh=false",
                "--disable-client-routes=true",
                "--disable-auto-connect=false",
                "--setup-key-file",
                "/run/k",
                "--hostname",
                "laptop",
                "--no-browser"
            ]
        );
        let mut adopted = work();
        adopted.kind = crate::registry::Kind::Adopted;
        assert_eq!(up_args(&adopted, &LoginOptions::default()), ["up"]);
    }

    #[test]
    fn status_failures_say_where_to_look() {
        let dir = tempfile::tempdir().unwrap();
        let (sys, _) = fake::sys(dir.path(), 0, &[], |_| {
            fake::fail(
                1,
                "failed to connect to daemon error: context deadline exceeded",
            )
        });
        let e = status(&sys, &work()).unwrap_err().to_string();
        assert!(e.contains("doesn't answer"), "{e}");
        assert!(e.contains("journalctl -u multibird-work.service"), "{e}");
    }
}
