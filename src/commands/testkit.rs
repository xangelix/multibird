//! A fake machine for the command tests: a filesystem root in a temporary directory, and
//! fake `systemctl`, `netbird`, `nft`, `getent`, `journalctl`, `busctl` and `netbird-ui`
//! that keep a little state (units, daemons, the ruleset) between calls.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use clap::Parser;
use serde_json::{Value, json};

use crate::cli::Cli;
use crate::system::fake::{self, Calls};
use crate::system::{Cmd, Output, Sys};

use super::{Out, run};

/// A ruleset whose input chain drops by default and lets only `wt0` in.
pub(crate) const DROP_RULESET: &str = r#"{"nftables": [
  {"metainfo": {"version": "1.1.5"}},
  {"table": {"family": "inet", "name": "filter", "handle": 1}},
  {"chain": {"family": "inet", "table": "filter", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
  {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 9, "expr": [
    {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "wt0"}}, {"accept": null}]}}
]}"#;

#[derive(Debug, Clone, Default)]
struct Unit {
    active: bool,
    enabled: bool,
    pid: u32,
    exec_start: String,
    environment: String,
    environment_files: String,
}

#[derive(Debug, Clone)]
struct Daemon {
    status: String,
    ip: String,
    fqdn: String,
    state_dir: String,
    unit: String,
    version: Option<String>,
    profile: Option<String>,
    match_all_dns: bool,
}

#[derive(Debug, Default)]
struct State {
    units: BTreeMap<String, Unit>,
    daemons: BTreeMap<String, Daemon>,
    resolved: bool,
    ruleset: Option<String>,
    tray: bool,
    fail_up: Option<String>,
    sso_needed: std::collections::BTreeSet<String>,
    seen_key: Option<String>,
    next_pid: u32,
    extra_env: Vec<(String, String)>,
}

/// The fake machine.
pub(crate) struct Machine {
    _dir: tempfile::TempDir,
    root: PathBuf,
    bin: PathBuf,
    state: Rc<RefCell<State>>,
    calls: Calls,
}

fn ok(s: &str) -> io::Result<Output> {
    fake::ok(s)
}

impl Machine {
    /// A machine with systemd, resolved, NetBird and nothing else.
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let bin = dir.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        for p in ["netbird", "netbird-ui", "multibird"] {
            fs::write(bin.join(p), "#!/bin/sh\n").unwrap();
            fs::set_permissions(bin.join(p), fs::Permissions::from_mode(0o755)).unwrap();
        }
        for d in [
            "run/systemd/system",
            "etc/systemd/system",
            "proc/net",
            "home/alice",
        ] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        fs::write(
            root.join("etc/nsswitch.conf"),
            "hosts: mymachines resolve [!UNAVAIL=return] files myhostname dns\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/resolv.conf"),
            "nameserver 127.0.0.53\noptions edns0 trust-ad\n",
        )
        .unwrap();
        fs::write(
            root.join("proc/net/udp"),
            "  sl  local_address rem_address\n",
        )
        .unwrap();
        let state = Rc::new(RefCell::new(State {
            resolved: true,
            next_pid: 800,
            ..State::default()
        }));
        Self {
            _dir: dir,
            root,
            bin,
            state,
            calls: Rc::default(),
        }
    }

    fn netbird_path(&self) -> String {
        self.bin.join("netbird").to_string_lossy().into_owned()
    }

    fn sys(&self, euid: u32) -> Sys {
        let path = self.bin.to_string_lossy().into_owned();
        let mut vars = vec![
            ("PATH".to_owned(), path),
            ("LANG".to_owned(), "C.UTF-8".to_owned()),
        ];
        if euid == 0 {
            vars.push(("HOME".into(), "/root".into()));
            vars.push(("SUDO_USER".into(), "alice".into()));
        } else {
            vars.push(("HOME".into(), "/home/alice".into()));
            vars.push(("USER".into(), "alice".into()));
        }
        vars.extend(self.state.borrow().extra_env.clone());
        let state = Rc::clone(&self.state);
        let root = self.root.clone();
        let bin = self.bin.clone();
        fake::sys_with(
            &self.root,
            euid,
            vars,
            &self.bin.join("multibird").to_string_lossy(),
            Rc::clone(&self.calls),
            move |c| answer(&state, &root, &bin, c),
        )
    }

    fn run_as(&self, euid: u32, args: &[&str], input: &str) -> (u8, String) {
        let cli =
            match Cli::try_parse_from(std::iter::once("multibird").chain(args.iter().copied())) {
                Ok(c) => c,
                Err(e) => return (2, e.to_string()),
            };
        let sys = self.sys(euid);
        let mut buf = Vec::new();
        let mut out = Out::new(&mut buf);
        let r = run(
            &sys,
            cli.command,
            &mut io::Cursor::new(input.as_bytes().to_vec()),
            &mut out,
        );
        let mut text = String::from_utf8_lossy(&buf).into_owned();
        match r {
            Ok(code) => (code, text),
            Err(e) => {
                text.push_str(&e.to_string());
                (1, text)
            }
        }
    }

    /// Runs multibird as root (under sudo, for alice).
    pub(crate) fn run_root(&self, args: &[&str]) -> (u8, String) {
        self.run_as(0, args, "")
    }

    /// Runs multibird as alice (uid 1000).
    pub(crate) fn run_user(&self, args: &[&str]) -> (u8, String) {
        self.run_as(1000, args, "")
    }

    /// Runs multibird as alice with this on standard input.
    pub(crate) fn run_user_input(&self, args: &[&str], input: &str) -> (u8, String) {
        self.run_as(1000, args, input)
    }

    /// A file under the root.
    pub(crate) fn read(&self, abs: &str) -> String {
        fs::read_to_string(self.root.join(abs.trim_start_matches('/'))).unwrap()
    }

    /// Writes a file under the root.
    pub(crate) fn write(&self, abs: &str, text: &str) {
        let p = self.root.join(abs.trim_start_matches('/'));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    /// Sets one field of a JSON file under the root.
    pub(crate) fn set_config(&self, abs: &str, key: &str, value: bool) {
        let mut v: Value = serde_json::from_str(&self.read(abs)).unwrap();
        v[key] = Value::Bool(value);
        self.write(abs, &v.to_string());
    }

    /// A path under the root, on the real filesystem.
    pub(crate) fn root_path(&self, abs: &str) -> PathBuf {
        self.root.join(abs.trim_start_matches('/'))
    }

    /// Whether a path exists under the root.
    pub(crate) fn exists(&self, abs: &str) -> bool {
        self.root.join(abs.trim_start_matches('/')).exists()
    }

    /// Changes a program's mode (`/usr/local/bin/multibird` means this machine's copy).
    pub(crate) fn chmod(&self, program: &str, mode: u32) {
        let name = program.rsplit('/').next().unwrap();
        fs::set_permissions(self.bin.join(name), fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Every command line run so far.
    pub(crate) fn calls(&self) -> Vec<String> {
        fake::lines(&self.calls)
    }

    /// Every command run so far.
    pub(crate) fn calls_raw(&self) -> Vec<Cmd> {
        self.calls.borrow().clone()
    }

    /// Forgets the calls so far.
    pub(crate) fn clear_calls(&self) {
        self.calls.borrow_mut().clear();
    }

    fn netbird_cmds(&self, sub: &str) -> Vec<Cmd> {
        self.calls
            .borrow()
            .iter()
            .filter(|c| {
                c.program.ends_with("/netbird") && c.args.get(2).map(String::as_str) == Some(sub)
            })
            .cloned()
            .collect()
    }

    /// The last `netbird <sub>` call against a daemon.
    pub(crate) fn netbird_call(&self, sub: &str) -> Option<Cmd> {
        self.netbird_cmds(sub).pop()
    }

    /// How many `netbird <sub>` calls ran.
    pub(crate) fn netbird_calls(&self, sub: &str) -> usize {
        self.netbird_cmds(sub).len()
    }

    /// The arguments of every `netbird <sub>` call.
    pub(crate) fn netbird_calls_args(&self, sub: &str) -> Vec<Vec<String>> {
        self.netbird_cmds(sub).into_iter().map(|c| c.args).collect()
    }

    /// Whether a unit is active.
    pub(crate) fn unit_active(&self, unit: &str) -> bool {
        self.state
            .borrow()
            .units
            .get(unit)
            .is_some_and(|u| u.active)
    }

    /// Stops a unit behind multibird's back.
    pub(crate) fn stop_unit(&self, unit: &str) {
        if let Some(u) = self.state.borrow_mut().units.get_mut(unit) {
            u.active = false;
            u.pid = 0;
        }
    }

    /// Turns systemd-resolved on or off.
    pub(crate) fn set_resolved(&self, on: bool) {
        self.state.borrow_mut().resolved = on;
    }

    /// Replaces the nftables ruleset.
    pub(crate) fn set_ruleset(&self, json: &str) {
        self.state.borrow_mut().ruleset = Some(json.to_owned());
    }

    /// Sets an environment variable for later runs.
    pub(crate) fn set_env(&self, k: &str, v: &str) {
        self.state
            .borrow_mut()
            .extra_env
            .push((k.to_owned(), v.to_owned()));
    }

    /// The address and name a daemon gets when it connects.
    pub(crate) fn set_address(&self, addr: &str, ip: &str, fqdn: &str) {
        let mut st = self.state.borrow_mut();
        let d = st.daemons.get_mut(addr).expect("no such daemon");
        d.ip = ip.to_owned();
        d.fqdn = fqdn.to_owned();
    }

    /// What a daemon reports beyond its state: its version, active profile, and whether it
    /// sends every DNS query to its network's servers.
    pub(crate) fn set_daemon_details(
        &self,
        addr: &str,
        version: &str,
        profile: &str,
        match_all_dns: bool,
    ) {
        let mut st = self.state.borrow_mut();
        let d = st.daemons.get_mut(addr).expect("no such daemon");
        d.version = Some(version.to_owned());
        d.profile = Some(profile.to_owned());
        d.match_all_dns = match_all_dns;
    }

    /// Puts a program on the PATH (an executable that does nothing).
    pub(crate) fn add_program(&self, name: &str) {
        fs::write(self.bin.join(name), "#!/bin/sh\n").unwrap();
        fs::set_permissions(self.bin.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A daemon's NetBird state.
    pub(crate) fn set_status(&self, addr: &str, status: &str) {
        self.state
            .borrow_mut()
            .daemons
            .get_mut(addr)
            .expect("no such daemon")
            .status = status.to_owned();
    }

    /// The next `netbird up` fails with this message.
    pub(crate) fn fail_next_up(&self, msg: &str) {
        self.state.borrow_mut().fail_up = Some(msg.to_owned());
    }

    /// The daemon's session ended: its next `up` asks for an SSO login.
    pub(crate) fn expire_session(&self, addr: &str) {
        self.state.borrow_mut().sso_needed.insert(addr.to_owned());
    }

    /// The setup key the last `netbird up` got (from its file or its environment).
    pub(crate) fn seen_key(&self) -> Option<String> {
        self.state.borrow().seen_key.clone()
    }

    /// Whether a tray app runs in the session.
    pub(crate) fn set_tray_running(&self, on: bool) {
        self.state.borrow_mut().tray = on;
    }

    /// The machine's own NetBird daemon (netbird.service), connected, with client routes.
    pub(crate) fn set_default_daemon(&self, on: bool) {
        if !on {
            self.state.borrow_mut().units.remove("netbird.service");
            return;
        }
        self.write(
            "/var/lib/netbird/default.json",
            r#"{"WgIface":"wt0","WgPort":51820,"DisableClientRoutes":false,"ServerSSHAllowed":false,"PrivateKey":"k","ManagementURL":{"Scheme":"https","Host":"home.example.com:443"}}"#,
        );
        let nb = self.netbird_path();
        self.add_unit(
            "netbird.service",
            &format!("{{ path={nb} ; argv[]={nb} service run --log-level info --daemon-addr unix:///var/run/netbird.sock --log-file /var/log/netbird/client.log ; ignore_errors=no }}"),
            "SYSTEMD_UNIT=netbird",
        );
        self.state.borrow_mut().daemons.insert(
            "unix:///var/run/netbird.sock".into(),
            Daemon {
                status: "Connected".into(),
                ip: "100.64.5.5/16".into(),
                fqdn: "laptop.home.internal".into(),
                state_dir: "/var/lib/netbird".into(),
                unit: "netbird.service".into(),
                version: None,
                profile: None,
                match_all_dns: false,
            },
        );
    }

    /// A second NetBird daemon set up by hand, with its own state, socket and table.
    pub(crate) fn add_hand_made_unit(&self, name: &str) {
        let unit = format!("netbird-{name}.service");
        let nb = self.netbird_path();
        self.write(
            &format!("/etc/systemd/system/{unit}"),
            &format!("[Service]\nEnvironment=NB_STATE_DIR=/var/lib/netbird-{name}\nExecStart={nb} service run --daemon-addr unix:///var/run/netbird-{name}.sock --log-file console\n"),
        );
        self.write(
            &format!("/var/lib/netbird-{name}/default.json"),
            &format!(r#"{{"WgIface":"wt-{name}","WgPort":51829,"DisableClientRoutes":true,"ServerSSHAllowed":false,"PrivateKey":"k"}}"#),
        );
        self.add_unit(
            &unit,
            &format!("{{ path={nb} ; argv[]={nb} service run --daemon-addr unix:///var/run/netbird-{name}.sock --log-file console ; ignore_errors=no }}"),
            &format!("NB_STATE_DIR=/var/lib/netbird-{name} NB_NFTABLES_TABLE=netbird-{name} NB_DISABLE_EBPF_WG_PROXY=true"),
        );
        self.state.borrow_mut().daemons.insert(
            format!("unix:///var/run/netbird-{name}.sock"),
            Daemon {
                status: "Connected".into(),
                ip: "100.71.0.9/16".into(),
                fqdn: format!("laptop.{name}.internal"),
                state_dir: format!("/var/lib/netbird-{name}"),
                unit,
                version: None,
                profile: None,
                match_all_dns: false,
            },
        );
    }

    fn add_unit(&self, unit: &str, exec_start: &str, environment: &str) {
        let mut st = self.state.borrow_mut();
        st.next_pid += 1;
        let pid = st.next_pid;
        st.units.insert(
            unit.to_owned(),
            Unit {
                active: true,
                enabled: true,
                pid,
                exec_start: exec_start.to_owned(),
                environment: environment.to_owned(),
                environment_files: String::new(),
            },
        );
        drop(st);
        link_exe(&self.root, &self.bin, pid);
    }

    /// A daemon unit in the shape of NetBird's netbird@.service: its settings in an
    /// environment file, its flags in `$FLAGS`, and NetBird's default nftables table.
    pub(crate) fn add_env_file_unit(&self, name: &str) {
        let unit = format!("netbird-{name}.service");
        let nb = self.netbird_path();
        self.write(&format!("/etc/systemd/system/{unit}"), &format!("[Service]\nEnvironmentFile=-/etc/default/netbird-{name}\nExecStart={nb} service run --log-file console $FLAGS\n"));
        self.write(
            &format!("/etc/default/netbird-{name}"),
            &format!("# settings\nNB_STATE_DIR=/var/lib/netbird-{name}\nFLAGS=\"--daemon-addr unix:///var/run/netbird/{name}.sock\"\n"),
        );
        self.write(
            &format!("/var/lib/netbird-{name}/default.json"),
            &format!(r#"{{"WgIface":"wt-{name}","WgPort":51828,"DisableClientRoutes":true,"PrivateKey":"k"}}"#),
        );
        self.add_unit(
            &unit,
            &format!("{{ path={nb} ; argv[]={nb} service run --log-file console $FLAGS ; ignore_errors=no }}"),
            "",
        );
        self.state
            .borrow_mut()
            .units
            .get_mut(&unit)
            .unwrap()
            .environment_files = format!("/etc/default/netbird-{name} (ignore_errors=yes)");
        self.state.borrow_mut().daemons.insert(
            format!("unix:///var/run/netbird/{name}.sock"),
            Daemon {
                status: "Connected".into(),
                ip: "100.73.0.9/16".into(),
                fqdn: format!("laptop.{name}.internal"),
                state_dir: format!("/var/lib/netbird-{name}"),
                unit,
                version: None,
                profile: None,
                match_all_dns: false,
            },
        );
    }

    /// A running unit with this `ExecStart` (as `systemctl show` prints it).
    pub(crate) fn add_unit_for_test(&self, unit: &str, exec_start: &str) {
        self.add_unit(unit, exec_start, "");
    }

    /// A package upgrade: a new netbird renamed over the old one.
    pub(crate) fn replace_netbird(&self) {
        let new = self.bin.join(".netbird.new");
        fs::write(&new, "#!/bin/sh\n# new\n").unwrap();
        fs::set_permissions(&new, fs::Permissions::from_mode(0o755)).unwrap();
        fs::rename(new, self.bin.join("netbird")).unwrap();
    }

    /// Makes a unit's process look like it runs a deleted binary.
    pub(crate) fn mark_exe_deleted(&self, unit: &str) {
        let pid = self.state.borrow().units[unit].pid;
        let exe = self.root.join(format!("proc/{pid}/exe"));
        fs::remove_file(&exe).unwrap();
        std::os::unix::fs::symlink("/usr/bin/netbird (deleted)", exe).unwrap();
    }
}

/// `/proc/<pid>/exe`: a link to a hard link of the binary as it was at start, so a later
/// rename over the binary leaves the process on the old inode, as the kernel does.
fn link_exe(root: &Path, bin: &Path, pid: u32) {
    let snapshot = bin.parent().unwrap().join(format!("exe-{pid}"));
    let _ = fs::remove_file(&snapshot);
    fs::hard_link(bin.join("netbird"), &snapshot).unwrap();
    let dir = root.join(format!("proc/{pid}"));
    fs::create_dir_all(&dir).unwrap();
    let _ = fs::remove_file(dir.join("exe"));
    std::os::unix::fs::symlink(&snapshot, dir.join("exe")).unwrap();
}

fn answer(state: &Rc<RefCell<State>>, root: &Path, bin: &Path, c: &Cmd) -> io::Result<Output> {
    let a: Vec<&str> = c.args.iter().map(String::as_str).collect();
    match c.program.as_str() {
        "systemctl" => systemctl(state, root, bin, &a),
        "nft" => {
            let st = state.borrow();
            Ok(Output {
                code: Some(0),
                stdout: st.ruleset.clone().unwrap_or_else(|| generated_ruleset(&st)),
                ..Output::default()
            })
        }
        "getent" => match a.as_slice() {
            ["passwd", "alice" | "1000"] => ok("alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"),
            ["group", "netbird"] => ok("netbird:x:970:\n"),
            _ => fake::fail(2, ""),
        },
        "journalctl" => ok("daemon log line\n"),
        "busctl" => {
            if state.borrow().tray {
                ok("")
            } else {
                fake::fail(1, "")
            }
        }
        p if p.ends_with("/netbird-ui") => ok(""),
        p if p.ends_with("/netbird") => netbird(state, root, &a, c),
        _ => Err(io::Error::new(io::ErrorKind::NotFound, "not found")),
    }
}

fn generated_ruleset(st: &State) -> String {
    let mut items = vec![json!({"metainfo": {"version": "1.1.5"}})];
    for d in st.daemons.values() {
        if d.status == "Connected" && st.units.get(&d.unit).is_some_and(|u| u.active) {
            let table = if d.unit == "netbird.service" {
                "netbird".to_owned()
            } else if let Some(n) = d.unit.strip_prefix("multibird-") {
                format!("multibird-{}", n.trim_end_matches(".service"))
            } else {
                d.unit.trim_end_matches(".service").to_owned()
            };
            items.push(json!({"table": {"family": "ip", "name": table, "handle": 1}}));
        }
    }
    json!({ "nftables": items }).to_string()
}

#[allow(clippy::too_many_lines)] // one fake systemctl, every verb in one place
fn systemctl(
    state: &Rc<RefCell<State>>,
    root: &Path,
    bin: &Path,
    a: &[&str],
) -> io::Result<Output> {
    let units: Vec<String> = a
        .iter()
        .skip_while(|x| **x != "--")
        .skip(1)
        .map(|s| (*s).to_owned())
        .collect();
    match a.first().copied() {
        Some("show") => {
            let st = state.borrow();
            let unit = &units[0];
            let file = root.join("etc/systemd/system").join(unit);
            let text = match st.units.get(unit) {
                Some(u) => format!(
                    "LoadState=loaded\nActiveState={}\nSubState={}\nMainPID={}\nUnitFileState={}\nExecStart={}\nEnvironment={}\nEnvironmentFiles={}\n",
                    if u.active { "active" } else { "inactive" },
                    if u.active { "running" } else { "dead" },
                    if u.active { u.pid } else { 0 },
                    if u.enabled { "enabled" } else { "disabled" },
                    u.exec_start,
                    u.environment,
                    u.environment_files
                ),
                None if file.exists() => "LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\nUnitFileState=disabled\n".to_owned(),
                None => "LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\nUnitFileState=\n".to_owned(),
            };
            ok(&text)
        }
        Some("is-active") => {
            if state.borrow().resolved {
                ok("")
            } else {
                fake::fail(3, "")
            }
        }
        Some("daemon-reload") => ok(""),
        Some(verb) => {
            let now = a.contains(&"--now");
            for unit in &units {
                let file = root.join("etc/systemd/system").join(unit);
                let mut st = state.borrow_mut();
                let known = st.units.contains_key(unit);
                if !known && !file.exists() {
                    return fake::fail(5, &format!("Unit {unit} not found."));
                }
                let start = |st: &mut State| {
                    st.next_pid += 1;
                    let pid = st.next_pid;
                    let u = st.units.entry(unit.clone()).or_default();
                    u.active = true;
                    u.pid = pid;
                    if let Some(name) = unit
                        .strip_prefix("multibird-")
                        .and_then(|n| n.strip_suffix(".service"))
                    {
                        st.daemons
                            .entry(format!("unix:///run/multibird/{name}/daemon.sock"))
                            .or_insert_with(|| Daemon {
                                status: "NeedsLogin".into(),
                                ip: "100.80.0.2/16".into(),
                                fqdn: format!("laptop.{name}.internal"),
                                state_dir: format!("/var/lib/multibird/{name}"),
                                unit: unit.clone(),
                                version: None,
                                profile: None,
                                match_all_dns: false,
                            });
                    }
                    pid
                };
                let pid = match verb {
                    "enable" => {
                        let u = st.units.entry(unit.clone()).or_default();
                        u.enabled = true;
                        if now && !u.active {
                            Some(start(&mut st))
                        } else {
                            None
                        }
                    }
                    "start" | "restart" => Some(start(&mut st)),
                    "try-restart" => {
                        if st.units.get(unit).is_some_and(|u| u.active) {
                            Some(start(&mut st))
                        } else {
                            None
                        }
                    }
                    "disable" | "stop" => {
                        let u = st.units.entry(unit.clone()).or_default();
                        if verb == "disable" {
                            u.enabled = false;
                        }
                        if now || verb == "stop" {
                            u.active = false;
                            u.pid = 0;
                        }
                        None
                    }
                    _ => None,
                };
                drop(st);
                if let Some(pid) = pid {
                    link_exe(root, bin, pid);
                }
            }
            ok("")
        }
        None => fake::fail(1, ""),
    }
}

fn netbird(state: &Rc<RefCell<State>>, root: &Path, a: &[&str], c: &Cmd) -> io::Result<Output> {
    let env = c.env.as_deref().unwrap_or_default();
    if a.first() == Some(&"version") {
        return ok("0.85.0\n");
    }
    let (addr, sub) = match a {
        ["--daemon-addr", addr, rest @ ..] => (*addr, rest),
        _ => return fake::fail(1, "no daemon address"),
    };
    let mut st = state.borrow_mut();
    let unit_active = st
        .daemons
        .get(addr)
        .is_some_and(|d| st.units.get(&d.unit).is_some_and(|u| u.active));
    if !unit_active {
        return fake::fail(
            1,
            "failed to connect to daemon error: context deadline exceeded",
        );
    }
    match sub.first().copied() {
        Some("status") if sub.contains(&"--json") => {
            let d = &st.daemons[addr];
            let connected = d.status == "Connected";
            let port = read_json(root, &format!("{}/default.json", d.state_dir))
                .and_then(|v| v.get("WgPort").and_then(Value::as_u64))
                .unwrap_or(0);
            let v = json!({
                "cliVersion": "0.85.0", "daemonVersion": d.version.clone().unwrap_or_else(|| "0.85.0".into()), "daemonStatus": d.status,
                "management": {"url": "https://example:443", "connected": connected, "error": ""},
                "signal": {"url": "https://example:443", "connected": connected, "error": ""},
                "netbirdIp": if connected { d.ip.clone() } else { String::new() },
                "fqdn": if connected { d.fqdn.clone() } else { String::new() },
                "peers": {"total": 2, "connected": 1, "details": []},
                "wireguardPort": port, "profileName": d.profile.clone().unwrap_or_else(|| "default".into()),
                "dnsServers": if d.match_all_dns { json!([{"servers": ["10.0.0.53:53"], "domains": [], "enabled": true, "error": ""}]) } else { json!([]) }
            });
            ok(&v.to_string())
        }
        Some("up") => {
            if let Some(msg) = st.fail_up.take() {
                return fake::fail(1, &msg);
            }
            let with_key =
                sub.contains(&"--setup-key-file") || env.iter().any(|(k, _)| k == "NB_SETUP_KEY");
            if st.sso_needed.contains(addr) && !with_key {
                if c.stop_when.is_some() {
                    // What the real CLI prints before it waits for the browser.
                    return Ok(Output {
                        stdout: "Use this URL to log in:\n\nhttps://idp.example/device?user_code=ABCD \n".into(),
                        stopped: true,
                        ..Output::default()
                    });
                }
                // An interactive login: the user finishes it in the browser.
                st.sso_needed.remove(addr);
            }
            if let Some(i) = sub.iter().position(|x| *x == "--setup-key-file") {
                st.seen_key = fs::read_to_string(sub[i + 1]).ok();
            } else if let Some((_, k)) = env.iter().find(|(k, _)| k == "NB_SETUP_KEY") {
                st.seen_key = Some(k.clone());
            }
            let state_dir = st.daemons[addr].state_dir.clone();
            if let Some(flag) = sub
                .iter()
                .find_map(|x| x.strip_prefix("--disable-client-routes="))
            {
                let file = root
                    .join(state_dir.trim_start_matches('/'))
                    .join("default.json");
                if let Some(mut v) = read_json(root, &format!("{state_dir}/default.json")) {
                    v["DisableClientRoutes"] = Value::Bool(flag == "true");
                    fs::write(file, v.to_string()).unwrap();
                }
            }
            st.daemons.get_mut(addr).unwrap().status = "Connected".into();
            ok("Connected\n")
        }
        Some("down") => {
            st.daemons.get_mut(addr).unwrap().status = "Idle".into();
            ok("Disconnected\n")
        }
        Some("deregister") => {
            st.daemons.get_mut(addr).unwrap().status = "NeedsLogin".into();
            ok("")
        }
        _ => ok(""),
    }
}

fn read_json(root: &Path, abs: &str) -> Option<Value> {
    serde_json::from_str(&fs::read_to_string(root.join(abs.trim_start_matches('/'))).ok()?).ok()
}

#[cfg(test)]
mod eyeball {
    use super::*;

    #[test]
    #[ignore = "prints the output of a session, for reading"]
    fn print_a_session() {
        let m = Machine::new();
        m.set_default_daemon(true);
        m.set_ruleset(DROP_RULESET);
        for args in [
            &["add", "work", "--url", "https://net.example.com"][..],
            &["adopt", "home"][..],
        ] {
            let (c, t) = m.run_root(args);
            println!("$ sudo multibird {} (exit {c})\n{t}", args.join(" "));
        }
        for args in [&["login", "work"][..], &["status"][..], &["list"][..]] {
            let (c, t) = m.run_user(args);
            println!("$ multibird {} (exit {c})\n{t}", args.join(" "));
        }
        let (c, t) = m.run_root(&["doctor"]);
        println!("$ sudo multibird doctor (exit {c})\n{t}");
        let (c, t) = m.run_user(&["remove", "work"]);
        println!("$ multibird remove work (exit {c})\n{t}");
    }
}
