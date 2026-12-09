//! The commands, and what several of them share.

use std::fmt::Display;
use std::io::{Read, Write};
use std::time::Duration;

use crate::cli::Command;
use crate::error::{Error, Result};
use crate::names::{self, TOOL, UNIT_DIR, UPGRADE_PATH_UNIT, UPGRADE_SERVICE_UNIT};
use crate::netbird::{self, Status};
use crate::overlap;
use crate::registry::{self, Network};
use crate::system::{Cmd, Sys};
use crate::systemd;
use crate::unit;

mod add;
mod adopt;
mod doctor;
mod login;
mod remove;
mod restart;
mod routes;
mod status;
mod updown;

/// Where a command writes what it has to say.
pub(crate) struct Out<'a> {
    w: &'a mut dyn Write,
}

impl<'a> Out<'a> {
    /// Output to this writer.
    pub(crate) fn new(w: &'a mut dyn Write) -> Self {
        Self { w }
    }

    /// A line. Output errors (a closed pipe) are ignored: the work is done either way.
    pub(crate) fn line(&mut self, s: impl Display) {
        let _ = writeln!(self.w, "{s}");
    }

    /// A step that went well.
    pub(crate) fn ok(&mut self, s: impl Display) {
        self.line(format_args!("  ok    {s}"));
    }

    /// Something to know about.
    pub(crate) fn note(&mut self, s: impl Display) {
        self.line(format_args!("  note  {s}"));
    }

    /// Something to act on.
    pub(crate) fn warn(&mut self, s: impl Display) {
        self.line(format_args!("  WARN  {s}"));
    }

    /// A continuation line under the previous one.
    pub(crate) fn more(&mut self, s: impl Display) {
        self.line(format_args!("        {s}"));
    }
}

/// Runs one command; the result is the process exit code.
pub(crate) fn run(
    sys: &Sys,
    command: Command,
    input: &mut dyn Read,
    out: &mut Out<'_>,
) -> Result<u8> {
    match command {
        Command::Add(a) => add::run(sys, &a, out),
        Command::Login(a) => login::run(sys, &a, input, out),
        Command::Up(a) => updown::up(sys, &a, out),
        Command::Down(a) => updown::down(sys, &a, out),
        Command::Status(a) => status::status(sys, &a, out),
        Command::List(a) => status::list(sys, a.json, out),
        Command::Remove(a) => remove::remove(sys, &a, out),
        Command::Adopt(a) => adopt::run(sys, &a, out),
        Command::Routes(a) => routes::run(sys, &a, out),
        Command::Doctor(a) => doctor::run(sys, a.json, out),
        Command::Repair => add::repair(sys, out),
        Command::Restart(a) => restart::run(sys, &a, out),
        Command::Tray(a) => updown::tray(sys, &a.name, out),
        Command::Netbird(a) => updown::passthrough(sys, &a.name, &a.args),
        Command::Uninstall(a) => remove::uninstall(sys, a.purge, out),
    }
}

/// The `netbird` binary on the PATH, which must be there.
pub(crate) fn find_netbird(sys: &Sys) -> Result<String> {
    sys.find_program("netbird").ok_or_else(|| {
        Error::new("NetBird isn't installed: there is no 'netbird' on the PATH")
            .fix("Install it first (Arch: the netbird package; elsewhere: https://docs.netbird.io/get-started/install/linux)")
    })
}

/// The path of a unit file multibird writes.
pub(crate) fn unit_path(unit: &str) -> String {
    format!("{UNIT_DIR}/{unit}")
}

/// Waits until the daemon answers on its socket; on failure, shows its log.
pub(crate) fn wait_answering(sys: &Sys, net: &Network) -> Result<Status> {
    let mut last = None;
    let ok =
        sys.wait_until(
            Duration::from_secs(20),
            Duration::from_millis(500),
            || match netbird::status(sys, net) {
                Ok(s) => {
                    last = Some(Ok(s));
                    true
                }
                Err(e) => {
                    last = Some(Err(e));
                    false
                }
            },
        );
    match last {
        Some(Ok(s)) if ok => Ok(s),
        _ => {
            let mut e = Error::new(format!(
                "the '{}' daemon started but doesn't answer on {}",
                net.name, net.daemon_addr
            ));
            for l in journal_tail(sys, &net.unit, 15) {
                e = e.fix(format!("| {l}"));
            }
            Err(e.fix(format!("More: journalctl -u {}", net.unit)))
        }
    }
}

/// The last lines of a unit's journal (empty if it can't be read).
pub(crate) fn journal_tail(sys: &Sys, unit: &str, lines: u32) -> Vec<String> {
    let cmd = Cmd::new(
        "journalctl",
        [
            "-u".to_owned(),
            unit.to_owned(),
            "-n".to_owned(),
            lines.to_string(),
            "--no-pager".to_owned(),
            "-o".to_owned(),
            "cat".to_owned(),
        ],
    );
    sys.run(&cmd)
        .ok()
        .filter(crate::system::Output::success)
        .map_or_default(|o| o.stdout.lines().map(str::to_owned).collect())
}

/// Makes sure the network's daemon runs: as root, enables and starts it; otherwise says how.
pub(crate) fn ensure_running(sys: &Sys, net: &Network, out: &mut Out<'_>) -> Result<()> {
    let st = systemd::state(sys, &net.unit)?;
    if st.running() {
        return Ok(());
    }
    if !st.exists() {
        let e = Error::new(format!(
            "the '{}' network's unit {} is missing",
            net.name, net.unit
        ));
        return Err(if net.is_managed() {
            e.fix(format!("Repair it: sudo {TOOL} repair"))
        } else {
            e.fix(format!(
                "It was adopted; forget it, then adopt the daemon again under its new unit: sudo {TOOL} remove {}",
                net.name
            ))
        });
    }
    if !sys.is_root() {
        return Err(Error::new(format!(
            "the '{}' daemon ({}) isn't running ({})",
            net.name, net.unit, st.active
        ))
        .fix(format!("Start it: sudo {TOOL} up {}", net.name)));
    }
    systemd::ctl(sys, &["enable", "--now"], &[&net.unit])?;
    out.ok(format_args!("started {}", net.unit));
    wait_answering(sys, net).map(|_| ())
}

/// Runs `netbird <args…> --no-browser` (an `up`) without ever waiting at a login prompt,
/// then waits until the daemon is connected.
pub(crate) fn bring_up(sys: &Sys, net: &Network, mut args: Vec<String>) -> Result<Status> {
    args.push("--no-browser".to_owned());
    let mut cmd = netbird::command(sys, net, &args)?;
    cmd.timeout = Some(Duration::from_secs(90));
    // With --no-browser, a login the daemon needs shows as this line, and then the CLI
    // waits for the browser (client/cmd/login.go:488-489).
    cmd.stop_when = Some("use this url to log in".to_owned());
    let o = sys.run(&cmd)?;
    if o.stopped {
        return Err(Error::new(format!(
            "'{}' needs a login first: its session ended",
            net.name
        ))
        .fix(format!("Log it in: {TOOL} login {}", net.name)));
    }
    if !o.success() {
        return Err(
            Error::new(format!("'{}' didn't come up: {}", net.name, o.reason()))
                .fix(format!("The daemon's log: journalctl -u {}", net.unit)),
        );
    }
    let mut last = None;
    let ok = sys.wait_until(Duration::from_secs(60), Duration::from_secs(1), || {
        last = netbird::status(sys, net).ok();
        last.as_ref().is_some_and(Status::connected)
    });
    match last {
        Some(s) if ok => Ok(s),
        _ => Err(
            Error::new(format!("'{}' didn't connect within a minute", net.name))
                .fix(format!("See where it stands: {TOOL} status {}", net.name)),
        ),
    }
}

/// The status of every other connected network, for the clash checks.
pub(crate) fn others_status(sys: &Sys, me: &str) -> Vec<(String, Status)> {
    registry::list(sys)
        .unwrap_or_default()
        .into_iter()
        .filter(|n| n.name != me)
        .filter_map(|n| netbird::status(sys, &n).ok().map(|s| (n.name, s)))
        .collect()
}

/// After a network connects: refuses an overlapping address range (taking the network
/// back down) unless allowed, and warns about shared DNS names.
pub(crate) fn check_clashes(
    sys: &Sys,
    net: &Network,
    st: &Status,
    allow_overlap: bool,
    out: &mut Out<'_>,
) -> Result<()> {
    let clashes = overlap::clashes(st, &others_status(sys, &net.name));
    let mut fatal = None;
    for c in &clashes {
        let lines = c.explain(&net.name);
        if c.is_fatal() && !allow_overlap {
            fatal = Some(lines);
            continue;
        }
        out.warn(&lines[0]);
        for l in &lines[1..] {
            out.more(l);
        }
    }
    if let Some(lines) = fatal {
        if let Ok(cmd) = netbird::command(sys, net, &["down"]) {
            let _ = sys.run(&cmd);
        }
        let mut e = Error::new(format!("{} So '{}' is down again.", lines[0], net.name));
        for l in &lines[1..] {
            e = e.fix(l.clone());
        }
        return Err(e.fix(format!(
            "To keep it up anyway: {TOOL} up {} --allow-overlap",
            net.name
        )));
    }
    Ok(())
}

/// Writes the upgrade watcher (path unit and service) if it isn't current, and enables
/// it. Returns whether anything changed. Skipped, with a warning, when this program's own
/// file isn't root's: root would run whatever replaced it.
pub(crate) fn ensure_watcher(sys: &Sys, out: &mut Out<'_>) -> Result<bool> {
    if let Err(why) = sys
        .trusted_file(&sys.exe)
        .and_then(|()| unit::check_unit_path(TOOL, &sys.exe).map_err(|e| e.what().to_owned()))
    {
        out.warn(format_args!(
            "NetBird upgrades won't restart the daemons: {why}, and systemd would run it as root"
        ));
        out.more(format_args!(
            "Install {TOOL} where only root can change it, then repair: sudo install -m 755 {} /usr/local/bin/{TOOL} && sudo /usr/local/bin/{TOOL} repair",
            sys.exe
        ));
        return Ok(false);
    }
    // Every netbird binary a registered daemon runs.
    let mut binaries: Vec<String> = registry::list(sys)?
        .into_iter()
        .map(|n| n.netbird)
        .collect();
    binaries.sort();
    binaries.dedup();
    let path_text = unit::upgrade_path(&binaries);
    let service_text = unit::upgrade_service(&sys.exe);
    let mut changed = false;
    for (name, text) in [
        (UPGRADE_PATH_UNIT, &path_text),
        (UPGRADE_SERVICE_UNIT, &service_text),
    ] {
        let file = unit_path(name);
        let current = sys.read_opt(&file)?;
        if let Some(c) = &current
            && !unit::is_ours(c)
        {
            return Err(
                Error::new(format!("{file} exists and wasn't written by {TOOL}"))
                    .fix("Move it away, then run this again"),
            );
        }
        if current.as_deref() != Some(text.as_str()) {
            sys.write(&file, text, 0o644)?;
            changed = true;
        }
    }
    if changed {
        systemd::daemon_reload(sys)?;
        // A path unit reads its paths when it starts.
        systemd::ctl(sys, &["restart"], &[UPGRADE_PATH_UNIT])?;
    }
    systemd::ctl(sys, &["enable", "--now"], &[UPGRADE_PATH_UNIT])?;
    if changed {
        out.ok(format_args!(
            "NetBird upgrades restart the daemons ({UPGRADE_PATH_UNIT} watches {})",
            binaries.join(", ")
        ));
    }
    Ok(changed)
}

/// Refuses a `netbird` binary root shouldn't run: one a non-root user could replace.
pub(crate) fn require_trusted_netbird(sys: &Sys, bin: &str) -> Result<()> {
    sys.trusted_file(bin).map_err(|why| {
        Error::new(format!(
            "{why}: the daemon would run it as root, so whoever can change it could take the machine over"
        ))
        .fix("Install NetBird with the package manager (it goes to /usr/bin), or put it where only root can write")
    })
}

/// A NetBird daemon multibird doesn't manage: the machine's own, or one set up by hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OtherDaemon {
    /// Its unit (or `netbird.service` for a default state with no unit found).
    pub(crate) unit: String,
    /// Its WireGuard interface.
    pub(crate) interface: String,
    /// Its WireGuard port.
    pub(crate) port: u16,
    /// Its state directory.
    pub(crate) state_dir: String,
}

/// The NetBird daemons on this machine that no registered network is: every unit file
/// that runs `netbird service run`, and the default state directory. Their interfaces and
/// ports come from their configs (root can read them; otherwise NetBird's defaults).
pub(crate) fn other_daemons(sys: &Sys, nets: &[Network]) -> Vec<OtherDaemon> {
    let mut found: Vec<OtherDaemon> = Vec::new();
    for dir in ["/etc/systemd/system", "/usr/lib/systemd/system"] {
        for f in sys.list_dir(dir).unwrap_or_default() {
            if !f.ends_with(".service")
                || f.contains('@')
                || nets.iter().any(|n| n.unit == f)
                || found.iter().any(|d| d.unit == f)
            {
                continue;
            }
            let Ok(Some(text)) = sys.read_opt(&format!("{dir}/{f}")) else {
                continue;
            };
            if unit::is_ours(&text) || !adopt::runs_netbird_daemon(&text) {
                continue;
            }
            let env: Vec<(String, String)> = text
                .lines()
                .filter_map(|l| l.trim().strip_prefix("Environment="))
                .flat_map(systemd::environment)
                .collect();
            let state_dir = env
                .iter()
                .rev()
                .find(|(k, _)| k == "NB_STATE_DIR")
                .map_or_else(|| "/var/lib/netbird".to_owned(), |(_, v)| v.clone());
            found.push(daemon_at(sys, &f, &state_dir));
        }
    }
    let default_registered = nets
        .iter()
        .any(|n| n.state_dir.trim_end_matches('/') == "/var/lib/netbird");
    if !default_registered
        && !found.iter().any(|d| d.state_dir == "/var/lib/netbird")
        && sys.exists("/var/lib/netbird/default.json")
    {
        found.push(daemon_at(sys, "netbird.service", "/var/lib/netbird"));
    }
    // The machine's own daemon first.
    found.sort_by_key(|d| {
        (
            d.state_dir.trim_end_matches('/') != "/var/lib/netbird",
            d.unit.clone(),
        )
    });
    found
}

fn daemon_at(sys: &Sys, unit: &str, state_dir: &str) -> OtherDaemon {
    let c = netbird::read_config(
        sys,
        &format!("{}/default.json", state_dir.trim_end_matches('/')),
    )
    .ok()
    .flatten()
    .unwrap_or_default();
    OtherDaemon {
        unit: unit.to_owned(),
        interface: c.interface.unwrap_or_else(|| "wt0".to_owned()),
        port: c.port.unwrap_or(names::NETBIRD_DEFAULT_PORT),
        state_dir: state_dir.to_owned(),
    }
}

/// Removes the upgrade watcher.
pub(crate) fn remove_watcher(sys: &Sys) -> Result<()> {
    let path_file = unit_path(UPGRADE_PATH_UNIT);
    if let Some(text) = sys.read_opt(&path_file)?
        && unit::is_ours(&text)
    {
        let _ = systemd::ctl(sys, &["disable", "--now"], &[UPGRADE_PATH_UNIT]);
        sys.remove_file(&path_file)?;
    }
    let service_file = unit_path(UPGRADE_SERVICE_UNIT);
    if sys
        .read_opt(&service_file)?
        .is_some_and(|t| unit::is_ours(&t))
    {
        sys.remove_file(&service_file)?;
    }
    systemd::daemon_reload(sys)
}

/// The NetBird interfaces on this machine: every network's and every other daemon's.
pub(crate) fn netbird_interfaces(sys: &Sys, nets: &[Network]) -> Vec<String> {
    let mut v: Vec<String> = other_daemons(sys, nets)
        .into_iter()
        .map(|d| d.interface)
        .collect();
    for n in nets {
        if !v.contains(&n.interface) {
            v.push(n.interface.clone());
        }
    }
    v
}

/// The WireGuard ports of every network but one, and of every other NetBird daemon.
pub(crate) fn ports_in_use(
    sys: &Sys,
    nets: &[Network],
    except: &str,
) -> std::collections::BTreeSet<u16> {
    let mut ports: std::collections::BTreeSet<u16> = nets
        .iter()
        .filter(|n| n.name != except)
        .map(|n| n.port)
        .collect();
    ports.extend(other_daemons(sys, nets).into_iter().map(|d| d.port));
    ports
}

#[cfg(test)]
pub(crate) mod testkit;
