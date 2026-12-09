//! `add` and `repair`.

use crate::cli::AddArgs;
use crate::dns;
use crate::error::{Error, Result};
use crate::firewall;
use crate::lock;
use crate::mgmt_url::{MgmtUrl, same_server};
use crate::names::{self, TOOL};
use crate::netbird;
use crate::ports;
use crate::registry::{self, Network};
use crate::system::{Cmd, Sys};
use crate::systemd;
use crate::unit;

use super::{
    Out, ensure_watcher, find_netbird, netbird_interfaces, other_daemons, ports_in_use,
    require_trusted_netbird, unit_path, wait_answering,
};

/// `multibird add`.
pub(crate) fn run(sys: &Sys, a: &AddArgs, out: &mut Out<'_>) -> Result<u8> {
    names::validate(&a.name)?;
    sys.require_root(&format!("add {} --url {}", a.name, a.url))?;
    let url = MgmtUrl::parse(&a.url)?;

    out.line("Checking this machine");
    let netbird_bin = check_machine(sys, out)?;
    let _lock = lock::take(sys)?;
    let net = plan(sys, a, &url, &netbird_bin)?;

    out.line(format_args!("Setting up '{}'", net.name));
    seed_state(sys, &net, &url, out)?;
    registry::save(sys, &net)?;
    let running = install_unit(sys, &net, out)?;
    ensure_watcher(sys, out)?;
    if !running {
        out.note(format_args!(
            "'{}' was stopped with 'down --stop' and stays stopped; start it with: sudo {TOOL} up {}",
            net.name, net.name
        ));
        return Ok(0);
    }
    let st = wait_answering(sys, &net)?;
    out.ok(format_args!(
        "{} is running (logs: journalctl -u {})",
        net.unit, net.unit
    ));
    record_owner(sys, &net, out)?;
    warn_host_firewall(sys, out);

    if st.connected() {
        out.ok(format_args!(
            "'{}' is connected as {} ({})",
            net.name, st.fqdn, st.netbird_ip
        ));
    } else {
        out.line("");
        out.line("Next, as yourself (not root), log it in; a browser opens for SSO:");
        out.line(format_args!("  {TOOL} login {}", net.name));
        out.line(format_args!(
            "  (or with a setup key: {TOOL} login {} --setup-key-file <file>)",
            net.name
        ));
        out.line("Before that, check in its dashboard (Settings > Networks) that its address range and DNS");
        out.line("domain differ from your other networks'.");
    }
    Ok(0)
}

/// systemd, NetBird and systemd-resolved; returns the `netbird` binary.
fn check_machine(sys: &Sys, out: &mut Out<'_>) -> Result<String> {
    require_systemd(sys)?;
    let netbird_bin = find_netbird(sys)?;
    unit::check_unit_path("netbird", &netbird_bin)?;
    require_trusted_netbird(sys, &netbird_bin)?;
    let version = netbird::version(sys, &netbird_bin)?;
    out.ok(format_args!("NetBird {version} at {netbird_bin}"));
    dns::require_resolved(sys)?;
    out.ok("DNS goes through systemd-resolved");
    Ok(netbird_bin)
}

/// The network to write: a new one, or the existing one repaired.
fn plan(sys: &Sys, a: &AddArgs, url: &MgmtUrl, netbird_bin: &str) -> Result<Network> {
    let all = registry::list(sys)?;
    let existing = registry::load(sys, &a.name)?;
    if let Some(e) = &existing {
        if !e.is_managed() {
            return Err(Error::new(format!(
                "'{}' is an adopted daemon ({}); {TOOL} never rewrites it",
                a.name, e.unit
            ))
            .fix(format!(
                "Forget it first if you want {TOOL} to make a new one: sudo {TOOL} remove {}",
                a.name
            )));
        }
        if let Some(old) = &e.management_url
            && !same_server(old, &url.canonical())
        {
            return Err(Error::new(format!(
                "'{}' is already the network at {old}, not {}",
                a.name,
                url.canonical()
            ))
            .fix(format!(
                "Pick another name, or remove it first: sudo {TOOL} remove {} --purge",
                a.name
            )));
        }
    }

    let file = unit_path(&names::unit(&a.name));
    if let Some(c) = sys.read_opt(&file)?
        && !unit::is_ours(&c)
    {
        return Err(Error::new(format!("{file} exists and wasn't written by {TOOL}"))
            .fix(format!(
                "If it is a NetBird daemon you set up yourself, adopt it instead: sudo {TOOL} adopt {} --unit {}",
                a.name,
                names::unit(&a.name)
            ))
            .fix("Otherwise move it away, then run this again"));
    }
    for d in other_daemons(sys, &all) {
        if d.interface == names::interface(&a.name) || a.port == Some(d.port) {
            let what = if d.interface == names::interface(&a.name) {
                format!("the interface {}", d.interface)
            } else {
                format!("UDP port {}", d.port)
            };
            return Err(Error::new(format!(
                "{what} belongs to another NetBird daemon on this machine ({}, state in {}); two daemons on one interface delete each other's link",
                d.unit, d.state_dir
            ))
            .fix(format!("Take that daemon over as it is instead: sudo {TOOL} adopt {} --unit {}", a.name, d.unit))
            .fix("Or pick another name (and port) for the new network"));
        }
    }
    let used = ports_in_use(sys, &all, &a.name);
    let port = match (a.port, &existing) {
        (Some(p), _) if used.contains(&p) => {
            return Err(Error::new(format!(
                "UDP port {p} belongs to another NetBird network on this machine"
            ))
            .fix("Leave --port out to get a free one"));
        }
        (Some(p), _) => p,
        (None, Some(e)) => e.port,
        (None, None) => ports::choose(sys, &used)?,
    };
    if let Some(other) = all
        .iter()
        .find(|n| n.name != a.name && n.interface == names::interface(&a.name))
    {
        return Err(Error::new(format!(
            "the interface {} already belongs to '{}'",
            other.interface, other.name
        )));
    }
    // The group goes into the unit by number: a name may have spaces.
    let allow_gid = match &a.allow_group {
        Some(g) => Some(group_gid(sys, g)?),
        None => None,
    };

    let mut net = Network::managed(&a.name, &url.canonical(), port, netbird_bin);
    net.owner = if a.no_owner {
        None
    } else if let Some(o) = &a.owner {
        Some(sys.lookup_user(o)?.uid)
    } else if let Some(e) = existing.as_ref().and_then(|e| e.owner) {
        Some(e)
    } else if let Some(u) = sys.sudo_user() {
        Some(sys.lookup_user(u)?.uid)
    } else {
        None
    };
    net.allow_group = allow_gid;
    if let Some(e) = &existing {
        net.routes = e.routes;
        if a.allow_group.is_none() {
            net.allow_group.clone_from(&e.allow_group);
        }
    }
    Ok(net)
}

/// A group's number, from `getent group`.
fn group_gid(sys: &Sys, group: &str) -> Result<String> {
    let out = sys.run(&Cmd::new("getent", ["group", group]))?;
    let gid = out
        .stdout
        .lines()
        .next()
        .and_then(|l| l.split(':').nth(2))
        .filter(|g| !g.is_empty() && g.chars().all(|c| c.is_ascii_digit()));
    match gid {
        Some(g) if out.success() => Ok(g.to_owned()),
        _ => Err(Error::new(format!(
            "there is no group '{group}' on this machine"
        ))),
    }
}

/// Records the profile's owner, so that user may control the network without root.
fn record_owner(sys: &Sys, net: &Network, out: &mut Out<'_>) -> Result<()> {
    let Some(uid) = net.owner else {
        return Ok(());
    };
    let owner = format!("uid:{uid}");
    let claim = netbird::command(
        sys,
        net,
        &["profile", "claim", "default", "--owner", &owner],
    )?;
    match sys.run(&claim) {
        Ok(o) if o.success() => out.ok(format_args!(
            "user {uid} may control '{}' without root",
            net.name
        )),
        Ok(o) => out.warn(format_args!(
            "couldn't record user {uid} as the owner: {}",
            o.reason()
        )),
        Err(e) => out.warn(e.what()),
    }
    Ok(())
}

/// `multibird repair`: rewrites every managed unit and the upgrade watcher.
pub(crate) fn repair(sys: &Sys, out: &mut Out<'_>) -> Result<u8> {
    sys.require_root("repair")?;
    let _lock = lock::take(sys)?;
    let nets = registry::list(sys)?;
    if nets.is_empty() {
        out.line(format_args!(
            "No networks; nothing to repair. Add one: sudo {TOOL} add <name> --url <url>"
        ));
        return Ok(0);
    }
    for net in nets.iter().filter(|n| n.is_managed()) {
        out.line(format_args!("Repairing '{}'", net.name));
        let mut net = net.clone();
        if !std::path::Path::new(&net.netbird).exists() {
            let found = find_netbird(sys)?;
            out.ok(format_args!(
                "{} is gone; the daemon runs {found} now",
                net.netbird
            ));
            net.netbird = found;
            registry::save(sys, &net)?;
        }
        require_trusted_netbird(sys, &net.netbird)?;
        if !sys.exists(&net.config_file()) {
            return Err(Error::new(format!(
                "'{}' has no NetBird config at {}, so its identity is gone",
                net.name,
                net.config_file()
            ))
            .fix(format!(
                "Add it again: sudo {TOOL} remove {name} && sudo {TOOL} add {name} --url {}",
                net.management_url.as_deref().unwrap_or("<url>"),
                name = net.name
            )));
        }
        if !install_unit(sys, &net, out)? {
            out.note(format_args!(
                "'{}' stays stopped ('down --stop'); start it with: sudo {TOOL} up {}",
                net.name, net.name
            ));
        }
    }
    ensure_watcher(sys, out)?;
    out.ok("repaired");
    Ok(0)
}

/// systemd must be PID 1.
pub(crate) fn require_systemd(sys: &Sys) -> Result<()> {
    if sys.exists("/run/systemd/system") {
        Ok(())
    } else {
        Err(Error::new(format!(
            "{TOOL} needs systemd, and this machine doesn't run it"
        )))
    }
}

/// Writes the seed config if the daemon has no state yet; refuses state that belongs to
/// another interface (it may be a copy of another network's identity).
fn seed_state(sys: &Sys, net: &Network, url: &MgmtUrl, out: &mut Out<'_>) -> Result<()> {
    let file = net.config_file();
    if let Some(c) = netbird::read_config(sys, &file)? {
        if c.interface.as_deref() != Some(net.interface.as_str()) {
            return Err(Error::new(format!(
                "{file} is for interface '{}', not {}. It may be a copy of another network's identity, and starting it would knock that network's connection off",
                c.interface.as_deref().unwrap_or("?"),
                net.interface
            ))
            .fix(format!(
                "If it isn't needed, delete only this copy and add the network again: sudo rm -r {} && sudo {TOOL} add {} --url {}",
                net.state_dir,
                net.name,
                url.canonical()
            )));
        }
        out.ok(format_args!(
            "keeping the existing identity in {}",
            net.state_dir
        ));
        if c.ssh_server == Some(true) {
            out.warn("NetBird's SSH server is on for this network: its administrators could open shells here");
            out.more(format_args!(
                "Turn it off: sudo {TOOL} netbird {} -- up --allow-server-ssh=false",
                net.name
            ));
        }
    } else {
        sys.create_dir(&net.state_dir, 0o700)?;
        sys.write(
            &file,
            &netbird::seed(url, &net.interface, net.port, net.routes),
            0o600,
        )?;
        out.ok(format_args!(
            "seeded {} (interface {}, port {}, SSH server and client routes off)",
            net.state_dir, net.interface, net.port
        ));
    }
    Ok(())
}

/// Writes the daemon's unit if it isn't current, restarting the daemon if it ran with an
/// older unit, and enables and starts it, unless it was stopped on purpose ('down
/// --stop': disabled and inactive). Returns whether it runs.
pub(crate) fn install_unit(sys: &Sys, net: &Network, out: &mut Out<'_>) -> Result<bool> {
    let file = unit_path(&net.unit);
    let text = unit::daemon(net);
    let current = sys.read_opt(&file)?;
    if let Some(c) = &current
        && !unit::is_ours(c)
    {
        return Err(Error::new(format!("{file} exists and wasn't written by {TOOL}"))
                .fix(format!("If it is a NetBird daemon you set up yourself, adopt it instead: sudo {TOOL} adopt {} --unit {}", net.name, net.unit))
                .fix("Otherwise move it away, then run this again"));
    }
    let stopped_on_purpose = current.is_some()
        && systemd::state(sys, &net.unit).is_ok_and(|s| s.file_state == "disabled" && !s.running());
    let changed = current.as_deref() != Some(text.as_str());
    if changed {
        sys.write(&file, &text, 0o644)?;
        systemd::daemon_reload(sys)?;
        if current.is_some() {
            systemd::ctl(sys, &["try-restart"], &[&net.unit])?;
            out.ok(format_args!(
                "rewrote {file} and restarted the daemon if it ran"
            ));
        } else {
            out.ok(format_args!("wrote {file}"));
        }
    }
    if stopped_on_purpose {
        return Ok(false);
    }
    systemd::ctl(sys, &["enable", "--now"], &[&net.unit])?;
    Ok(true)
}

/// Warns when the machine's own firewall drops inbound traffic and doesn't let every
/// NetBird interface in.
pub(crate) fn warn_host_firewall(sys: &Sys, out: &mut Out<'_>) {
    let Some(rs) = firewall::read(sys) else {
        return;
    };
    let nets = registry::list(sys).unwrap_or_default();
    let mut tables: Vec<String> = nets.iter().map(|n| n.nft_table.clone()).collect();
    tables.push("netbird".to_owned());
    let ifaces = netbird_interfaces(sys, &nets);
    for chain in rs.host_drop_chains(&tables) {
        let missing = rs.uncovered(chain, &ifaces);
        if missing.is_empty() {
            continue;
        }
        out.warn(format_args!(
            "the firewall's {} {} {} chain drops inbound traffic and doesn't let {} in for good",
            chain.family,
            chain.table,
            chain.name,
            missing.join(", ")
        ));
        out.more(
            "NetBird's own accept rule is one for all its daemons: each deletes every copy when it",
        );
        out.more("starts or stops, so it lets in one interface at a time, usually that of the daemon that");
        out.more("started last. Add this to that chain in your firewall configuration (on Arch,");
        out.more(format_args!(
            "/etc/nftables.conf), reload it, then run sudo {TOOL} restart --all (it rebuilds"
        ));
        out.more(
            "NetBird's tables if the reload deleted them, as a configuration that starts with",
        );
        out.more("'flush ruleset' does):");
        out.more(format_args!("  {}", firewall::accept_rule(&ifaces)));
        out.more("Outbound connections work either way.");
    }
}

#[cfg(test)]
mod tests {
    use crate::commands::testkit::Machine;

    #[test]
    fn add_sets_up_a_separate_daemon() {
        let m = Machine::new();
        let (code, text) = m.run_root(&["add", "work", "--url", "https://net.example.com"]);
        assert_eq!(code, 0, "{text}");
        assert!(
            text.contains("seeded /var/lib/multibird/work (interface wt-work, port 51821"),
            "{text}"
        );
        assert!(text.contains("multibird login work"), "{text}");
        let unit = m.read("/etc/systemd/system/multibird-work.service");
        assert!(unit.contains("Environment=NB_NFTABLES_TABLE=multibird-work"));
        let seed: serde_json::Value =
            serde_json::from_str(&m.read("/var/lib/multibird/work/default.json")).unwrap();
        assert_eq!(seed["WgPort"], 51821);
        assert_eq!(seed["ManagementURL"]["Host"], "net.example.com:443");
        assert!(m.unit_active("multibird-work.service"));
        assert!(m.unit_active("multibird-netbird-upgrade.path"));
        assert!(
            m.calls()
                .iter()
                .any(|c| c.ends_with("profile claim default --owner uid:1000")),
            "{:?}",
            m.calls()
        );
        let reg = m.read("/etc/multibird/networks/work.json");
        assert!(reg.contains("\"owner\": 1000"), "{reg}");
    }

    #[test]
    fn add_needs_root_and_resolved() {
        let m = Machine::new();
        let (code, text) = m.run_user(&["add", "work", "--url", "https://net.example.com"]);
        assert_eq!(code, 1);
        assert!(
            text.contains("sudo multibird add work --url https://net.example.com"),
            "{text}"
        );
        m.set_resolved(false);
        let (code, text) = m.run_root(&["add", "work", "--url", "https://net.example.com"]);
        assert_eq!(code, 1);
        assert!(text.contains("systemd-resolved isn't running"), "{text}");
        assert!(
            !m.exists("/etc/systemd/system/multibird-work.service"),
            "nothing written"
        );
    }

    #[test]
    fn add_is_idempotent_and_keeps_the_identity() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        m.write(
            "/var/lib/multibird/work/default.json",
            &m.read("/var/lib/multibird/work/default.json")
                .replace("\"WgPort\"", "\"PrivateKey\": \"k\",\n  \"WgPort\""),
        );
        let before = m.read("/var/lib/multibird/work/default.json");
        let (code, text) = m.run_root(&["add", "work", "--url", "https://NET.example.com:443/"]);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("keeping the existing identity"), "{text}");
        assert_eq!(m.read("/var/lib/multibird/work/default.json"), before);
        let (code, text) = m.run_root(&["add", "work", "--url", "https://other.example.com"]);
        assert_eq!(code, 1);
        assert!(
            text.contains("already the network at https://net.example.com:443"),
            "{text}"
        );
    }

    #[test]
    fn add_refuses_another_networks_identity() {
        let m = Machine::new();
        m.write(
            "/var/lib/multibird/work/default.json",
            r#"{"WgIface":"wt0","WgPort":51820,"PrivateKey":"k"}"#,
        );
        let (code, text) = m.run_root(&["add", "work", "--url", "https://net.example.com"]);
        assert_eq!(code, 1);
        assert!(
            text.contains("is for interface 'wt0', not wt-work"),
            "{text}"
        );
    }

    #[test]
    fn ports_skip_the_default_daemon_and_other_networks() {
        let m = Machine::new();
        m.write(
            "/var/lib/netbird/default.json",
            r#"{"WgIface":"wt0","WgPort":51821}"#,
        );
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://a.example.com"])
                .0,
            0
        );
        assert_eq!(
            m.run_root(&["add", "lab", "--url", "https://b.example.com"])
                .0,
            0
        );
        assert!(
            m.read("/etc/multibird/networks/work.json")
                .contains("\"port\": 51822")
        );
        assert!(
            m.read("/etc/multibird/networks/lab.json")
                .contains("\"port\": 51823")
        );
        let (code, text) = m.run_root(&[
            "add",
            "other",
            "--url",
            "https://c.example.com",
            "--port",
            "51822",
        ]);
        assert_eq!(code, 1);
        assert!(
            text.contains("belongs to another NetBird network"),
            "{text}"
        );
    }

    #[test]
    fn a_foreign_unit_is_not_overwritten() {
        let m = Machine::new();
        m.write(
            "/etc/systemd/system/multibird-work.service",
            "[Service]\nExecStart=/bin/true\n",
        );
        let (code, text) = m.run_root(&["add", "work", "--url", "https://net.example.com"]);
        assert_eq!(code, 1);
        assert!(text.contains("wasn't written by multibird"), "{text}");
        assert!(
            !m.exists("/etc/multibird/networks/work.json"),
            "nothing written"
        );
        assert!(!m.exists("/var/lib/multibird/work"), "nothing written");
    }

    #[test]
    fn a_hand_made_daemon_on_the_same_interface_is_refused() {
        let m = Machine::new();
        m.add_hand_made_unit("work");
        let (code, text) = m.run_root(&["add", "work", "--url", "https://net.example.com"]);
        assert_eq!(code, 1);
        assert!(
            text.contains("the interface wt-work belongs to another NetBird daemon"),
            "{text}"
        );
        assert!(
            text.contains("sudo multibird adopt work --unit netbird-work.service"),
            "{text}"
        );
        // Its port is taken too.
        assert_eq!(
            m.run_root(&["add", "lab", "--url", "https://lab.example.com"])
                .0,
            0
        );
        assert!(!m.read("/etc/multibird/networks/lab.json").contains("51829"));
    }

    #[test]
    fn an_untrusted_netbird_is_refused() {
        let m = Machine::new();
        m.chmod("/usr/bin/netbird", 0o777);
        let (code, text) = m.run_root(&["add", "work", "--url", "https://net.example.com"]);
        assert_eq!(code, 1);
        assert!(text.contains("can be changed by other users"), "{text}");
    }

    #[test]
    fn the_socket_group_goes_in_by_number() {
        let m = Machine::new();
        let (code, text) = m.run_root(&[
            "add",
            "work",
            "--url",
            "https://net.example.com",
            "--allow-group",
            "netbird",
        ]);
        assert_eq!(code, 0, "{text}");
        assert!(
            m.read("/etc/systemd/system/multibird-work.service")
                .contains("--log-file console --allow-group 970\n")
        );
        let (code, text) = m.run_root(&[
            "add",
            "lab",
            "--url",
            "https://l.example.com",
            "--allow-group",
            "nope",
        ]);
        assert_eq!(code, 1);
        assert!(text.contains("there is no group 'nope'"), "{text}");
    }

    #[test]
    fn the_host_firewall_warning_names_every_interface() {
        let m = Machine::new();
        m.set_ruleset(crate::commands::testkit::DROP_RULESET);
        m.set_default_daemon(true);
        let (code, text) = m.run_root(&["add", "work", "--url", "https://net.example.com"]);
        assert_eq!(code, 0, "{text}");
        assert!(
            text.contains(r#"iifname { "wt0", "wt-work" } accept"#),
            "{text}"
        );
    }

    #[test]
    fn an_untrusted_binary_gets_no_watcher() {
        let m = Machine::new();
        m.chmod("/usr/local/bin/multibird", 0o777);
        let (code, text) = m.run_root(&["add", "work", "--url", "https://net.example.com"]);
        assert_eq!(code, 0, "{text}");
        assert!(
            text.contains("NetBird upgrades won't restart the daemons"),
            "{text}"
        );
        assert!(!m.exists("/etc/systemd/system/multibird-netbird-upgrade.path"));
    }

    #[test]
    fn repair_rewrites_units() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        m.write(
            "/etc/systemd/system/multibird-work.service",
            "# Written by multibird. old\n",
        );
        let (code, text) = m.run_root(&["repair"]);
        assert_eq!(code, 0, "{text}");
        assert!(
            text.contains("rewrote /etc/systemd/system/multibird-work.service"),
            "{text}"
        );
        assert!(
            m.calls()
                .iter()
                .any(|c| c == "systemctl try-restart -- multibird-work.service")
        );
    }
}
