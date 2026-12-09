//! `doctor`: every known way NetBird daemons collide on one machine, each with a fix.

use serde::Serialize;

use crate::dns;
use crate::error::Result;
use crate::firewall;
use crate::names::{TOOL, UPGRADE_PATH_UNIT};
use crate::netbird::{self, Status};
use crate::overlap;
use crate::registry::{self, Network};
use crate::system::Sys;
use crate::systemd;
use crate::unit;

use super::adopt::runs_netbird_daemon;
use super::{Out, find_netbird, netbird_interfaces, unit_path};

/// How bad a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
enum Level {
    Ok,
    Info,
    Skipped,
    Warning,
    Error,
}

/// One finding.
#[derive(Debug, Clone, Serialize)]
struct Finding {
    level: Level,
    check: &'static str,
    message: String,
    fix: Vec<String>,
}

#[derive(Default)]
struct Report(Vec<Finding>);

impl Report {
    fn add(
        &mut self,
        level: Level,
        check: &'static str,
        message: impl Into<String>,
        fix: &[String],
    ) {
        self.0.push(Finding {
            level,
            check,
            message: message.into(),
            fix: fix.to_vec(),
        });
    }
    fn ok(&mut self, check: &'static str, m: impl Into<String>) {
        self.add(Level::Ok, check, m, &[]);
    }
    fn info(&mut self, check: &'static str, m: impl Into<String>, fix: &[String]) {
        self.add(Level::Info, check, m, fix);
    }
    fn warn(&mut self, check: &'static str, m: impl Into<String>, fix: &[String]) {
        self.add(Level::Warning, check, m, fix);
    }
    fn error(&mut self, check: &'static str, m: impl Into<String>, fix: &[String]) {
        self.add(Level::Error, check, m, fix);
    }
    fn skip(&mut self, check: &'static str, m: impl Into<String>) {
        self.add(Level::Skipped, check, m, &[]);
    }
}

/// `multibird doctor`. (A `Result` like every command's, though it never fails.)
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn run(sys: &Sys, json: bool, out: &mut Out<'_>) -> Result<u8> {
    let report = check(sys);
    if json {
        out.line(serde_json::to_string_pretty(&report.0).unwrap_or_default());
    } else {
        for f in &report.0 {
            let tag = match f.level {
                Level::Ok => "  ok    ",
                Level::Info => "  note  ",
                Level::Skipped => "  skip  ",
                Level::Warning => "  WARN  ",
                Level::Error => "  ERROR ",
            };
            out.line(format_args!("{tag}{}", f.message));
            for l in &f.fix {
                out.more(l);
            }
        }
        let errors = report.0.iter().filter(|f| f.level == Level::Error).count();
        let warnings = report
            .0
            .iter()
            .filter(|f| f.level == Level::Warning)
            .count();
        out.line(format_args!(
            "{errors} error{}, {warnings} warning{}",
            if errors == 1 { "" } else { "s" },
            if warnings == 1 { "" } else { "s" }
        ));
    }
    Ok(u8::from(report.0.iter().any(|f| f.level == Level::Error)))
}

#[allow(clippy::too_many_lines)]
fn check(sys: &Sys) -> Report {
    let mut r = Report::default();
    let root = sys.is_root();

    if sys.exists("/run/systemd/system") {
        r.ok("systemd", "systemd runs this machine");
    } else {
        r.error(
            "systemd",
            format!("{TOOL} needs systemd, and this machine doesn't run it"),
            &[],
        );
    }

    let cli_version = match find_netbird(sys) {
        Ok(bin) => match netbird::version(sys, &bin) {
            Ok(v) => {
                r.ok("netbird", format!("NetBird {v} at {bin}"));
                Some(v)
            }
            Err(e) => {
                r.error("netbird", e.what().to_owned(), &[]);
                None
            }
        },
        Err(e) => {
            r.error(
                "netbird",
                e.what().to_owned(),
                &["Install NetBird first".to_owned()],
            );
            None
        }
    };

    match dns::state(sys) {
        Ok(s) if s.uses_resolved() => r.ok(
            "dns",
            "DNS goes through systemd-resolved, so each daemon sets DNS only on its own interface",
        ),
        Ok(s) => {
            let e = dns::refusal(&s);
            r.error("dns", e.what().to_owned(), e.fix_lines());
        }
        Err(e) => r.error("dns", e.what().to_owned(), &[]),
    }

    let nets = match registry::list(sys) {
        Ok(n) => n,
        Err(e) => {
            r.error("registry", e.what().to_owned(), &[]);
            Vec::new()
        }
    };
    if nets.is_empty() {
        r.info(
            "registry",
            "no networks yet",
            &[format!(
                "Add one: sudo {TOOL} add <name> --url https://<its NetBird server>"
            )],
        );
    }

    let mut statuses: Vec<(String, Status)> = Vec::new();
    for net in &nets {
        if let Some(st) = check_network(sys, &mut r, net, cli_version.as_deref()) {
            statuses.push((net.name.clone(), st));
        }
    }

    check_collisions(&mut r, &nets);
    if root {
        check_firewall(sys, &mut r, &nets, &statuses);
        check_routes(sys, &mut r, &nets);
    } else {
        r.skip(
            "firewall",
            format!("the firewall and routes checks need root (sudo {TOOL} doctor)"),
        );
    }

    for (i, (name, st)) in statuses.iter().enumerate() {
        for c in overlap::clashes(st, &statuses[i + 1..]) {
            let lines = c.explain(name);
            if c.is_fatal() {
                r.error("overlap", lines[0].clone(), &lines[1..]);
            } else {
                r.warn("overlap", lines[0].clone(), &lines[1..]);
            }
        }
    }

    check_watcher(sys, &mut r, &nets);
    check_environment(sys, &mut r);
    check_neighbors(sys, &mut r, &nets);
    r
}

/// One network: its unit, its daemon, and (as root) its config. Returns its status if it
/// answered.
#[allow(clippy::too_many_lines)] // one check after another, each with its own fix
fn check_network(
    sys: &Sys,
    r: &mut Report,
    net: &Network,
    cli_version: Option<&str>,
) -> Option<Status> {
    let n = &net.name;
    if !std::path::Path::new(&net.netbird).exists() {
        r.error(
            "unit",
            format!(
                "'{n}': its unit runs {}, which no longer exists",
                net.netbird
            ),
            &[if net.is_managed() {
                format!(
                    "Repair it (the unit then runs the netbird on the PATH): sudo {TOOL} repair"
                )
            } else {
                format!("Reinstall NetBird, or forget this adopted daemon: sudo {TOOL} remove {n}")
            }],
        );
    }
    if net.is_managed() {
        let file = unit_path(&net.unit);
        match sys.read_opt(&file) {
            Ok(Some(t)) if !unit::is_ours(&t) => r.error(
                "unit",
                format!("'{n}': {file} wasn't written by {TOOL}"),
                &[],
            ),
            Ok(Some(t)) if t != unit::daemon(net) => r.warn(
                "unit",
                format!("'{n}': {file} differs from what {TOOL} writes"),
                &[format!("Rewrite it: sudo {TOOL} repair")],
            ),
            Ok(Some(_)) => r.ok("unit", format!("'{n}': {file} is current")),
            Ok(None) => r.error(
                "unit",
                format!("'{n}': {file} is missing"),
                &[format!("Rewrite it: sudo {TOOL} repair")],
            ),
            Err(e) => r.error("unit", e.what().to_owned(), &[]),
        }
    }
    match systemd::state(sys, &net.unit) {
        Ok(s) if s.running() => {}
        Ok(s) => {
            r.warn(
                "daemon",
                format!("'{n}': {} isn't running ({})", net.unit, s.active),
                &[
                    format!("Start it: sudo {TOOL} up {n}"),
                    format!("Why it stopped: journalctl -u {} -n 50", net.unit),
                ],
            );
            return None;
        }
        Err(e) => {
            r.error("daemon", e.what().to_owned(), &[]);
            return None;
        }
    }
    let st = match netbird::status(sys, net) {
        Ok(s) => s,
        Err(e) => {
            r.error(
                "daemon",
                e.what().to_owned(),
                &[format!("Its log: journalctl -u {} -n 50", net.unit)],
            );
            return None;
        }
    };
    match st.state.as_str() {
        "Connected" => r.ok(
            "daemon",
            format!("'{n}': connected as {} ({})", st.fqdn, st.netbird_ip),
        ),
        "NeedsLogin" | "SessionExpired" | "LoginFailed" => r.warn(
            "daemon",
            format!("'{n}': needs a login ({})", st.state),
            &[format!("{TOOL} login {n}")],
        ),
        other => r.info(
            "daemon",
            format!("'{n}': {other}"),
            &[format!("Connect it: {TOOL} up {n}")],
        ),
    }
    if let Some(cli) = cli_version
        && !st.daemon_version.is_empty()
        && st.daemon_version != cli
    {
        r.warn(
            "version",
            format!(
                "'{n}': the daemon runs NetBird {} and the installed netbird is {cli}",
                st.daemon_version
            ),
            &[format!(
                "Restart it on the new version: sudo {TOOL} restart --stale"
            )],
        );
    }
    if !st.profile_name.is_empty() && st.profile_name != "default" {
        r.warn("profile", format!("'{n}': the daemon's active profile is '{}', not 'default'", st.profile_name), &[format!("{TOOL} manages the default profile; switch back: {TOOL} netbird {n} -- profile select default")]);
    }
    if sys.is_root() {
        check_config(sys, r, net, &st);
    }
    Some(st)
}

fn check_config(sys: &Sys, r: &mut Report, net: &Network, st: &Status) {
    let n = &net.name;
    let c = match netbird::read_config(sys, &net.config_file()) {
        Ok(Some(c)) => c,
        Ok(None) => {
            r.error(
                "config",
                format!("'{n}': there is no {}", net.config_file()),
                &[],
            );
            return;
        }
        Err(e) => {
            r.error("config", e.what().to_owned(), &[]);
            return;
        }
    };
    let relogin = format!("'{TOOL} login {n}' (or '{TOOL} up {n}') restates it");
    if net.is_managed() {
        if c.interface.as_deref() != Some(net.interface.as_str()) {
            r.error(
                "config",
                format!(
                    "'{n}': its interface is {}, not {}",
                    c.interface.as_deref().unwrap_or("wt0"),
                    net.interface
                ),
                &[format!("{TOOL} netbird {n} -- down, then {relogin}")],
            );
        }
        if c.port.is_some_and(|p| p != net.port) {
            r.warn(
                "config",
                format!(
                    "'{n}': its WireGuard port is {}, not {}",
                    c.port.unwrap_or_default(),
                    net.port
                ),
                &[format!("{TOOL} netbird {n} -- down, then {relogin}")],
            );
        }
        if c.client_routes_off == net.routes {
            r.warn(
                "config",
                format!(
                    "'{n}': client routes are {} in its config and {} in {TOOL}'s",
                    if c.client_routes_off { "off" } else { "on" },
                    if net.routes { "on" } else { "off" }
                ),
                &[format!(
                    "Settle it: sudo {TOOL} routes <the one network that needs them>"
                )],
            );
        }
        if c.auto_connect_off {
            r.warn(
                "config",
                format!("'{n}': auto-connect is off, so it won't reconnect at boot"),
                &[relogin],
            );
        }
    }
    if c.ssh_server == Some(true) {
        r.warn("ssh", format!("'{n}': NetBird's SSH server is on: the network's administrators could open shells here"), &[format!("Turn it off: sudo {TOOL} netbird {n} -- up --allow-server-ssh=false")]);
    }
    if st.wireguard_port != 0 && u32::from(net.port) != st.wireguard_port && net.is_managed() {
        r.warn(
            "port",
            format!(
                "'{n}': it listens on UDP {} instead of {} (the port was taken when it started)",
                st.wireguard_port, net.port
            ),
            &["Find what holds it: ss -ulpn".to_owned()],
        );
    }
}

fn check_collisions(r: &mut Report, nets: &[Network]) {
    for (i, a) in nets.iter().enumerate() {
        for b in &nets[i + 1..] {
            if a.interface == b.interface {
                r.error(
                    "collision",
                    format!(
                        "'{}' and '{}' both use the interface {}",
                        a.name, b.name, a.interface
                    ),
                    &[],
                );
            }
            if a.port == b.port {
                r.error(
                    "collision",
                    format!("'{}' and '{}' both use UDP port {}", a.name, b.name, a.port),
                    &[],
                );
            }
            if a.nft_table == b.nft_table {
                r.error("collision", format!("'{}' and '{}' both use the nftables table {}: each deletes the other's rules when it starts", a.name, b.name, a.nft_table), &[]);
            }
            if a.state_dir == b.state_dir {
                r.error(
                    "collision",
                    format!(
                        "'{}' and '{}' share the state directory {}",
                        a.name, b.name, a.state_dir
                    ),
                    &[],
                );
            }
        }
    }
}

fn check_firewall(sys: &Sys, r: &mut Report, nets: &[Network], statuses: &[(String, Status)]) {
    let Some(rs) = firewall::read(sys) else {
        r.skip(
            "firewall",
            "couldn't read the nftables ruleset (is nft installed?)",
        );
        return;
    };
    for (name, st) in statuses {
        if !st.connected() {
            continue;
        }
        let Some(net) = nets.iter().find(|n| &n.name == name) else {
            continue;
        };
        if rs.has_table("ip", &net.nft_table) {
            r.ok(
                "firewall",
                format!(
                    "'{name}': its rules are in its own table, ip {}",
                    net.nft_table
                ),
            );
        } else {
            r.error(
                "firewall",
                format!("'{name}' is connected but its nftables table ip {} is missing, so nothing filters what its peers may reach", net.nft_table),
                &[
                    "A firewall reload of a configuration that starts with 'flush ruleset' deletes NetBird's tables.".to_owned(),
                    format!("Restart the daemon to rebuild them: sudo {TOOL} restart {name}"),
                    "Still missing afterwards: NetBird fell back to its iptables backend, whose fixed chains every daemon shares; install nftables (the nft command and kernel support).".to_owned(),
                ],
            );
        }
    }
    let chains = rs.iptables_netbird_chains();
    if !chains.is_empty() && nets.len() > 1 {
        r.warn("firewall", format!("NetBird iptables chains exist ({}): daemons on the iptables backend delete each other's", chains.join(", ")), &[]);
    }
    let mut tables: Vec<String> = nets.iter().map(|n| n.nft_table.clone()).collect();
    tables.push("netbird".to_owned());
    let ifaces = netbird_interfaces(sys, nets);
    let drops = rs.host_drop_chains(&tables);
    if drops.is_empty() {
        r.ok(
            "firewall",
            "the machine's own firewall doesn't drop inbound traffic by default",
        );
    }
    for chain in drops {
        let missing = rs.uncovered(chain, &ifaces);
        if missing.is_empty() {
            r.ok(
                "firewall",
                format!(
                    "the firewall's {} {} {} chain lets every NetBird interface in",
                    chain.family, chain.table, chain.name
                ),
            );
            continue;
        }
        let held = rs.held_by_netbird(chain, &ifaces);
        let mut fix = Vec::new();
        if !held.is_empty() {
            fix.push(format!(
                "Right now NetBird's own rule lets {} in, but it doesn't last.",
                held.join(", ")
            ));
        }
        fix.push("NetBird's own accept rule is one for all its daemons: each daemon deletes every copy when it starts or stops and adds its own only when none is left, so it lets in one interface at a time, usually that of the daemon that started last.".to_owned());
        if !held.is_empty() {
            fix.push("With two NetBird interfaces or more, a rule of exactly that form (iifname \"<interface>\" counter accept, no comment) counts as NetBird's; if one is yours, give it a comment.".to_owned());
        }
        fix.extend([
            format!("Add to that chain in the firewall's configuration (on Arch, /etc/nftables.conf) and reload it, then: sudo {TOOL} restart --all (a configuration that starts with 'flush ruleset' deletes NetBird's own tables on every reload, and the restart rebuilds them)"),
            format!("  {}", firewall::accept_rule(&ifaces)),
            format!("  udp dport {{ {} }} accept    # direct connections, optional", ports_list(sys, nets)),
        ]);
        r.warn(
            "firewall",
            format!("the firewall's {} {} {} chain drops inbound traffic, and no rule of yours lets {} in", chain.family, chain.table, chain.name, missing.join(", ")),
            &fix,
        );
    }
}

fn ports_list(sys: &Sys, nets: &[Network]) -> String {
    let mut ports: Vec<u16> = nets.iter().map(|n| n.port).collect();
    if let Ok(Some(c)) = netbird::read_config(sys, "/var/lib/netbird/default.json") {
        ports.push(c.port.unwrap_or(crate::names::NETBIRD_DEFAULT_PORT));
    }
    ports.sort_unstable();
    ports.dedup();
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn check_routes(sys: &Sys, r: &mut Report, nets: &[Network]) {
    let mut holders: Vec<String> = Vec::new();
    for net in nets {
        let on = netbird::read_config(sys, &net.config_file())
            .ok()
            .flatten()
            .map_or(net.routes, |c| !c.client_routes_off);
        if on {
            holders.push(format!("'{}'", net.name));
        }
    }
    let default_adopted = nets.iter().any(|n| n.unit == "netbird.service");
    if !default_adopted
        && systemd::state(sys, "netbird.service").is_ok_and(|s| s.running())
        && let Ok(Some(c)) = netbird::read_config(sys, "/var/lib/netbird/default.json")
        && !c.client_routes_off
    {
        holders.push("the machine's own daemon (netbird.service)".to_owned());
    }
    match holders.len() {
        0 => r.ok("routes", "no network has NetBird's client routes"),
        1 => r.ok("routes", format!("only {} has NetBird's client routes", holders[0])),
        n => r.error(
            "routes",
            format!(
                "{} {} have NetBird's client routes: they share one routing table and flush it whenever one starts or stops",
                join_and(&holders),
                if n == 2 { "both" } else { "all" }
            ),
            &[format!("Give them to one network: sudo {TOOL} routes <name> (or --none)")],
        ),
    }
}

fn join_and(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

fn check_watcher(sys: &Sys, r: &mut Report, nets: &[Network]) {
    if nets.is_empty() {
        return;
    }
    let file = unit_path(UPGRADE_PATH_UNIT);
    let Ok(Some(text)) = sys.read_opt(&file) else {
        r.warn(
            "upgrades",
            "NetBird upgrades won't restart the daemons: the upgrade watcher isn't installed",
            &[format!("Install it: sudo {TOOL} repair")],
        );
        return;
    };
    let watched = text
        .lines()
        .find_map(|l| l.strip_prefix("PathChanged="))
        .unwrap_or("")
        .to_owned();
    let active = systemd::state(sys, UPGRADE_PATH_UNIT).is_ok_and(|s| s.running());
    if !active {
        r.warn(
            "upgrades",
            format!(
                "{UPGRADE_PATH_UNIT} isn't active, so NetBird upgrades won't restart the daemons"
            ),
            &[format!("sudo {TOOL} repair")],
        );
    } else if !std::path::Path::new(&watched).exists() || nets.iter().all(|n| n.netbird != watched)
    {
        r.warn(
            "upgrades",
            format!(
                "{UPGRADE_PATH_UNIT} watches {watched}, which isn't the netbird the daemons run"
            ),
            &[format!("sudo {TOOL} repair")],
        );
    } else {
        r.ok(
            "upgrades",
            format!("NetBird upgrades restart the daemons ({UPGRADE_PATH_UNIT} watches {watched})"),
        );
    }
}

fn check_environment(sys: &Sys, r: &mut Report) {
    let vars: Vec<&str> = sys
        .env
        .vars
        .iter()
        .map(|(k, _)| k.as_str())
        .filter(|k| netbird::is_netbird_var(k))
        .collect();
    if !vars.is_empty() {
        r.warn("environment", format!("your environment sets {}: these override every plain netbird command's flags", vars.join(", ")), &[format!("{TOOL} ignores them; unset them for plain netbird, or use '{TOOL} netbird <name> -- …'")]);
    }
}

fn check_neighbors(sys: &Sys, r: &mut Report, nets: &[Network]) {
    if sys.exists("/etc/docker") || sys.find_program("docker").is_some() {
        let dns_set = sys
            .read_opt("/etc/docker/daemon.json")
            .ok()
            .flatten()
            .is_some_and(|t| t.contains("\"dns\""));
        if dns_set {
            r.ok("docker", "Docker has its own DNS setting");
        } else {
            r.warn("docker", "Docker containers can't reach systemd-resolved's 127.0.0.53, so they won't resolve NetBird names", &[
                "Have resolved also listen on Docker's bridge: DNSStubListenerExtra=172.17.0.1 in /etc/systemd/resolved.conf.d/docker.conf".to_owned(),
                "and point Docker at it: \"dns\": [\"172.17.0.1\"] in /etc/docker/daemon.json; then restart both".to_owned(),
            ]);
        }
    }
    if sys.find_program("tailscale").is_some() {
        r.warn("tailscale", "Tailscale on Linux drops traffic from 100.64.0.0/10 that doesn't arrive on its own interface, which NetBird's addresses come from", &["Give this device Tailscale's disable-linux-cgnat-drop-rule node attribute".to_owned()]);
    }
    let units: Vec<&str> = nets.iter().map(|n| n.unit.as_str()).collect();
    for f in sys.list_dir("/etc/systemd/system").unwrap_or_default() {
        if !f.ends_with(".service") || f == "netbird.service" || units.contains(&f.as_str()) {
            continue;
        }
        let Ok(Some(text)) = sys.read_opt(&unit_path(&f)) else {
            continue;
        };
        if unit::is_ours(&text) || !runs_netbird_daemon(&text) {
            continue;
        }
        let stem = f.trim_end_matches(".service");
        let name = stem.strip_prefix("netbird-").unwrap_or(stem);
        let name = if crate::names::validate(name).is_ok() {
            name
        } else {
            "<name>"
        };
        r.info(
            "adopt",
            format!("{f} runs another NetBird daemon that {TOOL} doesn't know"),
            &[format!(
                "Take it over as it is: sudo {TOOL} adopt {name} --unit {f}"
            )],
        );
    }
    if !units.contains(&"netbird.service")
        && systemd::state(sys, "netbird.service").is_ok_and(|s| s.running())
    {
        r.info(
            "adopt",
            "the machine's own NetBird daemon (netbird.service) isn't registered",
            &[format!(
                "To see and check it here too: sudo {TOOL} adopt home"
            )],
        );
    }
}

#[cfg(test)]
mod tests {
    use crate::commands::testkit::{DROP_RULESET, Machine};

    #[test]
    fn a_healthy_machine() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        assert_eq!(m.run_user(&["login", "work"]).0, 0);
        let (code, text) = m.run_root(&["doctor"]);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("0 errors, 0 warnings"), "{text}");
        assert!(
            text.contains("its rules are in its own table, ip multibird-work"),
            "{text}"
        );
        assert!(
            text.contains("upgrade") && text.contains("watches"),
            "{text}"
        );
    }

    #[test]
    fn every_problem_is_reported_with_a_fix() {
        let m = Machine::new();
        m.set_default_daemon(true);
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        assert_eq!(
            m.run_root(&["add", "lab", "--url", "https://lab.example.com"])
                .0,
            0
        );
        assert_eq!(m.run_user(&["login", "work"]).0, 0);
        m.set_address(
            "unix:///run/multibird/lab/daemon.sock",
            "100.80.3.3/16",
            "laptop.work.internal",
        );
        assert_eq!(m.run_user(&["login", "lab", "--allow-overlap"]).0, 0);
        m.set_ruleset(DROP_RULESET);
        m.write(
            "/etc/systemd/system/multibird-work.service",
            "# Written by multibird. stale\n",
        );
        m.set_config(
            "/var/lib/multibird/lab/default.json",
            "DisableClientRoutes",
            false,
        );
        m.set_config(
            "/var/lib/multibird/lab/default.json",
            "ServerSSHAllowed",
            true,
        );
        m.add_hand_made_unit("old");
        m.set_resolved(false);
        m.set_env("NB_MANAGEMENT_URL", "https://elsewhere");
        let (code, text) = m.run_root(&["doctor"]);
        assert_eq!(code, 1, "{text}");
        for expect in [
            "systemd-resolved isn't running",
            "differs from what multibird writes",
            "use overlapping address ranges",
            "both name their peers under 'work.internal'",
            "both have NetBird's client routes",
            "NetBird's SSH server is on",
            r#"iifname { "wt0", "wt-old", "wt-lab", "wt-work" } accept"#,
            "sudo multibird adopt old --unit netbird-old.service",
            "sudo multibird adopt home",
            "NB_MANAGEMENT_URL",
        ] {
            assert!(text.contains(expect), "missing {expect:?} in:\n{text}");
        }
    }

    #[test]
    fn versions_profiles_dns_and_neighbors() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        assert_eq!(
            m.run_root(&["add", "lab", "--url", "https://lab.example.com"])
                .0,
            0
        );
        m.set_address(
            "unix:///run/multibird/lab/daemon.sock",
            "100.70.0.3/16",
            "laptop.lab.internal",
        );
        assert_eq!(m.run_user(&["login", "work"]).0, 0);
        assert_eq!(m.run_user(&["login", "lab"]).0, 0);
        m.set_daemon_details(
            "unix:///run/multibird/work/daemon.sock",
            "0.84.1",
            "default",
            true,
        );
        m.set_daemon_details(
            "unix:///run/multibird/lab/daemon.sock",
            "0.85.0",
            "office",
            true,
        );
        m.write("/etc/docker/daemon.json", "{}\n");
        m.add_program("tailscale");
        let (code, text) = m.run_root(&["doctor"]);
        assert_eq!(code, 0, "warnings only: {text}");
        for expect in [
            "'work': the daemon runs NetBird 0.84.1 and the installed netbird is 0.85.0",
            "sudo multibird restart --stale",
            "'lab': the daemon's active profile is 'office', not 'default'",
            "both send every DNS query to their own servers",
            "Docker containers can't reach systemd-resolved's 127.0.0.53",
            "disable-linux-cgnat-drop-rule",
        ] {
            assert!(text.contains(expect), "missing {expect:?} in:\n{text}");
        }
        // Docker with its own DNS setting is fine.
        m.write("/etc/docker/daemon.json", "{\"dns\": [\"172.17.0.1\"]}\n");
        let (_, text) = m.run_root(&["doctor"]);
        assert!(text.contains("Docker has its own DNS setting"), "{text}");
    }

    #[test]
    fn the_upgrade_watcher_is_checked() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        m.stop_unit("multibird-netbird-upgrade.path");
        let (_, text) = m.run_root(&["doctor"]);
        assert!(
            text.contains("multibird-netbird-upgrade.path isn't active"),
            "{text}"
        );
        std::fs::remove_file(m.root_path("/etc/systemd/system/multibird-netbird-upgrade.path"))
            .unwrap();
        let (_, text) = m.run_root(&["doctor"]);
        assert!(
            text.contains("the upgrade watcher isn't installed"),
            "{text}"
        );
        assert!(text.contains("sudo multibird repair"), "{text}");
        let (code, text) = m.run_root(&["repair"]);
        assert_eq!(code, 0, "{text}");
        assert!(m.exists("/etc/systemd/system/multibird-netbird-upgrade.path"));
    }

    #[test]
    fn a_stopped_daemon_and_a_missing_unit() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        m.stop_unit("multibird-work.service");
        let (_, text) = m.run_root(&["doctor"]);
        assert!(
            text.contains("'work': multibird-work.service isn't running"),
            "{text}"
        );
        assert!(text.contains("sudo multibird up work"), "{text}");
        std::fs::remove_file(m.root_path("/etc/systemd/system/multibird-work.service")).unwrap();
        let (code, text) = m.run_root(&["doctor"]);
        assert_eq!(code, 1);
        assert!(text.contains("multibird-work.service is missing"), "{text}");
    }

    #[test]
    fn as_a_user_the_root_checks_are_skipped() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        let (_, text) = m.run_user(&["doctor"]);
        assert!(
            text.contains("skip") && text.contains("need root"),
            "{text}"
        );
        let (_, json) = m.run_user(&["doctor", "--json"]);
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(
            v.as_array()
                .unwrap()
                .iter()
                .any(|f| f["level"] == "skipped")
        );
    }

    #[test]
    fn a_daemon_on_the_iptables_backend_is_an_error() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        assert_eq!(m.run_user(&["login", "work"]).0, 0);
        m.set_ruleset(r#"{"nftables": [{"metainfo": {}}]}"#);
        let (code, text) = m.run_root(&["doctor"]);
        assert_eq!(code, 1);
        assert!(
            text.contains("its nftables table ip multibird-work is missing"),
            "{text}"
        );
        assert!(text.contains("sudo multibird restart work"), "{text}");
    }

    #[test]
    fn netbirds_own_accept_rule_is_no_cover_for_two_daemons() {
        const RULESET: &str = r#"{"nftables": [
          {"metainfo": {"version": "1.1.5"}},
          {"table": {"family": "ip", "name": "netbird", "handle": 2}},
          {"table": {"family": "ip", "name": "multibird-work", "handle": 3}},
          {"table": {"family": "inet", "name": "filter", "handle": 1}},
          {"chain": {"family": "inet", "table": "filter", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
          RULES
        ]}"#;
        // NetBird's own rule, and the same as a machine's own (a set, no counter).
        let netbirds = |iface: &str| {
            r#"{"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [
              {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "IF"}}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]}}"#
                .replace("IF", iface)
        };
        let own = |ifaces: &str| {
            r#"{"rule": {"family": "inet", "table": "filter", "chain": "input", "expr": [
              {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": {"set": [IFS]}}}, {"accept": null}]}}"#
                .replace("IFS", ifaces)
        };
        let m = Machine::new();
        m.set_default_daemon(true);
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        assert_eq!(m.run_user(&["login", "work"]).0, 0);
        let the_rule = r#"iifname { "wt0", "wt-work" } accept"#;
        for (rules, uncovered, held) in [
            // After a restart: wt0 by the machine's own rule, wt-work by NetBird's.
            (
                format!("{},{}", netbirds("wt-work"), own(r#""wt0""#)),
                "wt-work",
                "wt-work",
            ),
            // After a firewall reload, both daemons' rules at once: inbound works now, not for good.
            (
                format!("{},{}", netbirds("wt-work"), netbirds("wt0")),
                "wt0, wt-work",
                "wt0, wt-work",
            ),
            // Neither.
            (own(r#""wt-lab""#), "wt0, wt-work", ""),
        ] {
            m.set_ruleset(&RULESET.replace("RULES", &rules));
            let (_, text) = m.run_root(&["doctor"]);
            let want = format!("no rule of yours lets {uncovered} in");
            assert!(text.contains(&want), "missing {want:?} in:\n{text}");
            let now = format!("Right now NetBird's own rule lets {held} in");
            assert_eq!(text.contains(&now), !held.is_empty(), "{now:?} in:\n{text}");
            assert!(text.contains(the_rule), "{text}");
            assert_eq!(
                text.contains("counts as NetBird's; if one is yours, give it a comment"),
                !held.is_empty(),
                "{text}"
            );
            assert!(!text.contains("lets every NetBird interface in"), "{text}");
        }
        // The machine's own rule for both: ok, whatever NetBird's rule does.
        m.set_ruleset(&RULESET.replace(
            "RULES",
            &format!("{},{}", netbirds("wt-work"), own(r#""wt0", "wt-work""#)),
        ));
        let (code, text) = m.run_root(&["doctor"]);
        assert!(text.contains("lets every NetBird interface in"), "{text}");
        assert!(!text.contains("no rule of yours"), "{text}");
        assert!(text.contains("0 warnings"), "{text}");
        assert_eq!(code, 0, "{text}");
    }
}
