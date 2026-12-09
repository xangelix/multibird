//! `adopt`: register an existing NetBird daemon as a named network, as it is.

use crate::cli::AdoptArgs;
use crate::error::{Error, Result};
use crate::lock;
use crate::mgmt_url::MgmtUrl;
use crate::names::{self, NETBIRD_DEFAULT_PORT, TOOL};
use crate::netbird;
use crate::registry::{self, FORMAT, Kind, Network};
use crate::system::Sys;
use crate::systemd::{self, environment, exec_start_argv, flag_value};

use super::{Out, ensure_watcher};

/// Whether a unit file runs a NetBird daemon (`netbird service run`).
pub(crate) fn runs_netbird_daemon(unit_text: &str) -> bool {
    unit_text.lines().any(|l| {
        l.trim_start().starts_with("ExecStart=")
            && l.contains("netbird")
            && l.contains("service run")
    })
}

/// `multibird adopt`.
pub(crate) fn run(sys: &Sys, a: &AdoptArgs, out: &mut Out<'_>) -> Result<u8> {
    names::validate(&a.name)?;
    sys.require_root(&format!("adopt {} --unit {}", a.name, a.unit))?;
    let _lock = lock::take(sys)?;
    if let Some(n) = registry::load(sys, &a.name)? {
        return Err(Error::new(format!(
            "there is already a network '{}' ({})",
            a.name, n.unit
        ))
        .fix("Pick another name"));
    }
    let net = inspect(sys, &a.name, &a.unit)?;
    let all = registry::list(sys)?;
    if let Some(o) = all
        .iter()
        .find(|n| n.unit == net.unit || n.daemon_addr == net.daemon_addr)
    {
        return Err(Error::new(format!(
            "{} is already the network '{}'",
            net.unit, o.name
        )));
    }
    let st = netbird::status(sys, &net)?;
    registry::save(sys, &net)?;
    out.ok(format_args!(
        "'{}' is {} (socket {}, state {}, interface {}, port {}, table {}); {TOOL} won't change its unit or settings",
        net.name, net.unit, net.daemon_addr, net.state_dir, net.interface, net.port, net.nft_table
    ));
    if st.connected() {
        out.ok(format_args!("connected as {} ({})", st.fqdn, st.netbird_ip));
    }
    if net.routes {
        out.note(format_args!(
            "'{}' has NetBird's client routes; {TOOL}'s new networks start without them. Move them with: sudo {TOOL} routes <name>",
            net.name
        ));
    }
    if net.unit != "netbird.service" && net.nft_table == "netbird" {
        out.warn(format_args!(
            "{} uses NetBird's default nftables table 'netbird', like the machine's own daemon: whichever starts last deletes the other's rules",
            net.unit
        ));
        out.more(format_args!(
            "Give it a table of its own: Environment=NB_NFTABLES_TABLE=netbird-{} in the unit (sudo systemctl edit {}), then restart it",
            net.name, net.unit
        ));
    }
    out.more(format_args!(
        "Log it in with '{TOOL} login {}' from now on: one step, with login state of its own.",
        net.name
    ));
    ensure_watcher(sys, out)?;
    Ok(0)
}

/// Reads an existing daemon's unit and config into a registry entry.
fn inspect(sys: &Sys, name: &str, unit: &str) -> Result<Network> {
    let st = systemd::state(sys, unit)?;
    if !st.exists() {
        return Err(Error::new(format!("there is no unit '{unit}' on this machine"))
            .fix("Name the NetBird daemon's unit with --unit; list them: systemctl list-units '*netbird*'"));
    }
    if !st.running() {
        return Err(Error::new(format!("{unit} isn't running ({})", st.active))
            .fix(format!("Start it first: sudo systemctl start {unit}")));
    }
    let p = systemd::show(sys, unit, &["ExecStart", "Environment"])?;
    // Environment= first; EnvironmentFile= wins over it, as in systemd.
    let mut env = environment(p.get("Environment").map_or("", String::as_str));
    for file in systemd::show_all(sys, unit, "EnvironmentFiles")? {
        let path = file.split(" (").next().unwrap_or_default();
        if let Some(text) = sys.read_opt(path)? {
            env.extend(systemd::env_file(&text));
        }
    }
    let argv = systemd::expand_vars(
        &exec_start_argv(p.get("ExecStart").map_or("", String::as_str)),
        &env,
    );
    let is_daemon = argv.first().is_some_and(|b| b.ends_with("/netbird"))
        && argv.windows(2).any(|w| w[0] == "service" && w[1] == "run");
    if !is_daemon {
        return Err(Error::new(format!(
            "{unit} doesn't run a NetBird daemon ('netbird service run'); its command is '{}'",
            argv.join(" ")
        )));
    }
    let var = |k: &str| {
        env.iter()
            .rev()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
    };
    // As in NetBird: an NB_ variable wins over the flag.
    let daemon_addr = var("NB_DAEMON_ADDR")
        .or_else(|| flag_value(&argv, "--daemon-addr"))
        .unwrap_or_else(|| "unix:///var/run/netbird.sock".to_owned());
    if !daemon_addr.starts_with("unix://") {
        return Err(Error::new(format!(
            "{unit} listens on {daemon_addr}; NetBird refuses every request on anything but a unix socket"
        )));
    }
    let state_dir = var("NB_STATE_DIR").unwrap_or_else(|| "/var/lib/netbird".to_owned());
    let nft_table = var("NB_NFTABLES_TABLE").unwrap_or_else(|| "netbird".to_owned());
    let config_file = format!("{}/default.json", state_dir.trim_end_matches('/'));
    let config = netbird::read_config(sys, &config_file)?.ok_or_else(|| {
        Error::new(format!("{unit} has no NetBird config at {config_file}"))
            .fix("Log it in once with plain netbird first, or add a new network instead")
    })?;
    let management_url = config
        .management_url
        .as_deref()
        .and_then(|u| MgmtUrl::parse(u).ok())
        .map(|u| u.canonical());
    Ok(Network {
        format: FORMAT,
        name: name.to_owned(),
        kind: Kind::Adopted,
        management_url,
        interface: config.interface.unwrap_or_else(|| "wt0".to_owned()),
        port: config.port.unwrap_or(NETBIRD_DEFAULT_PORT),
        routes: !config.client_routes_off,
        owner: None,
        allow_group: flag_value(&argv, "--allow-group"),
        unit: unit.to_owned(),
        daemon_addr,
        state_dir,
        nft_table,
        netbird: argv[0].clone(),
    })
}

#[cfg(test)]
mod tests {
    use crate::commands::testkit::Machine;

    #[test]
    fn the_default_daemon_is_adopted_as_it_is() {
        let m = Machine::new();
        m.set_default_daemon(true);
        let (code, text) = m.run_root(&["adopt", "home"]);
        assert_eq!(code, 0, "{text}");
        let reg = m.read("/etc/multibird/networks/home.json");
        assert!(reg.contains("\"kind\": \"adopted\""), "{reg}");
        assert!(
            reg.contains("\"daemon_addr\": \"unix:///var/run/netbird.sock\""),
            "{reg}"
        );
        assert!(reg.contains("\"nft_table\": \"netbird\""), "{reg}");
        assert!(reg.contains("\"routes\": true"), "{reg}");
        assert!(text.contains("has NetBird's client routes"), "{text}");
        // Its login passes no settings.
        m.set_status("unix:///var/run/netbird.sock", "NeedsLogin");
        assert_eq!(m.run_user(&["login", "home"]).0, 0);
        assert_eq!(
            m.netbird_call("up").unwrap().args,
            ["--daemon-addr", "unix:///var/run/netbird.sock", "up"]
        );
        // Removing only forgets it.
        let (code, text) = m.run_root(&["remove", "home", "--purge"]);
        assert_eq!(code, 0, "{text}");
        assert!(m.unit_active("netbird.service"));
        assert!(m.exists("/var/lib/netbird/default.json"));
    }

    #[test]
    fn a_hand_made_second_daemon_is_adopted() {
        let m = Machine::new();
        m.add_hand_made_unit("work");
        let (code, text) = m.run_root(&["adopt", "work", "--unit", "netbird-work.service"]);
        assert_eq!(code, 0, "{text}");
        let reg = m.read("/etc/multibird/networks/work.json");
        assert!(reg.contains("\"nft_table\": \"netbird-work\""), "{reg}");
        assert!(
            reg.contains("\"state_dir\": \"/var/lib/netbird-work\""),
            "{reg}"
        );
        assert!(reg.contains("\"interface\": \"wt-work\""), "{reg}");
        assert!(text.contains("one step"), "{text}");
        assert!(!text.contains("default nftables table"), "{text}");
    }

    #[test]
    fn an_environment_file_and_flags_are_read() {
        let m = Machine::new();
        m.add_env_file_unit("lab");
        let (code, text) = m.run_root(&["adopt", "lab", "--unit", "netbird-lab.service"]);
        assert_eq!(code, 0, "{text}");
        let reg = m.read("/etc/multibird/networks/lab.json");
        assert!(
            reg.contains("\"daemon_addr\": \"unix:///var/run/netbird/lab.sock\""),
            "{reg}"
        );
        assert!(
            reg.contains("\"state_dir\": \"/var/lib/netbird-lab\""),
            "{reg}"
        );
        assert!(reg.contains("\"port\": 51828"), "{reg}");
        assert!(
            text.contains("uses NetBird's default nftables table 'netbird'"),
            "{text}"
        );
    }

    #[test]
    fn refusals() {
        let m = Machine::new();
        m.write(
            "/etc/systemd/system/web.service",
            "[Service]\nExecStart=/usr/bin/nginx\n",
        );
        m.add_unit_for_test(
            "web.service",
            "{ path=/usr/bin/nginx ; argv[]=/usr/bin/nginx -g daemon off; ; ignore_errors=no }",
        );
        let (code, text) = m.run_root(&["adopt", "web", "--unit", "web.service"]);
        assert_eq!(code, 1);
        assert!(text.contains("doesn't run a NetBird daemon"), "{text}");
        let (code, text) = m.run_root(&["adopt", "home"]);
        assert_eq!(code, 1);
        assert!(text.contains("no unit 'netbird.service'"), "{text}");
        m.set_default_daemon(true);
        assert_eq!(m.run_root(&["adopt", "home"]).0, 0);
        let (code, text) = m.run_root(&["adopt", "again"]);
        assert_eq!(code, 1);
        assert!(text.contains("is already the network 'home'"), "{text}");
    }
}
