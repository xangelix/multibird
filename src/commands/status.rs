//! `status` and `list`.

use serde::Serialize;

use crate::cli::StatusArgs;
use crate::error::{Error, Result};
use crate::names::TOOL;
use crate::netbird::{self, Status};
use crate::overlap;
use crate::registry::{self, Kind, Network};
use crate::system::Sys;
use crate::systemd;

use super::Out;

/// One network's line in `status`.
#[derive(Debug, Clone, Serialize)]
struct Row {
    name: String,
    kind: Kind,
    unit: String,
    unit_state: String,
    netbird_state: String,
    address: String,
    fqdn: String,
    peers_connected: u32,
    peers_total: u32,
    management_connected: bool,
    management_url: String,
    interface: String,
    port: u16,
    routes: bool,
    error: Option<String>,
}

/// `multibird status`.
pub(crate) fn status(sys: &Sys, a: &StatusArgs, out: &mut Out<'_>) -> Result<u8> {
    let nets = match &a.name {
        Some(n) => vec![registry::get(sys, n)?],
        None => registry::list(sys)?,
    };
    let mut rows = Vec::new();
    let mut statuses = Vec::new();
    for net in &nets {
        let (row, st) = row(sys, net);
        if let Some(st) = st {
            statuses.push((net.name.clone(), st));
        }
        rows.push(row);
    }
    if a.json {
        out.line(serde_json::to_string_pretty(&rows).map_err(|e| Error::new(e.to_string()))?);
        return Ok(0);
    }
    if rows.is_empty() {
        out.line(format_args!(
            "No networks yet. Add one: sudo {TOOL} add <name> --url https://<its NetBird server>"
        ));
        default_daemon_hint(sys, &nets, out);
        return Ok(0);
    }
    let table: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            vec![
                r.name.clone(),
                r.unit_state.clone(),
                if r.netbird_state.is_empty() {
                    "-".to_owned()
                } else {
                    r.netbird_state.clone()
                },
                if r.address.is_empty() {
                    "-".to_owned()
                } else {
                    r.address.clone()
                },
                if r.fqdn.is_empty() {
                    "-".to_owned()
                } else {
                    r.fqdn.clone()
                },
                if r.netbird_state == "Connected" {
                    format!("{}/{}", r.peers_connected, r.peers_total)
                } else {
                    "-".to_owned()
                },
                r.interface.clone(),
                if r.routes {
                    "yes".to_owned()
                } else {
                    "no".to_owned()
                },
            ]
        })
        .collect();
    print_table(
        out,
        &[
            "NETWORK",
            "DAEMON",
            "NETBIRD",
            "ADDRESS",
            "NAME",
            "PEERS",
            "INTERFACE",
            "ROUTES",
        ],
        &table,
    );
    for r in &rows {
        if let Some(e) = &r.error {
            out.line(format_args!("{}: {e}", r.name));
        } else if r.netbird_state == "NeedsLogin"
            || r.netbird_state == "SessionExpired"
            || r.netbird_state == "LoginFailed"
        {
            out.line(format_args!(
                "{}: needs a login: {TOOL} login {}",
                r.name, r.name
            ));
        }
    }
    for (i, (name, st)) in statuses.iter().enumerate() {
        for c in overlap::clashes(st, &statuses[i + 1..]) {
            let lines = c.explain(name);
            out.warn(&lines[0]);
            for l in &lines[1..] {
                out.more(l);
            }
        }
    }
    default_daemon_hint(sys, &nets, out);
    Ok(0)
}

fn row(sys: &Sys, net: &Network) -> (Row, Option<Status>) {
    let mut r = Row {
        name: net.name.clone(),
        kind: net.kind,
        unit: net.unit.clone(),
        unit_state: String::new(),
        netbird_state: String::new(),
        address: String::new(),
        fqdn: String::new(),
        peers_connected: 0,
        peers_total: 0,
        management_connected: false,
        management_url: net.management_url.clone().unwrap_or_default(),
        interface: net.interface.clone(),
        port: net.port,
        routes: net.routes,
        error: None,
    };
    match systemd::state(sys, &net.unit) {
        Ok(u) => {
            r.unit_state = if u.exists() {
                u.active.clone()
            } else {
                "missing".to_owned()
            };
            if !u.running() {
                return (r, None);
            }
        }
        Err(e) => {
            "unknown".clone_into(&mut r.unit_state);
            r.error = Some(e.what().to_owned());
            return (r, None);
        }
    }
    match netbird::status(sys, net) {
        Ok(st) => {
            r.netbird_state.clone_from(&st.state);
            r.address.clone_from(&st.netbird_ip);
            r.fqdn.clone_from(&st.fqdn);
            r.peers_connected = st.peers.connected;
            r.peers_total = st.peers.total;
            r.management_connected = st.management.connected;
            if !st.management.url.is_empty() {
                r.management_url.clone_from(&st.management.url);
            }
            if st.connected() && st.netbird_ip.is_empty() {
                r.error = Some("connected, but the details belong to another user (the profile's owner sees them)".to_owned());
            }
            (r, Some(st))
        }
        Err(e) => {
            r.error = Some(e.what().to_owned());
            (r, None)
        }
    }
}

fn default_daemon_hint(sys: &Sys, nets: &[Network], out: &mut Out<'_>) {
    if nets.iter().any(|n| n.unit == "netbird.service") {
        return;
    }
    if systemd::state(sys, "netbird.service").is_ok_and(|s| s.running()) {
        out.line(format_args!(
            "The machine's own NetBird daemon (netbird.service) isn't listed; to see and check it here: sudo {TOOL} adopt home"
        ));
    }
}

/// `multibird list`.
pub(crate) fn list(sys: &Sys, json: bool, out: &mut Out<'_>) -> Result<u8> {
    let nets = registry::list(sys)?;
    if json {
        out.line(serde_json::to_string_pretty(&nets).map_err(|e| Error::new(e.to_string()))?);
        return Ok(0);
    }
    if nets.is_empty() {
        out.line(format_args!(
            "No networks yet. Add one: sudo {TOOL} add <name> --url https://<its NetBird server>"
        ));
        return Ok(0);
    }
    let table: Vec<Vec<String>> = nets
        .iter()
        .map(|n| {
            vec![
                n.name.clone(),
                match n.kind {
                    Kind::Managed => "managed".to_owned(),
                    Kind::Adopted => "adopted".to_owned(),
                },
                n.management_url.clone().unwrap_or_else(|| "-".to_owned()),
                n.interface.clone(),
                n.port.to_string(),
                if n.routes {
                    "yes".to_owned()
                } else {
                    "no".to_owned()
                },
                n.unit.clone(),
            ]
        })
        .collect();
    print_table(
        out,
        &[
            "NETWORK",
            "KIND",
            "MANAGEMENT",
            "INTERFACE",
            "PORT",
            "ROUTES",
            "UNIT",
        ],
        &table,
    );
    Ok(0)
}

fn print_table(out: &mut Out<'_>, head: &[&str], rows: &[Vec<String>]) {
    let mut width: Vec<usize> = head.iter().map(|h| h.len()).collect();
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            width[i] = width[i].max(c.chars().count());
        }
    }
    let fmt = |cells: Vec<&str>| {
        let mut s = String::new();
        for (i, c) in cells.iter().enumerate() {
            if i + 1 == cells.len() {
                s.push_str(c);
            } else {
                s.push_str(c);
                s.push_str(&" ".repeat(width[i] - c.chars().count() + 2));
            }
        }
        s
    };
    out.line(fmt(head.to_vec()));
    for r in rows {
        out.line(fmt(r.iter().map(String::as_str).collect()));
    }
}

#[cfg(test)]
mod tests {
    use crate::commands::testkit::Machine;

    #[test]
    fn one_view_of_every_network() {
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
        assert_eq!(m.run_user(&["login", "lab"]).0, 0);
        let (code, text) = m.run_user(&["status"]);
        assert_eq!(code, 0, "{text}");
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].starts_with("NETWORK  DAEMON"), "{text}");
        assert!(
            lines[1].starts_with("lab ")
                && lines[1].contains("Connected")
                && lines[1].contains("100.70.0.3/16"),
            "{text}"
        );
        assert!(
            lines[2].starts_with("work") && lines[2].contains("NeedsLogin"),
            "{text}"
        );
        assert!(
            text.contains("work: needs a login: multibird login work"),
            "{text}"
        );
        let (code, json) = m.run_user(&["status", "--json"]);
        assert_eq!(code, 0);
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v[0]["name"], "lab");
        assert_eq!(v[0]["peers_total"], 2);
    }

    #[test]
    fn list_reads_only_the_registry() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        m.clear_calls();
        let (code, text) = m.run_user(&["list"]);
        assert_eq!(code, 0);
        assert!(text.contains("work     managed  https://net.example.com:443  wt-work    51821  no      multibird-work.service"), "{text}");
        assert!(m.calls().is_empty(), "{:?}", m.calls());
    }

    #[test]
    fn a_stopped_network_shows_as_inactive() {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        m.stop_unit("multibird-work.service");
        let (code, json) = m.run_user(&["status", "--json"]);
        assert_eq!(code, 0);
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v[0]["unit_state"], "inactive");
        assert_eq!(v[0]["netbird_state"], "");
        let (_, text) = m.run_user(&["status", "work"]);
        assert!(
            text.lines()
                .nth(1)
                .unwrap()
                .starts_with("work     inactive  -"),
            "{text}"
        );
        let (code, text) = m.run_user(&["status", "nope"]);
        assert_eq!(code, 1);
        assert!(text.contains("there is no network 'nope'"), "{text}");
    }

    #[test]
    fn the_default_daemon_is_pointed_out() {
        let m = Machine::new();
        m.set_default_daemon(true);
        let (_, text) = m.run_user(&["status"]);
        assert!(text.contains("sudo multibird adopt home"), "{text}");
    }
}
