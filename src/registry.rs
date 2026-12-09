//! The registry: one JSON file per network in `/etc/multibird/networks/`.

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::names::{self, REGISTRY_DIR, TOOL};
use crate::system::Sys;

/// The registry format this build writes and reads.
pub(crate) const FORMAT: u32 = 1;

/// Whether multibird made the daemon or took over an existing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    /// multibird wrote its unit and owns its state.
    Managed,
    /// An existing daemon, registered as it is and never rewritten.
    Adopted,
}

/// One network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Network {
    /// The registry format.
    pub(crate) format: u32,
    /// The network's name.
    pub(crate) name: String,
    /// Managed or adopted.
    pub(crate) kind: Kind,
    /// The management server, `scheme://host:port` (unknown for some adopted daemons).
    pub(crate) management_url: Option<String>,
    /// The WireGuard interface.
    pub(crate) interface: String,
    /// The WireGuard port.
    pub(crate) port: u16,
    /// Whether this network has NetBird's client routes (at most one network does).
    pub(crate) routes: bool,
    /// The profile owner's user ID, if one was recorded.
    pub(crate) owner: Option<u32>,
    /// The group allowed on the socket, if access is limited to one.
    pub(crate) allow_group: Option<String>,
    /// The systemd unit.
    pub(crate) unit: String,
    /// The control socket, as a `--daemon-addr` value.
    pub(crate) daemon_addr: String,
    /// The daemon's state directory.
    pub(crate) state_dir: String,
    /// The daemon's nftables table.
    pub(crate) nft_table: String,
    /// The `netbird` binary the unit runs.
    pub(crate) netbird: String,
}

impl Network {
    /// A new managed network, with every name derived from `name`.
    pub(crate) fn managed(name: &str, url: &str, port: u16, netbird: &str) -> Self {
        Self {
            format: FORMAT,
            name: name.to_owned(),
            kind: Kind::Managed,
            management_url: Some(url.to_owned()),
            interface: names::interface(name),
            port,
            routes: false,
            owner: None,
            allow_group: None,
            unit: names::unit(name),
            daemon_addr: names::daemon_addr(name),
            state_dir: names::state_dir(name),
            nft_table: names::nft_table(name),
            netbird: netbird.to_owned(),
        }
    }

    /// The daemon's default profile config file.
    pub(crate) fn config_file(&self) -> String {
        format!("{}/default.json", self.state_dir.trim_end_matches('/'))
    }

    /// Whether multibird owns this network's unit.
    pub(crate) fn is_managed(&self) -> bool {
        self.kind == Kind::Managed
    }
}

/// One network, if it is registered.
pub(crate) fn load(sys: &Sys, name: &str) -> Result<Option<Network>> {
    let file = names::registry_file(name);
    let Some(text) = sys.read_opt(&file)? else {
        return Ok(None);
    };
    parse(&file, &text).map(Some)
}

/// One network, which must be registered.
pub(crate) fn get(sys: &Sys, name: &str) -> Result<Network> {
    names::validate(name)?;
    load(sys, name)?.ok_or_else(|| {
        Error::new(format!("there is no network '{name}'"))
            .fix(format!("See the networks with: {TOOL} list"))
            .fix(format!(
                "Add it with: sudo {TOOL} add {name} --url https://<its NetBird server>"
            ))
    })
}

/// Every registered network, by name.
pub(crate) fn list(sys: &Sys) -> Result<Vec<Network>> {
    let mut nets = Vec::new();
    for entry in sys.list_dir(REGISTRY_DIR)? {
        let Some(name) = entry.strip_suffix(".json") else {
            continue;
        };
        if names::validate(name).is_err() {
            continue;
        }
        let file = format!("{REGISTRY_DIR}/{entry}");
        if let Some(text) = sys.read_opt(&file)? {
            nets.push(parse(&file, &text)?);
        }
    }
    Ok(nets)
}

/// Writes a network's entry.
pub(crate) fn save(sys: &Sys, net: &Network) -> Result<()> {
    let mut text = serde_json::to_string_pretty(net)
        .map_err(|e| Error::new(format!("couldn't encode the registry entry: {e}")))?;
    text.push('\n');
    // Root's alone to change: the upgrade watcher runs, as root, the binary an entry names.
    sys.create_dir(&format!("/etc/{TOOL}"), 0o755)?;
    sys.create_dir(REGISTRY_DIR, 0o755)?;
    sys.write(&names::registry_file(&net.name), &text, 0o644)
}

/// Removes a network's entry.
pub(crate) fn delete(sys: &Sys, name: &str) -> Result<()> {
    sys.remove_file(&names::registry_file(name))
}

fn parse(file: &str, text: &str) -> Result<Network> {
    let net: Network = serde_json::from_str(text).map_err(|e| {
        Error::new(format!(
            "{file} isn't a registry entry this {TOOL} can read: {e}"
        ))
        .fix("Restore it, or remove the file and add or adopt the network again")
    })?;
    if net.format != FORMAT {
        return Err(Error::new(format!(
            "{file} has registry format {}, and this {TOOL} reads format {FORMAT}",
            net.format
        ))
        .fix(format!("Update {TOOL}")));
    }
    let expected = file
        .rsplit('/')
        .next()
        .and_then(|f| f.strip_suffix(".json"))
        .unwrap_or_default();
    if net.name != expected {
        return Err(Error::new(format!(
            "{file} says its network is '{}', not '{expected}'",
            net.name
        )));
    }
    Ok(net)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::fake;

    #[test]
    fn save_load_list_delete() {
        let dir = tempfile::tempdir().unwrap();
        let (sys, _) = fake::sys(dir.path(), 0, &[], |_| fake::ok(""));
        assert_eq!(list(&sys).unwrap(), Vec::<Network>::new());
        let work = Network::managed(
            "work",
            "https://net.example.com:443",
            51821,
            "/usr/bin/netbird",
        );
        let home = Network::managed(
            "home",
            "https://h.example.com:443",
            51822,
            "/usr/bin/netbird",
        );
        save(&sys, &work).unwrap();
        save(&sys, &home).unwrap();
        assert_eq!(load(&sys, "work").unwrap(), Some(work.clone()));
        let names: Vec<_> = list(&sys).unwrap().into_iter().map(|n| n.name).collect();
        assert_eq!(names, ["home", "work"]);
        delete(&sys, "home").unwrap();
        assert_eq!(list(&sys).unwrap(), vec![work]);
        assert_eq!(
            get(&sys, "nope").unwrap_err().what(),
            "there is no network 'nope'"
        );
    }

    #[test]
    fn entries_are_world_readable_json() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (sys, _) = fake::sys(dir.path(), 0, &[], |_| fake::ok(""));
        save(
            &sys,
            &Network::managed("work", "https://n:443", 51821, "/usr/bin/netbird"),
        )
        .unwrap();
        let text = sys
            .read_opt("/etc/multibird/networks/work.json")
            .unwrap()
            .unwrap();
        assert!(text.contains("\"kind\": \"managed\""));
        assert!(text.contains("\"daemon_addr\": \"unix:///run/multibird/work/daemon.sock\""));
        let mode = std::fs::metadata(dir.path().join("etc/multibird/networks/work.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);
    }

    #[test]
    fn broken_or_foreign_entries_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let (sys, _) = fake::sys(dir.path(), 0, &[], |_| fake::ok(""));
        sys.write("/etc/multibird/networks/work.json", "{nope", 0o644)
            .unwrap();
        assert!(
            load(&sys, "work")
                .unwrap_err()
                .what()
                .contains("isn't a registry entry")
        );
        let mut other = Network::managed("home", "https://n:443", 51821, "/usr/bin/netbird");
        other.format = 99;
        sys.write(
            "/etc/multibird/networks/work.json",
            &serde_json::to_string(&other).unwrap(),
            0o644,
        )
        .unwrap();
        assert!(load(&sys, "work").unwrap_err().what().contains("format 99"));
        other.format = FORMAT;
        sys.write(
            "/etc/multibird/networks/work.json",
            &serde_json::to_string(&other).unwrap(),
            0o644,
        )
        .unwrap();
        assert!(
            load(&sys, "work")
                .unwrap_err()
                .what()
                .contains("says its network is 'home'")
        );
        // Files that aren't entries are skipped.
        sys.write("/etc/multibird/networks/README", "x", 0o644)
            .unwrap();
        sys.write("/etc/multibird/networks/Bad.json", "x", 0o644)
            .unwrap();
        sys.remove_file("/etc/multibird/networks/work.json")
            .unwrap();
        assert_eq!(list(&sys).unwrap(), Vec::<Network>::new());
    }
}
