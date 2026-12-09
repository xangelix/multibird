//! Every name multibird gives a file, unit, table or interface, derived from one constant.
//!
//! Renaming the tool means changing the `tool!` macro (and the package name in `Cargo.toml`).

use crate::error::{Error, Result};

/// The tool's name. Every path, unit, table and marker below is built from it.
macro_rules! tool {
    () => {
        "multibird"
    };
}

/// The tool's name, for messages.
pub(crate) const TOOL: &str = tool!();

/// Where the registry keeps one JSON file per network.
pub(crate) const REGISTRY_DIR: &str = concat!("/etc/", tool!(), "/networks");
/// The parent of every managed daemon's state directory.
pub(crate) const STATE_ROOT: &str = concat!("/var/lib/", tool!());
/// The parent of every managed daemon's runtime directory (its socket).
pub(crate) const RUNTIME_ROOT: &str = concat!("/run/", tool!());
/// The lock taken by every command that changes the machine: in root's own directory (not
/// the world-writable /run/lock, where anyone could hold it), and with a leading dot, which
/// no network's directory can have.
pub(crate) const LOCK_FILE: &str = concat!("/run/", tool!(), "/.lock");
/// Where the units go.
pub(crate) const UNIT_DIR: &str = "/etc/systemd/system";
/// The path unit that watches the `netbird` binary. Network names have no dash, so no
/// network's unit can take this name.
pub(crate) const UPGRADE_PATH_UNIT: &str = concat!(tool!(), "-netbird-upgrade.path");
/// The service the path unit starts.
pub(crate) const UPGRADE_SERVICE_UNIT: &str = concat!(tool!(), "-netbird-upgrade.service");
/// The first line of every file multibird writes, so it knows its own files.
pub(crate) const MARKER: &str = concat!("# Written by ", tool!(), ".");
/// The interface prefix. NetBird skips interfaces starting with `wt` when it gathers ICE
/// candidates, so one daemon never tries to reach its peers through another's tunnel.
pub(crate) const IFACE_PREFIX: &str = "wt-";
/// The first WireGuard port tried for a new network (the default daemon has 51820).
pub(crate) const FIRST_PORT: u16 = 51821;
/// The last WireGuard port tried for a new network.
pub(crate) const LAST_PORT: u16 = 51899;
/// NetBird's own default WireGuard port.
pub(crate) const NETBIRD_DEFAULT_PORT: u16 = 51820;
/// The longest network name: `wt-` plus the name must fit Linux's 15-character interface names.
pub(crate) const MAX_NAME: usize = 12;

/// The systemd unit of a managed network.
pub(crate) fn unit(name: &str) -> String {
    format!("{TOOL}-{name}.service")
}

/// The daemon's state directory (`NB_STATE_DIR`).
pub(crate) fn state_dir(name: &str) -> String {
    format!("{STATE_ROOT}/{name}")
}

/// The daemon's runtime directory, which holds its socket.
pub(crate) fn runtime_dir(name: &str) -> String {
    format!("{RUNTIME_ROOT}/{name}")
}

/// The daemon's control socket, as a `--daemon-addr` value.
pub(crate) fn daemon_addr(name: &str) -> String {
    format!("unix://{}/daemon.sock", runtime_dir(name))
}

/// The daemon's nftables table (`NB_NFTABLES_TABLE`).
pub(crate) fn nft_table(name: &str) -> String {
    format!("{TOOL}-{name}")
}

/// The daemon's WireGuard interface.
pub(crate) fn interface(name: &str) -> String {
    format!("{IFACE_PREFIX}{name}")
}

/// The `netbird` CLI's state directory for logins run as root.
pub(crate) fn root_cli_dir(name: &str) -> String {
    format!("{STATE_ROOT}/_cli/{name}")
}

/// A network's registry file.
pub(crate) fn registry_file(name: &str) -> String {
    format!("{REGISTRY_DIR}/{name}.json")
}

/// Checks a network name: 1 to 12 characters, lowercase letters and digits, starting with a
/// letter, and not `default`.
pub(crate) fn validate(name: &str) -> Result<()> {
    let first_is_letter = name.chars().next().is_some_and(|c| c.is_ascii_lowercase());
    let all_valid = name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    if name.is_empty() || name.len() > MAX_NAME || !first_is_letter || !all_valid {
        return Err(Error::new(format!(
            "'{name}' isn't a usable network name: use 1 to {MAX_NAME} lowercase letters and digits, \
             starting with a letter (the interface becomes {IFACE_PREFIX}<name>, and Linux allows 15 characters)"
        )));
    }
    if name == "default" {
        return Err(Error::new(
            "'default' is too easy to confuse with the machine's own NetBird daemon; pick another name",
        )
        .fix(format!(
            "To manage the machine's own daemon, adopt it under a name: sudo {TOOL} adopt home"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_derive_from_the_tool() {
        assert_eq!(unit("work"), "multibird-work.service");
        assert_eq!(state_dir("work"), "/var/lib/multibird/work");
        assert_eq!(
            daemon_addr("work"),
            "unix:///run/multibird/work/daemon.sock"
        );
        assert_eq!(nft_table("work"), "multibird-work");
        assert_eq!(interface("work"), "wt-work");
        assert_eq!(root_cli_dir("work"), "/var/lib/multibird/_cli/work");
        assert_eq!(registry_file("work"), "/etc/multibird/networks/work.json");
        assert_eq!(UPGRADE_PATH_UNIT, "multibird-netbird-upgrade.path");
        assert_eq!(LOCK_FILE, "/run/multibird/.lock");
        // No network's unit or runtime directory can collide with multibird's own files.
        for n in ["lock", "upgrade", "netbird"] {
            assert_ne!(unit(n), UPGRADE_SERVICE_UNIT);
            assert_ne!(runtime_dir(n), LOCK_FILE);
        }
    }

    #[test]
    fn interface_names_fit_linux() {
        let longest = "a".repeat(MAX_NAME);
        assert!(validate(&longest).is_ok());
        assert!(interface(&longest).len() <= 15);
    }

    #[test]
    fn bad_names_are_refused() {
        for bad in [
            "",
            "Work",
            "1work",
            "work-1",
            "wörk",
            "abcdefghijklm",
            "default",
            "a b",
        ] {
            assert!(validate(bad).is_err(), "{bad:?} should be refused");
        }
        for good in ["work", "home", "a", "corp2", "abcdefghijkl"] {
            assert!(validate(good).is_ok(), "{good:?} should be accepted");
        }
    }

    #[test]
    fn the_default_refusal_says_what_to_do() {
        let text = validate("default").unwrap_err().to_string();
        assert!(text.contains("adopt"), "{text}");
    }
}
