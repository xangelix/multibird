//! The systemd units multibird writes.

use crate::error::{Error, Result};
use crate::names::{self, MARKER, TOOL, UPGRADE_SERVICE_UNIT};
use crate::registry::Network;

/// Checks that a path can go into a unit file as it is (no quoting needed).
pub(crate) fn check_unit_path(what: &str, path: &str) -> Result<()> {
    let ok = path.starts_with('/')
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+'));
    if ok {
        Ok(())
    } else {
        Err(Error::new(format!(
            "{what} is at '{path}', a path {TOOL} won't put into a systemd unit (letters, digits and / . _ - + only)"
        ))
        .fix(format!("Install it under a plain path, such as /usr/local/bin/{}", path.rsplit('/').next().unwrap_or(""))))
    }
}

/// A managed network's daemon unit.
pub(crate) fn daemon(net: &Network) -> String {
    let name = &net.name;
    let mut exec = format!(
        "{} service run --daemon-addr {} --log-file console",
        net.netbird, net.daemon_addr
    );
    if let Some(g) = &net.allow_group {
        exec.push_str(" --allow-group ");
        exec.push_str(g);
    }
    let runtime = names::runtime_dir(name);
    let runtime_rel = runtime.trim_start_matches("/run/");
    let state_rel = net.state_dir.trim_start_matches("/var/lib/");
    format!(
        "{MARKER} `{TOOL} add {name} --url …` rewrites it.
# The NetBird daemon for the \"{name}\" network: its own state, socket, interface ({iface})
# and nftables table keep it apart from the machine's other NetBird daemons.
[Unit]
Description=NetBird client for the \"{name}\" network ({TOOL})
Documentation=https://github.com/xangelix/{TOOL}
After=network-online.target systemd-resolved.service NetworkManager.service
Wants=network-online.target

[Service]
Type=simple
Environment=NB_STATE_DIR={state}
# Without a table of its own, each daemon deletes the other's firewall rules when it starts.
Environment=NB_NFTABLES_TABLE={table}
# Every daemon would otherwise rewrite the one /etc/ssh/ssh_config.d/99-netbird.conf.
Environment=NB_DISABLE_SSH_CONFIG=true
# `netbird debug bundle` reads this unit's journal.
Environment=SYSTEMD_UNIT={unit}
ExecStart={exec}
Restart=on-failure
RestartSec=5
TimeoutStopSec=15
RuntimeDirectory={runtime_rel}
RuntimeDirectoryMode=0755
StateDirectory={state_rel}
StateDirectoryMode=0700

# NetBird's own netbird@.service sandboxing, plus the address-family and architecture limits.
LockPersonality=yes
MemoryDenyWriteExecute=yes
NoNewPrivileges=yes
PrivateMounts=yes
PrivateTmp=yes
ProtectClock=yes
ProtectControlGroups=yes
ProtectHome=yes
ProtectHostname=yes
ProtectKernelLogs=yes
# Kernel WireGuard and the rp_filter sysctls.
ProtectKernelModules=no
ProtectKernelTunables=no
ProtectSystem=yes
RemoveIPC=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
",
        iface = net.interface,
        state = net.state_dir,
        table = net.nft_table,
        unit = net.unit,
    )
}

/// The path unit that watches the `netbird` binaries the daemons run.
pub(crate) fn upgrade_path(binaries: &[String]) -> String {
    let mut watch = String::new();
    for b in binaries {
        watch.push_str("PathChanged=");
        watch.push_str(b);
        watch.push('\n');
    }
    format!(
        "{MARKER} It goes away with the last network.
# Restarts the NetBird daemons {TOOL} knows when a netbird binary changes (a package upgrade).
[Unit]
Description=Watch NetBird's binary for upgrades ({TOOL})

[Path]
{watch}Unit={UPGRADE_SERVICE_UNIT}

[Install]
WantedBy=paths.target
"
    )
}

/// The service the path unit starts.
pub(crate) fn upgrade_service(exe: &str) -> String {
    format!(
        "{MARKER} It goes away with the last network.
[Unit]
Description=Restart NetBird daemons still running a replaced binary ({TOOL})

[Service]
Type=oneshot
ExecStart={exe} restart --stale
"
    )
}

/// Whether a unit file was written by multibird.
pub(crate) fn is_ours(text: &str) -> bool {
    text.starts_with(MARKER)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_daemon_unit_separates_everything() {
        let net = Network::managed("work", "https://n:443", 51821, "/usr/bin/netbird");
        let u = daemon(&net);
        assert!(is_ours(&u));
        for line in [
            "Environment=NB_STATE_DIR=/var/lib/multibird/work",
            "Environment=NB_NFTABLES_TABLE=multibird-work",
            "Environment=NB_DISABLE_SSH_CONFIG=true",
            "Environment=SYSTEMD_UNIT=multibird-work.service",
            "ExecStart=/usr/bin/netbird service run --daemon-addr unix:///run/multibird/work/daemon.sock --log-file console",
            "RuntimeDirectory=multibird/work",
            "StateDirectory=multibird/work",
            "StateDirectoryMode=0700",
            "WantedBy=multi-user.target",
        ] {
            assert!(u.lines().any(|l| l == line), "missing {line}");
        }
        assert!(
            !u.contains("NB_DAEMON_ADDR"),
            "an environment variable would override the flag"
        );
        assert!(!u.contains("EBPF"), "the eBPF proxy is gone in 0.85");
    }

    #[test]
    fn allow_group_goes_on_the_command_line() {
        let mut net = Network::managed("work", "https://n:443", 51821, "/usr/bin/netbird");
        net.allow_group = Some("netbird".into());
        assert!(daemon(&net).contains("--log-file console --allow-group netbird\n"));
    }

    #[test]
    fn upgrade_units() {
        let p = upgrade_path(&["/opt/nb/netbird".to_owned(), "/usr/bin/netbird".to_owned()]);
        assert!(p.contains("PathChanged=/opt/nb/netbird\n"));
        assert!(p.contains("PathChanged=/usr/bin/netbird\n"));
        assert!(p.contains("Unit=multibird-netbird-upgrade.service\n"));
        assert!(
            upgrade_service("/usr/local/bin/multibird")
                .contains("ExecStart=/usr/local/bin/multibird restart --stale\n")
        );
    }

    #[test]
    fn odd_paths_are_refused() {
        assert!(check_unit_path("netbird", "/usr/bin/netbird").is_ok());
        assert!(check_unit_path("netbird", "/opt/net bird/netbird").is_err());
        assert!(check_unit_path("netbird", "relative/netbird").is_err());
        assert!(check_unit_path("netbird", "/usr/bin/net%bird").is_err());
    }
}
