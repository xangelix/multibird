//! Choosing a WireGuard port.

use std::collections::BTreeSet;

use crate::error::{Error, Result};
use crate::names::{FIRST_PORT, LAST_PORT, NETBIRD_DEFAULT_PORT};
use crate::system::Sys;

/// UDP ports something on the machine listens on, from `/proc/net/udp` and `/proc/net/udp6`.
pub(crate) fn bound_udp(sys: &Sys) -> Result<BTreeSet<u16>> {
    let mut ports = BTreeSet::new();
    for file in ["/proc/net/udp", "/proc/net/udp6"] {
        if let Some(text) = sys.read_opt(file)? {
            ports.extend(parse_proc_net(&text));
        }
    }
    Ok(ports)
}

/// The local ports in a `/proc/net/{udp,udp6}` table.
pub(crate) fn parse_proc_net(text: &str) -> impl Iterator<Item = u16> + '_ {
    text.lines().skip(1).filter_map(|line| {
        let local = line.split_whitespace().nth(1)?;
        let (_, port) = local.rsplit_once(':')?;
        u16::from_str_radix(port, 16).ok()
    })
}

/// The first port from 51821 that no network uses and nothing listens on.
pub(crate) fn choose(sys: &Sys, used_by_networks: &BTreeSet<u16>) -> Result<u16> {
    let bound = bound_udp(sys)?;
    (FIRST_PORT..=LAST_PORT)
        .find(|p| *p != NETBIRD_DEFAULT_PORT && !used_by_networks.contains(p) && !bound.contains(p))
        .ok_or_else(|| {
            Error::new(format!(
                "every UDP port from {FIRST_PORT} to {LAST_PORT} is taken by a network or another program"
            ))
            .fix("Pick one yourself with --port <udp port>")
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::fake;

    const UDP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  423: 00000000:CA6C 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 0 2 0000000000000000 0
  510: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   193        0 21 2 0000000000000000 0
";
    const UDP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  423: 00000000000000000000000000000000:CA6D 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 0 2 0000000000000000 0
";

    #[test]
    fn proc_net_is_read() {
        assert_eq!(parse_proc_net(UDP).collect::<Vec<_>>(), [51820, 53]);
        assert_eq!(parse_proc_net(UDP6).collect::<Vec<_>>(), [51821]);
    }

    #[test]
    fn the_first_free_port_is_chosen() {
        let dir = tempfile::tempdir().unwrap();
        let (sys, _) = fake::sys(dir.path(), 0, &[], |_| fake::ok(""));
        sys.write("/proc/net/udp", UDP, 0o444).unwrap();
        sys.write("/proc/net/udp6", UDP6, 0o444).unwrap();
        // 51821 is bound (udp6); 51822 belongs to a network.
        assert_eq!(choose(&sys, &BTreeSet::from([51822])).unwrap(), 51823);
        let all: BTreeSet<u16> = (FIRST_PORT..=LAST_PORT).collect();
        assert!(
            choose(&sys, &all)
                .unwrap_err()
                .to_string()
                .contains("--port")
        );
    }
}
