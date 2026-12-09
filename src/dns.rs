//! Whether NetBird will use systemd-resolved on this machine.
//!
//! NetBird 0.85.0 uses resolved when it runs and either nss-resolve comes before `dns` on
//! the `hosts:` line of `/etc/nsswitch.conf` or `/etc/resolv.conf` names the 127.0.0.53
//! stub (`client/internal/dns/host_unix.go:77-103,165-210`). With resolved, each daemon
//! sets DNS only on its own interface. Without it, every daemon writes the one
//! `/etc/resolv.conf`.

use crate::error::{Error, Result};
use crate::system::{Cmd, Sys};

/// What decides NetBird's DNS manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DnsState {
    /// `systemd-resolved.service` is active.
    pub(crate) resolved_active: bool,
    /// nss-resolve comes before `dns` in `/etc/nsswitch.conf`.
    pub(crate) nss_resolve: bool,
    /// `/etc/resolv.conf` names 127.0.0.53 (or can't be read, which NetBird reads the same way).
    pub(crate) stub: bool,
    /// Where `/etc/resolv.conf` points, if it is a symlink.
    pub(crate) resolv_conf_target: Option<String>,
}

impl DnsState {
    /// NetBird will use resolved.
    pub(crate) fn uses_resolved(&self) -> bool {
        self.resolved_active && (self.nss_resolve || self.stub)
    }
}

/// Reads the machine's DNS setup.
pub(crate) fn state(sys: &Sys) -> Result<DnsState> {
    let active = sys.run(&Cmd::new(
        "systemctl",
        ["is-active", "--quiet", "systemd-resolved.service"],
    ))?;
    let nss = sys
        .read_opt("/etc/nsswitch.conf")?
        .is_some_and(|t| nss_resolve_ahead(&t));
    let stub = match sys.read_opt("/etc/resolv.conf") {
        Ok(Some(t)) => names_stub(&t),
        Ok(None) | Err(_) => true,
    };
    Ok(DnsState {
        resolved_active: active.success(),
        nss_resolve: nss,
        stub,
        resolv_conf_target: sys.read_link("/etc/resolv.conf"),
    })
}

/// Refuses a machine whose NetBird daemons would share `/etc/resolv.conf`.
pub(crate) fn require_resolved(sys: &Sys) -> Result<()> {
    let s = state(sys)?;
    if s.uses_resolved() {
        return Ok(());
    }
    Err(refusal(&s))
}

/// The refusal, with the switch to resolved.
pub(crate) fn refusal(s: &DnsState) -> Error {
    let why = if s.resolved_active {
        format!(
            "systemd-resolved runs, but the machine doesn't use it: /etc/resolv.conf is {} and /etc/nsswitch.conf doesn't send lookups to it",
            s.resolv_conf_target
                .as_deref()
                .map_or_else(|| "a plain file".to_owned(), |t| format!("a link to {t}"))
        )
    } else {
        "systemd-resolved isn't running".to_owned()
    };
    Error::new(format!(
        "several NetBird daemons need systemd-resolved for DNS, and {why}. Without it they'd all rewrite /etc/resolv.conf"
    ))
    .fix("Switch once (NetBird puts the original resolv.conf back on 'down'):")
    .fix("  netbird down")
    .fix("  sudo systemctl enable --now systemd-resolved")
    .fix("  sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf")
    .fix("  sudo systemctl restart NetworkManager     # only if NetworkManager runs the network")
    .fix("  netbird up")
    .fix("Then run this again.")
}

/// NetBird's reading of `/etc/nsswitch.conf`: `resolve` before `dns` on the `hosts:` line.
pub(crate) fn nss_resolve_ahead(text: &str) -> bool {
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut fields = line.split_whitespace();
        if fields.next() != Some("hosts:") {
            continue;
        }
        for module in fields {
            match module {
                "dns" => return false,
                "resolve" => return true,
                _ => {}
            }
        }
    }
    false
}

/// Whether a resolv.conf names the 127.0.0.53 stub.
pub(crate) fn names_stub(text: &str) -> bool {
    text.lines().any(|l| {
        let mut f = l.split_whitespace();
        f.next() == Some("nameserver") && f.next() == Some("127.0.0.53")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::fake;

    #[test]
    fn nsswitch_like_netbird() {
        assert!(nss_resolve_ahead(
            "hosts: mymachines resolve [!UNAVAIL=return] files myhostname dns\n"
        ));
        assert!(!nss_resolve_ahead("hosts: files dns resolve\n"));
        assert!(!nss_resolve_ahead("# hosts: resolve\nhosts: files dns\n"));
        assert!(!nss_resolve_ahead("passwd: files\n"));
    }

    #[test]
    fn stub_lines() {
        assert!(names_stub(
            "# generated\nnameserver 127.0.0.53\noptions edns0 trust-ad\n"
        ));
        assert!(!names_stub("nameserver 1.1.1.1\n"));
    }

    fn machine(
        resolved: bool,
        resolv: Option<&str>,
        nss: &str,
    ) -> (tempfile::TempDir, crate::system::Sys) {
        let dir = tempfile::tempdir().unwrap();
        let (sys, _) = fake::sys(dir.path(), 0, &[], move |c| {
            if c.args.first().map(String::as_str) == Some("is-active") {
                if resolved {
                    fake::ok("")
                } else {
                    fake::fail(3, "")
                }
            } else {
                fake::ok("")
            }
        });
        if let Some(r) = resolv {
            sys.write("/etc/resolv.conf", r, 0o644).unwrap();
        }
        sys.write("/etc/nsswitch.conf", nss, 0o644).unwrap();
        (dir, sys)
    }

    #[test]
    fn resolved_with_the_stub_passes() {
        let (_d, sys) = machine(true, Some("nameserver 127.0.0.53\n"), "hosts: files dns\n");
        assert!(require_resolved(&sys).is_ok());
    }

    #[test]
    fn resolved_through_nss_passes() {
        let (_d, sys) = machine(
            true,
            Some("nameserver 192.168.1.1\n"),
            "hosts: files resolve dns\n",
        );
        assert!(require_resolved(&sys).is_ok());
    }

    #[test]
    fn a_plain_resolv_conf_is_refused_with_the_switch() {
        let (_d, sys) = machine(true, Some("nameserver 192.168.1.1\n"), "hosts: files dns\n");
        let e = require_resolved(&sys).unwrap_err().to_string();
        assert!(e.contains("a plain file"), "{e}");
        assert!(
            e.contains("ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf"),
            "{e}"
        );
    }

    #[test]
    fn no_resolved_is_refused() {
        let (_d, sys) = machine(false, Some("nameserver 127.0.0.53\n"), "hosts: resolve\n");
        let e = require_resolved(&sys).unwrap_err().to_string();
        assert!(e.contains("systemd-resolved isn't running"), "{e}");
    }

    #[test]
    fn an_unreadable_resolv_conf_counts_as_the_stub() {
        let (_d, sys) = machine(true, None, "hosts: files dns\n");
        assert!(state(&sys).unwrap().stub);
    }
}
