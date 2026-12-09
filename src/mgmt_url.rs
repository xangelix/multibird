//! Management URLs: `https://host[:port]`, as NetBird reads them.

use crate::error::{Error, Result};

/// A management server's address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MgmtUrl {
    /// `https` or `http`.
    pub(crate) scheme: String,
    /// The host name or address (IPv6 in brackets).
    pub(crate) host: String,
    /// The port; the scheme's default when the URL had none, as NetBird fills it in.
    pub(crate) port: u16,
}

impl MgmtUrl {
    /// Parses and checks a management URL. Only a scheme, a host and a port are allowed:
    /// NetBird dials the host and port and ignores the rest.
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        let bad = |why: &str| {
            Error::new(format!("'{raw}' isn't a management URL: {why}")).fix(
                "Give the server's address, like https://net.example.com (port 443 is assumed)",
            )
        };
        let (scheme, rest) = raw
            .split_once("://")
            .ok_or_else(|| bad("it has no https://"))?;
        let scheme = scheme.to_ascii_lowercase();
        if scheme != "https" && scheme != "http" {
            return Err(bad("use https:// (or http:// for a test server)"));
        }
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.contains(['/', '?', '#', '@']) {
            return Err(bad("it may only have a host and a port"));
        }
        let (host, port) = if let Some(after) = rest.strip_prefix('[') {
            let (h, tail) = after
                .split_once(']')
                .ok_or_else(|| bad("an unclosed [ in the host"))?;
            if h.is_empty()
                || !h
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
            {
                return Err(bad("the IPv6 address isn't valid"));
            }
            let port = match tail {
                "" => None,
                t => Some(
                    t.strip_prefix(':')
                        .ok_or_else(|| bad("junk after the IPv6 address"))?,
                ),
            };
            (format!("[{h}]"), port)
        } else {
            match rest.rsplit_once(':') {
                Some((h, p)) => (h.to_owned(), Some(p)),
                None => (rest.to_owned(), None),
            }
        };
        if !host.starts_with('[') {
            let label_ok = |l: &str| {
                !l.is_empty()
                    && l.len() <= 63
                    && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                    && !l.starts_with('-')
                    && !l.ends_with('-')
            };
            if host.is_empty() || host.len() > 253 || !host.split('.').all(label_ok) {
                return Err(bad("the host name isn't valid"));
            }
        }
        let port = match port {
            None => {
                if scheme == "https" {
                    443
                } else {
                    80
                }
            }
            Some(p) => match p.parse::<u16>() {
                Ok(n) if n > 0 => n,
                _ => return Err(bad("the port isn't a number from 1 to 65535")),
            },
        };
        Ok(Self {
            scheme,
            host: host.to_ascii_lowercase(),
            port,
        })
    }

    /// `host:port`, as Go's `url.URL` keeps it.
    pub(crate) fn host_port(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// The canonical form, `scheme://host:port`.
    pub(crate) fn canonical(&self) -> String {
        format!("{}://{}", self.scheme, self.host_port())
    }
}

/// Whether two URLs (as NetBird reports them) name the same server.
pub(crate) fn same_server(a: &str, b: &str) -> bool {
    match (MgmtUrl::parse(a), MgmtUrl::parse(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a
            .trim_end_matches('/')
            .eq_ignore_ascii_case(b.trim_end_matches('/')),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_default_like_netbird() {
        let u = MgmtUrl::parse("https://Net.Example.com").unwrap();
        assert_eq!(u.canonical(), "https://net.example.com:443");
        assert_eq!(
            MgmtUrl::parse("http://lab:8080/").unwrap().canonical(),
            "http://lab:8080"
        );
        assert_eq!(MgmtUrl::parse("http://lab").unwrap().port, 80);
        assert_eq!(
            MgmtUrl::parse("https://[2001:db8::1]:33073")
                .unwrap()
                .canonical(),
            "https://[2001:db8::1]:33073"
        );
        assert_eq!(MgmtUrl::parse("https://[2001:db8::1]").unwrap().port, 443);
    }

    #[test]
    fn anything_else_is_refused() {
        for bad in [
            "net.example.com",
            "ftp://net.example.com",
            "https://",
            "https://net.example.com/path",
            "https://user@net.example.com",
            "https://net.example.com:0",
            "https://net.example.com:99999",
            "https://net..example.com",
            "https://-net.example.com",
            "https://[zz::1]",
            "https://[2001:db8::1",
            "https://net example.com",
        ] {
            let e = MgmtUrl::parse(bad);
            assert!(e.is_err(), "{bad} should be refused");
            assert!(
                e.unwrap_err()
                    .to_string()
                    .contains("https://net.example.com")
            );
        }
    }

    #[test]
    fn same_server_ignores_spelling() {
        assert!(same_server(
            "https://net.example.com",
            "https://NET.example.com:443/"
        ));
        assert!(!same_server(
            "https://net.example.com",
            "https://net.example.com:8443"
        ));
        assert!(!same_server(
            "https://a.example.com",
            "https://b.example.com"
        ));
    }
}
