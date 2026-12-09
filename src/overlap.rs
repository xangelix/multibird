//! Clashes between connected networks: address ranges, peer DNS domains, match-all DNS.

use std::net::Ipv4Addr;

use crate::netbird::Status;

/// An IPv4 prefix, like `100.90.0.0/16`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Prefix {
    addr: u32,
    len: u8,
}

impl Prefix {
    /// Parses `a.b.c.d/len` (the address may have host bits set, as NetBird reports it).
    pub(crate) fn parse(s: &str) -> Option<Self> {
        let (a, l) = s.trim().split_once('/')?;
        let addr: Ipv4Addr = a.parse().ok()?;
        let len: u8 = l.parse().ok()?;
        (len <= 32).then_some(Self {
            addr: u32::from(addr),
            len,
        })
    }

    fn network(self, len: u8) -> u32 {
        if len == 0 {
            0
        } else {
            self.addr >> (32 - u32::from(len))
        }
    }

    /// Whether two prefixes share any address.
    pub(crate) fn overlaps(self, other: Self) -> bool {
        let len = self.len.min(other.len);
        self.network(len) == other.network(len)
    }

    /// The prefix with host bits cleared, for messages.
    pub(crate) fn display(self) -> String {
        let mask = if self.len == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(self.len))
        };
        format!("{}/{}", Ipv4Addr::from(self.addr & mask), self.len)
    }
}

/// A clash between two networks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Clash {
    /// Their address ranges overlap: both break.
    Ranges {
        /// The other network.
        other: String,
        /// This network's range.
        mine: String,
        /// The other network's range.
        theirs: String,
    },
    /// They name peers under the same domain: names resolve on either network.
    Domain {
        /// The other network.
        other: String,
        /// The shared domain.
        domain: String,
    },
    /// Both send every DNS query to their own servers.
    MatchAllDns {
        /// The other network.
        other: String,
    },
}

/// The clashes between one connected network and the others.
pub(crate) fn clashes(mine: &Status, others: &[(String, Status)]) -> Vec<Clash> {
    let mut v = Vec::new();
    let my_prefix = Prefix::parse(&mine.netbird_ip);
    for (name, st) in others {
        if !st.connected() {
            continue;
        }
        if let (Some(a), Some(b)) = (my_prefix, Prefix::parse(&st.netbird_ip))
            && a.overlaps(b)
        {
            v.push(Clash::Ranges {
                other: name.clone(),
                mine: a.display(),
                theirs: b.display(),
            });
        }
        if let (Some(a), Some(b)) = (mine.dns_domain(), st.dns_domain())
            && a.eq_ignore_ascii_case(b)
        {
            v.push(Clash::Domain {
                other: name.clone(),
                domain: a.to_ascii_lowercase(),
            });
        }
        if mine.has_match_all_dns() && st.has_match_all_dns() {
            v.push(Clash::MatchAllDns {
                other: name.clone(),
            });
        }
    }
    v
}

impl Clash {
    /// What it means and what to change, as lines.
    pub(crate) fn explain(&self, me: &str) -> Vec<String> {
        match self {
            Clash::Ranges { other, mine, theirs } => vec![
                format!("'{me}' ({mine}) and '{other}' ({theirs}) use overlapping address ranges, which breaks both."),
                "Give one network another range: in its dashboard, Settings > Networks > Network Range (every peer of that network gets a new address).".to_owned(),
            ],
            Clash::Domain { other, domain } => vec![
                format!("'{me}' and '{other}' both name their peers under '{domain}', so a name can resolve on either network."),
                "Give one network a DNS domain of its own: Settings > Networks > DNS Domain (something like corp.internal).".to_owned(),
            ],
            Clash::MatchAllDns { other } => vec![
                format!("'{me}' and '{other}' both send every DNS query to their own servers, so each query goes to both."),
                "Limit one network's nameservers to its own domains: in its dashboard, DNS > Nameservers > Match domains.".to_owned(),
            ],
        }
    }

    /// Whether the clash breaks the networks (rather than only confusing names).
    pub(crate) fn is_fatal(&self) -> bool {
        matches!(self, Clash::Ranges { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(ip: &str, fqdn: &str, match_all: bool) -> Status {
        let mut s = Status {
            state: "Connected".into(),
            netbird_ip: ip.into(),
            fqdn: fqdn.into(),
            ..Status::default()
        };
        if match_all {
            s.dns_servers.push(crate::netbird::NsGroup {
                servers: vec!["1.1.1.1:53".into()],
                domains: vec![],
                enabled: true,
            });
        }
        s
    }

    #[test]
    fn prefixes() {
        let a = Prefix::parse("100.90.1.2/16").unwrap();
        assert_eq!(a.display(), "100.90.0.0/16");
        assert!(a.overlaps(Prefix::parse("100.90.200.1/16").unwrap()));
        assert!(
            a.overlaps(Prefix::parse("100.64.0.1/10").unwrap()),
            "a /10 holding the /16"
        );
        assert!(!a.overlaps(Prefix::parse("100.91.0.1/16").unwrap()));
        assert!(Prefix::parse("0.0.0.0/0").unwrap().overlaps(a));
        assert_eq!(Prefix::parse("100.90.1.2"), None);
        assert_eq!(Prefix::parse("100.90.1.2/33"), None);
        assert_eq!(Prefix::parse(""), None);
    }

    #[test]
    fn clashes_between_connected_networks() {
        let me = st("100.90.1.2/16", "laptop.netbird.selfhosted", true);
        let others = vec![
            (
                "home".to_owned(),
                st("100.90.7.7/16", "laptop.netbird.selfhosted", true),
            ),
            (
                "lab".to_owned(),
                st("100.70.0.5/16", "laptop.lab.internal", false),
            ),
            (
                "off".to_owned(),
                Status {
                    state: "Idle".into(),
                    netbird_ip: "100.90.0.1/16".into(),
                    ..Status::default()
                },
            ),
        ];
        let c = clashes(&me, &others);
        assert_eq!(
            c,
            [
                Clash::Ranges {
                    other: "home".into(),
                    mine: "100.90.0.0/16".into(),
                    theirs: "100.90.0.0/16".into()
                },
                Clash::Domain {
                    other: "home".into(),
                    domain: "netbird.selfhosted".into()
                },
                Clash::MatchAllDns {
                    other: "home".into()
                },
            ]
        );
        assert!(c[0].is_fatal() && !c[1].is_fatal());
        assert!(c[0].explain("work")[1].contains("Network Range"));
        assert!(c[1].explain("work")[1].contains("DNS Domain"));
    }
}
