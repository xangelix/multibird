//! Reading the machine's nftables ruleset (`nft -j list ruleset`).
//!
//! Each NetBird daemon adds `iifname <its interface> counter accept` to the machine's own
//! filter chains, but every daemon tags that rule the same way: a daemon that starts or
//! stops deletes every daemon's copy, and a daemon adds its own only when no copy is there
//! (NetBird 0.85.0, `client/firewall/nftables/family_linux.go:166-170,192-197`,
//! `chains_linux.go:388-406,491-531`). So with two daemons or more it lets one interface in,
//! usually the last daemon's to start; after a firewall reload, every daemon puts its copy
//! back at the same moment, and one or more get in until the next start or stop
//! (`external_chain_monitor_linux.go`). On a machine whose input chain drops by default,
//! only the machine's own firewall configuration can let every NetBird interface in for
//! good, so with two NetBird interfaces or more a rule of exactly NetBird's form doesn't
//! count: a warning too many, never an "ok" that the next restart takes back.

use serde_json::Value;

use crate::system::{Cmd, Sys};

/// A base chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Chain {
    /// `ip`, `ip6`, `inet`, …
    pub(crate) family: String,
    /// Its table.
    pub(crate) table: String,
    /// Its name.
    pub(crate) name: String,
    /// `filter`, `nat`, `route`.
    pub(crate) kind: String,
    /// `input`, `forward`, … (empty for regular chains).
    pub(crate) hook: String,
    /// `accept` or `drop` (empty for regular chains).
    pub(crate) policy: String,
}

/// A rule, reduced to what multibird looks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rule {
    /// Its family.
    pub(crate) family: String,
    /// Its table.
    pub(crate) table: String,
    /// Its chain.
    pub(crate) chain: String,
    /// The interface names an `iifname`/`iif` match accepts (`*` wildcards kept).
    pub(crate) iifnames: Vec<String>,
    /// Whether the rule accepts.
    pub(crate) accepts: bool,
    /// Whether it has exactly the form of NetBird's own accept rule: `iifname "<one name>"
    /// counter accept` and no comment. NetBird tags its rule with raw bytes, not nftables'
    /// comment format, so `nft` lists it without a comment.
    pub(crate) netbirds: bool,
}

/// The ruleset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Ruleset {
    /// `(family, name)` of every table.
    pub(crate) tables: Vec<(String, String)>,
    /// Every chain.
    pub(crate) chains: Vec<Chain>,
    /// Every rule.
    pub(crate) rules: Vec<Rule>,
}

/// Reads the ruleset; `None` when `nft` is missing or refuses (it needs root).
pub(crate) fn read(sys: &Sys) -> Option<Ruleset> {
    let out = sys.run(&Cmd::new("nft", ["-j", "list", "ruleset"])).ok()?;
    if !out.success() {
        return None;
    }
    parse(&out.stdout)
}

/// Parses `nft -j list ruleset`.
pub(crate) fn parse(text: &str) -> Option<Ruleset> {
    let v: Value = serde_json::from_str(text).ok()?;
    let items = v.get("nftables")?.as_array()?;
    let s = |o: &Value, k: &str| o.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    let mut rs = Ruleset::default();
    for item in items {
        if let Some(t) = item.get("table") {
            rs.tables.push((s(t, "family"), s(t, "name")));
        } else if let Some(c) = item.get("chain") {
            rs.chains.push(Chain {
                family: s(c, "family"),
                table: s(c, "table"),
                name: s(c, "name"),
                kind: s(c, "type"),
                hook: s(c, "hook"),
                policy: s(c, "policy"),
            });
        } else if let Some(r) = item.get("rule") {
            let exprs = r
                .get("expr")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let netbirds = r.get("comment").is_none()
                && matches!(exprs.as_slice(), [name, counter, verdict]
                    if one_iifname(name) && counter.get("counter").is_some() && verdict.get("accept").is_some());
            let mut iifnames = Vec::new();
            let mut accepts = false;
            for e in &exprs {
                if e.get("accept").is_some() {
                    accepts = true;
                }
                let Some(m) = e.get("match") else { continue };
                let key = m
                    .get("left")
                    .and_then(|l| l.get("meta"))
                    .and_then(|meta| meta.get("key"))
                    .and_then(Value::as_str);
                if !matches!(key, Some("iifname" | "iif"))
                    || m.get("op").and_then(Value::as_str) != Some("==")
                {
                    continue;
                }
                match m.get("right") {
                    Some(Value::String(name)) => iifnames.push(name.clone()),
                    Some(right) => {
                        if let Some(set) = right.get("set").and_then(Value::as_array) {
                            iifnames
                                .extend(set.iter().filter_map(Value::as_str).map(str::to_owned));
                        }
                    }
                    None => {}
                }
            }
            rs.rules.push(Rule {
                family: s(r, "family"),
                table: s(r, "table"),
                chain: s(r, "chain"),
                iifnames,
                accepts,
                netbirds,
            });
        }
    }
    Some(rs)
}

/// `iifname == "<one name>"`, as NetBird writes it.
fn one_iifname(e: &Value) -> bool {
    e.get("match").is_some_and(|m| {
        m.get("op").and_then(Value::as_str) == Some("==")
            && m.get("left")
                .and_then(|l| l.get("meta"))
                .and_then(|meta| meta.get("key"))
                .and_then(Value::as_str)
                == Some("iifname")
            && m.get("right").is_some_and(Value::is_string)
    })
}

/// Tables iptables manages; NetBird adds per-interface rules to those, which don't clash.
fn is_iptables_table(family: &str, table: &str) -> bool {
    matches!(family, "ip" | "ip6")
        && matches!(table, "filter" | "nat" | "mangle" | "raw" | "security")
}

impl Ruleset {
    /// Whether a table exists.
    pub(crate) fn has_table(&self, family: &str, name: &str) -> bool {
        self.tables.iter().any(|(f, n)| f == family && n == name)
    }

    /// The machine's own input chains that drop by default: not a NetBird table, not
    /// firewalld's (it trusts NetBird interfaces by zone), not an iptables table.
    pub(crate) fn host_drop_chains(&self, netbird_tables: &[String]) -> Vec<&Chain> {
        self.chains
            .iter()
            .filter(|c| {
                c.kind == "filter"
                    && c.hook == "input"
                    && c.policy == "drop"
                    && c.table != "firewalld"
                    && !netbird_tables.contains(&c.table)
                    && !is_iptables_table(&c.family, &c.table)
            })
            .collect()
    }

    /// The interfaces no accepting rule in this chain lets in for good. With two interfaces
    /// or more, a rule of exactly NetBird's own form doesn't count (see the module docs);
    /// with one, it is that daemon's own and comes back whenever it starts.
    pub(crate) fn uncovered<'a>(&self, chain: &Chain, ifaces: &'a [String]) -> Vec<&'a str> {
        let shared = ifaces.len() > 1;
        ifaces
            .iter()
            .filter(|i| !self.lets_in(chain, i, shared))
            .map(String::as_str)
            .collect()
    }

    /// Of the interfaces [`Ruleset::uncovered`] names, those a rule of NetBird's own form
    /// lets in right now.
    pub(crate) fn held_by_netbird<'a>(&self, chain: &Chain, ifaces: &'a [String]) -> Vec<&'a str> {
        self.uncovered(chain, ifaces)
            .into_iter()
            .filter(|i| self.lets_in(chain, i, false))
            .collect()
    }

    fn lets_in(&self, chain: &Chain, iface: &str, skip_netbirds: bool) -> bool {
        self.rules.iter().any(|r| {
            r.family == chain.family
                && r.table == chain.table
                && r.chain == chain.name
                && r.accepts
                && !(skip_netbirds && r.netbirds)
                && r.iifnames.iter().any(|n| name_matches(n, iface))
        })
    }

    /// NetBird's iptables chains (a daemon on the iptables backend, seen through iptables-nft).
    pub(crate) fn iptables_netbird_chains(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .chains
            .iter()
            .filter(|c| c.name.starts_with("NETBIRD-"))
            .map(|c| format!("{} {} {}", c.family, c.table, c.name))
            .collect();
        v.dedup();
        v
    }
}

/// An nftables interface name pattern (`wt*`) against a name.
fn name_matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => pattern == name,
    }
}

/// The rule that lets every NetBird interface in.
pub(crate) fn accept_rule(ifaces: &[String]) -> String {
    let list: Vec<String> = ifaces.iter().map(|i| format!("\"{i}\"")).collect();
    if list.len() == 1 {
        format!("iifname {} accept", list[0])
    } else {
        format!("iifname {{ {} }} accept", list.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULESET: &str = r#"{"nftables": [
      {"metainfo": {"version": "1.1.5", "json_schema_version": 1}},
      {"table": {"family": "inet", "name": "filter", "handle": 1}},
      {"chain": {"family": "inet", "table": "filter", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
      {"chain": {"family": "inet", "table": "filter", "name": "forward", "handle": 2, "type": "filter", "hook": "forward", "prio": 0, "policy": "drop"}},
      {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 12, "expr": [
        {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "wt-work"}}, {"counter": {"packets": 3, "bytes": 252}}, {"accept": null}]}},
      {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 4, "expr": [
        {"match": {"op": "==", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}}, {"accept": null}]}},
      {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 9, "expr": [
        {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "wt0"}}, {"accept": null}]}},
      {"table": {"family": "ip", "name": "netbird", "handle": 3}},
      {"chain": {"family": "ip", "table": "netbird", "name": "netbird-acl-input-rules", "handle": 1}},
      {"chain": {"family": "ip", "table": "netbird", "name": "netbird-acl-input", "handle": 2, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
      {"table": {"family": "ip", "name": "multibird-work", "handle": 4}},
      {"table": {"family": "ip", "name": "filter", "handle": 5}},
      {"chain": {"family": "ip", "table": "filter", "name": "INPUT", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
      {"chain": {"family": "ip", "table": "filter", "name": "NETBIRD-ACL-INPUT", "handle": 2}}
    ]}"#;

    #[test]
    fn the_machines_drop_chain_and_what_it_lets_in() {
        let rs = parse(RULESET).unwrap();
        assert!(rs.has_table("ip", "multibird-work"));
        assert!(!rs.has_table("ip6", "multibird-work"));
        let tables = vec!["netbird".to_owned(), "multibird-work".to_owned()];
        let drops = rs.host_drop_chains(&tables);
        assert_eq!(drops.len(), 1, "{drops:?}");
        assert_eq!(
            (drops[0].table.as_str(), drops[0].name.as_str()),
            ("filter", "input")
        );
        let ifaces = vec!["wt0".to_owned(), "wt-work".to_owned()];
        // wt0 by the machine's own rule; wt-work only by NetBird's, which doesn't count.
        assert_eq!(rs.uncovered(drops[0], &ifaces), ["wt-work"]);
        assert_eq!(rs.held_by_netbird(drops[0], &ifaces), ["wt-work"]);
        assert_eq!(
            rs.iptables_netbird_chains(),
            ["ip filter NETBIRD-ACL-INPUT"]
        );
    }

    #[test]
    fn sets_and_wildcards_cover_interfaces() {
        let mut rs = parse(RULESET).unwrap();
        let ifaces = vec!["wt0".to_owned(), "wt-work".to_owned()];
        rs.rules.push(Rule {
            family: "inet".into(),
            table: "filter".into(),
            chain: "input".into(),
            iifnames: vec!["wt*".into()],
            accepts: true,
            netbirds: false,
        });
        let chain = rs.host_drop_chains(&[])[0].clone();
        assert_eq!(rs.uncovered(&chain, &ifaces), Vec::<&str>::new());
        let set = parse(&RULESET.replace(
            r#""right": "wt0""#,
            r#""right": {"set": ["wt0", "wt-work"]}"#,
        ))
        .unwrap();
        let chain = set.host_drop_chains(&[])[0].clone();
        assert_eq!(set.uncovered(&chain, &ifaces), Vec::<&str>::new());
    }

    #[test]
    fn netbirds_own_rule_counts_for_one_daemon_only() {
        let rs = parse(RULESET).unwrap();
        let chain = rs.host_drop_chains(&[])[0].clone();
        let flags: Vec<(String, bool)> = rs
            .rules
            .iter()
            .filter(|r| r.chain == "input")
            .map(|r| (r.iifnames.join(","), r.netbirds))
            .collect();
        assert_eq!(
            flags,
            [
                ("wt-work".into(), true),
                (String::new(), false),
                ("wt0".into(), false)
            ]
        );
        // One daemon: its own rule comes back whenever it starts.
        assert_eq!(
            rs.uncovered(&chain, &["wt-work".to_owned()]),
            Vec::<&str>::new()
        );
        // Two: NetBird's rules alone are no cover, even for both at once (after a reload).
        let both = parse(&RULESET.replace(r#"{"accept": null}]}},
      {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 4"#, r#"{"accept": null}]}},
      {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 13, "expr": [
        {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "wt-lab"}}, {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]}},
      {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 4"#))
        .unwrap();
        let two = vec!["wt-lab".to_owned(), "wt-work".to_owned()];
        assert_eq!(both.uncovered(&chain, &two), ["wt-lab", "wt-work"]);
        assert_eq!(both.held_by_netbird(&chain, &two), ["wt-lab", "wt-work"]);
        // The same form with a comment, with a set, or with one more match is the machine's own.
        for (from, to) in [
            (
                r#""handle": 12, "expr""#,
                r#""handle": 12, "comment": "NetBird", "expr""#,
            ),
            (r#""right": "wt-work""#, r#""right": {"set": ["wt-work"]}"#),
            (
                r#"{"counter": {"packets": 3, "bytes": 252}}"#,
                r#"{"match": {"op": "==", "left": {"ct": {"key": "state"}}, "right": ["new"]}}, {"counter": {"packets": 3, "bytes": 252}}"#,
            ),
        ] {
            let own = parse(&RULESET.replacen(from, to, 1)).unwrap();
            let ifaces = vec!["wt0".to_owned(), "wt-work".to_owned()];
            assert_eq!(own.uncovered(&chain, &ifaces), Vec::<&str>::new(), "{to}");
            assert!(own.rules.iter().all(|r| !r.netbirds), "{to}");
        }
    }

    #[test]
    fn the_rule_to_add() {
        assert_eq!(
            accept_rule(&["wt0".into(), "wt-work".into()]),
            r#"iifname { "wt0", "wt-work" } accept"#
        );
        assert_eq!(
            accept_rule(&["wt-work".into()]),
            r#"iifname "wt-work" accept"#
        );
    }

    #[test]
    fn junk_is_not_a_ruleset() {
        assert_eq!(parse("not json"), None);
        assert_eq!(parse("{}"), None);
    }
}
