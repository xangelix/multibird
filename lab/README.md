# The integration lab

`lab.py` builds a small world and runs multibird in it:

- **Two NetBird networks, `alpha` and `beta`:** two self-hosted NetBird 0.85.0 management
  servers (the official `netbirdio/netbird-server` image, by digest), each serving TLS
  with a certificate from a lab CA, each with its own owner account
  (`alice@alpha.test`, `bob@beta.test`), peer DNS domain (`alpha.internal`,
  `beta.internal`) and address range (`100.71.0.0/16`, `100.72.0.0/16`).
- **A peer in each network:** the official `netbirdio/netbird` 0.85.0 client image
  (`peer-a`, `peer-b`).
- **The machine under test:** an Arch Linux VM from the official cloud image, under KVM,
  with systemd-resolved and nftables, NetBird installed as a pacman package (built from
  the release tarballs), and multibird in `/usr/local/bin`.

Every item prints a `RESULT` line; the commands and their output go to
`<work>/evidence.log`, and `<work>/RESULTS.md` collects the verdicts.

| Item | What it proves |
|---|---|
| L0 | The setup: servers, accounts, setup keys, peers connected, the VM booted. |
| L1 | `sudo multibird add` creates both daemons; both answer and wait for a login. |
| L2 | A NetBird package upgrade (`pacman -U`, 0.84.1 to 0.85.0) restarts both daemons on the new binary (the path unit and `restart --stale`), and both reconnect. Logins here use setup keys (`--setup-key-stdin`). |
| L3 | Both networks are connected at once; each network's peer answers pings by name. |
| L4 | DNS for both domains resolves through systemd-resolved, each on its own link. |
| L5 | Restarting either daemon leaves the other's nftables table untouched (the same table handle, the same rule handles and the same rules), and its peer still reachable; the restarted daemon's own table is rebuilt (a new table handle). |
| L5b | The negative control (INFO): a third daemon given alpha's table name replaces alpha's rules when it connects, which is what two daemons without their own `NB_NFTABLES_TABLE` do to each other. |
| L6a | The double login, reproduced with plain `netbird` (one per-user CLI state for both daemons): the second network's first SSO login is refused ("different account"), its second goes through. |
| L6b | `multibird login`, alternating networks four times, needs exactly one SSO login each time. The lab plays the browser against the identity provider's own pages. |
| L7 | With the packaged default-drop `/etc/nftables.conf` on, `doctor` prints the accept rule; after adding it (and restarting the daemons) inbound connections work on both networks, and `doctor` passes. Before the rule, inbound works over one network only (see below). |
| L8 | `multibird routes alpha` gives alpha NetBird's client routes; a route through `peer-a` lands in table 7120 and survives a restart of `beta`. |
| L9 | `multibird remove beta --purge` deregisters the peer, removes its interface and table, and leaves alpha connected. |

## L7: inbound over one network, and why

Before multibird's rule is added, L7 finds inbound connections working from beta's peer
and not from alpha's (`{'alpha': False, 'beta': True}`). The order of the daemons'
restarts decides it, not the order of the firewall load. All references are to NetBird
0.85.0, `client/firewall/nftables/`.

- NetBird's accept rule in the machine's own `inet filter input` chain is one slot shared
  by every daemon: each daemon tags its rule `inputaccept` (`family_linux.go:45-47`).
- A daemon that starts first deletes every rule with that tag, whichever daemon added it
  (`family_linux.go:166-170`, then `chains_linux.go:436-447,491-531`). It then inserts its
  own only when no rule with the tag is left (`chains_linux.go:201-213,388-406`). A daemon
  that stops deletes them all again (`family_linux.go:192-197`).
- L7 turns `nftables.service` on (its `destroy table inet filter` drops whatever NetBird
  had there), then runs `multibird restart --all`, which restarts alpha, then beta.
  Beta's start deleted alpha's rule and put in its own.
- The evidence:
  - `doctor`'s warning named only `wt-alpha`.
  - The `doctor` of that run counted any accepting `iifname` rule, and the packaged
    configuration has none for `wt-*`. So the chain held NetBird's rule for `wt-beta` and
    none for `wt-alpha`, as the inbound test found.
  - The run has no listing of the chain between those steps: what it held at each step
    comes from NetBird's source and from `doctor`'s reading.

**After a firewall reload.** NetBird 0.85.0 watches for new tables and chains (netlink
events, then a 500 ms wait, `external_chain_monitor_linux.go:16,105-171`; started at
`manager_linux.go:183-195`) and puts its rule back (`manager_linux.go:197-218`, then
`chains_linux.go:309-324`). Every daemon reacts to the same events after the same delay.
The tag check (read the chain, then insert in a separate batch) isn't atomic across
processes, so after a reload one network or more get inbound back, depending on timing.
The next start or stop of any daemon leaves one again: a boot, a NetBird upgrade (the
path unit restarts every daemon) or a `multibird restart`. The lab doesn't exercise a
reload without multibird's rule.

**For users** (the README says so): with a default-drop firewall, add your own accept for
every NetBird interface; `doctor` prints it.

**What `doctor` catches.** With two NetBird interfaces or more, `doctor` doesn't count a
rule of exactly NetBird's form: `iifname "<interface>" counter accept`, without a
comment. NetBird's tag is raw bytes, not an nftables comment, so `nft` lists NetBird's
rule without one. It therefore warns in both states:
- one network let in by NetBird's rule and the other not (the state L7 finds);
- every network let in by NetBird's rules at the same moment (possible right after a
  reload), which the next restart undoes.

The warning names every interface no rule of the machine's own lets in, and says which
ones NetBird's rule lets in right now. Its cost is a warning too many when a rule of the
user's own has exactly that form; a comment on the rule fixes it. It never gives an "ok"
that the next restart takes back. Unit tests:
`firewall::tests::netbirds_own_rule_counts_for_one_daemon_only` and
`commands::doctor::tests::netbirds_own_accept_rule_is_no_cover_for_two_daemons`.

## Upstream: a possible NetBird issue (not filed)

**Daemons on one host share one host-firewall accept rule, and putting it back isn't
atomic** (NetBird 0.85.0, `client/firewall/nftables/`).

- The accept rules NetBird adds to the host's own filter chains carry fixed tags,
  `inputaccept`, `frwacceptiif` and `frwacceptoif` (`family_linux.go:45-47`), with no
  interface in them.
- `init` and `Reset` delete every rule with those tags in every external chain
  (`family_linux.go:166-170,192-197`; `chains_linux.go:436-447,491-531`). One daemon's
  start or stop therefore removes another daemon's rule.
- The inserts are skipped when any rule with the tag exists (`chains_linux.go:345-406`),
  so a second daemon never adds its own.
- The external-chain monitor (`external_chain_monitor_linux.go`) reconciles 500 ms after
  a table or chain appears. Every daemon receives the same events, including a table
  another daemon creates when it starts. The check and the insert (`GetRules`, then
  `InsertRule` and `Flush`) are separate, so concurrent reconciles may each insert, or
  not, depending on timing.
- The effect: several daemons on one host, each with its own `NB_NFTABLES_TABLE` (which
  NetBird reads for exactly this), behind a default-drop host firewall, get inbound
  traffic over one interface at a time. Forwarding through the host for routed networks
  is affected the same way, through the `frwaccept*` tags.
- A possible fix: tag per interface (say `inputaccept:<interface>`), and make the
  existence check and the deletes match only the daemon's own interface. The iptables
  path already matches by `-i <interface>` (`chains_linux.go:244-279`).

## Running it

```sh
cargo build --release
python3 lab/lab.py --work /tmp/mbl-run --cache ~/.cache/multibird-lab \
    --multibird target/release/multibird
```

It needs docker, `qemu-system-x86_64` and `qemu-img` with `/dev/kvm`, `ssh`,
`ssh-keygen`, `openssl`, `mkfs.vfat` and `mcopy`, `makepkg`, `curl`, and network access
for the downloads (the Arch cloud image and NetBird's release tarballs, checked against
their published SHA-256 sums, and the two images, pinned by digest). `LAB_DOCKER`
overrides the docker command. `--items L1,L3` runs a subset (L0 always runs);
`--keep` leaves the containers and the VM running.

The containers are on docker's default bridge; the VM reaches them through qemu's user
networking. Nothing outside the work directory, the containers the lab names and the VM
it starts is changed, and all of them are removed at the end. The lab CA and the SSH key
are RSA.
