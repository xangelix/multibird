# multibird

Puts one Linux machine on several [NetBird](https://netbird.io) networks at once: a home
network and a company network, say.

NetBird's profiles switch one daemon between networks. Being on several at the same
time takes one independent NetBird daemon per network, and two daemons on one machine
collide in many quiet ways: they delete each other's firewall rules, wipe each other's
routes, fight over DNS, and make every re-login take two tries. multibird sets each
daemon up so they don't, logs a network in in one step, shows every network in one
view, restarts the daemons after a NetBird upgrade, and checks the machine for
everything that can still go wrong.

**Linux only (systemd).** Arch Linux is the main target; any distribution with systemd,
systemd-resolved and nftables works the same way. Written and tested against NetBird
0.85.0.

```sh
sudo multibird add work --url https://net.example.com    # its own daemon, under systemd
multibird login work                                     # one step: SSO in your browser
multibird status                                         # every network in one view
```

## Install

```sh
cargo install multibird
sudo install -m 755 ~/.cargo/bin/multibird /usr/local/bin/multibird
```

The second line matters: after a NetBird upgrade, systemd runs multibird as root to
restart the daemons, so it must live where only root can change it. multibird refuses
to set up the upgrade watcher for a copy in your home directory, and says so.

It needs NetBird itself (`netbird`, and `netbird-ui` for the tray), systemd-resolved
(below) and nftables.

## Before you add a network

In the new network's dashboard, before this machine joins (Settings > Networks):

- **Network Range:** one that differs from your other networks'. Two interfaces claiming
  one range break both, and changing it later gives every peer a new address.
- **DNS Domain:** one of its own, such as `corp.internal`. Fresh self-hosted servers all
  name peers `<name>.netbird.selfhosted`, and NetBird Cloud uses `netbird.cloud`, so two
  networks would both claim `laptop.netbird.selfhosted`.

multibird checks both once the network connects: an overlapping range takes the new
network back down (unless `--allow-overlap`), and a shared DNS domain gets a warning.

### DNS must go through systemd-resolved

With resolved, each daemon sets DNS only on its own interface. Without it, every daemon
rewrites the one `/etc/resolv.conf`. `multibird add` refuses until the machine uses
resolved, and prints the switch:

```sh
netbird down                                   # puts your original resolv.conf back
sudo systemctl enable --now systemd-resolved
sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
sudo systemctl restart NetworkManager          # only if NetworkManager runs your network
netbird up
```

Docker containers can't reach resolved's stub, so on a machine with Docker they lose
NetBird names; `multibird doctor` gives the fix.

## Commands

| Command | Who | What |
|---|---|---|
| `add <name> --url <url>` | root | Creates the network's daemon (re-running it repairs it). `--port`, `--owner <user>`, `--no-owner`, `--allow-group <group>` |
| `login <name>` | you | Logs in and connects, in one step: SSO in your browser, or `--setup-key-file <file>` / `--setup-key-stdin`. `--no-browser`, `--qr`, `--hostname` |
| `up <name>` / `down <name>` | you | Connects or disconnects. `down --stop` (root) keeps it off across reboots |
| `status [<name>]` | anyone | Every network: daemon, NetBird state, address, name, peers, interface, routes. `--json` |
| `list` | anyone | The registered networks, without asking the daemons. `--json` |
| `remove <name>` | root | Removes the daemon and its unit, keeping its identity; `--purge` also deregisters the peer and deletes it |
| `adopt <name> [--unit <unit>]` | root | Registers an existing NetBird daemon as it is: by default the machine's own `netbird.service` |
| `routes <name>` / `routes --none` | root | Gives NetBird's client routes to exactly one network |
| `doctor` | anyone | Checks everything below and says how to fix what it finds (more as root). `--json` |
| `repair` | root | Rewrites every managed unit and the upgrade watcher |
| `restart <name>` / `--all` / `--stale` | root | Restarts daemons; `--stale` only those still running a replaced binary |
| `tray <name>` | you | Runs NetBird's tray app for one network |
| `netbird <name> -- <args>` | you | Any `netbird` command against that network's daemon, e.g. `multibird netbird work -- status -d` |
| `uninstall [--purge]` | root | Removes every managed network and multibird's own files |

"You" means the network's owner, recorded by `add` (by default the user who ran `sudo`),
or root.

## What it sets up for a network called `work`

| What | Where | Why |
|---|---|---|
| A seed config | `/var/lib/multibird/work/default.json` (root-only), written once | Interface `wt-work`, the first free UDP port from 51821, the management URL, NetBird's SSH server off, client routes off. Without it, a new daemon copies a leftover `/etc/netbird/config.json` (with its private key) and comes up as your *other* network's peer, and a config without the SSH setting gets the SSH server switched on. |
| A unit | `/etc/systemd/system/multibird-work.service` | Its own state (`NB_STATE_DIR`), socket (`/run/multibird/work/daemon.sock`) and nftables table (`NB_NFTABLES_TABLE=multibird-work`; with the default name, each daemon deletes the other's rules when it starts). `NB_DISABLE_SSH_CONFIG`, so daemons don't overwrite each other's `/etc/ssh/ssh_config.d/99-netbird.conf`. NetBird's own sandboxing. Logs: `journalctl -u multibird-work`. |
| A registry entry | `/etc/multibird/networks/work.json` | What multibird knows about the network. |
| An upgrade watcher | `/etc/systemd/system/multibird-netbird-upgrade.path` | Restarts the daemons still running the old binary when the package manager replaces `netbird` (pacman restarts nothing itself). |

Your machine's own NetBird daemon (`netbird.service`, interface `wt0`) is left alone.
`sudo multibird adopt home` adds it to the list as it is, so `status` and `doctor` cover
it and its re-logins are one step too.

### Why logins took two tries, and don't any more

The `netbird` command keeps the last SSO email per profile in `~/.config/netbird/`, one
file for every daemon. It sends that email along with the next login, and since NetBird
0.81 a daemon refuses a login whose account doesn't match it ("the login used a
different account than this profile; connect again to choose the account"). So each
re-login to one network after the other failed once. `multibird login` gives every
network a login state of its own (`~/.local/state/multibird/<name>/`), and the first
try works.

## What the daemons still share

- **Routes and exit nodes.** All NetBird daemons use one kernel routing table, and a
  daemon with client routes empties it whenever it starts or stops, so at most one
  network may have them. New networks start without; direct peer connections and DNS
  don't need them. Move them with `sudo multibird routes <name>`.
- **A firewall that drops inbound traffic by default** (Arch's `/etc/nftables.conf`, say).
  With one, add your own accept for every NetBird interface; `multibird doctor` prints
  it. Each daemon adds an "accept from my interface" rule to that firewall, but all
  daemons tag it the same way, so there is one such rule for all of them: a daemon that
  starts or stops deletes it, whichever daemon added it, and a daemon adds its own only
  when none is there. Inbound connections then work over one network at a time, usually
  the one whose daemon started last, so which one changes with boots, NetBird upgrades
  and restarts. Right after a firewall reload, every daemon puts its rule back at the same
  moment, and more than one network may work until the next start or stop. Outbound
  works over all of them either way.

  The rule `doctor` prints names every NetBird interface on the machine:
  `iifname { "wt0", "wt-work" } accept`. Add it to the firewall's configuration, reload
  the firewall, then `sudo multibird restart --all`: a configuration that starts with
  `flush ruleset` deletes NetBird's own tables too on every reload, and the daemons
  rebuild them only when they start.

  With two NetBird interfaces or more, `doctor` reads a rule of exactly NetBird's form,
  without a comment, as NetBird's own, and doesn't count it: the next restart may take
  NetBird's away. That includes a rule you wrote yourself, such as
  `iifname "wtX" counter accept`. `doctor` then warns that nothing of yours lets `wtX`
  in. To have it count, add a comment to that rule in your firewall's configuration:
  `iifname "wtX" counter accept comment "mine"`.
- **The tray app.** NetBird's tray allows one copy per desktop session, so it shows one
  network at a time: quit it, then `multibird tray <name>` shows another.

## Removing it

```sh
sudo multibird uninstall --purge      # every managed network, its identity, multibird's files
sudo rm /usr/local/bin/multibird
rm -r ~/.local/state/multibird        # per-network login hints (emails), per user
```

`uninstall` without `--purge` keeps each network's identity in `/var/lib/multibird/`.
Adopted daemons are only forgotten, never touched. If a machine had joined a network,
`--purge` also deregisters it there; if that fails, delete the peer in the network's
dashboard.

## Security notes

- multibird runs as root only to set things up; the daemons are NetBird's own.
- Setup keys never appear in a process's arguments: `--setup-key-file` passes a path, and
  `--setup-key-stdin` hands the key to `netbird` in its environment, which only you and
  root can read.
- `add` refuses a `netbird` binary that someone other than root could change, and the
  upgrade watcher is installed only for a root-owned copy of multibird: both run as root.
- WireGuard's keys (Curve25519, an elliptic curve) and NetBird's optional post-quantum
  ML-KEM exchange are NetBird's, generated by the daemon; multibird generates no keys of
  its own.
- NetBird's SSH server is off on every network multibird creates; `doctor` warns when
  one has it on.
- Each daemon's socket is open to local users, as NetBird's own is, and NetBird decides
  per profile owner what each user may do; `--allow-group` limits the socket to one group.

## More

[DESIGN.md](DESIGN.md) explains every choice, with references into NetBird's source.
[lab/](lab/README.md) is the integration lab: two self-hosted NetBird servers, a peer in
each network, and an Arch Linux VM on both networks through multibird.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.
