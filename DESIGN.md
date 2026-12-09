# multibird: design

multibird puts one Linux machine on several NetBird networks at once. NetBird's own
profiles switch one daemon between networks; being on two at the same time takes one
independent NetBird daemon per network. multibird creates, logs in, watches and removes
those daemons, and checks the machine for every way two of them are known to collide.

Linux only (systemd), probably for good. Written against NetBird 0.85.0, the current
release (tag `v0.85.0`, commit `1cbd780bbed539a0e8bd2f62b201110f9f81ba8c`). Every
`path:line` below is in that tree. NetBird's client code is BSD-3-Clause; nothing of it
is copied here.

Contents:

1. Goals and non-goals
2. What two NetBird daemons share (the research)
3. The "log in twice" bug and the one-step login
4. Driving the daemons: the CLI, not gRPC
5. Commands
6. Files, the unit and the seed config
7. Routes: exactly one network
8. DNS
9. Firewall
10. Overlapping address ranges and DNS domains
11. Package upgrades
12. The tray app
13. Adopting an existing daemon
14. Root and user operations; uninstalling
15. Distributions
16. Dependencies
17. Tests
18. Security notes
19. Prior art
20. Decisions for the owner

## 1. Goals and non-goals

Goals:

- One command to add a network, one to log in (SSO or a setup key, one step), and one
  view of every network's state.
- Each daemon fully separate where NetBird lets it be: its own state, socket, WireGuard
  interface and port, and nftables table. Where NetBird shares something between
  daemons (section 2), multibird picks the safe setting and `doctor` checks it.
- Safe to re-run: `add` on an existing network repairs it; nothing ever overwrites a
  daemon's identity.
- Error messages say what is wrong and the exact command that fixes it.
- Daemons restart by themselves after a NetBird package upgrade.
- Independent of any particular fleet or provisioning setup. Nothing in it knows about a
  specific organization.

Non-goals:

- Not a NetBird replacement or a NetBird API client. It runs NetBird's own `netbird`
  command against each daemon (section 4).
- No macOS, Windows or BSD, and no non-systemd Linux.
- No server-side management: it never calls a management server's REST API. Account
  settings (address range, DNS domain) are the network administrator's; multibird only
  detects clashes and says what to change.
- No per-network tray app of its own (section 12).
- No firewall editing: multibird never changes the machine's own firewall configuration
  (section 9). It prints the rule to add.

## 2. What two NetBird daemons share

Each row is a resource a second daemon could collide on, how NetBird 0.85.0 decides it,
and what multibird does.

| Resource | NetBird 0.85.0 | multibird |
|---|---|---|
| State directory | `NB_STATE_DIR`, default `/var/lib/netbird` (`client/internal/profilemanager/service.go:104-108`, `client/configs/configs.go:28,34-36`). Holds `default.json`, `active_profile.json` (`service.go:122-123`), `state.json`, `profiles.v1/`. | `NB_STATE_DIR=/var/lib/multibird/<name>` per daemon. |
| Copy of the legacy config | On every start, if the state dir has no `default.json`, the daemon copies `/etc/netbird/config.json` (with its private key) into it (`service.go:258-288`, called from `client/server/server.go:319`). The legacy path stays `/etc/netbird` even with `NB_STATE_DIR` set (`service.go:105`). A new daemon could come up as the machine's existing peer. | A seed `default.json` is written before the first start, so the copy never happens. An existing state whose interface is not this network's is refused. |
| SSH server default | A config without `ServerSSHAllowed` that carries a private key gets the SSH server switched on ("falling back to enabled SSH server for pre-existing configuration", `client/internal/profilemanager/config.go:435-450`). While it is on, only root may change the management URL (`client/server/ssh_gate.go:186-198`). | The seed sets `ServerSSHAllowed: false`; `login` restates `--allow-server-ssh=false`; `doctor` warns if it is on. |
| `/etc/ssh/ssh_config.d/99-netbird.conf` | Every daemon writes this one file with its own peers and deletes it on stop (`client/ssh/config/manager.go:21-22`). Its `ProxyCommand` runs plain `netbird ssh proxy`, which talks to the default socket. | `NB_DISABLE_SSH_CONFIG=true` in each managed unit. The default daemon keeps the file. |
| Control socket | `--daemon-addr`, default `unix:///var/run/netbird.sock` (`client/cmd/root.go:165,170`). Mode 0666, or 0660 for one group with `--allow-group` (`client/cmd/service_allow_group_unix.go:22-24`). The CLI discovers a socket only in `/var/run/netbird/` when the default one is missing (`client/internal/daemonaddr/resolve.go:13,20-59`). | `unix:///run/multibird/<name>/daemon.sock`, outside `/var/run/netbird/`, so plain `netbird` never picks it up by accident. |
| `NB_*` environment variables | They override command-line flags, for any flag the command has (`client/cmd/root.go:252-306`, "The environment overrides values given on the command line"). An exported `NB_DAEMON_ADDR` or `NB_MANAGEMENT_URL` silently retargets a `netbird` command. | Every `netbird` multibird runs gets a scrubbed environment (no `NB_*`, no `WT_*`). `doctor` warns about them in the caller's environment. |
| Interface name | `WgIface`, default `wt0`; `--interface-name` exists only on `up` (`client/cmd/up.go:71-72`); `service run` has no such flag (`client/cmd/service.go:121-137`). In kernel mode, creating the link deletes any existing link with the same name (`client/iface/device/wg_link_linux.go:45-65`). | `wt-<name>`, in the seed and restated by `login`. The `wt` prefix matters: each daemon skips `wt*` interfaces when gathering ICE candidates (`config.go:60-63`, `client/internal/stdnet/filter.go:11-26`). |
| WireGuard port | `WgPort`, default 51820; `--wireguard-port` only on `up`. A taken port makes the daemon fall back to a random one (`client/internal/connect.go:770-777,875-898`). | The first free port from 51821, in the seed and restated by `login`; never one another registered network uses. |
| nftables table | `NB_NFTABLES_TABLE`, default `netbird` (`client/firewall/nftables/manager_linux.go:27-40`). At start a daemon deletes and recreates every table with its own name, in `ip` and `ip6` (`manager_linux.go:600-614`). | `NB_NFTABLES_TABLE=multibird-<name>`. Without it, each daemon deletes the other's rules when it starts, including the rule that drops peers no policy allows. |
| Accept rules in the host firewall | Each daemon inserts `iifname <its interface> accept` into every other filter table's input and forward base chains, tagged with fixed user data `inputaccept`, `frwacceptiif`, `frwacceptoif` (`client/firewall/nftables/family_linux.go:45-47`). The insert is skipped when *any* rule with the tag exists (`client/firewall/nftables/chains_linux.go:388-406`), and start and stop delete *every* rule with the tag (`family_linux.go:166-170,192-197`, `chains_linux.go:491-531`). After a firewall reload, every daemon's monitor puts its rule back at the same moment (`external_chain_monitor_linux.go`), not atomically. | Not fixable per daemon. Section 9. |
| iptables backend | Fixed chain names `NETBIRD-ACL-INPUT`, `NETBIRD-RT-*` (`client/firewall/iptables/family_linux.go:31,42-45`), cleared on start. | Two daemons must not run on the iptables backend. `doctor` checks each daemon's nftables table exists. |
| eBPF WireGuard proxy | Gone in 0.85.0. `NB_DISABLE_EBPF_WG_PROXY` is a deprecated alias of `NB_DISABLE_KERNEL_WG_PROXY` (`client/iface/wgproxy/factory_kernel.go:15-19`). Kernel mode uses a loopback proxy on the first free port in 3128-3228 (`client/iface/wgproxy/loopback/proxy.go:27-28,108-116`), so daemons don't collide. | Nothing to set. (Setups made for 0.80 disabled eBPF here.) |
| Routing table and rules | Table 7120 (`NetbirdVPNTableID = 0x1BD0`, `client/internal/routemanager/systemops/systemops_linux.go:47`), rules at priorities 105 and 110 (`:80-87`). Hard-coded, no environment override. A daemon with client routes flushes table 7120 and its rules when it starts and when it stops (`client/internal/routemanager/manager.go:244-260,338-343`; `systemops_linux.go:137-156`). A daemon with client routes off never touches them (`manager.go:151,244`). | At most one network has client routes. Section 7. |
| Firewall marks | `NB_FWMARK_BASE`, default `0x1BD00` (`client/net/fwmark.go:17,21,47`). Rule 110 is "not fwmark ControlPlaneMark lookup 7120". | Left at the default for every daemon. Different bases would add a second rule 110 sending each daemon's control traffic into the other's table. |
| `rp_filter`, `src_valid_mark` | Set host-wide by the daemon with client routes, restored on stop (`client/internal/routemanager/sysctl/sysctl_linux.go:20-22,37-68`). | Only one daemon has routes, so only one sets them. |
| DNS | systemd-resolved is used when it runs and either nss-resolve or the 127.0.0.53 stub is in use (`client/internal/dns/host_unix.go:77-103`); it is configured per link, on the daemon's own interface (`client/internal/dns/systemd_linux.go:26,85`). Otherwise: one `/etc/resolv.conf` and one backup `/etc/resolv.conf.original.netbird` for all daemons (`client/internal/dns/file_unix.go:22`), or `resolvconf -x` where the last daemon wins (`client/internal/dns/resolvconf_unix.go:145`). | systemd-resolved is required. Section 8. |
| Local DNS listener | Port 53 on the overlay IP first, then 127.0.0.1 and 127.0.0.153, then port 5053 (`client/internal/dns/service_listener.go:23-31,265-307`). | Distinct per daemon because overlay IPs are. |
| ML-KEM (post-quantum, new in 0.85) | UDP 51833 bound to the overlay IP, falling back to an ephemeral port (`client/internal/pqkem_transport.go:18,29-67`; `client/internal/engine.go:625-633`). No files. Rosenpass (deprecated) uses a random port. | No collision. Opt-in per network through `multibird netbird <name> -- up --enable-pq-mlkem`. |
| Profiles | The daemon keeps its active profile in `<state>/active_profile.json`. The CLI keeps a per-user mirror and the last SSO email per profile in `~/.config/netbird/` (`client/internal/profilemanager/state.go:22-48,87-97`). | The per-user files are the "log in twice" bug. Section 3. |
| Profile owner | Since 0.83 each profile has an owner. An unowned default profile is claimed by the first non-root caller sitting at the console (`client/internal/profilemanager/service.go:680-710`); over SSH nobody can claim it. | `add` records the owner (`netbird profile claim default --owner uid:<n>`), defaulting to the user who ran sudo. |
| Debug bundles | The journal unit comes from `SYSTEMD_UNIT` (`client/internal/debug/debug_linux.go:77`). | `SYSTEMD_UNIT=multibird-<name>.service` in each unit. |
| Tray app | One instance per desktop session (section 12). | `multibird tray <name>` for one network. |
| Package upgrades | Debian and RPM post-install scripts reinstall and restart `netbird.service` (`release_files/post_install.sh:21-44`); pacman does not restart anything. | A systemd path unit restarts every daemon still running the old binary (section 11). |

## 3. The "log in twice" bug and the one-step login

### What happens

With a second daemon set up by hand (a `netbird-work` wrapper around
`netbird --daemon-addr …`), logging a network back in takes `netbird-work up` twice, with
an SSO login each time.

### Root cause, from the code

The NetBird CLI keeps a per-user file of the last SSO email for each profile:
`~/.config/netbird/<profile>.state.json` (`client/internal/profilemanager/state.go:32`).
Every daemon here uses the profile `default`, and the file is per user, not per daemon,
so both networks share `~/.config/netbird/default.state.json`.

1. A login to network A writes A's account email into it (`client/cmd/login.go:378-385`).
2. `netbird-work up` reads it back and sends it as the login hint (`client/cmd/up.go:386-391`).
3. Network B's daemon runs the SSO flow. The token comes back with B's email. Since
   0.81.0 (pull request #7216, released 2026-10-15), the daemon compares the two
   (`client/internal/auth/oauth.go:73-78`). They differ, so it refuses the login with
   "the login used a different account than this profile; connect again to choose the
   account" and arms an account prompt for the next attempt (`client/server/server.go:1114-1130`).
4. The second `up` asks the identity provider to choose an account and accepts the
   mismatch ("login still returned a different account after the prompt, continuing
   with it", `server.go:1136`). The CLI then writes B's email into the same file.
5. The next login to A finds B's email, and the same thing happens the other way round.

So every re-login alternates. It needs two networks whose accounts have different
emails, which is the normal case (a work and a personal account). Setups made for 0.80
predate the check. Running the command under `sudo` doesn't help: the
CLI then reads the invoking user's file and ignores `XDG_CONFIG_HOME`
(`client/internal/profilemanager/invoking_user.go`, `userBaseConfigDir`).

Another double-up bug ("the first Up after an SSO login fails with 'up already in
progress'") is fixed in 0.85.0 (`server.go:1197`); it is not what the owner sees.

### The one-step login

`multibird login <name>` runs `netbird up` against that network's daemon with a CLI state
directory of its own:

- As a normal user: `XDG_CONFIG_HOME=${XDG_STATE_HOME:-~/.local/state}/multibird/<name>`.
- As root: `XDG_CONFIG_HOME=/var/lib/multibird/_cli/<name>`, with `SUDO_USER` removed from
  the child's environment, so the CLI uses that directory instead of the sudo user's
  home (`client/internal/profilemanager/config.go:286-326`).

Each network's email hint then only ever holds that network's account, so the account
check passes on the first try. The user's own `~/.config/netbird` is never read or
written, so plain `netbird` keeps working for the default network.

The same call restates the network's settings, so one command repairs drift and logs in:

```
netbird --daemon-addr unix:///run/multibird/<name>/daemon.sock up \
  --management-url <url> --interface-name wt-<name> --wireguard-port <port> \
  --allow-server-ssh=false --disable-client-routes=<true|false> \
  --disable-auto-connect=false [--setup-key-file <file>] [--no-browser] [--qr]
```

`up` sets the config, logs in (SSO URL or setup key), waits for the browser leg and
connects, in one call (`client/cmd/up.go:271-427`). multibird then waits until the
daemon reports `Connected`, prints the peer's address and name, and runs the overlap
checks (section 10).

Setup keys never go on a command line (the process list is world-readable) or into a
file of multibird's: `--setup-key-file <path>` passes the path, and `--setup-key-stdin`
hands the key to `netbird` as `NB_SETUP_KEY`, which only the same user and root can read
(`/proc/<pid>/environ`), and which nothing has to clean up after a Ctrl-C.

Who can log in: the profile's owner (recorded by `add`), or root. The owner is the
better choice on a desktop: the CLI opens the browser in the user's session. As root,
multibird passes `--no-browser`, and the CLI prints the URL (and a QR code with `--qr`).

## 4. Driving the daemons: the CLI, not gRPC

Two ways to talk to a daemon: its gRPC API on the unix socket (`client/proto/daemon.proto`,
1229 lines), or the `netbird` CLI with `--daemon-addr`.

| | gRPC | CLI |
|---|---|---|
| Correctness | Must reimplement what the CLI does around each call: the SSO browser and QR handling, the device and PKCE flows, the login backoff (`up.go:396-411`), setup-key files, the 0.83 ownership fields (profile and user names on every request), the 0.81 account prompt. Each is a place to diverge from NetBird. | The CLI is NetBird's own client for that daemon. |
| Compatibility | The proto changes every release (new fields, new semantics). Wire compatibility doesn't mean behavior compatibility. | The CLI ships in the same package as the daemon, so it always matches it. The flags used (`--daemon-addr`, `up`, `down`, `status --json`, `deregister`, `profile claim`, `--setup-key-file`, `--no-browser`) are NetBird's documented interface. |
| Maintenance | A copy of the proto to track, and protobuf code generation in the build. | One argument list. `status --json` is parsed leniently (unknown fields ignored, missing ones defaulted). |
| Dependencies | An async runtime (tokio), tonic, prost, hyper, h2, tower, and protoc or checked-in generated code. | None beyond the standard library. |
| Costs | | Every call must scrub `NB_*`/`WT_*` (section 2) and isolate the CLI's per-user state (section 3). Output other than `--json` is not parsed. |

Recommendation: the CLI. It is correct by construction, needs no async runtime, and the
two traps it brings are known and handled in one place (`src/netbird.rs`). gRPC would
be worth it only for streaming state changes into a long-running watcher, which is not
in scope.

## 5. Commands

```
multibird add <name> --url <management-url> [--port <udp>] [--owner <user>|--no-owner] [--allow-group <group>]
multibird login <name> [--setup-key-file <path> | --setup-key-stdin] [--no-browser] [--qr] [--hostname <host>] [--allow-overlap]
multibird up <name> [--allow-overlap]
multibird down <name> [--stop]
multibird status [<name>] [--json]
multibird list [--json]
multibird remove <name> [--purge]
multibird adopt <name> [--unit <unit>]
multibird routes <name> | --none
multibird doctor [--json]
multibird restart <name> | --all | --stale
multibird tray <name>
multibird netbird <name> -- <netbird arguments…>
multibird uninstall [--purge]
```

- **Names:** 1-12 characters, lowercase letters and digits, starting with a letter
  (`wt-<name>` must fit Linux's 15-character interface limit). `default` is refused:
  too easy to confuse with the machine's own daemon.
- **`add`** (root): checks the machine (systemd, `netbird`, systemd-resolved), picks a
  port, writes the seed config and the unit, starts the daemon, waits until its socket
  answers, records the profile owner, installs the upgrade watcher (section 11), and
  prints the next step (`multibird login <name>`, as yourself). Re-running it repairs the
  unit; it never touches existing state, and refuses a state that belongs to another
  interface. A different `--url` for an existing network is refused (`remove` first).
  It also refuses the interface or port of a NetBird daemon it doesn't manage (the
  machine's own, or one set up by hand: any unit that runs `netbird service run`), since
  two daemons on one interface delete each other's link, and points at `adopt`. Nothing
  is written before every check has passed.
- **`login`**: section 3. Starts the daemon first if it is stopped and the caller is
  root. If the network is already connected, it says so and does nothing.
- **`up`**: connects a network that is logged in. Never prompts: if the daemon needs a
  login, it says to run `multibird login <name>`. A session that ended while the network
  was down shows only when `netbird up` prints its login URL, so multibird stops the CLI
  at that line instead of letting it wait for a browser. As root it also enables and
  starts a stopped unit.
- **`down`**: disconnects (`netbird down`). The daemon keeps running and reconnects at
  the next boot. `--stop` (root) also stops and disables the unit, so the network stays
  off across reboots, until `multibird up`.
- **`status`**: one table for every network: unit state, NetBird state, interface,
  address, name, peers connected/total, management connection, routes. `--json` for
  scripts.
- **`list`**: the registry only (no daemon calls).
- **`remove`** (root): stops and disables the unit and deletes it and the registry entry.
  `--purge` first deregisters the peer from its management server (best effort,
  `netbird deregister`), then deletes the state directory. For an adopted daemon,
  `remove` only forgets it.
- **`adopt`** (root): registers an existing NetBird daemon unit as a named network
  (section 13).
- **`routes`** (root): gives client routes to exactly one network, or to none (section 7).
- **`doctor`**: every known pitfall, each with a fix (below). Read-only. Some checks need
  root (reading 0600 configs); as a normal user they are reported as skipped.
- **`restart`** (root): restarts one or all running daemons (a network stopped with
  `down --stop` stays stopped, as it does through `add` and `repair`); `--stale` restarts
  only the ones running a replaced binary (used by the upgrade watcher).
- **`tray`**: runs `netbird-ui --daemon-addr <socket>` for one network (section 12).
- **`netbird`**: any `netbird` subcommand against that network's daemon, with the
  scrubbed environment and the network's CLI state directory. For example,
  `multibird netbird work -- status -d`.
- **`uninstall`** (root): removes every managed network (`--purge`: and their
  identities), forgets adopted ones, removes the upgrade watcher and `/etc/multibird`.

### What `doctor` checks

1. systemd is PID 1.
2. `netbird` is on the PATH; its version; each daemon's version equals it (otherwise:
   restart needed).
3. DNS goes through systemd-resolved, as NetBird decides it (section 8).
4. Each managed unit matches what multibird would write (otherwise: `multibird add <name>
   --url …` rewrites it).
5. Each network's config (root): interface, port, SSH server off, client routes as
   recorded, auto-connect on once logged in.
6. No two networks share an interface name or a port; each port is free or held by its
   own daemon.
7. Each connected daemon has its own nftables table (`ip multibird-<name>`); no NetBird
   iptables chains (`NETBIRD-ACL-INPUT`) alongside more than one daemon.
8. A host firewall that drops inbound traffic: the rule to add (section 9).
9. At most one daemon with client routes, the machine's default daemon included.
10. Address ranges that overlap; peer DNS domains that are the same; more than one
    network with a match-all DNS server (section 10).
11. The upgrade watcher is installed and enabled, and points at the `netbird` binary
    that exists.
12. `NB_*`/`WT_*` variables in the caller's environment.
13. A daemon whose active profile is not `default`.
14. Docker without its own DNS setting (containers can't reach resolved's stub).
15. Other units that run a NetBird daemon (a second daemon set up by hand): suggests
    `multibird adopt`.
16. Tailscale on the machine (it drops 100.64.0.0/10 traffic that doesn't arrive on its
    own interface).

## 6. Files, the unit and the seed config

| What | Where | Mode |
|---|---|---|
| Registry entry | `/etc/multibird/networks/<name>.json` | 0644, root |
| Daemon state (`NB_STATE_DIR`) | `/var/lib/multibird/<name>/` (systemd `StateDirectory`) | 0700, root |
| CLI state for logins as root | `/var/lib/multibird/_cli/<name>/` | 0700, root |
| CLI state for logins as a user | `${XDG_STATE_HOME:-~/.local/state}/multibird/<name>/` | the user's |
| Control socket | `/run/multibird/<name>/daemon.sock` (systemd `RuntimeDirectory`) | dir 0755; socket 0666, or 0660 with `--allow-group` |
| Unit | `/etc/systemd/system/multibird-<name>.service` | 0644 |
| Upgrade watcher | `/etc/systemd/system/multibird-netbird-upgrade.path` and `.service` | 0644 |
| Lock | `/run/multibird/.lock` (no network name starts with a dot; not the world-writable `/run/lock`) | 0600, root |

The registry entry records what the network is: name, kind (`managed` or `adopted`),
management URL, interface, port, routes, owner, unit, socket, state directory, nftables
table and the `netbird` binary path. Everything else is derived from the name.

The name `multibird` lives in one constant (`src/names.rs`) and in `Cargo.toml`; every
path, unit, table and interface prefix is derived from them.

### The unit

One generated unit per network rather than a template: `systemctl cat multibird-work`
shows everything that network runs with, and per-network options (`--allow-group`) need
no drop-ins. A copy of a packaged `netbird@.service` is never used: that template has
`RuntimeDirectory=netbird`, which systemd deletes whenever any copy stops, taking every
other copy's socket with it.

```ini
# Written by multibird. `multibird add work --url …` rewrites it.
[Unit]
Description=NetBird client for the "work" network (multibird)
Documentation=https://github.com/xangelix/multibird
After=network-online.target systemd-resolved.service NetworkManager.service
Wants=network-online.target

[Service]
Type=simple
Environment=NB_STATE_DIR=/var/lib/multibird/work
Environment=NB_NFTABLES_TABLE=multibird-work
Environment=NB_DISABLE_SSH_CONFIG=true
Environment=SYSTEMD_UNIT=multibird-work.service
ExecStart=/usr/bin/netbird service run --daemon-addr unix:///run/multibird/work/daemon.sock --log-file console
Restart=on-failure
RestartSec=5
TimeoutStopSec=15
RuntimeDirectory=multibird/work
RuntimeDirectoryMode=0755
StateDirectory=multibird/work
StateDirectoryMode=0700

# The sandboxing of NetBird's own netbird@.service (release_files/systemd/netbird@.service), plus
# the address-family and architecture limits below.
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
```

Why each setting:

- `NB_STATE_DIR`, `NB_NFTABLES_TABLE`, `NB_DISABLE_SSH_CONFIG`, `SYSTEMD_UNIT`: section 2.
- The socket path is a flag, not `NB_DAEMON_ADDR`: an environment variable would win over
  any flag (section 2), and the unit should say what it runs.
- `--log-file console`: logs go to the journal (`journalctl -u multibird-work`).
- Runs as root, as NetBird's own unit does. A non-root daemon with capabilities breaks
  exit nodes and DNS (nixpkgs issue 506156) and can't write the files it needs.
- `ProtectKernelModules=no`, `ProtectKernelTunables=no`: kernel WireGuard and the
  `rp_filter` sysctls (NetBird's template says the same).
- `ProtectSystem=yes` keeps `/usr` and `/boot` read-only and `/etc` writable
  (`/etc/iproute2/rt_tables` for the routes network).
- `NoNewPrivileges` and `RestrictSUIDSGID` would stop NetBird's SSH server from starting
  sessions; it is off by design here.
- `RestrictAddressFamilies`: netlink (links, routes, nftables), unix (the socket, D-Bus
  to resolved and logind), IPv4 and IPv6. The integration test proves NetBird runs with it.

### The seed config

Written to `/var/lib/multibird/<name>/default.json` (0600) before the first start, only
when the file does not exist:

```json
{
  "ManagementURL": {"Scheme": "https", "Host": "net.example.com:443"},
  "WgIface": "wt-work",
  "WgPort": 51821,
  "ServerSSHAllowed": false,
  "DisableClientRoutes": true,
  "DisableAutoConnect": false
}
```

- Its existence stops the legacy-config copy (section 2).
- The management URL is set from the start, so the daemon never contacts NetBird's
  public server (the default when the URL is missing, `config.go:577-579`).
  `ManagementURL` is Go's `url.URL` encoded by `encoding/json`, which is how NetBird
  writes it.
- Auto-connect is on: the new daemon tries to log in with its fresh key, management
  refuses it, and the daemon settles on `NeedsLogin` without retrying
  (`client/internal/connect.go:405-410`; `client/server/server.go:436-449`). `status` then
  reads "needs login", which is the truth, and after a login the daemon reconnects at
  every boot by itself.
- The daemon fills in everything else, including the keys, on its first start
  (`server.go:1687-1715`).

## 7. Routes: exactly one network

NetBird routes (network resources and exit nodes) use one hard-coded kernel table, 7120,
and rule priorities 105 and 110 (section 2). A daemon with client routes on flushes the
whole table when it starts or stops, so two such daemons wipe each other's routes.
Direct peer connections and DNS don't need client routes.

- New networks start with client routes off (the seed, and `login` restates it).
- An adopted daemon keeps whatever it has; the machine's default daemon has them on
  unless someone turned them off.
- `multibird routes <name>` moves them: every other network first gets
  `down` + `up --disable-client-routes` (its stop flushes the table once), then `<name>`
  gets `down` + `up --disable-client-routes=false`. `multibird routes --none` turns them
  off everywhere. The registry records the holder.
- A managed network that isn't connected gets the setting written into its config file
  (one key, the rest kept), and a running daemon restarts to read it, so it can't come
  back with the old setting at the next boot or upgrade restart.
- `doctor` reads every daemon's config (root) and reports more than one holder as an
  error, including a default daemon that was never adopted.

`down` + `up` is used instead of `up` alone because `up` on a connected daemon returns
"Already connected" before sending any setting (`client/cmd/up.go:324-333`).

## 8. DNS

systemd-resolved is required. With it, each daemon configures DNS only on its own
interface through resolved's D-Bus API, and two daemons never touch the same file
(section 2). Without it, they fight over `/etc/resolv.conf` and its single backup.

multibird checks it the way NetBird decides it (`host_unix.go:77-103`):
`systemd-resolved` is active, and either `/etc/nsswitch.conf` has `resolve` on its
`hosts:` line or `/etc/resolv.conf` names `127.0.0.53`. Otherwise `add` refuses, and the
message gives the switch:

```
netbird down                                   # puts the original resolv.conf back
sudo systemctl enable --now systemd-resolved
sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
sudo systemctl restart NetworkManager          # only if NetworkManager runs the network
```

Docker containers can't reach resolved's stub at 127.0.0.53, so on a machine with Docker
they lose NetBird names; `doctor` points at the fix (resolved's `DNSStubListenerExtra`
on the Docker bridge, and `"dns"` in `/etc/docker/daemon.json`).

## 9. Firewall

- Each daemon has its own nftables table, so neither deletes the other's rules.
- The machine's own firewall: a native nftables firewall whose input chain drops by
  default (Arch's `/etc/nftables.conf` when `nftables.service` is on) needs an accept
  rule for every NetBird interface. NetBird adds one per daemon, but with one shared tag
  (section 2): a daemon that starts or stops deletes every daemon's rule, and a daemon
  adds its own only when none is left. Inbound connections then work over one network at
  a time, usually the one whose daemon started last (right after a firewall reload,
  possibly more, until the next start or stop); outbound works over all of them. The
  lab's L7 shows it (`lab/README.md`).
- multibird can't fix that at run time: an `accept` in a table of its own doesn't
  override another table's `drop`, and rules inserted into the machine's table vanish
  whenever that firewall reloads. The fix belongs in the firewall's own configuration,
  so `doctor` (and `add`, as a warning) prints it with every NetBird interface on the
  machine:

  ```
  iifname { "wt0", "wt-work" } accept
  ```

  NetBird's own tables still decide which peers may reach what, so this is the rule
  NetBird would have added itself. A `udp dport { 51820, 51821 } accept` line helps
  direct connections.
- A firewall configuration that starts with `flush ruleset` deletes every NetBird table
  as well on each reload, and a daemon rebuilds its table only when it starts. The advice therefore ends with `sudo multibird restart --all`, and
  `doctor` reports a connected daemon whose table is missing as an error.
- With two NetBird interfaces or more, `doctor` doesn't count a rule of exactly NetBird's
  form, `iifname "<interface>" counter accept` without a comment (NetBird's tag is raw
  bytes, not an nftables comment, so `nft` lists it without one): such a rule lets one
  network in today and maybe another after the next restart. A rule of the user's own in
  exactly that form gets a warning too many, which a comment on it silences; `doctor`
  never says "ok" about cover the next restart takes away.
- firewalld (per-interface trust) and iptables-managed `filter` tables (exact-match
  `-i <interface> -j ACCEPT`, `chains_linux.go:244-277`) don't have the shared-tag
  problem.
- The iptables backend (no nftables) has fixed chain names: one daemon at most.

## 10. Overlapping address ranges and DNS domains

Checked after every `login` and `up`, and by `doctor`, against every other connected
network:

- **Address ranges** (from `status --json`, `netbirdIp` with its prefix): overlapping
  ranges break both networks (two interfaces claim the same routes). multibird takes the
  network it just connected back down and exits with an error naming both ranges and the
  fix (the network administrator changes one range: Settings > Networks > Network Range).
  `--allow-overlap` keeps it up anyway.
- **Peer DNS domains** (the suffix of `fqdn`): the same domain on two networks (fresh
  self-hosted servers all use `netbird.selfhosted`, NetBird Cloud uses `netbird.cloud`)
  makes a name resolve on either network. A warning, with the fix (Settings > Networks >
  DNS Domain). Names keep working by address.
- **Match-all DNS servers** (a nameserver group with no domains): two networks with one
  each both become default DNS routes in resolved, and every query goes to both. A
  warning.

## 11. Package upgrades

pacman replaces `/usr/bin/netbird` but restarts nothing; a daemon keeps running the old
binary until it restarts, and the new CLI then talks to an old daemon.

multibird installs a systemd path unit:

```ini
# multibird-netbird-upgrade.path: one PathChanged= per netbird binary a daemon runs
[Path]
PathChanged=/usr/bin/netbird
Unit=multibird-netbird-upgrade.service

# multibird-netbird-upgrade.service
[Service]
Type=oneshot
ExecStart=/usr/bin/multibird restart --stale
```

- `restart --stale` waits until the binary has stopped changing (same size, time and
  inode for two seconds, and `netbird version` runs), then restarts each registered
  daemon (managed and adopted) whose running executable is not the current file:
  `/proc/<MainPID>/exe` is "(deleted)", or its device and inode differ from the binary's.
  Repeated triggers in one transaction are harmless: the second finds nothing stale.
- A path unit rather than a pacman hook: it works with every package manager and with a
  binary installed by hand, and leaves no package-manager-specific files behind.
- The paths are the ones at install time; `doctor` checks they still exist. The units'
  names contain a dash, which no network name can, so no network's unit can take them.
- The watcher runs multibird as root, so multibird installs it only when its own file is
  root's and nobody else can write to it (or its directory), and says how to fix that
  otherwise. The same goes for the `netbird` binary: `add` refuses one that a non-root
  user could replace, since the daemon runs it as root at every boot.

## 12. The tray app

`netbird-ui --daemon-addr unix:///run/multibird/<name>/daemon.sock` shows one network
(`client/ui/main.go:254`). But the 0.85.0 tray (Wails) allows one instance per desktop
session: it claims the D-Bus name `io.netbird.ui.SingleInstance`
(`client/ui/main.go:310`; NetBird's Wails fork, `v3/pkg/application/single_instance_linux.go:64,109`),
and a second copy hands over to the first and exits. So:

- `multibird tray <name>` starts the tray for one network, with that network's own login
  state (the tray keeps the same per-user email hints as the CLI, and would otherwise
  bring the double login back). If a tray already runs
  (usually the default network's, from its autostart entry), the new one exits and the
  old one comes to the front; multibird says so.
- Showing another network in the tray: stop the running tray and start `multibird tray
  <name>`. To make it permanent, replace the autostart entry's command.
- One tray per network needs a NetBird change (a single-instance name that includes the
  daemon address). Section 20.

## 13. Adopting an existing daemon

`multibird adopt <name>` registers an existing NetBird daemon as a named network without
changing it: by default `netbird.service` (the machine's own daemon), or `--unit <unit>`.
multibird reads the unit's `ExecStart` and `Environment` (`systemctl show`) for its
socket, state directory and nftables table, and the config for its interface and port.

- An adopted daemon is never rewritten: its unit, state and settings stay its own.
  `login`, `up`, `down`, `status` and `doctor` work on it; `remove` only forgets it;
  `restart --stale` restarts it after an upgrade.
- `login` on an adopted network passes no settings, only the login itself, with the same
  per-network CLI state, so it also gets the one-step login.
- A second daemon set up by hand (say `netbird-work.service` with its own `NB_STATE_DIR`,
  socket and table): `multibird adopt work --unit netbird-work.service` takes it over as
  it is; `doctor` lists every such unit. One still on NetBird's default table `netbird`
  gets a warning, since it and the machine's own daemon delete each other's rules.

## 14. Root and user operations; uninstalling

| Needs root | Works as the profile's owner |
|---|---|
| `add`, `remove`, `adopt`, `routes`, `restart`, `uninstall`, `down --stop`, starting a stopped unit | `login`, `up`, `down`, `status`, `list`, `doctor` (some checks skipped), `tray`, `netbird` |

The daemon decides what a non-root caller may do (NetBird's 0.83 ownership checks);
multibird doesn't add its own rules on top. Changing settings that need privilege
(enabling NetBird's SSH server, say) stays a root operation in NetBird itself.

Uninstalling: `sudo multibird uninstall --purge` deregisters and removes every managed
network, forgets the adopted ones, and removes the upgrade watcher and multibird's
directories. The binary is removed by whatever installed it (`cargo uninstall
multibird`, or the package manager). Per-user CLI state
(`~/.local/state/multibird/`) holds only email hints; the README says how to delete it.

## 15. Distributions

Arch Linux first: it is the target machine and the integration test runs on Arch.
Anything with systemd as PID 1, systemd-resolved and nftables should work the same way:
Fedora, Debian, Ubuntu, openSUSE. Nothing in multibird is distribution-specific: it finds
`netbird` on the PATH, and the upgrade watcher doesn't depend on the package manager.

## 16. Dependencies

- `clap` (derive): the command line. 14 subcommands with options, help, error messages
  and shell-friendly behavior; hand-written parsing would be more code to get wrong.
- `serde` (derive) and `serde_json`: `netbird status --json`, NetBird's JSON configs, the
  registry, and `--json` output.
- Development only: `tempfile`, for the fake filesystem roots in tests.

No async runtime, no TLS, no D-Bus or netlink crates: every system query goes through
the commands an administrator would use (`systemctl`, `netbird`, `nft`) or a file in
`/proc`, `/etc` or `/run`. Locks use `std::fs::File::lock`.

## 17. Tests

- **Unit tests** run against a fake machine (`src/commands/testkit.rs`). It has a
  filesystem root in a temporary directory and fake `systemctl`, `netbird`, `nft`,
  `getent`, `journalctl`, `busctl` and `netbird-ui`, which keep state between calls:
  units, daemons with their state, address and version, and the ruleset. Every call is
  recorded. The tests cover:
  - name rules, port choice, the seed and the unit, the registry, the scrubbed
    environment, and the login's arguments and environment;
  - each `doctor` check, on a machine that passes and on one that fails;
  - the overlap checks, `restart --stale` against a binary renamed over the old one,
    adoption (including an `EnvironmentFile=` and `$FLAGS`), and the refusals and their
    messages.

  An ignored test prints a whole session for reading the output.
- **Binary tests** (`tests/cli.rs`) run the built program against fake scripts on the
  PATH. They prove that the real processes get the scrubbed environment, that a stdin
  setup key reaches `netbird` only through `NB_SETUP_KEY`, and that usage errors exit 2.
  Only debug builds honor the test root.
- **Integration lab** (`lab/`, see `lab/README.md`):
  - two self-hosted NetBird 0.85.0 servers (the official `netbirdio/netbird-server`
    image, TLS from an RSA lab CA, the built-in identity provider);
  - a peer in each network (the official client image);
  - an Arch Linux VM (the official cloud image, under KVM) with NetBird as a pacman
    package.

  It proves:
  - both networks connected at once, and DNS for both domains;
  - a pacman upgrade restarting both daemons;
  - neither daemon touching the other's firewall table, plus a negative control with a
    shared table name;
  - the double login reproduced with plain `netbird`, and gone with `multibird login`
    (the lab plays the browser against the identity provider's device flow);
  - the host-firewall rule;
  - routes for one network surviving the other's restart;
  - `remove --purge`.

## 18. Security notes

- multibird runs as root for setup only; the daemons are NetBird's.
- Setup keys never appear in a process's arguments.
- WireGuard's keys (Curve25519) are NetBird's own and outside multibird's control; so is
  the optional ML-KEM exchange. multibird generates no keys. The integration lab's CA and
  SSH keys are RSA.
- The registry is world-readable (no secrets in it); state and root CLI state are 0700.
- Only debug builds honor the test root variable.

## 19. Prior art

- **An earlier shell script** (one hand-made extra daemon, for NetBird 0.80): the seed
  config, the separate table, resolved, its refusals and warnings are all kept. Added:
  the login fix, one view of all networks, routes management, upgrades, adoption, and
  `doctor`. Dropped: the eBPF switch (gone in 0.85).
- **twinbird** (osesem/twinbird, MIT, Python): runs extra daemons from a PID file and a
  systemd *user* unit, with no state directory, table, port or DNS handling. Taken: write
  the interface into the config before the first start; fail fast and show the log when a
  daemon doesn't come up. Avoided: two process managers for one daemon, setup keys on
  the command line, random ports, hash-derived interface names.
- **NixOS `services.netbird.clients`** (nixpkgs, MIT): per-client state, socket,
  interface and port, a wrapper per client, a login unit fed by a credential file. Taken:
  `SYSTEMD_UNIT`; parsing state from JSON rather than matching text (its "Connected" bug,
  nixpkgs commit a7d4d74); `NB_DISABLE_SSH_CONFIG` (its open pull request 550440).
  Avoided: no per-client nftables table, no routes handling, a non-root "hardened" mode
  that breaks DNS and exit nodes, and environment variables (`NB_INTERFACE_NAME`,
  `NB_WIREGUARD_PORT`) that `service run` ignores (NetBird issue 1562).

## 20. Decisions for the owner

1. **Tray:** one tray per desktop session with NetBird 0.85.0 (section 12). Accept "one
   network in the tray at a time", or ask NetBird upstream for a per-daemon
   single-instance name (a small change in `client/ui/main.go`).
2. **The name:** `multibird` is free on crates.io (checked 2026-12-09).
