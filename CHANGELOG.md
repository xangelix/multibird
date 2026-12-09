# Changelog

## v0.1.0 (unreleased)

The first release.

- `add`, `login`, `up`, `down`, `status`, `list`, `remove`, `adopt`, `routes`, `doctor`,
  `repair`, `restart`, `tray`, `netbird` and `uninstall`.
- One NetBird daemon per network under systemd, each with its own state, socket,
  WireGuard interface and port, and nftables table, from a seed config written before its
  first start.
- A one-step login: each network keeps its own `netbird` login state, so NetBird's
  account check no longer refuses every other re-login.
- Client routes for exactly one network (`routes`).
- Daemons restart by themselves after a NetBird upgrade (a systemd path unit).
- `doctor` checks DNS, units, configs, collisions, firewall tables, the machine's own
  firewall, routes, overlapping ranges and DNS domains, the upgrade watcher, `NB_*`
  variables, Docker and Tailscale.
- Linux only (systemd). Written and tested against NetBird 0.85.0. Minimum supported
  Rust version: 1.100 (edition 2024).
- Licensed under MIT OR Apache-2.0.
