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
| L5 | Restarting either daemon leaves the other's nftables table untouched (same rule handles), and its peer still reachable. |
| L5b | The negative control (INFO): a third daemon given alpha's table name replaces alpha's rules when it connects, which is what two daemons without their own `NB_NFTABLES_TABLE` do to each other. |
| L6a | The double login, reproduced with plain `netbird` (one per-user CLI state for both daemons): the second network's first SSO login is refused ("different account"), its second goes through. |
| L6b | `multibird login`, alternating networks four times, needs exactly one SSO login each time. The lab plays the browser against the identity provider's own pages. |
| L7 | With the packaged default-drop `/etc/nftables.conf` on, `doctor` prints the accept rule; after adding it (and restarting the daemons) inbound connections work on both networks, and `doctor` passes. |
| L8 | `multibird routes alpha` gives alpha NetBird's client routes; a route through `peer-a` lands in table 7120 and survives a restart of `beta`. |
| L9 | `multibird remove beta --purge` deregisters the peer, removes its interface and table, and leaves alpha connected. |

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
