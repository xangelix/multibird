//! The command line.

use std::path::PathBuf;

use clap::{ArgGroup, Args, Parser, Subcommand};

/// Puts this Linux machine on several NetBird networks at once: one NetBird daemon per
/// network, each with its own state, socket, interface, port and firewall table.
#[derive(Debug, Parser)]
#[command(name = "multibird", version, max_term_width = 100)]
#[command(
    after_help = "Start with: sudo multibird add <name> --url https://<its NetBird server>, then multibird login <name>.\nSee 'multibird doctor' for everything that can go wrong on this machine."
)]
pub(crate) struct Cli {
    /// What to do.
    #[command(subcommand)]
    pub(crate) command: Command,
}

/// The commands.
#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Add a network: its own NetBird daemon under systemd (root). Re-running it repairs it.
    Add(AddArgs),
    /// Log a network in, in one step (SSO in the browser, or a setup key), and connect it.
    Login(LoginArgs),
    /// Connect a network that is logged in (starts its daemon first, as root).
    Up(NameAndOverlap),
    /// Disconnect a network; --stop also stops its daemon until the next 'up' (root).
    Down(DownArgs),
    /// Every network's state in one view.
    Status(StatusArgs),
    /// The registered networks (no daemon is asked).
    List(JsonArg),
    /// Remove a network's daemon and unit (root); --purge also deletes its identity.
    Remove(RemoveArgs),
    /// Register an existing NetBird daemon (by default the machine's own) as a network (root).
    Adopt(AdoptArgs),
    /// Give NetBird's client routes to exactly one network, or to none (root).
    Routes(RoutesArgs),
    /// Check this machine for every known way NetBird daemons collide.
    Doctor(JsonArg),
    /// Rewrite every managed unit and the upgrade watcher (root).
    Repair,
    /// Restart daemons (root): one, all, or the ones still running a replaced binary.
    Restart(RestartArgs),
    /// Run NetBird's tray app for one network (one tray per desktop session).
    Tray(NameArg),
    /// Run any netbird command against one network's daemon, e.g. 'multibird netbird work -- status -d'.
    Netbird(NetbirdArgs),
    /// Remove every managed network and multibird's own files (root).
    Uninstall(UninstallArgs),
}

/// `add`.
#[derive(Debug, Args)]
#[command(group(ArgGroup::new("owner_choice").args(["owner", "no_owner"])))]
pub(crate) struct AddArgs {
    /// The network's name: 1 to 12 lowercase letters and digits, starting with a letter.
    pub(crate) name: String,
    /// The network's management URL, like `https://net.example.com`.
    #[arg(long, value_name = "URL")]
    pub(crate) url: String,
    /// The WireGuard UDP port (default: the first free one from 51821).
    #[arg(long, value_name = "UDP_PORT", value_parser = clap::value_parser!(u16).range(1024..))]
    pub(crate) port: Option<u16>,
    /// Who may control this network without root (default: the user who ran sudo).
    #[arg(long, value_name = "USER")]
    pub(crate) owner: Option<String>,
    /// Record no owner: only root and the user at the console may control the network.
    #[arg(long)]
    pub(crate) no_owner: bool,
    /// Limit the daemon's socket to one group (default: any local user, as NetBird's own).
    #[arg(long, value_name = "GROUP")]
    pub(crate) allow_group: Option<String>,
}

/// `login`.
#[derive(Debug, Args)]
#[command(group(ArgGroup::new("key").args(["setup_key_file", "setup_key_stdin"])))]
#[allow(clippy::struct_excessive_bools)] // command-line switches
pub(crate) struct LoginArgs {
    /// The network.
    pub(crate) name: String,
    /// Log in with the setup key in this file instead of SSO.
    #[arg(long, value_name = "FILE")]
    pub(crate) setup_key_file: Option<PathBuf>,
    /// Log in with a setup key read from standard input instead of SSO.
    #[arg(long)]
    pub(crate) setup_key_stdin: bool,
    /// Print the SSO URL instead of opening a browser (always so as root).
    #[arg(long)]
    pub(crate) no_browser: bool,
    /// Also show the SSO URL as a QR code.
    #[arg(long)]
    pub(crate) qr: bool,
    /// This machine's name in the network.
    #[arg(long, value_name = "NAME")]
    pub(crate) hostname: Option<String>,
    /// Stay connected even if the network's address range overlaps another network's.
    #[arg(long)]
    pub(crate) allow_overlap: bool,
}

/// A network name, and whether an overlapping range is allowed.
#[derive(Debug, Args)]
pub(crate) struct NameAndOverlap {
    /// The network.
    pub(crate) name: String,
    /// Stay connected even if the network's address range overlaps another network's.
    #[arg(long)]
    pub(crate) allow_overlap: bool,
}

/// `down`.
#[derive(Debug, Args)]
pub(crate) struct DownArgs {
    /// The network.
    pub(crate) name: String,
    /// Also stop and disable the daemon, so the network stays off across reboots (root).
    #[arg(long)]
    pub(crate) stop: bool,
}

/// `status`.
#[derive(Debug, Args)]
pub(crate) struct StatusArgs {
    /// One network (default: all).
    pub(crate) name: Option<String>,
    /// JSON for scripts.
    #[arg(long)]
    pub(crate) json: bool,
}

/// `--json` alone.
#[derive(Debug, Args)]
pub(crate) struct JsonArg {
    /// JSON for scripts.
    #[arg(long)]
    pub(crate) json: bool,
}

/// A network name alone.
#[derive(Debug, Args)]
pub(crate) struct NameArg {
    /// The network.
    pub(crate) name: String,
}

/// `remove`.
#[derive(Debug, Args)]
pub(crate) struct RemoveArgs {
    /// The network.
    pub(crate) name: String,
    /// Also deregister the peer from its network and delete its identity.
    #[arg(long)]
    pub(crate) purge: bool,
}

/// `adopt`.
#[derive(Debug, Args)]
pub(crate) struct AdoptArgs {
    /// The name to give the network.
    pub(crate) name: String,
    /// The daemon's systemd unit.
    #[arg(long, value_name = "UNIT", default_value = "netbird.service")]
    pub(crate) unit: String,
}

/// `routes`.
#[derive(Debug, Args)]
#[command(group(ArgGroup::new("target").args(["name", "none"]).required(true)))]
pub(crate) struct RoutesArgs {
    /// The network that gets client routes.
    pub(crate) name: Option<String>,
    /// No network gets client routes.
    #[arg(long)]
    pub(crate) none: bool,
}

/// `restart`.
#[derive(Debug, Args)]
#[command(group(ArgGroup::new("which").args(["name", "all", "stale"]).required(true)))]
pub(crate) struct RestartArgs {
    /// One network.
    pub(crate) name: Option<String>,
    /// Every network.
    #[arg(long)]
    pub(crate) all: bool,
    /// Only daemons still running a replaced netbird binary (after a package upgrade).
    #[arg(long)]
    pub(crate) stale: bool,
}

/// `netbird`.
#[derive(Debug, Args)]
pub(crate) struct NetbirdArgs {
    /// The network.
    pub(crate) name: String,
    /// The netbird command and its arguments, after `--`.
    #[arg(last = true, required = true, value_name = "NETBIRD_ARGS")]
    pub(crate) args: Vec<String>,
}

/// `uninstall`.
#[derive(Debug, Args)]
pub(crate) struct UninstallArgs {
    /// Also deregister every managed network's peer and delete its identity.
    #[arg(long)]
    pub(crate) purge: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn examples_parse() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(std::iter::once("multibird").chain(args.iter().copied()))
        };
        assert!(parse(&["add", "work", "--url", "https://net.example.com"]).is_ok());
        assert!(parse(&["add", "work"]).is_err(), "--url is required");
        assert!(
            parse(&[
                "add",
                "work",
                "--url",
                "https://x",
                "--owner",
                "a",
                "--no-owner"
            ])
            .is_err()
        );
        assert!(parse(&["add", "work", "--url", "https://x", "--port", "80"]).is_err());
        assert!(
            parse(&[
                "login",
                "work",
                "--setup-key-file",
                "/k",
                "--setup-key-stdin"
            ])
            .is_err()
        );
        assert!(parse(&["routes"]).is_err());
        assert!(parse(&["routes", "work", "--none"]).is_err());
        assert!(parse(&["routes", "--none"]).is_ok());
        assert!(parse(&["restart"]).is_err());
        assert!(parse(&["restart", "--stale"]).is_ok());
        let Command::Netbird(n) = parse(&["netbird", "work", "--", "status", "-d"])
            .unwrap()
            .command
        else {
            panic!("not netbird");
        };
        assert_eq!(n.args, ["status", "-d"]);
        let Command::Adopt(a) = parse(&["adopt", "home"]).unwrap().command else {
            panic!("not adopt");
        };
        assert_eq!(a.unit, "netbird.service");
    }
}
