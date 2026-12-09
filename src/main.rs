//! multibird puts one Linux machine on several NetBird networks at once.
//!
//! NetBird's profiles switch one daemon between networks; being on several at the same
//! time takes one independent NetBird daemon per network. multibird creates each one
//! under systemd with its own state, socket, WireGuard interface and port, and nftables
//! table; logs it in in one step; shows every network in one view; restarts the daemons
//! after a NetBird upgrade; and checks the machine for every known way the daemons
//! collide (`multibird doctor`).
//!
//! Linux only (systemd). See `DESIGN.md` for how each NetBird detail is handled, with
//! references into NetBird's source.

mod cli;
mod commands;
mod dns;
mod error;
mod firewall;
mod lock;
mod mgmt_url;
mod names;
mod netbird;
mod overlap;
mod ports;
mod registry;
mod system;
mod systemd;
mod unit;

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let cli = cli::Cli::parse();
    let sys = match system::Sys::real() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let mut stdout = std::io::stdout();
    let mut out = commands::Out::new(&mut stdout);
    match commands::run(&sys, cli.command, &mut std::io::stdin(), &mut out) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
