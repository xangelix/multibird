//! `login`: one step from "needs a login" to connected.

use std::io::Read;
use std::time::Duration;

use crate::cli::LoginArgs;
use crate::error::{Error, Result};
use crate::names::TOOL;
use crate::netbird::{self, LoginOptions};
use crate::registry;
use crate::system::{Stdin, Sys};

use super::{Out, check_clashes, ensure_running, journal_tail};

/// `multibird login`.
pub(crate) fn run(sys: &Sys, a: &LoginArgs, input: &mut dyn Read, out: &mut Out<'_>) -> Result<u8> {
    let net = registry::get(sys, &a.name)?;
    ensure_running(sys, &net, out)?;
    let st = netbird::status(sys, &net)?;
    if st.connected() {
        out.ok(format_args!(
            "'{}' is already connected as {} ({})",
            net.name, st.fqdn, st.netbird_ip
        ));
        return Ok(0);
    }

    // A setup key never goes on a command line (the process list is world-readable) or
    // into a file: a key from standard input reaches netbird as NB_SETUP_KEY, which only
    // the same user and root can read (/proc/<pid>/environ).
    let mut env_key = None;
    let key_file = if a.setup_key_stdin {
        let mut key = String::new();
        input.read_to_string(&mut key).map_err(|e| {
            Error::new(format!(
                "couldn't read the setup key from standard input: {e}"
            ))
        })?;
        let key = key.trim().to_owned();
        if key.is_empty() {
            return Err(Error::new("standard input held no setup key").fix(format!(
                "Pipe it in: {TOOL} login {} --setup-key-stdin < key-file",
                net.name
            )));
        }
        env_key = Some(key);
        None
    } else if let Some(p) = &a.setup_key_file {
        let p = std::path::absolute(p)
            .map_err(|e| Error::new(format!("couldn't resolve {}: {e}", p.display())))?;
        if !p.is_file() {
            return Err(Error::new(format!(
                "there is no setup key file at {}",
                p.display()
            )));
        }
        Some(p.to_string_lossy().into_owned())
    } else {
        None
    };

    let opts = LoginOptions {
        setup_key_file: key_file,
        no_browser: a.no_browser || sys.is_root(),
        qr: a.qr,
        hostname: a.hostname.clone(),
    };
    let mut cmd = netbird::command(sys, &net, &netbird::up_args(&net, &opts))?;
    if let (Some(key), Some(env)) = (env_key.as_ref(), cmd.env.as_mut()) {
        env.push(("NB_SETUP_KEY".to_owned(), key.clone()));
    }
    cmd.interactive = true;
    cmd.stdin = Stdin::Inherit;
    cmd.timeout = None;
    let with_key = opts.setup_key_file.is_some() || env_key.is_some();
    out.line(format_args!(
        "Logging '{}' in{}",
        net.name,
        if with_key { " with a setup key" } else { "" }
    ));
    let result = sys.run(&cmd);
    let result = result?;
    if !result.success() {
        let mut e = Error::new(format!(
            "the login to '{}' didn't finish ({})",
            net.name,
            result.reason()
        ));
        for l in journal_tail(sys, &net.unit, 8) {
            e = e.fix(format!("| {l}"));
        }
        return Err(e
            .fix(format!("The daemon's log: journalctl -u {}", net.unit))
            .fix(format!("Then try again: {TOOL} login {}", net.name)));
    }

    let mut last = None;
    let connected = sys.wait_until(Duration::from_secs(60), Duration::from_secs(1), || {
        last = netbird::status(sys, &net).ok();
        last.as_ref().is_some_and(netbird::Status::connected)
    });
    let Some(st) = last.filter(|_| connected) else {
        return Err(Error::new(format!(
            "'{}' logged in but didn't connect within a minute",
            net.name
        ))
        .fix(format!("See where it stands: {TOOL} status {}", net.name))
        .fix(format!("The daemon's log: journalctl -u {}", net.unit)));
    };
    check_clashes(sys, &net, &st, a.allow_overlap, out)?;
    out.ok(format_args!(
        "'{}' is connected as {} ({}), {}/{} peers connected",
        net.name, st.fqdn, st.netbird_ip, st.peers.connected, st.peers.total
    ));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use crate::commands::testkit::Machine;

    fn added() -> Machine {
        let m = Machine::new();
        assert_eq!(
            m.run_root(&["add", "work", "--url", "https://net.example.com"])
                .0,
            0
        );
        m
    }

    #[test]
    fn one_step_sso_login_as_the_user() {
        let m = added();
        m.clear_calls();
        let (code, text) = m.run_user(&["login", "work"]);
        assert_eq!(code, 0, "{text}");
        assert!(
            text.contains("'work' is connected as laptop.work.internal (100.80.0.2/16)"),
            "{text}"
        );
        let up = m.netbird_call("up").expect("netbird up ran");
        assert!(up.args.contains(&"--disable-client-routes=true".to_owned()));
        assert!(up.args.contains(&"--allow-server-ssh=false".to_owned()));
        assert!(
            !up.args.contains(&"--no-browser".to_owned()),
            "the user's browser opens"
        );
        let env = up.env.unwrap();
        let xdg = env.iter().find(|(k, _)| k == "XDG_CONFIG_HOME").unwrap();
        assert_eq!(
            xdg.1, "/home/alice/.local/state/multibird/work",
            "the network's own CLI state"
        );
        assert!(!env.iter().any(|(k, _)| k.starts_with("NB_")));
        assert_eq!(m.netbird_calls("up"), 1, "one login, not two");
    }

    #[test]
    fn as_root_the_url_is_printed() {
        let m = added();
        let (code, text) = m.run_root(&["login", "work"]);
        assert_eq!(code, 0, "{text}");
        let up = m.netbird_call("up").unwrap();
        assert!(up.args.contains(&"--no-browser".to_owned()));
        let env = up.env.unwrap();
        assert!(!env.iter().any(|(k, _)| k == "SUDO_USER"));
    }

    #[test]
    fn a_setup_key_from_stdin_never_reaches_argv() {
        let m = added();
        let (code, text) =
            m.run_user_input(&["login", "work", "--setup-key-stdin"], "ABCD-SECRET\n");
        assert_eq!(code, 0, "{text}");
        let up = m.netbird_call("up").unwrap();
        assert!(!up.args.iter().any(|a| a.contains("ABCD-SECRET")));
        assert!(!up.args.iter().any(|a| a.contains("setup-key")));
        let env = up.env.unwrap();
        assert_eq!(
            env.iter()
                .find(|(k, _)| k == "NB_SETUP_KEY")
                .map(|(_, v)| v.as_str()),
            Some("ABCD-SECRET"),
            "the key reaches netbird through its environment"
        );
        assert_eq!(m.seen_key().as_deref(), Some("ABCD-SECRET"));
        assert!(
            !m.exists("/home/alice/.local/state/multibird/work/setup-key"),
            "no file"
        );
    }

    #[test]
    fn a_missing_key_file_is_refused_before_anything_runs() {
        let m = added();
        m.clear_calls();
        let (code, text) = m.run_user(&["login", "work", "--setup-key-file", "/nonexistent/key"]);
        assert_eq!(code, 1);
        assert!(
            text.contains("there is no setup key file at /nonexistent/key"),
            "{text}"
        );
        assert_eq!(m.netbird_calls("up"), 0);
    }

    #[test]
    fn an_empty_key_is_refused() {
        let m = added();
        let (code, text) = m.run_user_input(&["login", "work", "--setup-key-stdin"], "  \n");
        assert_eq!(code, 1);
        assert!(text.contains("held no setup key"), "{text}");
    }

    #[test]
    fn already_connected_does_nothing() {
        let m = added();
        assert_eq!(m.run_user(&["login", "work"]).0, 0);
        m.clear_calls();
        let (code, text) = m.run_user(&["login", "work"]);
        assert_eq!(code, 0);
        assert!(text.contains("already connected"), "{text}");
        assert_eq!(m.netbird_calls("up"), 0);
    }

    #[test]
    fn a_stopped_daemon_needs_root_to_start() {
        let m = added();
        m.stop_unit("multibird-work.service");
        let (code, text) = m.run_user(&["login", "work"]);
        assert_eq!(code, 1);
        assert!(text.contains("sudo multibird up work"), "{text}");
        let (code, text) = m.run_root(&["login", "work"]);
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("started multibird-work.service"), "{text}");
    }

    #[test]
    fn a_failed_login_shows_the_log() {
        let m = added();
        m.fail_next_up("the login used a different account than this profile");
        let (code, text) = m.run_user(&["login", "work"]);
        assert_eq!(code, 1);
        assert!(text.contains("didn't finish"), "{text}");
        assert!(text.contains("| daemon log line"), "{text}");
    }

    #[test]
    fn an_overlapping_range_takes_the_network_down() {
        let m = added();
        assert_eq!(
            m.run_root(&["add", "lab", "--url", "https://lab.example.com"])
                .0,
            0
        );
        m.set_address(
            "unix:///run/multibird/lab/daemon.sock",
            "100.80.9.9/16",
            "laptop.lab.internal",
        );
        assert_eq!(m.run_user(&["login", "lab"]).0, 0);
        let (code, text) = m.run_user(&["login", "work"]);
        assert_eq!(code, 1);
        assert!(text.contains("overlapping address ranges"), "{text}");
        assert!(text.contains("is down again"), "{text}");
        assert_eq!(m.netbird_calls("down"), 1);
        let (code, text) = m.run_user(&["up", "work", "--allow-overlap"]);
        assert_eq!(code, 0, "{text}");
        assert!(
            text.contains("WARN") || text.contains("overlapping"),
            "{text}"
        );
    }
}
