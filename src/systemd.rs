//! `systemctl`, and reading what it shows.

use std::collections::HashMap;

use crate::error::{Error, Result};
use crate::system::{Cmd, Sys};

/// A unit's state, from `systemctl show`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UnitState {
    /// `loaded`, `not-found`, …
    pub(crate) load: String,
    /// `active`, `inactive`, `failed`, `activating`, …
    pub(crate) active: String,
    /// `running`, `dead`, …
    pub(crate) sub: String,
    /// The main process, 0 when none.
    pub(crate) main_pid: u32,
    /// `enabled`, `disabled`, …
    pub(crate) file_state: String,
}

impl UnitState {
    /// The unit is running.
    pub(crate) fn running(&self) -> bool {
        self.active == "active"
    }

    /// The unit exists.
    pub(crate) fn exists(&self) -> bool {
        self.load == "loaded"
    }
}

/// Some properties of a unit.
pub(crate) fn show(sys: &Sys, unit: &str, props: &[&str]) -> Result<HashMap<String, String>> {
    let out = sys.run_ok(&Cmd::new(
        "systemctl",
        [
            "show".to_owned(),
            format!("--property={}", props.join(",")),
            "--".to_owned(),
            unit.to_owned(),
        ],
    ))?;
    Ok(parse_show(&out))
}

/// Reads `systemctl show` output (`Key=Value` lines).
pub(crate) fn parse_show(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

/// A unit's state.
pub(crate) fn state(sys: &Sys, unit: &str) -> Result<UnitState> {
    let p = show(
        sys,
        unit,
        &[
            "LoadState",
            "ActiveState",
            "SubState",
            "MainPID",
            "UnitFileState",
        ],
    )?;
    let get = |k: &str| p.get(k).cloned().unwrap_or_default();
    Ok(UnitState {
        load: get("LoadState"),
        active: get("ActiveState"),
        sub: get("SubState"),
        main_pid: get("MainPID").parse().unwrap_or(0),
        file_state: get("UnitFileState"),
    })
}

/// Runs `systemctl <verb> <units…>`, which must succeed.
pub(crate) fn ctl(sys: &Sys, verb: &[&str], units: &[&str]) -> Result<()> {
    let mut args: Vec<String> = verb.iter().map(|s| (*s).to_owned()).collect();
    if !units.is_empty() {
        args.push("--".to_owned());
        args.extend(units.iter().map(|s| (*s).to_owned()));
    }
    let mut cmd = Cmd::new("systemctl", args);
    cmd.timeout = Some(std::time::Duration::from_secs(90));
    let out = sys.run(&cmd)?;
    if out.success() {
        return Ok(());
    }
    let mut e = Error::new(format!("'{}' failed: {}", cmd.display(), out.reason()));
    for u in units {
        if u.ends_with(".service") {
            e = e.fix(format!("See why: journalctl -u {u} -n 50"));
        }
    }
    Err(e)
}

/// `systemctl daemon-reload`.
pub(crate) fn daemon_reload(sys: &Sys) -> Result<()> {
    ctl(sys, &["daemon-reload"], &[])
}

/// The argument vector of a unit's first `ExecStart=` (from `systemctl show`).
pub(crate) fn exec_start_argv(value: &str) -> Vec<String> {
    let Some(start) = value.find("argv[]=") else {
        return Vec::new();
    };
    let rest = &value[start + "argv[]=".len()..];
    let end = rest.find(" ;").unwrap_or(rest.len());
    rest[..end].split_whitespace().map(str::to_owned).collect()
}

/// The variables of a unit's `Environment=` (from `systemctl show`).
pub(crate) fn environment(value: &str) -> Vec<(String, String)> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => quoted = !quoted,
            '\\' if quoted => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
        .into_iter()
        .filter_map(|w| w.split_once('=').map(|(k, v)| (k.to_owned(), v.to_owned())))
        .collect()
}

/// Every value of a property that may repeat (`EnvironmentFiles`, one line each).
pub(crate) fn show_all(sys: &Sys, unit: &str, prop: &str) -> Result<Vec<String>> {
    let out = sys.run_ok(&Cmd::new(
        "systemctl",
        [
            "show".to_owned(),
            format!("--property={prop}"),
            "--".to_owned(),
            unit.to_owned(),
        ],
    ))?;
    let key = format!("{prop}=");
    Ok(out
        .lines()
        .filter_map(|l| l.strip_prefix(&key))
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect())
}

/// The variables of an environment file (`KEY=value` lines; quotes removed; comments skipped).
pub(crate) fn env_file(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';'))
        .filter_map(|l| l.strip_prefix("export ").unwrap_or(l).split_once('='))
        .map(|(k, v)| {
            let v = v.trim();
            let v = v
                .strip_prefix('"')
                .and_then(|x| x.strip_suffix('"'))
                .or_else(|| v.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
                .unwrap_or(v);
            (k.trim().to_owned(), v.to_owned())
        })
        .collect()
}

/// Expands `$VAR` and `${VAR}` words in an argument vector, splitting the value at white
/// space, as systemd does for a bare `$VAR` in `ExecStart=`.
pub(crate) fn expand_vars(argv: &[String], env: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for a in argv {
        let name = a
            .strip_prefix("${")
            .and_then(|r| r.strip_suffix('}'))
            .or_else(|| a.strip_prefix('$'));
        match name {
            Some(n)
                if !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') =>
            {
                if let Some((_, v)) = env.iter().rev().find(|(k, _)| k == n) {
                    out.extend(v.split_whitespace().map(str::to_owned));
                }
            }
            _ => out.push(a.clone()),
        }
    }
    out
}

/// The value of a long option in an argument vector (`--x v` or `--x=v`).
pub(crate) fn flag_value(argv: &[String], flag: &str) -> Option<String> {
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        if a == flag {
            return it.next().cloned();
        }
        if let Some(v) = a.strip_prefix(flag).and_then(|r| r.strip_prefix('=')) {
            return Some(v.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::fake;

    #[test]
    fn show_output_is_read() {
        let p =
            parse_show("ActiveState=active\nMainPID=42\nExecStart={ path=/x ; argv[]=/x a=b ; }\n");
        assert_eq!(p["ActiveState"], "active");
        assert_eq!(p["MainPID"], "42");
        assert_eq!(p["ExecStart"], "{ path=/x ; argv[]=/x a=b ; }");
    }

    #[test]
    fn unit_state_from_systemctl() {
        let dir = tempfile::tempdir().unwrap();
        let (sys, calls) = fake::sys(dir.path(), 0, &[], |_| {
            fake::ok(
                "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=812\nUnitFileState=enabled\n",
            )
        });
        let s = state(&sys, "multibird-work.service").unwrap();
        assert!(s.running() && s.exists());
        assert_eq!(s.main_pid, 812);
        assert_eq!(
            fake::lines(&calls),
            [
                "systemctl show --property=LoadState,ActiveState,SubState,MainPID,UnitFileState -- multibird-work.service"
            ]
        );
    }

    #[test]
    fn exec_start_and_environment() {
        let v = "{ path=/usr/bin/netbird ; argv[]=/usr/bin/netbird service run --log-level info --daemon-addr unix:///var/run/netbird.sock --log-file /var/log/netbird/client.log ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }";
        let argv = exec_start_argv(v);
        assert_eq!(argv[0], "/usr/bin/netbird");
        assert_eq!(
            flag_value(&argv, "--daemon-addr").as_deref(),
            Some("unix:///var/run/netbird.sock")
        );
        assert_eq!(
            flag_value(&["--daemon-addr=unix:///x".into()], "--daemon-addr").as_deref(),
            Some("unix:///x")
        );
        assert_eq!(flag_value(&argv, "--allow-group"), None);
        assert_eq!(exec_start_argv(""), Vec::<String>::new());
        let env = environment(
            r#"NB_STATE_DIR=/var/lib/netbird-work NB_NFTABLES_TABLE=netbird-work "X=a \"b\"" Y=c"#,
        );
        assert_eq!(
            env,
            [
                (
                    "NB_STATE_DIR".to_owned(),
                    "/var/lib/netbird-work".to_owned()
                ),
                ("NB_NFTABLES_TABLE".to_owned(), "netbird-work".to_owned()),
                ("X".to_owned(), "a \"b\"".to_owned()),
                ("Y".to_owned(), "c".to_owned()),
            ]
        );
    }

    #[test]
    fn environment_files_and_variables() {
        let env = env_file(
            "# comment\nFLAGS=\"--daemon-addr unix:///run/x.sock --log-file console\"\nexport NB_STATE_DIR='/var/lib/x'\n\n",
        );
        assert_eq!(
            env[0].1,
            "--daemon-addr unix:///run/x.sock --log-file console"
        );
        assert_eq!(env[1], ("NB_STATE_DIR".to_owned(), "/var/lib/x".to_owned()));
        let argv: Vec<String> = ["/usr/bin/netbird", "service", "run", "$FLAGS", "${MISSING}"]
            .map(str::to_owned)
            .to_vec();
        assert_eq!(
            expand_vars(&argv, &env),
            [
                "/usr/bin/netbird",
                "service",
                "run",
                "--daemon-addr",
                "unix:///run/x.sock",
                "--log-file",
                "console"
            ]
        );
    }

    #[test]
    fn failures_point_at_the_journal() {
        let dir = tempfile::tempdir().unwrap();
        let (sys, _) = fake::sys(dir.path(), 0, &[], |_| fake::fail(1, "Job failed."));
        let e = ctl(&sys, &["start"], &["multibird-work.service"])
            .unwrap_err()
            .to_string();
        assert!(e.contains("journalctl -u multibird-work.service"), "{e}");
    }
}
