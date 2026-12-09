//! The built binary against a fake filesystem root and fake `systemctl`, `netbird`,
//! `nft`, `getent` and `journalctl` scripts on the PATH. Debug builds honor
//! `MULTIBIRD_TEST_ROOT` and `MULTIBIRD_TEST_EUID`; release builds ignore them.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Fake {
    _dir: tempfile::TempDir,
    root: PathBuf,
    bin: PathBuf,
    state: PathBuf,
}

fn script(path: &Path, body: &str) {
    fs::write(
        path,
        format!(
            "#!/bin/sh\nS='{}'\n{body}",
            path.parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("state")
                .display()
        ),
    )
    .unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

impl Fake {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let bin = dir.path().join("bin");
        let state = dir.path().join("state");
        for d in [
            root.join("run/systemd/system"),
            root.join("etc"),
            root.join("proc/net"),
            bin.clone(),
            state.clone(),
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(root.join("etc/resolv.conf"), "nameserver 127.0.0.53\n").unwrap();
        fs::write(root.join("etc/nsswitch.conf"), "hosts: files resolve dns\n").unwrap();
        // Units are files in the state directory: present = active.
        script(
            &bin.join("systemctl"),
            r#"cmd=$1; shift
for last; do :; done
case "$cmd" in
  is-active) exit 0 ;;
  daemon-reload) exit 0 ;;
  show)
    if [ -e "$S/active-$last" ]; then
      printf 'LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=4242\nUnitFileState=enabled\n'
    else
      printf 'LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\nUnitFileState=\n'
    fi ;;
  enable|start|restart|try-restart) touch "$S/active-$last" ;;
  disable|stop) rm -f "$S/active-$last" ;;
esac
exit 0
"#,
        );
        script(
            &bin.join("netbird"),
            r#"if [ "$1" = version ]; then echo 0.85.0; exit 0; fi
env > "$S/netbird-env"
echo "$*" >> "$S/netbird-args"
case "$*" in
  *"status --json"*)
    if [ -e "$S/connected" ]; then
      echo '{"daemonStatus":"Connected","daemonVersion":"0.85.0","cliVersion":"0.85.0","netbirdIp":"100.71.0.5/16","fqdn":"laptop.alpha.internal","peers":{"total":1,"connected":1}}'
    else
      echo '{"daemonStatus":"NeedsLogin","daemonVersion":"0.85.0","cliVersion":"0.85.0"}'
    fi ;;
  *" up "*) env > "$S/up-env"; touch "$S/connected"; echo Connected ;;
esac
exit 0
"#,
        );
        script(
            &bin.join("getent"),
            "echo 'alice:x:1000:1000::/home/alice:/bin/sh'\n",
        );
        script(&bin.join("nft"), "exit 1\n");
        script(&bin.join("journalctl"), "exit 0\n");
        Self {
            _dir: dir,
            root,
            bin,
            state,
        }
    }

    fn run(&self, euid: u32, args: &[&str]) -> Output {
        self.run_input(euid, args, "")
    }

    fn run_input(&self, euid: u32, args: &[&str], input: &str) -> Output {
        use std::io::Write;
        let mut child = Command::new(env!("CARGO_BIN_EXE_multibird"))
            .args(args)
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", self.bin.display()))
            .env("HOME", "/home/alice")
            .env("SUDO_USER", "alice")
            .env("NB_MANAGEMENT_URL", "https://must-not-leak.example")
            .env("MULTIBIRD_TEST_ROOT", &self.root)
            .env("MULTIBIRD_TEST_EUID", euid.to_string())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn help_lists_every_command() {
    let o = Command::new(env!("CARGO_BIN_EXE_multibird"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(o.status.success());
    let t = text(&o);
    for c in [
        "add",
        "login",
        "up",
        "down",
        "status",
        "list",
        "remove",
        "adopt",
        "routes",
        "doctor",
        "repair",
        "restart",
        "tray",
        "netbird",
        "uninstall",
    ] {
        assert!(t.contains(&format!("\n  {c} ")), "{c} missing from:\n{t}");
    }
}

#[test]
fn usage_errors_exit_2() {
    let o = Command::new(env!("CARGO_BIN_EXE_multibird"))
        .args(["add", "work"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(text(&o).contains("--url"));
}

#[test]
fn an_empty_machine() {
    let f = Fake::new();
    let o = f.run(1000, &["list"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("No networks yet"));
}

#[test]
fn add_needs_root() {
    let f = Fake::new();
    let o = f.run(1000, &["add", "work", "--url", "https://net.example.com"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        text(&o).contains("sudo multibird add work --url https://net.example.com"),
        "{}",
        text(&o)
    );
}

#[test]
fn add_and_status_through_real_processes() {
    let f = Fake::new();
    let o = f.run(0, &["add", "work", "--url", "https://net.example.com"]);
    assert!(o.status.success(), "{}", text(&o));
    let unit =
        fs::read_to_string(f.root.join("etc/systemd/system/multibird-work.service")).unwrap();
    assert!(unit.contains(&format!(
        "ExecStart={}/netbird service run --daemon-addr unix:///run/multibird/work/daemon.sock",
        f.bin.display()
    )));
    assert!(f.state.join("active-multibird-work.service").exists());
    // The netbird child never saw the caller's NB_ variables, and got its own CLI state.
    let env = fs::read_to_string(f.state.join("netbird-env")).unwrap();
    assert!(!env.contains("NB_MANAGEMENT_URL"), "{env}");
    assert!(!env.contains("SUDO_USER"), "{env}");
    assert!(
        env.contains("XDG_CONFIG_HOME=/var/lib/multibird/_cli/work"),
        "{env}"
    );
    let args = fs::read_to_string(f.state.join("netbird-args")).unwrap();
    assert!(
        args.contains("profile claim default --owner uid:1000"),
        "{args}"
    );
    let o = f.run(1000, &["status"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(
        text(&o).contains("work: needs a login: multibird login work"),
        "{}",
        text(&o)
    );
    // A setup key from standard input reaches netbird through its environment only.
    let o = f.run_input(
        1000,
        &["login", "work", "--setup-key-stdin"],
        "SECRET-KEY\n",
    );
    assert!(o.status.success(), "{}", text(&o));
    assert!(
        text(&o).contains("'work' is connected as laptop.alpha.internal"),
        "{}",
        text(&o)
    );
    let up_env = fs::read_to_string(f.state.join("up-env")).unwrap();
    assert!(up_env.contains("NB_SETUP_KEY=SECRET-KEY"), "{up_env}");
    assert!(
        up_env.contains("XDG_CONFIG_HOME=/home/alice/.local/state/multibird/work"),
        "{up_env}"
    );
    assert!(!up_env.contains("NB_MANAGEMENT_URL"), "{up_env}");
    let args = fs::read_to_string(f.state.join("netbird-args")).unwrap();
    assert!(!args.contains("SECRET-KEY"), "{args}");
    let o = f.run(0, &["remove", "work", "--purge"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(!f.root.join("var/lib/multibird/work").exists());
}
