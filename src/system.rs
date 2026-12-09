//! Everything multibird does to the machine goes through [`Sys`]: files under a root
//! directory, commands through a [`Runner`], time through a [`Clock`], and the caller's
//! environment in [`Env`]. Tests swap each one for a fake.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::{Error, Result};

/// What a command reads on its standard input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stdin {
    /// Nothing (`/dev/null`).
    Null,
    /// The caller's terminal.
    Inherit,
}

/// A command to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Cmd {
    /// The program, a name looked up on the `PATH` or an absolute path.
    pub(crate) program: String,
    /// Its arguments.
    pub(crate) args: Vec<String>,
    /// The whole environment, when the command must not inherit the caller's.
    pub(crate) env: Option<Vec<(String, String)>>,
    /// Its standard input.
    pub(crate) stdin: Stdin,
    /// Standard output and error go to the caller's terminal instead of being captured.
    pub(crate) interactive: bool,
    /// Killed after this long (never for interactive commands).
    pub(crate) timeout: Option<Duration>,
    /// Stopped as soon as its output contains this text (any case): a prompt it would
    /// otherwise wait at.
    pub(crate) stop_when: Option<String>,
}

impl Cmd {
    /// A command with captured output, no input, and a 30-second limit.
    pub(crate) fn new<I, S>(program: &str, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            program: program.to_owned(),
            args: args.into_iter().map(Into::into).collect(),
            env: None,
            stdin: Stdin::Null,
            interactive: false,
            timeout: Some(Duration::from_secs(30)),
            stop_when: None,
        }
    }

    /// The command line, for messages.
    pub(crate) fn display(&self) -> String {
        let mut s = self.program.clone();
        for a in &self.args {
            s.push(' ');
            if a.is_empty() || a.contains(char::is_whitespace) {
                s.push('\'');
                s.push_str(a);
                s.push('\'');
            } else {
                s.push_str(a);
            }
        }
        s
    }
}

/// How a command ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Output {
    /// Its exit code, if it exited.
    pub(crate) code: Option<i32>,
    /// Captured standard output (empty for interactive commands).
    pub(crate) stdout: String,
    /// Captured standard error (empty for interactive commands).
    pub(crate) stderr: String,
    /// It was killed for running past its limit.
    pub(crate) timed_out: bool,
    /// It was stopped because its output contained the command's `stop_when` text.
    pub(crate) stopped: bool,
}

impl Output {
    /// It exited with 0.
    pub(crate) fn success(&self) -> bool {
        self.code == Some(0)
    }

    /// The most useful line of what it printed, for an error message.
    pub(crate) fn reason(&self) -> String {
        if self.timed_out {
            return "it didn't finish in time".to_owned();
        }
        if self.stopped {
            return "it stopped at a prompt".to_owned();
        }
        let text = if self.stderr.trim().is_empty() {
            &self.stdout
        } else {
            &self.stderr
        };
        let last = text
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("");
        match (self.code, last.trim()) {
            (Some(c), "") => format!("it exited with {c}"),
            (Some(c), l) => format!("it exited with {c}: {l}"),
            (None, "") => "it was killed by a signal".to_owned(),
            (None, l) => format!("it was killed by a signal: {l}"),
        }
    }
}

/// Runs commands.
pub(crate) trait Runner {
    /// Runs one command to the end.
    fn run(&self, cmd: &Cmd) -> io::Result<Output>;
}

/// Tells and passes time.
pub(crate) trait Clock {
    /// Time since an arbitrary start.
    fn now(&self) -> Duration;
    /// Waits.
    fn sleep(&self, d: Duration);
}

/// The caller's environment.
#[derive(Debug, Clone, Default)]
pub(crate) struct Env {
    /// Every environment variable, as the process got them.
    pub(crate) vars: Vec<(String, String)>,
    /// The effective user ID.
    pub(crate) euid: u32,
}

impl Env {
    /// One variable's value.
    pub(crate) fn var(&self, name: &str) -> Option<&str> {
        self.vars
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// One variable's value, if it is set and not empty.
    pub(crate) fn nonempty(&self, name: &str) -> Option<&str> {
        self.var(name).filter(|v| !v.is_empty())
    }
}

/// The machine, as multibird sees it.
pub(crate) struct Sys {
    /// The filesystem root every absolute path is read under (`/`, except in tests).
    pub(crate) root: PathBuf,
    /// Runs commands.
    pub(crate) runner: Box<dyn Runner>,
    /// Tells and passes time.
    pub(crate) clock: Box<dyn Clock>,
    /// The caller's environment.
    pub(crate) env: Env,
    /// This program's own path (the upgrade watcher runs it).
    pub(crate) exe: String,
    /// The owner a file must have to be trusted as root's (0, except in tests).
    pub(crate) trusted_uid: u32,
}

/// A user account, from `getent passwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct User {
    /// The account name.
    pub(crate) name: String,
    /// Its user ID.
    pub(crate) uid: u32,
    /// Its home directory.
    pub(crate) home: String,
}

impl Sys {
    /// The real machine.
    ///
    /// Debug builds (the tests) honor `MULTIBIRD_TEST_ROOT` and `MULTIBIRD_TEST_EUID`;
    /// release builds ignore them.
    pub(crate) fn real() -> Result<Self> {
        let vars: Vec<(String, String)> = std::env::vars_os()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            })
            .collect();
        let mut env = Env { vars, euid: 0 };
        let mut root = PathBuf::from("/");
        let mut euid = None;
        if cfg!(debug_assertions) {
            if let Some(r) = env.nonempty("MULTIBIRD_TEST_ROOT") {
                root = PathBuf::from(r);
            }
            euid = env
                .nonempty("MULTIBIRD_TEST_EUID")
                .and_then(|v| v.parse().ok());
        }
        env.euid = match euid {
            Some(e) => e,
            None => effective_uid()?,
        };
        let exe = std::env::current_exe()
            .and_then(fs::canonicalize)
            .map_or_default(|p| p.to_string_lossy().into_owned());
        let trusted_uid = if root == Path::new("/") {
            0
        } else {
            effective_uid()?
        };
        Ok(Self {
            root,
            runner: Box::new(RealRunner),
            clock: Box::new(RealClock::default()),
            env,
            exe,
            trusted_uid,
        })
    }

    /// An absolute path under the root.
    pub(crate) fn path(&self, abs: &str) -> PathBuf {
        if self.root == Path::new("/") {
            PathBuf::from(abs)
        } else {
            self.root.join(abs.trim_start_matches('/'))
        }
    }

    /// The caller is root.
    pub(crate) fn is_root(&self) -> bool {
        self.env.euid == 0
    }

    /// Refuses unless the caller is root.
    pub(crate) fn require_root(&self, command: &str) -> Result<()> {
        if self.is_root() {
            Ok(())
        } else {
            Err(Error::needs_root(command))
        }
    }

    /// The user who ran sudo, if this is root under sudo.
    pub(crate) fn sudo_user(&self) -> Option<&str> {
        if !self.is_root() {
            return None;
        }
        self.env.nonempty("SUDO_USER").filter(|u| *u != "root")
    }

    /// Reads a file; `None` if it doesn't exist.
    pub(crate) fn read_opt(&self, abs: &str) -> Result<Option<String>> {
        let p = self.path(abs);
        match fs::read_to_string(&p) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::io("read", Path::new(abs), &e)),
        }
    }

    /// Whether a path exists (a dangling symlink counts).
    pub(crate) fn exists(&self, abs: &str) -> bool {
        fs::symlink_metadata(self.path(abs)).is_ok()
    }

    /// Where a symlink points, if the path is one.
    pub(crate) fn read_link(&self, abs: &str) -> Option<String> {
        fs::read_link(self.path(abs))
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }

    /// Creates a directory and its parents, and sets the last one's mode.
    pub(crate) fn create_dir(&self, abs: &str, mode: u32) -> Result<()> {
        let p = self.path(abs);
        fs::create_dir_all(&p).map_err(|e| Error::io("create", Path::new(abs), &e))?;
        fs::set_permissions(&p, fs::Permissions::from_mode(mode))
            .map_err(|e| Error::io("set the mode of", Path::new(abs), &e))
    }

    /// Writes a file in one step (a temporary file renamed over it), with this mode.
    pub(crate) fn write(&self, abs: &str, content: &str, mode: u32) -> Result<()> {
        let p = self.path(abs);
        let dir = p
            .parent()
            .ok_or_else(|| Error::new(format!("{abs} has no parent directory")))?;
        fs::create_dir_all(dir).map_err(|e| Error::io("create", dir, &e))?;
        let name = p
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
        let result = (|| -> io::Result<()> {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(mode)
                .open(&tmp)?;
            f.set_permissions(fs::Permissions::from_mode(mode))?;
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
            fs::rename(&tmp, &p)
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            return Err(Error::io("write", Path::new(abs), &e));
        }
        Ok(())
    }

    /// Removes a file; nothing if it is already gone.
    pub(crate) fn remove_file(&self, abs: &str) -> Result<()> {
        match fs::remove_file(self.path(abs)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::io("remove", Path::new(abs), &e)),
        }
    }

    /// Removes a directory tree; nothing if it is already gone.
    pub(crate) fn remove_dir_all(&self, abs: &str) -> Result<()> {
        match fs::remove_dir_all(self.path(abs)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::io("remove", Path::new(abs), &e)),
        }
    }

    /// The names in a directory, sorted; empty if it doesn't exist.
    pub(crate) fn list_dir(&self, abs: &str) -> Result<Vec<String>> {
        let rd = match fs::read_dir(self.path(abs)) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::io("list", Path::new(abs), &e)),
        };
        let mut names = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|e| Error::io("list", Path::new(abs), &e))?;
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    /// Whether root can trust a program file (a real path, not under the root): owned by
    /// root (or the test user), not writable by group or others, and the same for its
    /// directory.
    pub(crate) fn trusted_file(&self, path: &str) -> std::result::Result<(), String> {
        use std::os::unix::fs::MetadataExt;
        let check = |p: &Path, what: &str| -> std::result::Result<(), String> {
            let m = fs::metadata(p).map_err(|e| format!("{what} {}: {e}", p.display()))?;
            if m.uid() != self.trusted_uid {
                return Err(format!(
                    "{what} {} belongs to user {}, not root",
                    p.display(),
                    m.uid()
                ));
            }
            if m.mode() & 0o022 != 0 {
                return Err(format!(
                    "{what} {} can be changed by other users (mode {:o})",
                    p.display(),
                    m.mode() & 0o777
                ));
            }
            Ok(())
        };
        let p = Path::new(path);
        check(p, "the file")?;
        if let Some(dir) = p.parent() {
            check(dir, "its directory")?;
        }
        Ok(())
    }

    /// Runs a command; a command that can't be started is an error.
    pub(crate) fn run(&self, cmd: &Cmd) -> Result<Output> {
        self.runner.run(cmd).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                Error::new(format!(
                    "'{}' isn't installed (not found on the PATH)",
                    cmd.program
                ))
            } else {
                Error::new(format!("couldn't run '{}': {e}", cmd.display()))
            }
        })
    }

    /// Runs a command that must succeed, and returns its standard output.
    pub(crate) fn run_ok(&self, cmd: &Cmd) -> Result<String> {
        let out = self.run(cmd)?;
        if out.success() {
            Ok(out.stdout)
        } else {
            Err(Error::new(format!(
                "'{}' failed: {}",
                cmd.display(),
                out.reason()
            )))
        }
    }

    /// Finds a program on the caller's `PATH`, as an absolute path.
    pub(crate) fn find_program(&self, name: &str) -> Option<String> {
        let path = self
            .env
            .nonempty("PATH")
            .unwrap_or("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
        path.split(':')
            .filter(|d| d.starts_with('/'))
            .find_map(|dir| {
                let candidate = Path::new(dir).join(name);
                let meta = fs::metadata(&candidate).ok()?;
                (meta.is_file() && meta.permissions().mode() & 0o111 != 0)
                    .then(|| candidate.to_string_lossy().into_owned())
            })
    }

    /// Looks a user up by name or numeric ID (`getent passwd`, so directory users count).
    pub(crate) fn lookup_user(&self, who: &str) -> Result<User> {
        let out = self.run(&Cmd::new("getent", ["passwd", who]))?;
        if !out.success() {
            return Err(Error::new(format!(
                "there is no user '{who}' on this machine"
            )));
        }
        parse_passwd_line(out.stdout.lines().next().unwrap_or(""))
            .ok_or_else(|| Error::new(format!("couldn't read the account of user '{who}'")))
    }

    /// Waits until `ready` says yes, checking every `step`, for at most `limit`.
    pub(crate) fn wait_until(
        &self,
        limit: Duration,
        step: Duration,
        mut ready: impl FnMut() -> bool,
    ) -> bool {
        let start = self.clock.now();
        loop {
            if ready() {
                return true;
            }
            if self.clock.now().saturating_sub(start) >= limit {
                return false;
            }
            self.clock.sleep(step);
        }
    }
}

/// Reads one `getent passwd` line.
pub(crate) fn parse_passwd_line(line: &str) -> Option<User> {
    let f: Vec<&str> = line.trim_end().split(':').collect();
    if f.len() < 7 || f[0].is_empty() {
        return None;
    }
    Some(User {
        name: f[0].to_owned(),
        uid: f[2].parse().ok()?,
        home: f[5].to_owned(),
    })
}

/// The process's effective user ID, from `/proc/self/status`.
fn effective_uid() -> Result<u32> {
    let status = fs::read_to_string("/proc/self/status")
        .map_err(|e| Error::io("read", Path::new("/proc/self/status"), &e))?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| Error::new("couldn't read the effective user ID from /proc/self/status"))
}

/// Runs real commands.
struct RealRunner;

impl Runner for RealRunner {
    fn run(&self, cmd: &Cmd) -> io::Result<Output> {
        let mut c = Command::new(&cmd.program);
        c.args(&cmd.args);
        if let Some(env) = &cmd.env {
            c.env_clear();
            c.envs(env.iter().map(|(k, v)| (k, v)));
        }
        c.stdin(match cmd.stdin {
            Stdin::Null => Stdio::null(),
            Stdin::Inherit => Stdio::inherit(),
        });
        if cmd.interactive {
            let status = c.status()?;
            return Ok(Output {
                code: status.code(),
                ..Output::default()
            });
        }
        c.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = c.spawn()?;
        let seen = Arc::new(AtomicBool::new(false));
        let marker = cmd.stop_when.as_ref().map(|m| m.to_lowercase());
        let out_reader = reader(child.stdout.take(), marker.clone(), Arc::clone(&seen));
        let err_reader = reader(child.stderr.take(), marker, Arc::clone(&seen));
        let start = Instant::now();
        let (mut timed_out, mut stopped) = (false, false);
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if seen.load(Ordering::SeqCst) {
                let _ = child.kill();
                stopped = true;
                break child.wait()?;
            }
            if cmd.timeout.is_some_and(|t| start.elapsed() >= t) {
                let _ = child.kill();
                timed_out = true;
                break child.wait()?;
            }
            thread::sleep(Duration::from_millis(20));
        };
        let stdout = out_reader.join().unwrap_or_default();
        let stderr = err_reader.join().unwrap_or_default();
        Ok(Output {
            code: if timed_out || stopped {
                None
            } else {
                status.code()
            },
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
            timed_out,
            stopped,
        })
    }
}

/// Reads a pipe to the end on its own thread, raising `seen` once the text holds `marker`.
fn reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    marker: Option<String>,
    seen: Arc<AtomicBool>,
) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut all = Vec::new();
        let Some(mut p) = pipe else { return all };
        let mut buf = [0u8; 4096];
        loop {
            match p.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    all.extend_from_slice(&buf[..n]);
                    if let Some(m) = &marker
                        && String::from_utf8_lossy(&all)
                            .to_lowercase()
                            .contains(m.as_str())
                    {
                        seen.store(true, Ordering::SeqCst);
                    }
                }
            }
        }
        all
    })
}

/// The real clock.
struct RealClock {
    start: Instant,
}

impl Default for RealClock {
    fn default() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Clock for RealClock {
    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    fn sleep(&self, d: Duration) {
        thread::sleep(d);
    }
}

#[cfg(test)]
pub(crate) mod fake {
    //! Fakes for the tests: a runner that answers from a closure and records every call,
    //! and a clock that never really sleeps.

    use std::cell::{Cell, RefCell};
    use std::io;
    use std::rc::Rc;
    use std::time::Duration;

    use super::{Clock, Cmd, Env, Output, Runner, Sys};

    /// The calls a fake runner saw.
    pub(crate) type Calls = Rc<RefCell<Vec<Cmd>>>;

    /// How a fake runner answers a command.
    type Answer = Box<dyn Fn(&Cmd) -> io::Result<Output>>;

    /// A runner that answers from a closure.
    pub(crate) struct FakeRunner {
        calls: Calls,
        answer: Answer,
    }

    impl Runner for FakeRunner {
        fn run(&self, cmd: &Cmd) -> io::Result<Output> {
            self.calls.borrow_mut().push(cmd.clone());
            (self.answer)(cmd)
        }
    }

    /// A clock that moves only when something sleeps.
    #[derive(Default)]
    pub(crate) struct FakeClock {
        now: Cell<Duration>,
    }

    impl Clock for FakeClock {
        fn now(&self) -> Duration {
            self.now.get()
        }

        fn sleep(&self, d: Duration) {
            self.now.set(self.now.get() + d);
        }
    }

    /// A successful command's output (a `Result`, as a runner returns it).
    #[allow(clippy::unnecessary_wraps)]
    pub(crate) fn ok(stdout: &str) -> io::Result<Output> {
        Ok(Output {
            code: Some(0),
            stdout: stdout.to_owned(),
            ..Output::default()
        })
    }

    /// A failed command's output (a `Result`, as a runner returns it).
    #[allow(clippy::unnecessary_wraps)]
    pub(crate) fn fail(code: i32, stderr: &str) -> io::Result<Output> {
        Ok(Output {
            code: Some(code),
            stderr: stderr.to_owned(),
            ..Output::default()
        })
    }

    /// A machine rooted at `root`, with this environment and these command answers.
    pub(crate) fn sys(
        root: &std::path::Path,
        euid: u32,
        vars: &[(&str, &str)],
        answer: impl Fn(&Cmd) -> io::Result<Output> + 'static,
    ) -> (Sys, Calls) {
        let calls: Calls = Rc::default();
        let vars: Vec<(String, String)> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let sys = sys_with(
            root,
            euid,
            vars,
            "/usr/local/bin/multibird",
            Rc::clone(&calls),
            answer,
        );
        (sys, calls)
    }

    /// The same, recording into the given calls and naming this program's own path.
    pub(crate) fn sys_with(
        root: &std::path::Path,
        euid: u32,
        vars: Vec<(String, String)>,
        exe: &str,
        calls: Calls,
        answer: impl Fn(&Cmd) -> io::Result<Output> + 'static,
    ) -> Sys {
        Sys {
            root: root.to_path_buf(),
            runner: Box::new(FakeRunner {
                calls,
                answer: Box::new(answer),
            }),
            clock: Box::new(FakeClock::default()),
            env: Env { vars, euid },
            exe: exe.to_owned(),
            trusted_uid: super::effective_uid().unwrap_or(0),
        }
    }

    /// The command lines a fake runner saw.
    pub(crate) fn lines(calls: &Calls) -> Vec<String> {
        calls.borrow().iter().map(Cmd::display).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_live_under_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let (sys, _) = fake::sys(dir.path(), 0, &[], |_| fake::ok(""));
        assert_eq!(sys.path("/etc/x"), dir.path().join("etc/x"));
        sys.write("/etc/a/b.json", "{}", 0o600).unwrap();
        let meta = fs::metadata(dir.path().join("etc/a/b.json")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            sys.read_opt("/etc/a/b.json").unwrap().as_deref(),
            Some("{}")
        );
        assert_eq!(sys.read_opt("/etc/a/none").unwrap(), None);
        assert_eq!(sys.list_dir("/etc/a").unwrap(), vec!["b.json"]);
        assert_eq!(sys.list_dir("/nope").unwrap(), Vec::<String>::new());
        sys.remove_file("/etc/a/b.json").unwrap();
        sys.remove_file("/etc/a/b.json").unwrap();
    }

    #[test]
    fn writes_replace_files_whole() {
        let dir = tempfile::tempdir().unwrap();
        let (sys, _) = fake::sys(dir.path(), 0, &[], |_| fake::ok(""));
        sys.write("/f", "long content", 0o644).unwrap();
        sys.write("/f", "short", 0o644).unwrap();
        assert_eq!(sys.read_opt("/f").unwrap().as_deref(), Some("short"));
        assert_eq!(
            sys.list_dir("/").unwrap(),
            vec!["f"],
            "no temporary file left behind"
        );
    }

    #[test]
    fn root_and_sudo() {
        let dir = tempfile::tempdir().unwrap();
        let (sys, _) = fake::sys(dir.path(), 0, &[("SUDO_USER", "alice")], |_| fake::ok(""));
        assert!(sys.is_root());
        assert_eq!(sys.sudo_user(), Some("alice"));
        let (user, _) = fake::sys(dir.path(), 1000, &[("SUDO_USER", "alice")], |_| {
            fake::ok("")
        });
        assert_eq!(user.sudo_user(), None);
        let err = user.require_root("add work").unwrap_err();
        assert!(err.to_string().contains("sudo multibird add work"));
    }

    #[test]
    fn passwd_lines() {
        assert_eq!(
            parse_passwd_line("alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"),
            Some(User {
                name: "alice".into(),
                uid: 1000,
                home: "/home/alice".into()
            })
        );
        assert_eq!(parse_passwd_line(""), None);
        assert_eq!(parse_passwd_line("a:x:notanumber:1::/:/bin/sh"), None);
    }

    #[test]
    fn output_reasons() {
        let o = Output {
            code: Some(1),
            stderr: "first\nthe real reason\n\n".into(),
            ..Output::default()
        };
        assert_eq!(o.reason(), "it exited with 1: the real reason");
        let t = Output {
            timed_out: true,
            ..Output::default()
        };
        assert_eq!(t.reason(), "it didn't finish in time");
    }

    #[test]
    fn the_real_runner_captures_and_times_out() {
        // Real processes start only while no test has a lock file open (crate::lock).
        let run = |cmd: &Cmd| crate::lock::spawning_alone(|| RealRunner.run(cmd));
        let out = run(&Cmd::new("sh", ["-c", "echo out; echo err >&2; exit 3"])).unwrap();
        assert_eq!(out.code, Some(3));
        assert_eq!(out.stdout, "out\n");
        assert_eq!(out.stderr, "err\n");
        let mut slow = Cmd::new("sleep", ["5"]);
        slow.timeout = Some(Duration::from_millis(100));
        let out = run(&slow).unwrap();
        assert!(out.timed_out);
        let mut prompt = Cmd::new("sh", ["-c", "echo 'Use this URL to log in:'; sleep 5"]);
        prompt.stop_when = Some("use this url".into());
        let out = run(&prompt).unwrap();
        assert!(out.stopped && !out.timed_out && out.code.is_none());
        let mut env = Cmd::new("sh", ["-c", "echo \"$ONLY\"; echo \"${HOME:-none}\""]);
        env.env = Some(vec![
            ("ONLY".into(), "this".into()),
            ("PATH".into(), "/usr/bin:/bin".into()),
        ]);
        assert_eq!(run(&env).unwrap().stdout, "this\nnone\n");
    }

    #[test]
    fn wait_until_gives_up() {
        let dir = tempfile::tempdir().unwrap();
        let (sys, _) = fake::sys(dir.path(), 0, &[], |_| fake::ok(""));
        let mut n = 0;
        assert!(
            !sys.wait_until(Duration::from_secs(3), Duration::from_secs(1), || {
                n += 1;
                false
            })
        );
        assert_eq!(n, 4);
        assert!(sys.wait_until(Duration::from_secs(3), Duration::from_secs(1), || true));
    }

    #[test]
    fn find_program_uses_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        fs::create_dir(&bin).unwrap();
        fs::write(bin.join("tool"), "#!/bin/sh\n").unwrap();
        fs::set_permissions(bin.join("tool"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(bin.join("plain"), "").unwrap();
        let path = bin.to_string_lossy().into_owned();
        let (sys, _) = fake::sys(dir.path(), 0, &[("PATH", &path)], |_| fake::ok(""));
        assert_eq!(sys.find_program("tool"), Some(format!("{path}/tool")));
        assert_eq!(sys.find_program("plain"), None, "not executable");
        assert_eq!(sys.find_program("none"), None);
    }
}
