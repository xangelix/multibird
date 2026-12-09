//! The one error type: what is wrong, and what to do about it.

use std::fmt;
use std::io;
use std::path::Path;

use crate::names::TOOL;

/// What went wrong, in a sentence, and the steps that fix it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Error {
    what: String,
    fix: Vec<String>,
}

/// The crate's result type.
pub(crate) type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// An error that says what is wrong.
    pub(crate) fn new(what: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            fix: Vec::new(),
        }
    }

    /// Adds a line of the fix (a sentence or a command), printed below the error.
    #[must_use]
    pub(crate) fn fix(mut self, line: impl Into<String>) -> Self {
        self.fix.push(line.into());
        self
    }

    /// A file operation that failed.
    pub(crate) fn io(action: &str, path: &Path, err: &io::Error) -> Self {
        Self::new(format!("couldn't {action} {}: {err}", path.display()))
    }

    /// A command that only root may run.
    pub(crate) fn needs_root(command: &str) -> Self {
        Self::new(format!(
            "'{TOOL} {command}' changes the machine and needs root"
        ))
        .fix(format!("Run it with sudo: sudo {TOOL} {command}"))
    }

    /// The lines of the fix.
    pub(crate) fn fix_lines(&self) -> &[String] {
        &self.fix
    }

    /// The sentence that says what is wrong.
    pub(crate) fn what(&self) -> &str {
        &self.what
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{TOOL}: {}", self.what)?;
        for line in &self.fix {
            write!(f, "\n  {line}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_puts_the_fix_under_the_error() {
        let e = Error::new("the daemon isn't running")
            .fix("Start it:")
            .fix("sudo systemctl start multibird-work.service");
        assert_eq!(
            e.to_string(),
            "multibird: the daemon isn't running\n  Start it:\n  sudo systemctl start multibird-work.service"
        );
    }

    #[test]
    fn needs_root_names_the_command() {
        let e = Error::needs_root("add work --url https://net.example.com");
        assert!(
            e.to_string()
                .contains("sudo multibird add work --url https://net.example.com")
        );
    }

    #[test]
    fn io_names_the_path() {
        let e = Error::io(
            "read",
            Path::new("/etc/x"),
            &io::Error::new(io::ErrorKind::NotFound, "gone"),
        );
        assert_eq!(e.what(), "couldn't read /etc/x: gone");
    }
}
