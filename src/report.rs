//! Tabular check reports shared by the library and the CLI.

use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    Warn,
    Info,
}

impl Status {
    pub fn tag(self) -> &'static str {
        match self {
            Status::Pass => "[PASS]",
            Status::Fail => "[FAIL]",
            Status::Warn => "[WARN]",
            Status::Info => "[INFO]",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Check {
    pub status: Status,
    pub name: String,
    pub detail: String,
}

/// An ordered list of the checks a verifier performed.
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub checks: Vec<Check>,
}

impl Report {
    pub fn new() -> Self {
        Self::default()
    }

    fn push(&mut self, status: Status, name: &str, detail: impl Into<String>) {
        self.checks.push(Check {
            status,
            name: name.to_string(),
            detail: detail.into(),
        });
    }

    pub fn pass(&mut self, name: &str, detail: impl Into<String>) {
        self.push(Status::Pass, name, detail);
    }

    pub fn fail(&mut self, name: &str, detail: impl Into<String>) {
        self.push(Status::Fail, name, detail);
    }

    pub fn warn(&mut self, name: &str, detail: impl Into<String>) {
        self.push(Status::Warn, name, detail);
    }

    pub fn info(&mut self, name: &str, detail: impl Into<String>) {
        self.push(Status::Info, name, detail);
    }

    pub fn count(&self, status: Status) -> usize {
        self.checks.iter().filter(|c| c.status == status).count()
    }

    /// Renders one aligned line per check.
    pub fn render(&self) -> String {
        let width = self
            .checks
            .iter()
            .map(|c| c.name.chars().count())
            .max()
            .unwrap_or(0);
        let mut out = String::new();
        for c in &self.checks {
            let _ = writeln!(
                out,
                "  {} {:<width$}  {}",
                c.status.tag(),
                c.name,
                c.detail,
                width = width
            );
        }
        out
    }
}
