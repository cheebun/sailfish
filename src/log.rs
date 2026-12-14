//! Leveled logging (`log_level`, P9).
//!
//! One `Logger` per application instance, so tests can capture what a single
//! instance logs while other tests run in parallel. Lines go to stdout
//! (stderr for `warn` and `error`).

use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
    Trace = 4,
}

impl Level {
    pub const NAMES: &'static [&'static str] = &["error", "warn", "info", "debug", "trace"];

    pub fn parse(s: &str) -> Option<Level> {
        Some(match s {
            "error" => Level::Error,
            "warn" => Level::Warn,
            "info" => Level::Info,
            "debug" => Level::Debug,
            "trace" => Level::Trace,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        Self::NAMES[self as usize]
    }
}

#[derive(Default)]
pub struct Logger {
    level: AtomicU8,
    /// When set, lines are collected here instead of printed (tests).
    capture: Option<Mutex<Vec<String>>>,
}

impl Logger {
    pub fn new(level: Level) -> Logger {
        Logger {
            level: AtomicU8::new(level as u8),
            capture: None,
        }
    }

    /// A logger that keeps every line (at any level up to `level`) for inspection.
    pub fn capturing(level: Level) -> Logger {
        Logger {
            level: AtomicU8::new(level as u8),
            capture: Some(Mutex::new(Vec::new())),
        }
    }

    pub fn set_level(&self, level: Level) {
        self.level.store(level as u8, Ordering::Relaxed);
    }

    pub fn enabled(&self, level: Level) -> bool {
        level as u8 <= self.level.load(Ordering::Relaxed)
    }

    pub fn emit(&self, level: Level, line: &str) {
        if !self.enabled(level) {
            return;
        }
        self.always(level, line);
    }

    /// Print regardless of the level (startup line, reload confirmation).
    pub fn always(&self, level: Level, line: &str) {
        if let Some(c) = &self.capture {
            c.lock().unwrap().push(line.to_string());
        } else if level <= Level::Warn {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    }

    /// Captured lines (empty unless created with `capturing`).
    pub fn lines(&self) -> Vec<String> {
        self.capture
            .as_ref()
            .map(|c| c.lock().unwrap().clone())
            .unwrap_or_default()
    }

    pub fn error(&self, line: &str) {
        self.emit(Level::Error, line)
    }
    pub fn warn(&self, line: &str) {
        self.emit(Level::Warn, line)
    }
    pub fn info(&self, line: &str) {
        self.emit(Level::Info, line)
    }
    pub fn debug(&self, line: &str) {
        self.emit(Level::Debug, line)
    }
}
