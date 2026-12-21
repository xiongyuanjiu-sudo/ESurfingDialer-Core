use std::collections::VecDeque;
use std::sync::{Arc, RwLock};

use chrono::Local;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn label(self) -> &'static str {
        match self {
            LogLevel::Debug => "DEBUG",
            LogLevel::Info => "INFO",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    #[allow(dead_code)]
    pub id: u64,
    pub time: String,
    pub level: LogLevel,
    pub message: String,
}

struct Inner {
    seq: u64,
    min_level: LogLevel,
    max_entries: usize,
    entries: VecDeque<LogEntry>,
}

#[derive(Clone)]
pub struct LogStore {
    inner: Arc<RwLock<Inner>>,
}

impl Default for LogStore {
    fn default() -> Self {
        Self::new(500)
    }
}

impl LogStore {
    pub fn new(max_entries: usize) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Inner {
                seq: 0,
                min_level: LogLevel::Info,
                max_entries,
                entries: VecDeque::new(),
            })),
        }
    }

    pub fn set_min_level(&self, level: LogLevel) {
        if let Ok(mut g) = self.inner.write() {
            g.min_level = level;
        }
    }

    pub fn debug(&self, msg: impl Into<String>) {
        self.append(LogLevel::Debug, msg.into());
    }

    pub fn info(&self, msg: impl Into<String>) {
        self.append(LogLevel::Info, msg.into());
    }

    pub fn warn(&self, msg: impl Into<String>) {
        self.append(LogLevel::Warn, msg.into());
    }

    pub fn error(&self, msg: impl Into<String>) {
        self.append(LogLevel::Error, msg.into());
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.inner.write() {
            g.entries.clear();
        }
    }

    pub fn entries(&self) -> Vec<LogEntry> {
        self.inner
            .read()
            .map(|g| g.entries.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn export_text(&self) -> String {
        self.entries()
            .into_iter()
            .map(|e| format!("[{}] [{}] {}", e.time, e.level.label(), e.message))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn append(&self, level: LogLevel, message: String) {
        if let Ok(mut g) = self.inner.write() {
            if level < g.min_level {
                return;
            }
            g.seq += 1;
            let entry = LogEntry {
                id: g.seq,
                time: Local::now().format("%H:%M:%S").to_string(),
                level,
                message,
            };
            if g.entries.len() >= g.max_entries {
                g.entries.pop_front();
            }
            g.entries.push_back(entry);
        }
    }
}
