//! Error type shared by every oxguard-core module.

use std::path::PathBuf;

/// Result alias used across the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Everything that can go wrong in the engine.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Filesystem access failed.
    #[error("{path}: {source}")]
    Io {
        /// File the operation targeted.
        path: PathBuf,
        /// Underlying OS error.
        source: std::io::Error,
    },
    /// A configuration file or value is malformed.
    #[error("config: {0}")]
    Config(String),
    /// A regular expression failed to compile.
    #[error("invalid regex `{regex}`: {reason}")]
    Regex {
        /// The offending (already tag-resolved) expression.
        regex: String,
        /// Compiler message.
        reason: String,
    },
    /// A named object (jail, filter, action) does not exist.
    #[error("{kind} `{name}` not found")]
    NotFound {
        /// Object kind, for example `jail`.
        kind: &'static str,
        /// Object name.
        name: String,
    },
    /// Input rejected by validation.
    #[error("invalid {what}: {detail}")]
    Invalid {
        /// What was being validated.
        what: &'static str,
        /// Why it failed.
        detail: String,
    },
    /// SQLite failure.
    #[error("database: {0}")]
    Db(String),
}

impl Error {
    /// Build an [`Error::Io`] with its path.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Error::Io {
            path: path.into(),
            source,
        }
    }
    /// Shorthand for [`Error::Config`].
    pub fn config(msg: impl Into<String>) -> Self {
        Error::Config(msg.into())
    }
}

impl From<turso::Error> for Error {
    fn from(e: turso::Error) -> Self {
        Error::Db(e.to_string())
    }
}
