//! Core engine of oxguard: a Rust reimplementation of fail2ban's detection and ban logic.
#![forbid(unsafe_code)]

pub mod action;
pub mod actlog;
pub mod date;
pub mod db;
pub mod error;
pub mod failregex;
pub mod filter;
pub mod ignore;
pub mod ini;
pub mod jail;
pub mod net;
pub mod tracker;

pub use error::{Error, Result};
