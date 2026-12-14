//! Waregone background agent. Runs the ransomware guard as a user service and answers
//! status and alert requests on a local socket (Linux) or named pipe (Windows).

pub mod config;
pub mod service;
pub mod store;
#[cfg(windows)]
pub mod winsvc;

pub mod agent;
pub mod ipc;
