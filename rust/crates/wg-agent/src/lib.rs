//! Waregone background agent. Runs the ransomware guard as a user service and answers
//! status and alert requests on a local socket (Unix only for now).

pub mod config;
pub mod service;
pub mod store;

#[cfg(unix)]
pub mod agent;
#[cfg(unix)]
pub mod ipc;
