//! Waregone ransomware guard (`wg guard`): watches folders, scores mass encryption,
//! uses canary (decoy) files, and can suspend or kill the attacking process.
//!
//! The Python package `waregone.realtime` is the specification.

pub mod attribution;
pub mod canary;
pub mod detector;
pub mod magic;
pub mod monitor;
pub mod safety;
pub mod sensor;
#[cfg(all(feature = "ebpf", target_os = "linux"))]
mod sensor_ebpf;

pub use detector::{Detector, DetectorConfig, Trigger};
pub use monitor::{Guard, GuardConfig, GuardEvent, OnEvent};
pub use safety::Mode;
