//! Core domain models, policies, errors, and provider traits for SysDoc.

pub mod error;
pub mod models;
pub mod policy;
pub mod traits;

pub use error::CoreError;
pub use models::*;
pub use policy::*;
pub use traits::{
    HardwareInspectionProvider, InventoryInspectionProvider, LogsInspectionProvider,
    NetworkInspectionProvider, PathSafetyProbe, SecurityPostureProvider, StartupInspectionProvider,
    StorageAnalysisProvider, StorageTreeProvider, SystemInspectionProvider,
    TuningInspectionProvider,
};
