//! Secret-free structured events and bounded log sinks.

mod failure;
mod sink;
mod text;

pub use failure::{FailureCause, FailureDetail, FailureStage};

pub use sink::{
    AdmissionResource, BackendStatus, ClientFailure, HandoffUdpEndReason, LogEvent, LogWriteError,
    Logger, RejectionReason,
};
