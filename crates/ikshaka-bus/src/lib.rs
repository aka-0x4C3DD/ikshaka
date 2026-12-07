#![forbid(unsafe_code)]
//! Bounded multi-priority internal event bus, shedding, and `redb` durable outbox.

mod bus;
mod outbox;

pub use bus::{BusConfig, BusQueueDepths, ControlSignal, PriorityEventBus};
pub use outbox::{
    DurableOutbox, DurableP0Record, DurableP0Status, KillSwitchAbortReport, OutboxEntry,
    OutboxKind, OutboxPayload, OutboxStatus,
};
