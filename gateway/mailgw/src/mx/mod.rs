//! The MX mode (`MAILGW_MODE=mx`): receives mail on port 25 and does nothing else. A message is written to disk while it
//! arrives, checked, written to the object store and recorded by the API, and only then answered `250`.
pub mod api;
pub mod auth;
pub mod checks;
pub mod config;
#[cfg(test)]
pub mod fake;
pub mod levers;
pub mod listen;
pub mod ready;
pub mod records;
pub mod scan;
pub mod session;
pub mod spool;
pub mod store;
