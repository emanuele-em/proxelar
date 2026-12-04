//! Proxelar's interactive terminal interface for applications using `proxyapi`.
//!
//! Pass the proxy's existing events, interception state, replay sender and
//! cancellation token to [`tui::run`]. The application owns proxy startup and
//! shutdown; the TUI displays traffic and sends user decisions through those
//! same channels.
#![forbid(unsafe_code)]

pub mod theme;
#[path = "interface/tui/mod.rs"]
pub mod tui;
pub mod wireguard_setup;

// Share formatting with the binary's terminal interface without exposing
// terminal or web server internals as part of the TUI library API.
mod interface {
    mod format_size;
    pub(crate) use format_size::format_size;
}
