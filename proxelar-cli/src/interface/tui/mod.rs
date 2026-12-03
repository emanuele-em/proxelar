mod handler;
mod state;
mod ui;

use crossterm::{
    event::{Event, EventStream},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use futures::StreamExt as _;
use proxyapi::{InterceptConfig, ProxyEvent};
use proxyapi_models::ProxiedRequest;
use ratatui::prelude::*;
use std::io;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::theme::Theme;
use crate::wireguard_setup::WireGuardSetup;
use handler::handle_key_event;
use state::AppState;
use ui::draw;

/// Guard that restores the terminal on drop, even during panics.
struct RawModeGuard;

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

/// Display traffic from a running proxy and handle interactive interception and replay.
///
/// Uses the same channels and shared interception state as [`proxyapi::ProxyConfig`].
/// Returns when the user quits, the event channel closes, or `cancel` is cancelled.
/// The caller then shuts down its proxy. Terminal state is restored on return.
///
/// # Errors
/// Returns terminal setup, input, or rendering errors to the application.
pub async fn run(
    mut event_rx: mpsc::Receiver<ProxyEvent>,
    intercept: Arc<InterceptConfig>,
    replay_tx: mpsc::Sender<ProxiedRequest>,
    wireguard_setup: Option<Arc<WireGuardSetup>>,
    cancel: CancellationToken,
    theme: Theme,
) -> Result<(), Box<dyn std::error::Error>> {
    enable_raw_mode()?;
    let _guard = RawModeGuard;

    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut state = AppState::new();
    state.theme = theme;
    let mut terminal_events = EventStream::new();
    let mut render_interval = tokio::time::interval(tokio::time::Duration::from_millis(50));
    render_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut dirty = true;

    loop {
        tokio::select! {
            proxy_event = event_rx.recv() => match proxy_event {
                Some(proxy_event) => {
                    state.add_event(proxy_event);
                    dirty = true;
                }
                None => break,
            },
            terminal_event = terminal_events.next() => match terminal_event {
                Some(Ok(Event::Key(key_event))) => {
                    if handle_key_event(key_event, &mut state, &intercept, &replay_tx) {
                        break;
                    }
                    dirty = true;
                }
                Some(Ok(Event::Resize(_, _))) => dirty = true,
                Some(Ok(_)) => {}
                Some(Err(error)) => return Err(error.into()),
                None => break,
            },
            _ = render_interval.tick() => {
                if dirty {
                    terminal.draw(|frame| draw(frame, &mut state, wireguard_setup.as_deref()))?;
                    dirty = false;
                }
            },
            () = cancel.cancelled() => break,
        }
    }

    // RawModeGuard handles cleanup on drop
    Ok(())
}
