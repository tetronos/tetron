//! Live-reloadable file-log level (LOG-004, follow-up to LOG-003).
//!
//! `main::init_tracing()` wraps the file layer's `EnvFilter` in a
//! `tracing_subscriber::reload::Layer` and registers the returned `Handle`
//! here via [`set_handle`] -- process-global state, the same shape
//! `LogGuard`/the panic hook already use for tracing/process-lifetime
//! concerns, since there is exactly one subscriber per process. A daemon
//! handling `IpcMessage::SetLogLevel` then calls [`reload_log_level`] to
//! swap the running filter without a restart.

use std::sync::OnceLock;

use anyhow::Result;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::Registry;
use tracing_subscriber::reload;

type Handle = reload::Handle<EnvFilter, Registry>;

static HANDLE: OnceLock<Handle> = OnceLock::new();

/// Registers the reload handle. Called once from `init_tracing()` at
/// process startup; a second call (there should never be one) is a no-op.
pub fn set_handle(handle: Handle) {
    let _ = HANDLE.set(handle);
}

/// LOG-007: iroh opens an INFO span for every UDP send in
/// `iroh::socket::transports`, which logs nothing at info itself. Its
/// submodules keep `info`.
const QUIET_HOT_PATH: &str = "iroh::socket::transports=warn,\
iroh::socket::transports::relay=info,iroh::socket::transports::ip=info,\
iroh::socket::transports::custom=info";

/// The file-log filter directive for `level`, used at startup by
/// `init_tracing()` when `RUST_LOG` is unset and by the live reload.
pub fn filter_directives(level: &str) -> String {
    format!("info,tetron={level},{QUIET_HOT_PATH}")
}

fn build_filter(level: &str) -> Result<EnvFilter> {
    EnvFilter::try_new(filter_directives(level))
        .map_err(|e| anyhow::anyhow!("invalid log level {level:?}: {e}"))
}

/// Swaps the running file-log filter to `level` (trace/debug/info/warn/error).
/// Errors if no handle was ever registered (a process that never called
/// `init_tracing(true)`, e.g. a bare CLI invocation) or if the reload itself
/// fails (the subscriber was somehow dropped).
pub fn reload_log_level(level: &str) -> Result<()> {
    let handle = HANDLE
        .get()
        .ok_or_else(|| anyhow::anyhow!("log filter is not live-reloadable in this process"))?;
    let filter = build_filter(level)?;
    handle
        .reload(filter)
        .map_err(|e| anyhow::anyhow!("failed to reload log filter: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_filter_accepts_every_valid_level() {
        for level in ["trace", "debug", "info", "warn", "error"] {
            assert!(build_filter(level).is_ok(), "level {level} should parse");
        }
    }

    /// LOG-007: iroh's per-send span is off at every `log-level`, while its
    /// submodules and the rest of iroh still log at info.
    #[test]
    fn every_level_quiets_only_the_iroh_send_span() {
        use tracing::{Level, enabled};
        use tracing_subscriber::layer::SubscriberExt;

        for level in ["trace", "debug", "info", "warn", "error"] {
            let filter = build_filter(level).unwrap();
            let subscriber = tracing_subscriber::registry().with(filter);
            tracing::subscriber::with_default(subscriber, || {
                assert!(!enabled!(target: "iroh::socket::transports", Level::INFO));
                assert!(enabled!(target: "iroh::socket::transports", Level::WARN));
                assert!(enabled!(target: "iroh::socket::transports::relay::actor", Level::INFO));
                assert!(enabled!(target: "iroh::socket::transports::ip", Level::INFO));
                assert!(enabled!(target: "iroh::socket::transports::custom", Level::INFO));
                assert!(enabled!(target: "iroh::endpoint", Level::INFO));
            });
        }
    }

    #[test]
    fn build_filter_rejects_garbage() {
        assert!(build_filter("not-a-level!!").is_err());
    }

    /// No test in this binary ever calls `set_handle` (only `main::init_tracing`
    /// does, and tests never invoke `main`), so the handle is guaranteed unset
    /// for the lifetime of this process -- safe to assert on deterministically.
    #[test]
    fn reload_log_level_errors_when_handle_not_set() {
        assert!(reload_log_level("debug").is_err());
    }
}
