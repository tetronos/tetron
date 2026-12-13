//! CLI-PIPE-001: end quietly when the reader of our output goes away.

/// OS errors a write to a closed pipe returns, as `io::Error` displays them.
#[cfg(unix)]
const CLOSED_PIPE_ERRORS: &[&str] = &["(os error 32)"];
#[cfg(windows)]
const CLOSED_PIPE_ERRORS: &[&str] = &["(os error 109)", "(os error 232)"];

/// Is this panic message a print (std) or `clap_complete` hitting a closed pipe?
fn is_closed_pipe_panic(message: &str) -> bool {
    (message.starts_with("failed printing to std")
        && CLOSED_PIPE_ERRORS.iter().any(|e| message.ends_with(e)))
        || (message.starts_with("failed to write completion file")
            && message.contains("kind: BrokenPipe"))
}

/// For client commands only: the daemon keeps its fail-fast hook.
pub(crate) fn install_closed_pipe_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let payload = info.payload();
        let message = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str));
        if message.is_some_and(is_closed_pipe_panic) {
            std::process::exit(0);
        }
        default_hook(info);
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_pipe_panics_are_recognised() {
        for code in CLOSED_PIPE_ERRORS {
            let message = format!("failed printing to stdout: Broken pipe {code}");
            assert!(is_closed_pipe_panic(&message), "{message}");
        }
        assert!(is_closed_pipe_panic(
            "failed to write completion file: Os { code: 32, kind: BrokenPipe, message: \"Broken pipe\" }"
        ));
    }

    #[test]
    fn other_panics_are_not() {
        for message in [
            "failed printing to stdout: No space left on device (os error 28)",
            "failed to write completion file: Os { code: 28, kind: StorageFull }",
            "index out of bounds",
        ] {
            assert!(!is_closed_pipe_panic(message), "{message}");
        }
    }
}
