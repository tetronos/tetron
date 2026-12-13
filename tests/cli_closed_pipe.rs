//! CLI-PIPE-001: a closed output pipe ends a client command quietly.

use std::process::{Command, Stdio};

fn run_with_closed_stdout(args: &[&str]) {
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    let out = Command::new(env!("CARGO_BIN_EXE_tetron"))
        .args(args)
        .stdout(Stdio::from(writer))
        .stderr(Stdio::piped())
        .output()
        .expect("run tetron");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{args:?}: {} {stderr}", out.status);
    assert!(!stderr.contains("panic"), "{args:?}: {stderr}");
}

#[test]
fn completions_survive_a_closed_pipe() {
    run_with_closed_stdout(&["completions", "bash"]);
}

#[test]
fn version_survives_a_closed_pipe() {
    run_with_closed_stdout(&["version"]);
}
