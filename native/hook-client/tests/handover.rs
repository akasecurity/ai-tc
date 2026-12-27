//! The built client handing calls to the shell client: what it runs, and what it
//! tells that client about the socket it already tried.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

const CLIENT: &str = env!("CARGO_BIN_EXE_hook-client");

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> TempDir {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        // Short, because a unix socket path is limited to about 100 bytes.
        let path = PathBuf::from("/tmp").join(format!(
            "hci-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path.canonicalize().unwrap())
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A scripts folder whose shell client prints the arguments it was given, using
/// shell builtins only so that it runs under any PATH.
fn scripts(dir: &TempDir) -> PathBuf {
    let scripts = dir.0.join("scripts");
    std::fs::create_dir_all(&scripts).unwrap();
    let script = scripts.join("hook-client.sh");
    std::fs::write(
        &script,
        "printf 'SHELL:%s|%s|%s|%s' \"$#\" \"$1\" \"$2\" \"$AKA_NATIVE_CLIENT\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    scripts
}

fn run(args: &[&Path], path: &Path) -> Output {
    let mut child = Command::new(CLIENT)
        .args(args)
        .env_clear()
        .env("PATH", path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"{}").unwrap();
    child.wait_with_output().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn an_unanswered_call_tells_the_shell_client_the_socket_was_tried() {
    let dir = TempDir::new("none");
    let scripts = scripts(&dir);
    let socket = dir.0.join("absent.sock");
    let output = run(
        &[Path::new("pre-tool-use"), &scripts, &socket],
        Path::new("/usr/bin:/bin"),
    );
    assert_eq!(stdout(&output), "SHELL:2|pre-tool-use|unanswered|0");
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn a_declined_call_tells_the_shell_client_the_server_declined_it() {
    let dir = TempDir::new("fb");
    let scripts = scripts(&dir);
    let socket = dir.0.join("s.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut seen = Vec::new();
        stream.read_to_end(&mut seen).unwrap();
        stream.write_all(b"FALLBACK\n").unwrap();
    });
    let output = run(
        &[Path::new("pre-tool-use"), &scripts, &socket],
        Path::new("/usr/bin:/bin"),
    );
    server.join().unwrap();
    assert_eq!(stdout(&output), "SHELL:2|pre-tool-use|declined|0");
}

#[test]
fn a_reply_that_is_neither_ok_nor_fallback_reads_as_unanswered() {
    let dir = TempDir::new("cut");
    let scripts = scripts(&dir);
    let socket = dir.0.join("s.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut seen = Vec::new();
        stream.read_to_end(&mut seen).unwrap();
        stream.write_all(b"O").unwrap();
    });
    let output = run(
        &[Path::new("pre-tool-use"), &scripts, &socket],
        Path::new("/usr/bin:/bin"),
    );
    server.join().unwrap();
    assert_eq!(stdout(&output), "SHELL:2|pre-tool-use|unanswered|0");
}

#[test]
fn extra_arguments_still_reach_the_shell_client() {
    let dir = TempDir::new("argv");
    let scripts = scripts(&dir);
    let socket = dir.0.join("absent.sock");
    let output = run(
        &[
            Path::new("pre-tool-use"),
            &scripts,
            &socket,
            Path::new("extra"),
        ],
        Path::new("/usr/bin:/bin"),
    );
    assert_eq!(stdout(&output), "SHELL:2|pre-tool-use|unanswered|0");
}

#[test]
fn a_missing_socket_argument_hands_the_call_over_untried() {
    let dir = TempDir::new("nosock");
    let scripts = scripts(&dir);
    let output = run(
        &[Path::new("pre-tool-use"), &scripts],
        Path::new("/usr/bin:/bin"),
    );
    assert_eq!(stdout(&output), "SHELL:1|pre-tool-use||0");
}

#[test]
fn the_shell_client_runs_under_a_path_with_no_sh_on_it() {
    let dir = TempDir::new("path");
    let scripts = scripts(&dir);
    let empty = dir.0.join("empty-bin");
    std::fs::create_dir_all(&empty).unwrap();
    let socket = dir.0.join("absent.sock");
    let output = run(&[Path::new("pre-tool-use"), &scripts, &socket], &empty);
    assert_eq!(stdout(&output), "SHELL:2|pre-tool-use|unanswered|0");
}
