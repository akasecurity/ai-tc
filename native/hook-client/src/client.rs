//! The client's side effects: the socket round trip, the working directory, and
//! the shell client that takes every call the server does not answer.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// Sends `request` to the server on `socket` and returns the whole reply, read
/// to the end of the stream. `None` when there is no answer within `deadline`
/// (connect, send and read together) or anything fails along the way.
///
/// The round trip runs on a thread of its own so that a connect that blocks
/// counts against the deadline too; a thread still blocked when the deadline
/// passes ends with the process.
pub fn ask(socket: &Path, request: Vec<u8>, deadline: Duration) -> Option<Vec<u8>> {
    let socket = socket.to_path_buf();
    let (sender, receiver) = mpsc::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let _ = sender.send(round_trip(&socket, &request, deadline));
        })
        .ok()?;
    receiver.recv_timeout(deadline).ok().flatten()
}

fn round_trip(socket: &Path, request: &[u8], deadline: Duration) -> Option<Vec<u8>> {
    let mut stream = UnixStream::connect(socket).ok()?;
    stream.set_write_timeout(Some(deadline)).ok()?;
    stream.set_read_timeout(Some(deadline)).ok()?;
    stream.write_all(request).ok()?;
    stream.shutdown(Shutdown::Write).ok()?;
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).ok()?;
    Some(reply)
}

/// The working directory as the shell sees it: `pwd` when it is absolute and
/// names the current directory (a path through a symlink stays as given),
/// otherwise the resolved path.
pub fn working_directory(pwd: Option<&OsStr>) -> Option<Vec<u8>> {
    if let Some(pwd) = pwd {
        let given = Path::new(pwd);
        if given.is_absolute() {
            if let (Ok(named), Ok(current)) = (std::fs::metadata(given), std::fs::metadata(".")) {
                if named.dev() == current.dev() && named.ino() == current.ino() {
                    return Some(pwd.as_bytes().to_vec());
                }
            }
        }
    }
    let resolved = std::env::current_dir().ok()?;
    Some(resolved.as_os_str().as_bytes().to_vec())
}

/// Runs `/bin/sh <scripts>/hook-client.sh <hook> [<outcome>]` with
/// `AKA_NATIVE_CLIENT=0`, the payload on its stdin and this process's stdout,
/// and returns the exit code to leave with: its own, 128 plus the signal that
/// ended it, or 0 when it could not be started. The shell is named by its POSIX
/// path, so the call does not depend on the PATH the host runs hooks with.
pub fn run_shell_client(
    scripts: &OsStr,
    hook: &OsStr,
    outcome: Option<&str>,
    payload: &[u8],
) -> i32 {
    let script: PathBuf = Path::new(scripts).join("hook-client.sh");
    let child = Command::new("/bin/sh")
        .arg(script)
        .arg(hook)
        .args(outcome)
        .env("AKA_NATIVE_CLIENT", "0")
        .stdin(Stdio::piped())
        .spawn();
    let Ok(mut child) = child else {
        return 0;
    };
    if let Some(mut stdin) = child.stdin.take() {
        // A shell that exits without reading its input closes the pipe; the
        // failed write is then not an error worth more than the exit code.
        let _ = stdin.write_all(payload);
    }
    match child.wait() {
        Ok(status) => status
            .code()
            .or_else(|| status.signal().map(|signal| 128 + signal))
            .unwrap_or(0),
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            // Short, because a unix socket path is limited to about 100 bytes.
            let path = PathBuf::from("/tmp").join(format!(
                "hc-{tag}-{}-{}",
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

    #[test]
    fn ask_sends_the_request_and_returns_the_whole_reply() {
        let dir = TempDir::new("ok");
        let socket = dir.0.join("s.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut seen = Vec::new();
            stream.read_to_end(&mut seen).unwrap();
            stream.write_all(b"OK\n{\"x\":1}").unwrap();
            seen
        });
        let reply = ask(
            &socket,
            b"AKA-HOOK 1 h\nP 2\n{}".to_vec(),
            Duration::from_secs(5),
        );
        assert_eq!(reply.as_deref(), Some(&b"OK\n{\"x\":1}"[..]));
        assert_eq!(server.join().unwrap(), b"AKA-HOOK 1 h\nP 2\n{}".to_vec());
    }

    #[test]
    fn ask_gives_up_at_the_deadline() {
        let dir = TempDir::new("slow");
        let socket = dir.0.join("s.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || {
            let held = listener.accept();
            std::thread::sleep(Duration::from_secs(3));
            drop(held);
        });
        let started = Instant::now();
        let reply = ask(
            &socket,
            b"AKA-HOOK 1 h\nP 0\n".to_vec(),
            Duration::from_millis(200),
        );
        assert_eq!(reply, None);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn ask_is_none_without_a_server() {
        let dir = TempDir::new("none");
        assert_eq!(
            ask(
                &dir.0.join("absent.sock"),
                b"x".to_vec(),
                Duration::from_secs(1)
            ),
            None
        );
    }

    #[test]
    fn working_directory_keeps_a_pwd_that_names_it_through_a_symlink() {
        let dir = TempDir::new("cwd");
        let link = dir.0.join("link");
        symlink(std::env::current_dir().unwrap(), &link).unwrap();
        assert_eq!(
            working_directory(Some(link.as_os_str())),
            Some(link.as_os_str().as_bytes().to_vec())
        );
    }

    #[test]
    fn working_directory_ignores_a_pwd_naming_another_directory_or_relative() {
        let real = std::env::current_dir().unwrap();
        let resolved = Some(real.as_os_str().as_bytes().to_vec());
        let dir = TempDir::new("other");
        assert_eq!(working_directory(Some(dir.0.as_os_str())), resolved);
        assert_eq!(working_directory(Some(OsStr::new("relative"))), resolved);
        assert_eq!(working_directory(None), resolved);
    }

    fn scripts_with(body: &str) -> TempDir {
        let dir = TempDir::new("sh");
        let script = dir.0.join("hook-client.sh");
        std::fs::write(&script, body).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        dir
    }

    #[test]
    fn run_shell_client_hands_over_the_payload_and_returns_its_exit_code() {
        let dir = scripts_with(
            "[ \"$AKA_NATIVE_CLIENT\" = 0 ] || exit 9\n[ \"$1\" = pre-tool-use ] || exit 8\ncat > \"${0%/*}/seen\"\nexit 2\n",
        );
        let payload = vec![b'x'; 300 * 1024];
        let code = run_shell_client(
            dir.0.as_os_str(),
            OsStr::new("pre-tool-use"),
            None,
            &payload,
        );
        assert_eq!(code, 2);
        assert_eq!(std::fs::read(dir.0.join("seen")).unwrap(), payload);
    }

    #[test]
    fn run_shell_client_reports_a_signal_as_the_shell_does() {
        let dir = scripts_with("kill -TERM $$\n");
        assert_eq!(
            run_shell_client(dir.0.as_os_str(), OsStr::new("h"), None, b""),
            128 + 15
        );
    }
}
