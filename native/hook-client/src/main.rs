//! A client for the ai-tc hook server.
//!
//! Usage: `hook-client <hook> <scripts-dir> <socket-path>`
//!
//! Reads the hook payload from stdin and sends it to the hook server listening
//! on `<socket-path>`. When the server answers `OK`, prints the hook's output
//! and exits 0. In every other case (no server, a refused connection, a
//! `FALLBACK` reply, no answer in time, any error) it runs
//! `sh <scripts-dir>/hook-client.sh <hook>` with `AKA_NATIVE_CLIENT=0` and the
//! same payload, and exits with that script's exit code. Nothing but a hook's
//! answer is ever written to stdout.

mod client;
mod forwarded_env;
mod wire;

use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::time::Duration;

/// How long the client waits for an answer before it hands the call to the shell client.
const GIVE_UP: Duration = Duration::from_millis(9000);

fn main() {
    let args: Vec<OsString> = std::env::args_os().collect();
    let [_, hook, scripts, socket] = args.as_slice() else {
        // Without the scripts directory there is no shell client to hand the call to.
        std::process::exit(0);
    };
    let mut payload = Vec::new();
    let read = std::io::stdin().read_to_end(&mut payload);
    if read.is_ok() {
        let cwd = client::working_directory(std::env::var_os("PWD").as_deref());
        let request = wire::build_request(
            hook.as_bytes(),
            cwd.as_deref(),
            |name| std::env::var_os(name).map(OsStringExt::into_vec),
            &payload,
        );
        if let Some(reply) = client::ask(Path::new(socket), request, GIVE_UP) {
            if let Some(body) = wire::ok_body(&reply) {
                let mut stdout = std::io::stdout().lock();
                let _ = stdout.write_all(body);
                let _ = stdout.flush();
                std::process::exit(0);
            }
        }
    }
    std::process::exit(client::run_shell_client(scripts, hook, &payload));
}
