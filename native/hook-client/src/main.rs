//! A client for the ai-tc hook server.
//!
//! Usage: `hook-client <hook> <scripts-dir> <socket-path>`
//!
//! Reads the hook payload from stdin and sends it to the hook server listening
//! on `<socket-path>`. When the server answers `OK`, prints the hook's output
//! and exits 0. In every other case (no server, a refused connection, a
//! `FALLBACK` reply, no answer in time, any error) it runs
//! `/bin/sh <scripts-dir>/hook-client.sh <hook> <outcome>` with
//! `AKA_NATIVE_CLIENT=0` and the same payload, and exits with that script's exit
//! code. `<outcome>` tells the script the socket was already tried, so it does
//! not send the call again: `declined` when the server answered `FALLBACK`,
//! `unanswered` for any other reply or none. Arguments past the third are
//! ignored; without a socket path the call is handed over untried. Nothing but
//! a hook's answer is ever written to stdout.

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
    let (Some(hook), Some(scripts)) = (args.get(1), args.get(2)) else {
        // Without the scripts directory there is no shell client to hand the call to.
        std::process::exit(0);
    };
    let mut payload = Vec::new();
    let read = std::io::stdin().read_to_end(&mut payload);
    let mut outcome = None;
    if let (Ok(_), Some(socket)) = (read, args.get(3)) {
        let cwd = client::working_directory(std::env::var_os("PWD").as_deref());
        let request = wire::build_request(
            hook.as_bytes(),
            cwd.as_deref(),
            |name| std::env::var_os(name).map(OsStringExt::into_vec),
            &payload,
        );
        let reply = client::ask(Path::new(socket), request, GIVE_UP);
        if let Some(body) = reply.as_deref().and_then(wire::ok_body) {
            let mut stdout = std::io::stdout().lock();
            let _ = stdout.write_all(body);
            let _ = stdout.flush();
            std::process::exit(0);
        }
        outcome = Some(wire::outcome(reply.as_deref()));
    }
    std::process::exit(client::run_shell_client(scripts, hook, outcome, &payload));
}
