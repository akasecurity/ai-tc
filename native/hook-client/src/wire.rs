//! The hook-server framing, without sockets.
//!
//! Request: `AKA-HOOK 1 <hook>\n`, an optional `C <cwd>\n`, zero or more
//! `E <NAME> <value>\n`, then `P <payload byte length>\n<payload>`.
//! Reply: `OK\n<stdout>` when the hook ran, `FALLBACK\n` when it did not.

use crate::forwarded_env::{PRESENCE_ONLY_ENV, VALUE_ENV};

/// Builds a request. `env` looks a variable up by name and returns its bytes when it is set.
///
/// The working directory is left out when it is empty or holds a newline, and so
/// is any forwarded value holding one, since a newline ends a header line.
pub fn build_request(
    hook: &[u8],
    cwd: Option<&[u8]>,
    env: impl Fn(&str) -> Option<Vec<u8>>,
    payload: &[u8],
) -> Vec<u8> {
    let mut request = Vec::with_capacity(256 + payload.len());
    request.extend_from_slice(b"AKA-HOOK 1 ");
    request.extend_from_slice(hook);
    request.push(b'\n');
    if let Some(cwd) = cwd {
        if !cwd.is_empty() && !cwd.contains(&b'\n') {
            request.extend_from_slice(b"C ");
            request.extend_from_slice(cwd);
            request.push(b'\n');
        }
    }
    for name in VALUE_ENV {
        if let Some(value) = env(name) {
            if !value.contains(&b'\n') {
                push_env(&mut request, name, &value);
            }
        }
    }
    for name in PRESENCE_ONLY_ENV {
        if env(name).is_some_and(|value| !value.is_empty()) {
            push_env(&mut request, name, b"1");
        }
    }
    request.extend_from_slice(format!("P {}\n", payload.len()).as_bytes());
    request.extend_from_slice(payload);
    request
}

fn push_env(request: &mut Vec<u8>, name: &str, value: &[u8]) {
    request.extend_from_slice(b"E ");
    request.extend_from_slice(name.as_bytes());
    request.push(b' ');
    request.extend_from_slice(value);
    request.push(b'\n');
}

/// The hook's stdout when the reply is `OK`; `None` for anything else.
pub fn ok_body(reply: &[u8]) -> Option<&[u8]> {
    reply.strip_prefix(b"OK\n")
}

/// What the shell client is told about a reply that is not `OK`: `declined`
/// when the server answered `FALLBACK` (it saw the call and will not run it),
/// `unanswered` for any other reply or none.
pub fn outcome(reply: Option<&[u8]>) -> &'static str {
    match reply {
        Some(reply) if reply.starts_with(b"FALLBACK") => "declined",
        _ => "unanswered",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<Vec<u8>> {
        move |name| {
            pairs
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| v.as_bytes().to_vec())
        }
    }

    #[test]
    fn frames_hook_cwd_env_and_payload_byte_length() {
        let request = build_request(
            b"pre-tool-use",
            Some(b"/w"),
            env_of(&[
                ("ANTHROPIC_API_KEY", "sk-do-not-send"),
                ("CLAUDE_CONFIG_DIR", "/a b"),
                ("UNRELATED", "x"),
            ]),
            "é\n".as_bytes(),
        );
        assert_eq!(
            request,
            b"AKA-HOOK 1 pre-tool-use\nC /w\nE CLAUDE_CONFIG_DIR /a b\nE ANTHROPIC_API_KEY 1\nP 3\n\xc3\xa9\n"
                .to_vec()
        );
    }

    #[test]
    fn keeps_the_value_list_order() {
        let request = build_request(
            b"h",
            None,
            env_of(&[
                ("CLAUDE_CODE_BRIDGE_SESSION_ID", "s"),
                ("ANTHROPIC_BASE_URL", "u"),
            ]),
            b"",
        );
        assert_eq!(
            request,
            b"AKA-HOOK 1 h\nE ANTHROPIC_BASE_URL u\nE CLAUDE_CODE_BRIDGE_SESSION_ID s\nP 0\n"
                .to_vec()
        );
    }

    #[test]
    fn skips_a_cwd_and_a_value_holding_a_newline() {
        let request = build_request(
            b"h",
            Some(b"/a\nb"),
            env_of(&[("CLAUDE_CONFIG_DIR", "x\ny"), ("ANTHROPIC_API_KEY", "a\nb")]),
            b"{}",
        );
        assert_eq!(
            request,
            b"AKA-HOOK 1 h\nE ANTHROPIC_API_KEY 1\nP 2\n{}".to_vec()
        );
    }

    #[test]
    fn skips_an_empty_cwd() {
        let request = build_request(b"h", Some(b""), env_of(&[]), b"");
        assert_eq!(request, b"AKA-HOOK 1 h\nP 0\n".to_vec());
    }

    #[test]
    fn sends_a_set_empty_value_and_no_marker_for_an_empty_credential() {
        let request = build_request(
            b"h",
            None,
            env_of(&[("CLAUDE_CONFIG_DIR", ""), ("CLAUDE_CODE_OAUTH_TOKEN", "")]),
            b"",
        );
        assert_eq!(
            request,
            b"AKA-HOOK 1 h\nE CLAUDE_CONFIG_DIR \nP 0\n".to_vec()
        );
    }

    #[test]
    fn reads_an_ok_body() {
        assert_eq!(ok_body(b"OK\n{\"a\":1}\n"), Some(&b"{\"a\":1}\n"[..]));
        assert_eq!(ok_body(b"OK\n"), Some(&b""[..]));
    }

    #[test]
    fn refuses_fallback_and_cut_off_replies() {
        for reply in [&b"FALLBACK\n"[..], b"", b"O", b"OK", b"ok\n{}", b"FALL"] {
            assert_eq!(ok_body(reply), None, "{:?}", String::from_utf8_lossy(reply));
        }
    }
}
