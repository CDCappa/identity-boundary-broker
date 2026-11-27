//! The hand-out: one stored value given to one program the caller starts, for a program that must hold the value
//! itself. The service answers on `\\.\pipe\<NAME>-handout\<name>`, one pipe per `kind = handout` conf; `handout.exe`
//! is the only client. This module holds the wire format both sides speak and the row the service logs per request.
//!
//! The client sends ONE line: the program it was asked to start, as the caller gave it. The broker cannot verify that
//! line, so it is only logged, marked as reported by the client. The service answers ONE line, either
//!
//! ```text
//! ok <VARIABLE> <length>       followed by exactly <length> bytes of the value
//! refused <reason>
//! ```
//!
//! and closes the connection. The variable comes from the signed conf, never from the client.

use crate::clock::iso;
use crate::jsonrpc::quote;

/// The longest request line, newline excluded. A Windows path is far shorter; the bound keeps a client from making the
/// service buffer without end.
pub const REQUEST_MAX: usize = 4096;

/// The longest value the service hands out.
pub const VALUE_MAX: usize = 64 * 1024;

/// The longest reply line, newline excluded.
pub const REPLY_LINE_MAX: usize = 1024;

/// How much of the client-reported program a row keeps: the line is the client's to choose, and it must not be able
/// to grow the log by more than this per request.
pub const REPORTED_MAX: usize = 512;

/// The request line for `program`, newline included. Refused when it holds a control character (a newline would end
/// the line early) or exceeds [`REQUEST_MAX`].
pub fn request_line(program: &str) -> Result<Vec<u8>, String> {
    if program.is_empty() {
        return Err("no program to start was given".into());
    }
    if program.chars().any(char::is_control) {
        return Err("the program to start holds a control character".into());
    }
    if program.len() > REQUEST_MAX {
        return Err(format!("the program to start is longer than {REQUEST_MAX} bytes"));
    }
    let mut out = program.as_bytes().to_vec();
    out.push(b'\n');
    Ok(out)
}

/// The program a request line reports, newline already removed. The same rules as [`request_line`].
pub fn parse_request(line: &[u8]) -> Result<String, String> {
    let text = std::str::from_utf8(line).map_err(|_| "the request is not UTF-8".to_string())?;
    if text.is_empty() || text.len() > REQUEST_MAX || text.chars().any(char::is_control) {
        return Err("the request is not one program line".into());
    }
    Ok(text.to_string())
}

/// The header of a served reply, newline included.
pub fn served_header(env: &str, len: usize) -> String {
    format!("ok {env} {len}\n")
}

/// A refusal reply, newline included: one line, control characters replaced, bounded.
pub fn refused_line(reason: &str) -> String {
    let mut clean: String = reason.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let max = REPLY_LINE_MAX - "refused ".len();
    if clean.len() > max {
        let mut end = max;
        while !clean.is_char_boundary(end) {
            end -= 1;
        }
        clean.truncate(end);
    }
    format!("refused {clean}\n")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Served { env: String, len: usize },
    Refused(String),
}

/// Parses a reply's first line, newline removed.
pub fn parse_reply(line: &[u8]) -> Result<Reply, String> {
    let text = std::str::from_utf8(line).map_err(|_| "the broker's reply is not UTF-8".to_string())?;
    if let Some(reason) = text.strip_prefix("refused ") {
        return Ok(Reply::Refused(reason.to_string()));
    }
    let rest = text.strip_prefix("ok ").ok_or("the broker's reply is neither ok nor refused")?;
    let (env, len) = rest.split_once(' ').ok_or("the broker's reply has no length")?;
    if !crate::config::is_env_name(env) {
        return Err("the broker's reply names no variable".into());
    }
    let len: usize = len.parse().map_err(|_| "the broker's reply length is not a number".to_string())?;
    if len == 0 || len > VALUE_MAX {
        return Err(format!("the broker's reply length {len} is outside 1..={VALUE_MAX}"));
    }
    Ok(Reply::Served { env: env.to_string(), len })
}

/// What the client received: the variable and the value, which the caller zeroes after use, or the refusal.
pub enum Answer {
    Served { env: String, value: Vec<u8> },
    Refused(String),
}

/// The client's half of one request on an open pipe: sends the request line, reads the reply line and, when served,
/// exactly the announced number of bytes. The caller checked the pipe's owner before calling this.
pub fn exchange(pipe: &crate::client::Pipe, program: &str) -> Result<Answer, String> {
    let request = request_line(program)?;
    pipe.write_all(&request).map_err(|e| format!("writing the request failed (error {e})"))?;
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = pipe.io(byte.as_mut_ptr(), 1, false).map_err(|e| format!("reading the reply failed (error {e})"))?;
        if n == 0 {
            return Err("the broker closed the pipe before answering".into());
        }
        if byte[0] == b'\n' {
            break;
        }
        if line.len() == REPLY_LINE_MAX {
            return Err("the broker's reply line is too long".into());
        }
        line.push(byte[0]);
    }
    match parse_reply(&line)? {
        Reply::Refused(why) => Ok(Answer::Refused(why)),
        Reply::Served { env, len } => {
            let mut value = vec![0u8; len];
            let mut got = 0;
            while got < len {
                let n = match pipe.io(value[got..].as_mut_ptr(), len - got, false) {
                    Ok(n) => n,
                    Err(e) => {
                        value.fill(0);
                        return Err(format!("reading the value failed (error {e})"));
                    }
                };
                if n == 0 {
                    value.fill(0);
                    return Err("the broker closed the pipe in the middle of the value".into());
                }
                got += n;
            }
            Ok(Answer::Served { env, value })
        }
    }
}

/// One request, as the service logs it. Never the value: no field can hold it, because the value is never passed here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row<'a> {
    pub ts: i64,
    pub name: &'a str,
    /// The process that opened the pipe, which is `handout.exe` when the caller used the client.
    pub client_pid: Option<u32>,
    /// The client's parent: the shim, the runner or whoever started `handout.exe`, the caller that matters.
    pub parent_pid: Option<u32>,
    pub parent_image: Option<&'a str>,
    /// The program the client said it would start. Reported by the client; the broker cannot verify it.
    pub reported_program: Option<&'a str>,
    /// The nonce of the arm the request was served or refused under, `None` for a conf with no window.
    pub nonce: Option<&'a str>,
    /// `served`, or the refusal's reason.
    pub outcome: &'a str,
}

fn bounded(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// One JSON line of `<state>\logs\handout-<month>.log`.
pub fn row_json(r: &Row) -> String {
    let num = |v: Option<u32>| v.map(|p| p.to_string()).unwrap_or_else(|| "null".into());
    let opt = |v: Option<&str>| v.map(quote).unwrap_or_else(|| "null".into());
    format!(
        r#"{{"ts":{},"name":{},"client_pid":{},"parent_pid":{},"parent_image":{},"program_reported_by_client":{},"nonce":{},"outcome":{}}}"#,
        quote(&iso(r.ts)),
        quote(r.name),
        num(r.client_pid),
        num(r.parent_pid),
        opt(r.parent_image),
        opt(r.reported_program.map(|p| bounded(p, REPORTED_MAX))),
        quote(r.nonce.unwrap_or("-")),
        quote(bounded(r.outcome, REPLY_LINE_MAX)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_is_one_program_line_and_nothing_else() {
        let line = request_line(r"C:\Program Files\GitHub CLI\gh.exe").unwrap();
        assert_eq!(line.last(), Some(&b'\n'));
        assert_eq!(parse_request(&line[..line.len() - 1]).unwrap(), r"C:\Program Files\GitHub CLI\gh.exe");
        assert!(request_line("").is_err());
        assert!(request_line("gh\nok X 3").is_err());
        assert!(request_line(&"a".repeat(REQUEST_MAX + 1)).is_err());
        assert!(parse_request(b"").is_err());
        assert!(parse_request(b"a\rb").is_err());
        assert!(parse_request(&[0xff, 0xfe]).is_err());
    }

    #[test]
    fn a_reply_is_served_with_a_bounded_length_or_refused() {
        assert_eq!(
            parse_reply(served_header("GH_TOKEN", 40).trim_end().as_bytes()),
            Ok(Reply::Served { env: "GH_TOKEN".into(), len: 40 })
        );
        let refused = refused_line("disarmed\nok GH_TOKEN 3");
        assert_eq!(refused.matches('\n').count(), 1);
        assert_eq!(parse_reply(refused.trim_end().as_bytes()), Ok(Reply::Refused("disarmed ok GH_TOKEN 3".into())));
        assert!(refused_line(&"x".repeat(5000)).len() <= REPLY_LINE_MAX + 1);
        for bad in ["ok GH_TOKEN 0", "ok GH_TOKEN 65537", "ok 1X 3", "ok GH_TOKEN", "ok GH_TOKEN x", "yes"] {
            assert!(parse_reply(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_row_names_the_caller_and_marks_the_program_as_reported() {
        let row = Row {
            ts: 1_700_000_000,
            name: "gh-token",
            client_pid: Some(4321),
            parent_pid: Some(1234),
            parent_image: Some(r"C:\Program Files\PowerShell\7\pwsh.exe"),
            reported_program: Some(r"C:\Program Files\GitHub CLI\gh.exe"),
            nonce: Some("0123456789abcdef0123456789abcdef"),
            outcome: "served",
        };
        let line = row_json(&row);
        assert_eq!(
            line,
            r#"{"ts":"2023-11-14T22:13:20Z","name":"gh-token","client_pid":4321,"parent_pid":1234,"parent_image":"C:\\Program Files\\PowerShell\\7\\pwsh.exe","program_reported_by_client":"C:\\Program Files\\GitHub CLI\\gh.exe","nonce":"0123456789abcdef0123456789abcdef","outcome":"served"}"#
        );
        // An unknown parent, no window and a refusal: nulls and a dash, never an empty field.
        let refused = row_json(&Row {
            parent_pid: None,
            parent_image: None,
            nonce: None,
            outcome: "disarmed or expired",
            ..row.clone()
        });
        assert!(refused.contains(r#""parent_pid":null,"parent_image":null"#) && refused.contains(r#""nonce":"-""#));
        // A client-chosen line is bounded in the row.
        let long = "p".repeat(10_000);
        let bounded_row = row_json(&Row { reported_program: Some(&long), ..row.clone() });
        assert!(bounded_row.len() < 2 * REPORTED_MAX + 400, "{}", bounded_row.len());
    }
}
