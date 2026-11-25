//! The smallest JSON reading the broker's policy needs: from one JSON-RPC message, the `method`, the `id` as its raw
//! JSON text (so a refusal can answer it) and, for a tool call, `params.name`. Everything else is skipped, not
//! interpreted.
//!
//! A duplicate key at the levels it reads, a batch (a top-level array) and nesting deeper than `MAX_DEPTH` are errors.

pub const MAX_DEPTH: usize = 64;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Syntax(usize),
    NotAnObject,
    DuplicateKey(String),
    TooDeep,
}

/// What the policy needs from one message.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Call {
    pub method: Option<String>,
    /// The `id` exactly as it appeared: a JSON string with its quotes, a number, or `null`.
    pub id: Option<String>,
    /// `params.name`, present for `tools/call`.
    pub tool: Option<String>,
}

pub fn inspect(msg: &[u8]) -> Result<Call, Error> {
    let mut p = Parser { b: msg, i: 0 };
    p.ws();
    if p.peek() != Some(b'{') {
        return Err(Error::NotAnObject);
    }
    let mut call = Call::default();
    let mut seen_params = false;
    p.object(0, |p, key| {
        match key.as_str() {
            "method" => {
                if call.method.is_some() {
                    return Err(Error::DuplicateKey(key));
                }
                call.method = Some(p.string_value()?);
            }
            "id" => {
                if call.id.is_some() {
                    return Err(Error::DuplicateKey(key));
                }
                // JSON-RPC allows a string, a number or null; anything else cannot be echoed back as an id.
                if !matches!(p.peek(), Some(b'"' | b'-' | b'0'..=b'9' | b'n')) {
                    return Err(Error::Syntax(p.i));
                }
                let start = p.i;
                p.skip(1)?;
                let raw = std::str::from_utf8(&p.b[start..p.i]).map_err(|_| Error::Syntax(start))?;
                call.id = Some(raw.to_string());
            }
            "params" => {
                if seen_params {
                    return Err(Error::DuplicateKey(key));
                }
                seen_params = true;
                if p.peek() == Some(b'{') {
                    let mut name_seen = false;
                    p.object(1, |p, inner| {
                        if inner == "name" {
                            if name_seen {
                                return Err(Error::DuplicateKey(inner));
                            }
                            name_seen = true;
                            call.tool = Some(p.string_value()?);
                        } else {
                            p.skip(2)?;
                        }
                        Ok(())
                    })?;
                } else {
                    p.skip(1)?;
                }
            }
            _ => p.skip(1)?,
        }
        Ok(())
    })?;
    p.ws();
    if p.i != p.b.len() {
        return Err(Error::Syntax(p.i));
    }
    Ok(call)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn expect(&mut self, c: u8) -> Result<(), Error> {
        self.ws();
        if self.peek() == Some(c) {
            self.i += 1;
            Ok(())
        } else {
            Err(Error::Syntax(self.i))
        }
    }

    /// Walks an object, calling `field` with the parser positioned at each value; `field` must consume it.
    fn object<F>(&mut self, depth: usize, mut field: F) -> Result<(), Error>
    where
        F: FnMut(&mut Self, String) -> Result<(), Error>,
    {
        if depth >= MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        self.expect(b'{')?;
        let mut keys: Vec<String> = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(());
        }
        loop {
            self.ws();
            let key = self.string()?;
            if keys.contains(&key) {
                return Err(Error::DuplicateKey(key));
            }
            keys.push(key.clone());
            self.expect(b':')?;
            self.ws();
            field(self, key)?;
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(());
                }
                _ => return Err(Error::Syntax(self.i)),
            }
        }
    }

    fn string_value(&mut self) -> Result<String, Error> {
        self.ws();
        self.string()
    }

    fn string(&mut self) -> Result<String, Error> {
        if self.peek() != Some(b'"') {
            return Err(Error::Syntax(self.i));
        }
        self.i += 1;
        let mut out: Vec<u16> = Vec::new();
        let mut raw: Vec<u8> = Vec::new();
        loop {
            let c = self.peek().ok_or(Error::Syntax(self.i))?;
            self.i += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    flush(&mut raw, &mut out, self.i)?;
                    let e = self.peek().ok_or(Error::Syntax(self.i))?;
                    self.i += 1;
                    let unit = match e {
                        b'"' => b'"' as u16,
                        b'\\' => b'\\' as u16,
                        b'/' => b'/' as u16,
                        b'b' => 0x08,
                        b'f' => 0x0c,
                        b'n' => b'\n' as u16,
                        b'r' => b'\r' as u16,
                        b't' => b'\t' as u16,
                        b'u' => {
                            let hex = self.b.get(self.i..self.i + 4).ok_or(Error::Syntax(self.i))?;
                            let s = std::str::from_utf8(hex).map_err(|_| Error::Syntax(self.i))?;
                            self.i += 4;
                            u16::from_str_radix(s, 16).map_err(|_| Error::Syntax(self.i))?
                        }
                        _ => return Err(Error::Syntax(self.i)),
                    };
                    out.push(unit);
                }
                0x00..=0x1f => return Err(Error::Syntax(self.i)),
                _ => raw.push(c),
            }
        }
        flush(&mut raw, &mut out, self.i)?;
        // Unpaired surrogates are refused: a name that does not round-trip is not a name the policy can match.
        String::from_utf16(&out).map_err(|_| Error::Syntax(self.i))
    }

    /// Consumes one value of any type without interpreting it.
    fn skip(&mut self, depth: usize) -> Result<(), Error> {
        if depth >= MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        self.ws();
        match self.peek().ok_or(Error::Syntax(self.i))? {
            b'"' => self.string().map(|_| ()),
            b'{' => self.object(depth, |p, _| p.skip(depth + 1)),
            b'[' => {
                self.i += 1;
                self.ws();
                if self.peek() == Some(b']') {
                    self.i += 1;
                    return Ok(());
                }
                loop {
                    self.skip(depth + 1)?;
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(());
                        }
                        _ => return Err(Error::Syntax(self.i)),
                    }
                }
            }
            b't' => self.literal(b"true"),
            b'f' => self.literal(b"false"),
            b'n' => self.literal(b"null"),
            b'-' | b'0'..=b'9' => {
                let start = self.i;
                while matches!(self.peek(), Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')) {
                    self.i += 1;
                }
                if self.i == start {
                    Err(Error::Syntax(self.i))
                } else {
                    Ok(())
                }
            }
            _ => Err(Error::Syntax(self.i)),
        }
    }

    fn literal(&mut self, word: &[u8]) -> Result<(), Error> {
        if self.b.get(self.i..self.i + word.len()) == Some(word) {
            self.i += word.len();
            Ok(())
        } else {
            Err(Error::Syntax(self.i))
        }
    }
}

/// A JSON string literal, quotes included, for text the broker writes itself.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A JSON-RPC error response answering `id` (raw JSON text, as `Call::id` holds it), or `null` when the request
/// could not be read far enough to know it. One line, no trailing newline.
pub fn error_response(id: Option<&str>, code: i32, message: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{},"error":{{"code":{code},"message":{}}}}}"#,
        id.unwrap_or("null"),
        quote(message)
    )
}

/// Moves pending raw UTF-8 bytes into the UTF-16 buffer, refusing invalid UTF-8.
fn flush(raw: &mut Vec<u8>, out: &mut Vec<u16>, at: usize) -> Result<(), Error> {
    if !raw.is_empty() {
        let s = std::str::from_utf8(raw).map_err(|_| Error::Syntax(at))?;
        out.extend(s.encode_utf16());
        raw.clear();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(m: &str) -> Result<Call, Error> {
        inspect(m.as_bytes())
    }

    #[test]
    fn reads_a_tool_call() {
        let c = tool(r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"search_drive_files","arguments":{"q":"x","n":[1,2,{"a":null}]}}}"#).unwrap();
        assert_eq!(c.method.as_deref(), Some("tools/call"));
        assert_eq!(c.tool.as_deref(), Some("search_drive_files"));
    }

    #[test]
    fn reads_a_message_without_params() {
        let c = tool(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).unwrap();
        assert_eq!(c.method.as_deref(), Some("notifications/initialized"));
        assert_eq!(c.tool, None);
    }

    #[test]
    fn escapes_decode_so_a_disguised_name_still_matches() {
        let c = tool(r#"{"method":"tools\/call","params":{"name":"share_drive_file"}}"#).unwrap();
        assert_eq!(c.method.as_deref(), Some("tools/call"));
        assert_eq!(c.tool.as_deref(), Some("share_drive_file"));
    }

    #[test]
    fn a_duplicate_name_is_refused() {
        assert_eq!(
            tool(r#"{"method":"tools/call","params":{"name":"list_files","name":"share_drive_file"}}"#),
            Err(Error::DuplicateKey("name".into()))
        );
    }

    #[test]
    fn a_duplicate_method_or_params_is_refused() {
        assert!(matches!(tool(r#"{"method":"a","method":"b"}"#), Err(Error::DuplicateKey(_))));
        assert!(matches!(tool(r#"{"params":{},"params":{"name":"x"}}"#), Err(Error::DuplicateKey(_))));
    }

    #[test]
    fn a_batch_is_refused() {
        assert_eq!(tool(r#"[{"method":"tools/call"}]"#), Err(Error::NotAnObject));
    }

    #[test]
    fn trailing_bytes_are_refused() {
        assert!(matches!(tool(r#"{"method":"a"} {"method":"b"}"#), Err(Error::Syntax(_))));
    }

    #[test]
    fn excessive_nesting_is_refused() {
        let deep = format!(r#"{{"method":"a","params":{{"x":{}1{}}}}}"#, "[".repeat(100), "]".repeat(100));
        assert_eq!(tool(&deep), Err(Error::TooDeep));
    }

    #[test]
    fn an_unpaired_surrogate_is_refused() {
        assert!(matches!(tool(r#"{"method":"tools/call","params":{"name":"a\ud800"}}"#), Err(Error::Syntax(_))));
    }

    #[test]
    fn a_non_string_name_is_refused() {
        assert!(matches!(tool(r#"{"method":"tools/call","params":{"name":5}}"#), Err(Error::Syntax(_))));
    }

    #[test]
    fn the_id_is_kept_as_raw_json() {
        assert_eq!(tool(r#"{"id":7,"method":"ping"}"#).unwrap().id.as_deref(), Some("7"));
        assert_eq!(tool(r#"{"id":"a\"b","method":"ping"}"#).unwrap().id.as_deref(), Some(r#""a\"b""#));
        assert_eq!(tool(r#"{"id":null,"method":"ping"}"#).unwrap().id.as_deref(), Some("null"));
        assert_eq!(tool(r#"{"method":"notifications/initialized"}"#).unwrap().id, None);
    }

    #[test]
    fn an_id_that_cannot_be_echoed_is_refused() {
        assert!(matches!(tool(r#"{"id":{"a":1},"method":"ping"}"#), Err(Error::Syntax(_))));
        assert!(matches!(tool(r#"{"id":[1],"method":"ping"}"#), Err(Error::Syntax(_))));
        assert!(matches!(tool(r#"{"id":true,"method":"ping"}"#), Err(Error::Syntax(_))));
        assert!(matches!(tool(r#"{"id":1,"id":2,"method":"ping"}"#), Err(Error::DuplicateKey(_))));
    }

    #[test]
    fn an_error_response_round_trips_through_the_reader() {
        let r = error_response(Some(r#""x""#), -32000, "refused: \"deny\"\n");
        let c = inspect(r.as_bytes()).unwrap();
        assert_eq!(c.id.as_deref(), Some(r#""x""#));
        assert_eq!(c.method, None);
        assert_eq!(error_response(None, -32700, "parse error"),
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}"#);
    }
}
