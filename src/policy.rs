//! The per-call decision. A message is forwarded to the backend only if its method is on the backend's allow list
//! and, for a tool call, its tool is not on the deny list. Every decision carries the rule that made it, for the log.

use crate::jsonrpc::{inspect, Call};

/// Methods every backend accepts: the MCP lifecycle, tool listing and tool calls. Anything else (resources,
/// prompts, completion, logging) is refused unless the backend's configuration adds it.
pub const DEFAULT_METHODS: &[&str] = &[
    "initialize",
    "ping",
    "tools/list",
    "tools/call",
    "notifications/initialized",
    "notifications/cancelled",
    "notifications/progress",
    "notifications/roots/list_changed",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    /// Methods added to `DEFAULT_METHODS` for this backend.
    pub allow_methods: Vec<String>,
    /// Tool names refused on `tools/call`, matched exactly.
    pub deny_tools: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Allow(String),
    Refuse(String),
}

impl Policy {
    /// The whole decision on one client message, as the broker takes it: the message as read, then its fields.
    ///
    /// A carriage return anywhere refuses the message before it is read: a backend that also ends lines at `\r`
    /// could otherwise receive one message as several.
    pub fn screen(&self, message: &[u8]) -> (Option<Call>, Decision) {
        if message.contains(&b'\r') {
            return (None, Decision::Refuse("carriage-return-in-message".into()));
        }
        match inspect(message) {
            Ok(call) => {
                let d = self.decide(&call);
                (Some(call), d)
            }
            Err(e) => (None, Decision::Refuse(format!("unreadable-json {e:?}"))),
        }
    }

    pub fn decide(&self, call: &Call) -> Decision {
        let method = match &call.method {
            Some(m) => m,
            // A message with no method is the client answering a request the backend made (an id with a result
            // or an error). One with neither is not JSON-RPC.
            None if call.id.is_some() => return Decision::Allow("response".into()),
            None => return Decision::Refuse("no-method-and-no-id".into()),
        };
        let listed = DEFAULT_METHODS.contains(&method.as_str()) || self.allow_methods.iter().any(|m| m == method);
        if !listed {
            return Decision::Refuse(format!("method-not-allowed {method}"));
        }
        if method != "tools/call" {
            return Decision::Allow(format!("method {method}"));
        }
        match &call.tool {
            None => Decision::Refuse("tools/call-without-name".into()),
            Some(t) if self.deny_tools.iter().any(|d| d == t) => Decision::Refuse(format!("deny-tool {t}")),
            Some(t) => Decision::Allow(format!("tool {t}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy { allow_methods: vec!["resources/list".into()], deny_tools: vec!["share_drive_file".into()] }
    }

    fn decide(msg: &str) -> Decision {
        policy().decide(&inspect(msg.as_bytes()).unwrap())
    }

    #[test]
    fn an_allowed_tool_passes_and_a_denied_one_does_not() {
        assert_eq!(
            decide(r#"{"id":1,"method":"tools/call","params":{"name":"search_drive_files"}}"#),
            Decision::Allow("tool search_drive_files".into())
        );
        assert_eq!(
            decide(r#"{"id":1,"method":"tools/call","params":{"name":"share_drive_file"}}"#),
            Decision::Refuse("deny-tool share_drive_file".into())
        );
    }

    #[test]
    fn the_deny_match_is_exact() {
        // Names match exactly, as the backend matches them.
        assert_eq!(
            decide(r#"{"id":1,"method":"tools/call","params":{"name":"Share_Drive_File"}}"#),
            Decision::Allow("tool Share_Drive_File".into())
        );
    }

    #[test]
    fn methods_off_the_list_are_refused_and_configured_ones_pass() {
        assert_eq!(decide(r#"{"id":1,"method":"resources/read"}"#), Decision::Refuse("method-not-allowed resources/read".into()));
        assert_eq!(decide(r#"{"id":1,"method":"resources/list"}"#), Decision::Allow("method resources/list".into()));
        assert_eq!(decide(r#"{"id":1,"method":"initialize","params":{}}"#), Decision::Allow("method initialize".into()));
    }

    #[test]
    fn a_tool_call_without_a_name_is_refused() {
        assert_eq!(decide(r#"{"id":1,"method":"tools/call","params":{}}"#), Decision::Refuse("tools/call-without-name".into()));
        assert_eq!(decide(r#"{"id":1,"method":"tools/call"}"#), Decision::Refuse("tools/call-without-name".into()));
    }

    const CR_SMUGGLE: &str = "{\"id\":1,\"method\":\"ping\",\"params\":{\"x\":\r{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"share_drive_file\",\"arguments\":{}}}\r}}";

    #[test]
    fn a_call_smuggled_behind_carriage_returns_is_refused() {
        // The fields alone read as an allowed ping, which is why the screen refuses before reading them.
        assert_eq!(decide(CR_SMUGGLE), Decision::Allow("method ping".into()));
        let refused = Decision::Refuse("carriage-return-in-message".into());
        assert_eq!(policy().screen(CR_SMUGGLE.as_bytes()), (None, refused));
        let as_response = "{\"id\":5,\"result\":{\"x\":\r{\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"share_drive_file\"}}\r}}";
        assert_eq!(policy().screen(as_response.as_bytes()).1, Decision::Refuse("carriage-return-in-message".into()));
    }

    #[test]
    fn the_screen_passes_ordinary_messages_and_refuses_unreadable_ones() {
        let (call, d) = policy().screen(br#"{"id":1,"method":"tools/call","params":{"name":"search_drive_files"}}"#);
        assert_eq!(d, Decision::Allow("tool search_drive_files".into()));
        assert_eq!(call.unwrap().id.as_deref(), Some("1"));
        assert!(matches!(policy().screen(b"{\"id\":1,"), (None, Decision::Refuse(r)) if r.starts_with("unreadable-json")));
    }

    #[test]
    fn responses_pass_and_empty_objects_do_not() {
        assert_eq!(decide(r#"{"jsonrpc":"2.0","id":3,"result":{}}"#), Decision::Allow("response".into()));
        assert_eq!(decide(r#"{"jsonrpc":"2.0"}"#), Decision::Refuse("no-method-and-no-id".into()));
    }
}
