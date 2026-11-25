//! Keeping credentials out of what leaves the service.
//!
//! - `redact` rewrites a backend's stderr before it is logged: the exact values the broker injected, the Google token
//!   shapes and bearer headers are replaced.
//! - `withheld_by` decides whether a protocol message may cross the pipe: it matches the exact values the broker
//!   injected, and a Google token shape only when its prefix is followed by a run of token characters at least as
//!   long as the shape's floor.
//! - `withheld_values` picks, from the values the broker injects, the ones both of those match: every value but a
//!   `public` one, and a `public` value that does not have its identifier's shape stops the service instead.

use crate::config::Secret;

pub const REDACTED: &str = "[redacted]";

/// The fixed tail of a Google OAuth client ID.
const GOOGLE_CLIENT_ID_SUFFIX: &str = ".apps.googleusercontent.com";

/// True when `v` is, whole, a Google OAuth client ID: digits, a hyphen, a run of lowercase letters and digits, then
/// `.apps.googleusercontent.com`.
pub fn is_google_oauth_client_id(v: &str) -> bool {
    let Some(head) = v.strip_suffix(GOOGLE_CLIENT_ID_SUFFIX) else { return false };
    let Some((number, key)) = head.split_once('-') else { return false };
    !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
        && !key.is_empty()
        && key.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// The values `redact` and `withheld_by` must match, from each configured secret and the value loaded for it, in the
/// same order. A `public` value is left out, because its protocol publishes it; one that is not a Google OAuth client
/// ID is refused, so a secret stored or marked under a client ID's name stops the service rather than crossing the
/// pipe. The refusal names the variable, never the value.
pub fn withheld_values(loaded: &[(&Secret, &str)]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (secret, value) in loaded {
        if !secret.public {
            out.push(value.to_string());
        } else if !is_google_oauth_client_id(value) {
            return Err(format!(
                "secret {} from {} is marked public but its value is not a Google OAuth client ID",
                secret.var, secret.store
            ));
        }
    }
    Ok(out)
}

/// The shortest injected value the exact match is trusted with; a shorter one would redact ordinary text.
pub const MIN_SECRET_LEN: usize = 8;

/// Prefixes of Google credential shapes and the shortest run of token characters after each that the protocol check
/// treats as a credential: an OAuth access token, a refresh token, an OAuth client secret. The floors sit below the
/// lengths these tokens have in their published formats.
pub const TOKEN_SHAPES: &[(&str, usize)] = &[("ya29.", 64), ("1//0", 64), ("GOCSPX-", 24)];

/// Shapes `redact` replaces in stderr, whatever follows them.
const LOG_SHAPES: &[&str] = &["ya29.", "1//0", "GOCSPX-", "Bearer "];

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'~' | b'+' | b'/' | b'=')
}

pub fn redact(line: &str, secrets: &[String]) -> String {
    let mut out = line.to_string();
    for s in secrets.iter().filter(|s| s.len() >= MIN_SECRET_LEN) {
        out = out.replace(s.as_str(), REDACTED);
    }
    for shape in LOG_SHAPES {
        let mut result = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(at) = rest.find(shape) {
            result.push_str(&rest[..at]);
            let after = &rest[at + shape.len()..];
            let token_len = after.bytes().position(|b| !is_token_byte(b)).unwrap_or(after.len());
            if token_len == 0 {
                // The prefix alone is not a credential; keep it and move past it.
                result.push_str(shape);
            } else {
                result.push_str(REDACTED);
            }
            rest = &after[token_len..];
        }
        result.push_str(rest);
        out = result;
    }
    out
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack.get(from..)?.windows(needle.len()).position(|w| w == needle).map(|p| p + from)
}

/// Why a protocol message must not cross the pipe, or `None` when it may: the rule that matched, for the log.
pub fn withheld_by(message: &[u8], secrets: &[String]) -> Option<String> {
    if secrets.iter().filter(|s| s.len() >= MIN_SECRET_LEN).any(|s| find(message, s.as_bytes(), 0).is_some()) {
        return Some("injected-secret-in-message".into());
    }
    for (prefix, floor) in TOKEN_SHAPES {
        let mut from = 0;
        while let Some(at) = find(message, prefix.as_bytes(), from) {
            let start = at + prefix.len();
            let run = message[start..].iter().position(|&b| !is_token_byte(b)).unwrap_or(message.len() - start);
            if run >= *floor {
                return Some(format!("token-shape-in-message {prefix}"));
            }
            from = start;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn injected_values_and_shapes_are_redacted() {
        let secrets = vec!["s3cr3t-value-123".to_string()];
        assert_eq!(redact("key=s3cr3t-value-123 ok", &secrets), "key=[redacted] ok");
        assert_eq!(redact("token ya29.a0AfB_byC-1x9 expired", &[]), "token [redacted] expired");
        assert_eq!(redact("refresh 1//0gAbC-d_e.f, retry", &[]), "refresh [redacted], retry");
        assert_eq!(redact("secret GOCSPX-AbC123_x", &[]), "secret [redacted]");
        assert_eq!(redact("Authorization: Bearer abc.def", &[]), "Authorization: [redacted]");
    }

    #[test]
    fn a_bare_prefix_and_short_values_are_kept() {
        assert_eq!(redact("see ya29. later", &[]), "see ya29. later");
        assert_eq!(redact("abc def", &["abc".to_string()]), "abc def");
    }

    #[test]
    fn the_protocol_check_withholds_injected_values() {
        let secrets = vec!["s3cr3t-value-123".to_string()];
        assert_eq!(withheld_by(br#"{"result":"s3cr3t-value-123"}"#, &secrets).as_deref(), Some("injected-secret-in-message"));
        assert_eq!(withheld_by(b"abc", &["abc".to_string()]), None);
    }

    #[test]
    fn the_protocol_check_withholds_token_shapes_at_their_floor() {
        let access = format!(r#"{{"text":"ya29.{}"}}"#, "a".repeat(64));
        assert_eq!(withheld_by(access.as_bytes(), &[]).as_deref(), Some("token-shape-in-message ya29."));
        let refresh = format!(r#"{{"text":"x 1//0{} y"}}"#, "B-_".repeat(30));
        assert_eq!(withheld_by(refresh.as_bytes(), &[]).as_deref(), Some("token-shape-in-message 1//0"));
        let client = format!(r#"{{"text":"GOCSPX-{}"}}"#, "c".repeat(28));
        assert_eq!(withheld_by(client.as_bytes(), &[]).as_deref(), Some("token-shape-in-message GOCSPX-"));
    }

    #[test]
    fn short_runs_and_bare_prefixes_cross() {
        let below = format!(r#"{{"text":"ya29.{}"}}"#, "a".repeat(63));
        assert_eq!(withheld_by(below.as_bytes(), &[]), None);
        assert_eq!(withheld_by(br#"{"text":"tokens start with ya29. and look like ya29.xyz"}"#, &[]), None);
        assert_eq!(withheld_by(br#"{"text":"Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123"}"#, &[]), None);
        // A short run before a long one is not where the search stops.
        let later = format!(r#"{{"a":"ya29.x","b":"ya29.{}"}}"#, "z".repeat(80));
        assert!(withheld_by(later.as_bytes(), &[]).is_some());
    }

    const CLIENT_ID: &str = "123456789012-abcdefghijklmnopqrstuvwxyz012345.apps.googleusercontent.com";

    fn secret(var: &str, store: &str, public: bool) -> Secret {
        Secret { var: var.into(), store: store.into(), public }
    }

    #[test]
    fn the_client_id_shape_is_anchored_at_both_ends() {
        assert!(is_google_oauth_client_id(CLIENT_ID));
        assert!(!is_google_oauth_client_id(&format!("x{CLIENT_ID}")));
        assert!(!is_google_oauth_client_id(&format!("{CLIENT_ID}x")));
        assert!(!is_google_oauth_client_id(&format!("{CLIENT_ID} ")));
        assert!(!is_google_oauth_client_id("123456789012-ABCDEF.apps.googleusercontent.com"));
        assert!(!is_google_oauth_client_id("-abcdef.apps.googleusercontent.com"));
        assert!(!is_google_oauth_client_id("123456789012-.apps.googleusercontent.com"));
        assert!(!is_google_oauth_client_id("12ab-abcdef.apps.googleusercontent.com"));
        assert!(!is_google_oauth_client_id("123-abc-def.apps.googleusercontent.com"));
        assert!(!is_google_oauth_client_id(&format!("GOCSPX-{}", "c".repeat(28))));
    }

    #[test]
    fn a_public_client_id_crosses_and_the_client_secret_does_not() {
        let client_secret = format!("GOCSPX-{}", "Ab1_".repeat(7));
        let id = secret("GOOGLE_OAUTH_CLIENT_ID", "GW_WORK_CLIENT_ID", true);
        let sec = secret("GOOGLE_OAUTH_CLIENT_SECRET", "GW_WORK_CLIENT_SECRET", false);
        let withheld = withheld_values(&[(&id, CLIENT_ID), (&sec, &client_secret)]).unwrap();
        assert_eq!(withheld, vec![client_secret.clone()]);

        let consent = format!(r#"{{"text":"https://accounts.google.com/o/oauth2/auth?client_id={CLIENT_ID}&state=x"}}"#);
        assert_eq!(withheld_by(consent.as_bytes(), &withheld), None);
        // The secret is withheld by its exact value, and by its shape when the exact value is not in the list.
        let leak = format!(r#"{{"text":"{client_secret}"}}"#);
        assert_eq!(withheld_by(leak.as_bytes(), &withheld).as_deref(), Some("injected-secret-in-message"));
        assert_eq!(withheld_by(leak.as_bytes(), &[]).as_deref(), Some("token-shape-in-message GOCSPX-"));
        // And the log redaction keeps the client ID while it replaces the secret.
        assert_eq!(redact(&format!("{CLIENT_ID} {client_secret}"), &withheld), format!("{CLIENT_ID} {REDACTED}"));
    }

    #[test]
    fn a_client_id_left_without_public_is_still_withheld() {
        let id = secret("GOOGLE_OAUTH_CLIENT_ID", "GW_WORK_CLIENT_ID", false);
        let withheld = withheld_values(&[(&id, CLIENT_ID)]).unwrap();
        assert_eq!(withheld, vec![CLIENT_ID.to_string()]);
    }

    #[test]
    fn a_public_value_that_is_not_a_client_id_stops_the_service() {
        let client_secret = format!("GOCSPX-{}", "Ab1_".repeat(7));
        let swapped = secret("GOOGLE_OAUTH_CLIENT_ID", "GW_WORK_CLIENT_ID", true);
        let e = withheld_values(&[(&swapped, &client_secret)]).unwrap_err();
        assert!(e.contains("GOOGLE_OAUTH_CLIENT_ID") && e.contains("GW_WORK_CLIENT_ID"));
        assert!(!e.contains(&client_secret), "the refusal must not carry the value");
        assert!(withheld_values(&[(&swapped, &format!("{CLIENT_ID}\n"))]).is_err());
    }
}
