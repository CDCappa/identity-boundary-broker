//! The ssh-agent protocol as the broker's `ssh-agent` backend speaks it.
//! This module reads untrusted bytes from any process of the user, so it parses by hand, refuses what it does not
//! know, and never trusts a length it has not bounded. Cryptography is behind two traits so the parser is exercised
//! on its own: `Binder` checks a `session-bind@openssh.com` and `Signer` holds the keys.
//!
//! What it answers:
//! - `REQUEST_IDENTITIES` (11): the public keys, with their comments.
//! - `SIGN_REQUEST` (13): only on a connection bound to a pinned host, only for one of its keys, with flags 0, and only
//!   over a userauth request whose session id is the bound one (and whose host key is the bound one, for the
//!   hostbound method). Everything else in the data is checked to the last byte.
//! - `EXTENSION` (27) `session-bind@openssh.com`: one per connection, never with forwarding.
//! - Anything else, every other extension and every add, remove, lock or unlock: `FAILURE` (5).

/// The largest message accepted, the same bound OpenSSH's agent uses.
pub const MAX_MESSAGE: usize = 256 * 1024;

pub const FAILURE: u8 = 5;
pub const SUCCESS: u8 = 6;
pub const REQUEST_IDENTITIES: u8 = 11;
pub const IDENTITIES_ANSWER: u8 = 12;
pub const SIGN_REQUEST: u8 = 13;
pub const SIGN_RESPONSE: u8 = 14;
pub const EXTENSION: u8 = 27;

pub const SESSION_BIND: &[u8] = b"session-bind@openssh.com";
const USERAUTH_REQUEST: u8 = 50;

/// A reader over one message that never reads past its end.
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf }
    }

    pub fn byte(&mut self) -> Result<u8, String> {
        let (&b, rest) = self.buf.split_first().ok_or("truncated: a byte is missing")?;
        self.buf = rest;
        Ok(b)
    }

    pub fn u32(&mut self) -> Result<u32, String> {
        if self.buf.len() < 4 {
            return Err("truncated: a 32-bit length is missing".into());
        }
        let (n, rest) = self.buf.split_at(4);
        self.buf = rest;
        Ok(u32::from_be_bytes([n[0], n[1], n[2], n[3]]))
    }

    pub fn bool(&mut self) -> Result<bool, String> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(format!("a boolean is {b}, not 0 or 1")),
        }
    }

    /// A length-prefixed string. The length is checked against what remains before anything is sliced.
    pub fn string(&mut self) -> Result<&'a [u8], String> {
        let n = self.u32()? as usize;
        if n > self.buf.len() {
            return Err(format!("truncated: a string says {n} bytes and {} remain", self.buf.len()));
        }
        let (s, rest) = self.buf.split_at(n);
        self.buf = rest;
        Ok(s)
    }

    /// Refuses trailing bytes: a message means exactly what it says.
    pub fn end(&self) -> Result<(), String> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(format!("{} trailing bytes", self.buf.len()))
        }
    }
}

pub fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// One frame from the front of `buf`: `Ok(Some((message, consumed)))` when a whole frame is there, `Ok(None)` when more
/// bytes are needed, an error for a frame that may never be accepted (empty, or over `MAX_MESSAGE`). The length is
/// judged before any byte of the body is awaited, so an oversized claim is refused at once.
pub fn frame(buf: &[u8]) -> Result<Option<(&[u8], usize)>, String> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let n = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if n == 0 {
        return Err("an empty message".into());
    }
    if n > MAX_MESSAGE {
        return Err(format!("a message of {n} bytes, over the {MAX_MESSAGE} accepted"));
    }
    if buf.len() < 4 + n {
        return Ok(None);
    }
    Ok(Some((&buf[4..4 + n], 4 + n)))
}

/// Checks a session-bind: the host key blob is compared with the pinned keys FIRST, and only a pinned key reaches a
/// verifier.
pub trait Binder {
    /// `Ok` when `hostkey` is pinned and `signature` is a valid signature by it over `session_id`.
    fn verify_bind(&self, hostkey: &[u8], session_id: &[u8], signature: &[u8]) -> Result<(), String>;
}

/// The keys the backend signs with.
pub trait Signer {
    /// The public key blobs and their comments.
    fn identities(&self) -> Vec<(Vec<u8>, Vec<u8>)>;
    /// The signature blob over `data` by the key whose public blob is `key`, or an error when it is not one of ours.
    fn sign(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, String>;
}

/// What a connection has established so far.
#[derive(Default)]
pub struct Connection {
    bound: Option<(Vec<u8>, Vec<u8>)>,
}

/// The answer to one message, and why a refusal was a refusal (for the service log, never sent to the client).
pub struct Answer {
    pub reply: Vec<u8>,
    pub refused: Option<String>,
    pub signed: bool,
    /// The key blob a sign request named, signed for or refused, when the request got that far; for the log.
    pub key: Option<Vec<u8>>,
}

fn served(reply: Vec<u8>, signed: bool) -> Answer {
    Answer { reply, refused: None, signed, key: None }
}

fn failure(why: String) -> Answer {
    Answer { reply: vec![FAILURE], refused: Some(why), signed: false, key: None }
}

impl Connection {
    pub fn handle(&mut self, msg: &[u8], binder: &dyn Binder, signer: &dyn Signer) -> Answer {
        let mut a = match self.answer(msg, binder, signer) {
            Ok(a) => a,
            Err(why) => failure(why),
        };
        if let Some((&SIGN_REQUEST, rest)) = msg.split_first() {
            a.key = Reader::new(rest).string().ok().map(<[u8]>::to_vec);
        }
        a
    }

    /// The host key of the bind this connection holds, if any; for the log.
    pub fn bound_host(&self) -> Option<&[u8]> {
        self.bound.as_ref().map(|(_, hostkey)| hostkey.as_slice())
    }

    fn answer(&mut self, msg: &[u8], binder: &dyn Binder, signer: &dyn Signer) -> Result<Answer, String> {
        let mut r = Reader::new(msg);
        match r.byte()? {
            REQUEST_IDENTITIES => {
                r.end()?;
                let ids = signer.identities();
                let mut reply = vec![IDENTITIES_ANSWER];
                reply.extend_from_slice(&(ids.len() as u32).to_be_bytes());
                for (key, comment) in &ids {
                    put_string(&mut reply, key);
                    put_string(&mut reply, comment);
                }
                Ok(served(reply, false))
            }
            SIGN_REQUEST => {
                let key = r.string()?;
                let data = r.string()?;
                let flags = r.u32()?;
                r.end()?;
                if flags != 0 {
                    return Err(format!("sign flags {flags:#x}; only 0 is served"));
                }
                let (session_id, hostkey) = self.bound.as_ref().ok_or("a sign request on a connection with no valid bind")?;
                check_userauth(data, session_id, hostkey, key)?;
                let sig = signer.sign(key, data)?;
                let mut reply = vec![SIGN_RESPONSE];
                put_string(&mut reply, &sig);
                Ok(served(reply, true))
            }
            EXTENSION => {
                let name = r.string()?;
                if name != SESSION_BIND {
                    return Err(format!("extension {:?} is not served", String::from_utf8_lossy(name)));
                }
                let hostkey = r.string()?;
                let session_id = r.string()?;
                let signature = r.string()?;
                let forwarding = r.bool()?;
                r.end()?;
                if forwarding {
                    return Err("a bind for a forwarded agent; this agent is never forwarded".into());
                }
                if self.bound.is_some() {
                    return Err("a second bind on one connection".into());
                }
                if session_id.is_empty() {
                    return Err("a bind with an empty session id".into());
                }
                binder.verify_bind(hostkey, session_id, signature)?;
                self.bound = Some((session_id.to_vec(), hostkey.to_vec()));
                Ok(served(vec![SUCCESS], false))
            }
            t => Err(format!("message type {t} is not served")),
        }
    }
}

/// The data of a sign request must be the userauth request of the bound session (RFC 4252 section 7, and OpenSSH's
/// `publickey-hostbound-v00@openssh.com`, which adds the server host key): session id, type 50, user, service
/// `ssh-connection`, the method, TRUE, the algorithm `ssh-ed25519`, the key being signed for, [the host key], nothing more.
fn check_userauth(data: &[u8], session_id: &[u8], hostkey: &[u8], key: &[u8]) -> Result<(), String> {
    let mut r = Reader::new(data);
    if r.string()? != session_id {
        return Err("the data's session id is not the bound session's".into());
    }
    if r.byte()? != USERAUTH_REQUEST {
        return Err("the data is not a userauth request".into());
    }
    r.string()?; // user: not judged here, the server judges it
    if r.string()? != b"ssh-connection" {
        return Err("the userauth request is not for ssh-connection".into());
    }
    let method = r.string()?;
    let hostbound = match method {
        b"publickey" => false,
        b"publickey-hostbound-v00@openssh.com" => true,
        m => return Err(format!("userauth method {:?} is not signed for", String::from_utf8_lossy(m))),
    };
    if !r.bool()? {
        return Err("a userauth query without a signature is not signed for".into());
    }
    if r.string()? != b"ssh-ed25519" {
        return Err("the userauth algorithm is not ssh-ed25519".into());
    }
    if r.string()? != key {
        return Err("the userauth key is not the key being signed for".into());
    }
    if hostbound && r.string()? != hostkey {
        return Err("the hostbound userauth names a host key other than the bound one".into());
    }
    r.end()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &[u8] = b"pinned-host-key";
    const KEY: &[u8] = b"our-ed25519-key";
    const SID: &[u8] = b"session-identifier";

    struct FakeBinder;
    impl Binder for FakeBinder {
        fn verify_bind(&self, hostkey: &[u8], _: &[u8], signature: &[u8]) -> Result<(), String> {
            if hostkey != HOST {
                return Err("not pinned".into());
            }
            if signature != b"good" {
                return Err("bad signature".into());
            }
            Ok(())
        }
    }

    struct FakeSigner;
    impl Signer for FakeSigner {
        fn identities(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
            vec![(KEY.to_vec(), b"example".to_vec())]
        }
        fn sign(&self, key: &[u8], _: &[u8]) -> Result<Vec<u8>, String> {
            if key != KEY {
                return Err("not ours".into());
            }
            Ok(b"signature".to_vec())
        }
    }

    fn s(v: &[u8]) -> Vec<u8> {
        let mut o = Vec::new();
        put_string(&mut o, v);
        o
    }

    fn bind(hostkey: &[u8], sid: &[u8], sig: &[u8], fwd: u8) -> Vec<u8> {
        [vec![EXTENSION], s(SESSION_BIND), s(hostkey), s(sid), s(sig), vec![fwd]].concat()
    }

    fn userauth(sid: &[u8], method: &[u8], alg: &[u8], key: &[u8], hostkey: Option<&[u8]>) -> Vec<u8> {
        let mut d = [s(sid), vec![USERAUTH_REQUEST], s(b"git"), s(b"ssh-connection"), s(method), vec![1], s(alg), s(key)].concat();
        if let Some(h) = hostkey {
            d.extend(s(h));
        }
        d
    }

    fn sign_req(key: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
        [vec![SIGN_REQUEST], s(key), s(data), flags.to_be_bytes().to_vec()].concat()
    }

    fn run(c: &mut Connection, msg: &[u8]) -> Answer {
        c.handle(msg, &FakeBinder, &FakeSigner)
    }

    fn bound() -> Connection {
        let mut c = Connection::default();
        assert_eq!(run(&mut c, &bind(HOST, SID, b"good", 0)).reply, vec![SUCCESS]);
        c
    }

    #[test]
    fn a_bound_connection_gets_its_userauth_signed() {
        let mut c = bound();
        let a = run(&mut c, &sign_req(KEY, &userauth(SID, b"publickey", b"ssh-ed25519", KEY, None), 0));
        assert!(a.signed && a.reply[0] == SIGN_RESPONSE, "{:?}", a.refused);
        let a = run(&mut c, &sign_req(KEY, &userauth(SID, b"publickey-hostbound-v00@openssh.com", b"ssh-ed25519", KEY, Some(HOST)), 0));
        assert!(a.signed, "{:?}", a.refused);
    }

    #[test]
    fn the_log_learns_the_key_and_the_bound_host() {
        let mut c = Connection::default();
        assert!(c.bound_host().is_none());
        let unbound = run(&mut c, &sign_req(KEY, &userauth(SID, b"publickey", b"ssh-ed25519", KEY, None), 0));
        assert_eq!(unbound.key.as_deref(), Some(KEY), "a refused sign request still names its key");
        let mut c = bound();
        assert_eq!(c.bound_host(), Some(HOST));
        let signed = run(&mut c, &sign_req(KEY, &userauth(SID, b"publickey", b"ssh-ed25519", KEY, None), 0));
        assert!(signed.signed && signed.key.as_deref() == Some(KEY));
        let theirs = run(&mut c, &sign_req(b"theirs", &userauth(SID, b"publickey", b"ssh-ed25519", b"theirs", None), 0));
        assert!(!theirs.signed && theirs.key.as_deref() == Some(&b"theirs"[..]));
        assert!(run(&mut c, &[REQUEST_IDENTITIES]).key.is_none());
        assert!(run(&mut c, &[SIGN_REQUEST, 0, 0]).key.is_none(), "a key that never parsed is not invented");
    }

    #[test]
    fn identities_are_listed_with_their_comments() {
        let a = run(&mut Connection::default(), &[REQUEST_IDENTITIES]);
        assert_eq!(a.reply, [vec![IDENTITIES_ANSWER, 0, 0, 0, 1], s(KEY), s(b"example")].concat());
    }

    #[test]
    fn nothing_is_signed_without_a_bind() {
        let a = run(&mut Connection::default(), &sign_req(KEY, &userauth(SID, b"publickey", b"ssh-ed25519", KEY, None), 0));
        assert!(!a.signed && a.reply == vec![FAILURE]);
        assert!(a.refused.unwrap().contains("no valid bind"));
    }

    #[test]
    fn binds_that_are_refused() {
        let cases: [(&str, Vec<u8>, &str); 4] = [
            ("unpinned", bind(b"other-host", SID, b"good", 0), "not pinned"),
            ("bad signature", bind(HOST, SID, b"bad", 0), "bad signature"),
            ("forwarding", bind(HOST, SID, b"good", 1), "forwarded"),
            ("empty session id", bind(HOST, b"", b"good", 0), "empty session id"),
        ];
        for (what, msg, why) in cases {
            let mut c = Connection::default();
            let a = run(&mut c, &msg);
            assert_eq!(a.reply, vec![FAILURE], "{what}");
            assert!(a.refused.as_deref().unwrap_or("").contains(why), "{what}: {:?}", a.refused);
            assert!(c.bound.is_none(), "{what} left the connection bound");
        }
        let mut c = bound();
        let a = run(&mut c, &bind(HOST, b"another", b"good", 0));
        assert!(a.refused.unwrap().contains("second bind"));
        assert_eq!(c.bound.as_ref().unwrap().0, SID);
    }

    #[test]
    fn sign_requests_that_are_refused_on_a_bound_connection() {
        let ok = userauth(SID, b"publickey", b"ssh-ed25519", KEY, None);
        let cases: [(&str, Vec<u8>, &str); 11] = [
            ("arbitrary bytes", sign_req(KEY, &[0xde; 64], 0), "truncated"),
            ("arbitrary text", sign_req(KEY, b"git push --force origin main", 0), "truncated"),
            ("another session", sign_req(KEY, &userauth(b"other", b"publickey", b"ssh-ed25519", KEY, None), 0), "session id"),
            ("not our key", sign_req(b"theirs", &userauth(SID, b"publickey", b"ssh-ed25519", b"theirs", None), 0), "not ours"),
            ("key mismatch", sign_req(KEY, &userauth(SID, b"publickey", b"ssh-ed25519", b"theirs", None), 0), "not the key"),
            ("password method", sign_req(KEY, &userauth(SID, b"password", b"ssh-ed25519", KEY, None), 0), "method"),
            ("rsa algorithm", sign_req(KEY, &userauth(SID, b"publickey", b"rsa-sha2-512", KEY, None), 0), "algorithm"),
            ("hostbound other host", sign_req(KEY, &userauth(SID, b"publickey-hostbound-v00@openssh.com", b"ssh-ed25519", KEY, Some(b"x")), 0), "host key"),
            ("flags", sign_req(KEY, &ok, 4), "flags"),
            ("trailing data", sign_req(KEY, &[ok.clone(), vec![0]].concat(), 0), "trailing"),
            ("not userauth", sign_req(KEY, &[s(SID), vec![21]].concat(), 0), "not a userauth"),
        ];
        for (what, msg, why) in cases {
            let a = run(&mut bound(), &msg);
            assert!(!a.signed && a.reply == vec![FAILURE], "{what}");
            assert!(a.refused.as_deref().unwrap_or("").contains(why), "{what}: {:?}", a.refused);
        }
    }

    #[test]
    fn every_other_message_is_a_failure() {
        // add identity (17), remove (18), remove all (19), add smartcard (20), lock (22), unlock (23),
        // add constrained (25), an unknown type, another extension.
        let other_ext = [vec![EXTENSION], s(b"query")].concat();
        for msg in [vec![17u8, 0, 0, 0, 0], vec![18], vec![19], vec![20], vec![22], vec![23], vec![25], vec![200], other_ext] {
            let a = run(&mut bound(), &msg);
            assert_eq!(a.reply, vec![FAILURE], "{msg:?}");
            assert!(!a.signed);
        }
    }

    #[test]
    fn truncated_and_lying_lengths_are_refused_without_reading_past_the_end() {
        let full = sign_req(KEY, &userauth(SID, b"publickey", b"ssh-ed25519", KEY, None), 0);
        for n in 0..full.len() {
            let a = run(&mut bound(), &full[..n]);
            assert!(!a.signed && a.reply == vec![FAILURE], "prefix of {n} bytes");
        }
        let mut lying = vec![SIGN_REQUEST];
        lying.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(run(&mut bound(), &lying).refused.unwrap().contains("truncated"));
    }

    #[test]
    fn frames_are_bounded_before_their_body_arrives() {
        assert!(frame(&[0, 0]).unwrap().is_none());
        assert!(frame(&[0, 0, 0, 0]).unwrap_err().contains("empty"));
        let over = ((MAX_MESSAGE + 1) as u32).to_be_bytes();
        assert!(frame(&over).unwrap_err().contains("over the"));
        assert!(frame(&[0, 0, 0, 2, 11]).unwrap().is_none());
        let (msg, used) = frame(&[0, 0, 0, 1, 11, 99]).unwrap().unwrap();
        assert_eq!((msg, used), (&[11u8][..], 5));
    }
}
