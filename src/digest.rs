//! SHA-256 and SHA-1 through the system's own CNG provider, and the hexadecimal form. SHA-1 is used only where Windows
//! itself defines a name with it (a service SID), never to check content.

use windows_sys::Win32::Security::Cryptography::{
    BCryptHash, BCRYPT_ALG_HANDLE, BCRYPT_SHA1_ALG_HANDLE, BCRYPT_SHA256_ALG_HANDLE,
};

fn hash<const N: usize>(alg: BCRYPT_ALG_HANDLE, data: &[u8]) -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    let len = u32::try_from(data.len()).map_err(|_| "more than 4 GiB to hash".to_string())?;
    let status = unsafe { BCryptHash(alg, std::ptr::null(), 0, data.as_ptr(), len, out.as_mut_ptr(), N as u32) };
    if status < 0 {
        return Err(format!("BCryptHash failed (0x{status:08x})"));
    }
    Ok(out)
}

pub fn sha256(data: &[u8]) -> Result<[u8; 32], String> {
    hash(BCRYPT_SHA256_ALG_HANDLE, data)
}

pub fn sha1(data: &[u8]) -> Result<[u8; 20], String> {
    hash(BCRYPT_SHA1_ALG_HANDLE, data)
}

/// Lowercase hexadecimal.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A SHA-256 digest from 64 hexadecimal digits, either case.
pub fn parse_sha256(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_published_vectors_hold() {
        // FIPS 180-2, appendix B.1, and the empty message.
        assert_eq!(to_hex(&sha256(b"abc").unwrap()), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(to_hex(&sha256(b"").unwrap()), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        // FIPS 180-2, appendix A.1.
        assert_eq!(to_hex(&sha1(b"abc").unwrap()), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    #[test]
    fn hex_round_trips_and_refuses_what_is_not_a_digest() {
        let d = sha256(b"abc").unwrap();
        assert_eq!(parse_sha256(&to_hex(&d).to_uppercase()), Some(d));
        assert_eq!(parse_sha256("ab"), None);
        assert_eq!(parse_sha256(&"g".repeat(64)), None);
    }
}
