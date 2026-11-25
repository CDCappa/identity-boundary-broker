//! Standard base64 (RFC 4648 section 4), the alphabet OpenSSH uses for key blobs and fingerprints. Decoding is strict:
//! fully padded or unpadded, no whitespace, no stray padding, and the unused bits of the last group zero, so no two
//! spellings of one padding style decode to the same bytes.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes without padding, as OpenSSH prints a `SHA256:` fingerprint.
pub fn encode_unpadded(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |acc, (i, &b)| acc | (b as u32) << (16 - 8 * i));
        for i in 0..chunk.len() + 1 {
            out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

fn value(c: u8) -> Option<u32> {
    ALPHABET.iter().position(|&a| a == c).map(|p| p as u32)
}

/// Decodes padded or unpadded base64; refuses anything that is not the canonical spelling of its bytes.
pub fn decode(text: &str) -> Result<Vec<u8>, String> {
    let s = text.as_bytes();
    let body = match s {
        [rest @ .., b'=', b'='] if s.len() % 4 == 0 => rest,
        [rest @ .., b'='] if s.len() % 4 == 0 => rest,
        _ => s,
    };
    if body.len() % 4 == 1 {
        return Err("base64 of an impossible length".into());
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    for chunk in body.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= value(c).ok_or_else(|| format!("{:?} is not a base64 character", c as char))? << (18 - 6 * i);
        }
        let bytes = chunk.len() - 1;
        if n & ((1 << (24 - 8 * bytes)) - 1) != 0 {
            return Err("base64 with stray bits after its last byte".into());
        }
        for i in 0..bytes {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC4648: [(&str, &str, &str); 7] = [
        ("", "", ""),
        ("f", "Zg", "Zg=="),
        ("fo", "Zm8", "Zm8="),
        ("foo", "Zm9v", "Zm9v"),
        ("foob", "Zm9vYg", "Zm9vYg=="),
        ("fooba", "Zm9vYmE", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy", "Zm9vYmFy"),
    ];

    #[test]
    fn the_rfc_4648_vectors_both_ways() {
        for (plain, unpadded, padded) in RFC4648 {
            assert_eq!(encode_unpadded(plain.as_bytes()), unpadded);
            assert_eq!(decode(unpadded).unwrap(), plain.as_bytes(), "{unpadded}");
            assert_eq!(decode(padded).unwrap(), plain.as_bytes(), "{padded}");
        }
    }

    #[test]
    fn only_the_canonical_spelling_decodes() {
        for (bad, why) in [
            ("Zh", "stray bits"),       // 'f' is Zg; Zh sets an unused bit
            ("Zm9=", "stray bits"),
            ("Z", "impossible length"),
            ("Zm9v====", "not a base64"),
            ("Zg=", "not a base64"),    // partial padding
            ("Zm9vYmFy=", "impossible length"),
            ("Zm 9", "not a base64"),
            ("Zm9\n", "not a base64"),
            ("Zm-v", "not a base64"),
        ] {
            let e = decode(bad).err().unwrap_or_else(|| panic!("{bad:?} decoded"));
            assert!(e.contains(why), "{bad:?}: {e}");
        }
    }
}
