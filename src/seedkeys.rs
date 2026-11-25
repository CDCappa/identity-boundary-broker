//! The `Signer` of the ssh-agent backend: the imported keys, held as Ed25519 seeds.
//!
//! The broker parses no OpenSSH private key file. The import hands it each key's 32-byte seed with the fingerprint
//! pinned for that key, and `SeedKeys::load` derives the public key from every seed and refuses the whole set unless
//! each derived key has its pinned fingerprint: a seed that derives another key is a wrong import, and the backend does
//! not start on one. It signs `ssh-ed25519` only, and only with these keys. Each seed lives in a `SigningKey`, which
//! wipes it on drop; the one copy this module makes on the way in is wiped before `load` returns.

use std::sync::atomic::{compiler_fence, Ordering};

use ed25519_dalek::{Signer as _, SigningKey};

use crate::agent::{put_string, Signer};
use crate::digest::sha256;

const ED25519: &[u8] = b"ssh-ed25519";

/// One key as the import hands it: its seed, the fingerprint pinned for it (`SHA256:` and the unpadded base64 of the
/// SHA-256 of its public key blob, as `ssh-keygen -l` and GitHub's key list print it), and the comment clients see.
pub struct SeedEntry<'a> {
    pub seed: &'a [u8],
    pub fingerprint: &'a str,
    pub comment: &'a str,
}

struct Key {
    signing: SigningKey,
    blob: Vec<u8>,
    comment: Vec<u8>,
}

/// The keys the backend signs with, every one checked against its pin.
pub struct SeedKeys {
    keys: Vec<Key>,
}

impl SeedKeys {
    pub fn load(entries: &[SeedEntry]) -> Result<SeedKeys, String> {
        if entries.is_empty() {
            return Err("no keys were imported; the backend signs only for imported keys".into());
        }
        let mut keys: Vec<Key> = Vec::new();
        for e in entries {
            let signing = signing_key(e.seed).map_err(|why| format!("key {:?}: {why}", e.comment))?;
            let blob = public_blob(signing.verifying_key().as_bytes());
            let derived = fingerprint(&blob)?;
            if derived != e.fingerprint {
                return Err(format!(
                    "key {:?}: its seed derives {derived}, and the fingerprint pinned for it is {}; refusing to start",
                    e.comment, e.fingerprint
                ));
            }
            if keys.iter().any(|k| k.blob == blob) {
                return Err(format!("key {:?}: the same key is imported twice", e.comment));
            }
            keys.push(Key { signing, blob, comment: e.comment.as_bytes().to_vec() });
        }
        Ok(SeedKeys { keys })
    }
}

impl Signer for SeedKeys {
    fn identities(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.keys.iter().map(|k| (k.blob.clone(), k.comment.clone())).collect()
    }

    fn sign(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
        let k = self.keys.iter().find(|k| k.blob == key).ok_or("the key is not one of the imported keys")?;
        let sig = k.signing.try_sign(data).map_err(|e| format!("ed25519 signing: {e}"))?;
        let mut out = Vec::new();
        put_string(&mut out, ED25519);
        put_string(&mut out, &sig.to_bytes());
        Ok(out)
    }
}

/// A `SigningKey` from exactly 32 seed bytes. `SigningKey::try_from` would leave an unwiped copy of the seed on the
/// stack, so the copy is made here and wiped after the key holds its own.
fn signing_key(seed: &[u8]) -> Result<SigningKey, String> {
    if seed.len() != 32 {
        return Err(format!("the seed is {} bytes, not 32", seed.len()));
    }
    let mut copy = [0u8; 32];
    copy.copy_from_slice(seed);
    let key = SigningKey::from_bytes(&copy);
    wipe(&mut copy);
    Ok(key)
}

/// The Ed25519 public key a 32-byte seed derives. The `SigningKey` built on the way wipes its seed when dropped.
pub fn public_key_of(seed: &[u8]) -> Result<[u8; 32], String> {
    Ok(signing_key(seed)?.verifying_key().to_bytes())
}

/// Zeroes a buffer that holds secret bytes. Volatile, so the wipe of a buffer never read again is not optimized away.
pub fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// A seed as the store holds it: 64 hex digits, decrypted into `plain`. Returns the 32 bytes and
/// wipes `plain` on every path; an error never quotes the text.
pub fn seed_from_hex(plain: &mut [u8]) -> Result<Vec<u8>, String> {
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let result = if plain.len() != 64 {
        Err(format!("a stored seed is {} characters, not 64 hex digits", plain.len()))
    } else {
        plain
            .chunks(2)
            .map(|p| match (digit(p[0]), digit(p[1])) {
                (Some(h), Some(l)) => Ok(h << 4 | l),
                _ => Err("a stored seed has a character that is not a hex digit".to_string()),
            })
            .collect::<Result<Vec<u8>, String>>()
    };
    wipe(plain);
    result
}

/// The SSH wire blob of an Ed25519 public key: `string "ssh-ed25519"`, `string key`.
pub fn public_blob(key: &[u8; 32]) -> Vec<u8> {
    let mut b = Vec::new();
    put_string(&mut b, ED25519);
    put_string(&mut b, key);
    b
}

/// The OpenSSH fingerprint of a public key blob: `SHA256:` and the unpadded standard base64 of its SHA-256.
pub fn fingerprint(blob: &[u8]) -> Result<String, String> {
    Ok(format!("SHA256:{}", crate::b64::encode_unpadded(&sha256(blob)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::Reader;
    use crate::digest::to_hex;

    // RFC 8032 section 7.1, TEST 1: secret key, public key, and the signature of the empty message.
    const T1_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const T1_PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const T1_SIG: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
    // The same public key's fingerprint, computed outside this crate twice (.NET SHA256 + base64, and
    // `System32\OpenSSH\ssh-keygen.exe -lf`, 2026-11-12), so the arm is not this module checking itself.
    const T1_FINGERPRINT: &str = "SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn t1() -> SeedKeys {
        let seed = hex(T1_SEED);
        SeedKeys::load(&[SeedEntry { seed: &seed, fingerprint: T1_FINGERPRINT, comment: "example" }]).unwrap()
    }

    #[test]
    fn a_seed_with_its_pinned_fingerprint_loads_and_signs_the_rfc_8032_signature() {
        let keys = t1();
        let ids = keys.identities();
        assert_eq!(ids.len(), 1);
        let mut r = Reader::new(&ids[0].0);
        assert_eq!(r.string().unwrap(), ED25519);
        assert_eq!(to_hex(r.string().unwrap()), T1_PUBLIC);
        r.end().unwrap();
        assert_eq!(ids[0].1, b"example");

        let sig = keys.sign(&ids[0].0, b"").unwrap();
        let mut s = Reader::new(&sig);
        assert_eq!(s.string().unwrap(), ED25519);
        assert_eq!(to_hex(s.string().unwrap()), T1_SIG);
        s.end().unwrap();
    }

    #[test]
    fn a_signature_over_a_userauth_sized_message_verifies_strictly() {
        let keys = t1();
        let blob = keys.identities()[0].0.clone();
        let data = vec![0x5a; 300];
        let sig = keys.sign(&blob, &data).unwrap();
        let mut s = Reader::new(&sig);
        s.string().unwrap();
        let raw: [u8; 64] = s.string().unwrap().try_into().unwrap();
        let pk: [u8; 32] = hex(T1_PUBLIC).try_into().unwrap();
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).unwrap();
        vk.verify_strict(&data, &ed25519_dalek::Signature::from_bytes(&raw)).unwrap();
    }

    #[test]
    fn a_seed_that_derives_another_key_refuses_the_start() {
        let mut seed = hex(T1_SEED);
        seed[0] ^= 1;
        let e = SeedKeys::load(&[SeedEntry { seed: &seed, fingerprint: T1_FINGERPRINT, comment: "example" }])
            .err()
            .unwrap();
        assert!(e.contains("refusing to start") && e.contains(T1_FINGERPRINT), "{e}");
    }

    #[test]
    fn one_bad_entry_refuses_the_whole_set() {
        let good = hex(T1_SEED);
        let other = [7u8; 32];
        let e = SeedKeys::load(&[
            SeedEntry { seed: &good, fingerprint: T1_FINGERPRINT, comment: "example" },
            SeedEntry { seed: &other, fingerprint: T1_FINGERPRINT, comment: "personal" },
        ])
        .err()
        .unwrap();
        assert!(e.contains("\"personal\"") && e.contains("refusing to start"), "{e}");
    }

    #[test]
    fn malformed_imports_are_refused() {
        let seed = hex(T1_SEED);
        let short = &seed[..31];
        let e = SeedKeys::load(&[SeedEntry { seed: short, fingerprint: T1_FINGERPRINT, comment: "example" }]).err().unwrap();
        assert!(e.contains("31 bytes, not 32"), "{e}");
        let e = SeedKeys::load(&[]).err().unwrap();
        assert!(e.contains("no keys"), "{e}");
        let twice = [
            SeedEntry { seed: &seed, fingerprint: T1_FINGERPRINT, comment: "example" },
            SeedEntry { seed: &seed, fingerprint: T1_FINGERPRINT, comment: "again" },
        ];
        let e = SeedKeys::load(&twice).err().unwrap();
        assert!(e.contains("imported twice"), "{e}");
    }

    #[test]
    fn a_stored_hex_seed_decodes_and_the_plain_text_is_wiped_on_every_path() {
        let mut plain = T1_SEED.as_bytes().to_vec();
        assert_eq!(seed_from_hex(&mut plain).unwrap(), hex(T1_SEED));
        assert!(plain.iter().all(|&b| b == 0));
        let mut upper = T1_SEED.to_uppercase().into_bytes();
        assert_eq!(seed_from_hex(&mut upper).unwrap(), hex(T1_SEED));
        for bad in [&T1_SEED[..62], &format!("{T1_SEED}00")[..], &format!("{}zz", &T1_SEED[..62])[..]] {
            let mut p = bad.as_bytes().to_vec();
            let e = seed_from_hex(&mut p).err().unwrap();
            assert!(p.iter().all(|&b| b == 0), "{bad}: not wiped");
            assert!(!e.contains(&T1_SEED[..8]), "{e} quotes the seed");
        }
    }

    #[test]
    fn a_key_that_is_not_ours_is_never_signed_for() {
        let keys = t1();
        let other = public_blob(&[9u8; 32]);
        assert!(keys.sign(&other, b"data").is_err());
        let mut truncated = keys.identities()[0].0.clone();
        truncated.pop();
        assert!(keys.sign(&truncated, b"data").is_err());
    }
}
