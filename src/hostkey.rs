//! The `Binder` of the ssh-agent backend: a `session-bind@openssh.com` is accepted only for a pinned host key, and only
//! with a valid signature by it over the session identifier.
//!
//! The host key blob is compared byte for byte with the pins FIRST; a miss is refused without parsing the key, so a
//! verifier only ever sees one of the pinned keys and an attacker-chosen signature. Then, by key type:
//! - `ssh-ed25519`: signature algorithm `ssh-ed25519`, checked with `verify_strict` (non-canonical and small-order
//!   points refused);
//! - `ssh-rsa`: signature algorithm `rsa-sha2-256` or `rsa-sha2-512` only, never `ssh-rsa` (SHA-1), through CNG;
//! - `ecdsa-sha2-nistp256`: signature algorithm `ecdsa-sha2-nistp256`, through CNG.

use std::ffi::c_void;
use std::ptr::null_mut;

use windows_sys::Win32::Security::Cryptography::{
    BCryptDestroyKey, BCryptHash, BCryptImportKeyPair, BCryptVerifySignature, BCRYPT_ALG_HANDLE, BCRYPT_ECCKEY_BLOB,
    BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_P256_ALG_HANDLE, BCRYPT_ECDSA_PUBLIC_P256_MAGIC, BCRYPT_KEY_HANDLE,
    BCRYPT_PAD_PKCS1, BCRYPT_PKCS1_PADDING_INFO, BCRYPT_RSAKEY_BLOB, BCRYPT_RSAPUBLIC_BLOB, BCRYPT_RSAPUBLIC_MAGIC,
    BCRYPT_RSA_ALG_HANDLE, BCRYPT_SHA256_ALGORITHM, BCRYPT_SHA256_ALG_HANDLE, BCRYPT_SHA512_ALGORITHM,
    BCRYPT_SHA512_ALG_HANDLE,
};

use crate::agent::{Binder, Reader};

/// The pinned host keys, as the wire blobs GitHub publishes.
pub struct PinnedHosts {
    pub keys: Vec<Vec<u8>>,
}

impl Binder for PinnedHosts {
    fn verify_bind(&self, hostkey: &[u8], session_id: &[u8], signature: &[u8]) -> Result<(), String> {
        if !self.keys.iter().any(|k| k.as_slice() == hostkey) {
            return Err("the bind's host key is not pinned".into());
        }
        verify(hostkey, session_id, signature)
    }
}

/// A signature by `hostkey` over `data`, by the key's type. Called only with a pinned key.
pub fn verify(hostkey: &[u8], data: &[u8], signature: &[u8]) -> Result<(), String> {
    let mut k = Reader::new(hostkey);
    let ktype = k.string()?;
    let mut s = Reader::new(signature);
    let alg = s.string()?;
    let sig = s.string()?;
    s.end()?;
    match ktype {
        b"ssh-ed25519" => {
            let pk = k.string()?;
            k.end()?;
            if alg != b"ssh-ed25519" {
                return Err("an ssh-ed25519 host key with another signature algorithm".into());
            }
            let pk: [u8; 32] = pk.try_into().map_err(|_| "an ed25519 key is not 32 bytes")?;
            let sig: [u8; 64] = sig.try_into().map_err(|_| "an ed25519 signature is not 64 bytes")?;
            let key = ed25519_dalek::VerifyingKey::from_bytes(&pk).map_err(|e| format!("ed25519 key: {e}"))?;
            key.verify_strict(data, &ed25519_dalek::Signature::from_bytes(&sig)).map_err(|e| format!("ed25519: {e}"))
        }
        b"ssh-rsa" => {
            let e = mpint(k.string()?)?;
            let n = mpint(k.string()?)?;
            k.end()?;
            let (hash_alg, hash_name, digest): (BCRYPT_ALG_HANDLE, _, Vec<u8>) = match alg {
                b"rsa-sha2-256" => (BCRYPT_SHA256_ALG_HANDLE, BCRYPT_SHA256_ALGORITHM, hash::<32>(BCRYPT_SHA256_ALG_HANDLE, data)?.to_vec()),
                b"rsa-sha2-512" => (BCRYPT_SHA512_ALG_HANDLE, BCRYPT_SHA512_ALGORITHM, hash::<64>(BCRYPT_SHA512_ALG_HANDLE, data)?.to_vec()),
                a => return Err(format!("RSA signature algorithm {:?} is refused (only rsa-sha2-256 and -512)", String::from_utf8_lossy(a))),
            };
            let _ = hash_alg;
            let mut blob = Vec::new();
            let header = BCRYPT_RSAKEY_BLOB {
                Magic: BCRYPT_RSAPUBLIC_MAGIC,
                BitLength: (n.len() * 8) as u32,
                cbPublicExp: e.len() as u32,
                cbModulus: n.len() as u32,
                cbPrime1: 0,
                cbPrime2: 0,
            };
            blob.extend_from_slice(unsafe { as_bytes(&header) });
            blob.extend_from_slice(e);
            blob.extend_from_slice(n);
            let key = Key::import(BCRYPT_RSA_ALG_HANDLE, BCRYPT_RSAPUBLIC_BLOB, &blob)?;
            let pad = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: hash_name };
            key.verify(&pad as *const _ as *const c_void, &digest, sig, BCRYPT_PAD_PKCS1)
        }
        b"ecdsa-sha2-nistp256" => {
            if k.string()? != b"nistp256" {
                return Err("an ecdsa-sha2-nistp256 key on another curve".into());
            }
            let q = k.string()?;
            k.end()?;
            if alg != b"ecdsa-sha2-nistp256" {
                return Err("an ecdsa-sha2-nistp256 host key with another signature algorithm".into());
            }
            if q.len() != 65 || q[0] != 4 {
                return Err("a P-256 point that is not 65 uncompressed bytes".into());
            }
            let mut rs = Reader::new(sig);
            let r = fixed32(mpint(rs.string()?)?)?;
            let s = fixed32(mpint(rs.string()?)?)?;
            rs.end()?;
            let header = BCRYPT_ECCKEY_BLOB { dwMagic: BCRYPT_ECDSA_PUBLIC_P256_MAGIC, cbKey: 32 };
            let mut blob = unsafe { as_bytes(&header) }.to_vec();
            blob.extend_from_slice(&q[1..]);
            let key = Key::import(BCRYPT_ECDSA_P256_ALG_HANDLE, BCRYPT_ECCPUBLIC_BLOB, &blob)?;
            let digest = hash::<32>(BCRYPT_SHA256_ALG_HANDLE, data)?;
            key.verify(std::ptr::null(), &digest, &[r, s].concat(), 0)
        }
        t => Err(format!("host key type {:?} has no verifier", String::from_utf8_lossy(t))),
    }
}

/// An SSH mpint as unsigned big-endian bytes: a negative value is refused, one leading zero byte removed.
fn mpint(v: &[u8]) -> Result<&[u8], String> {
    match v {
        [] => Err("an empty integer".into()),
        [b, ..] if b & 0x80 != 0 => Err("a negative integer".into()),
        [0, rest @ ..] if rest.first().is_some_and(|b| b & 0x80 != 0) => Ok(rest),
        [0, ..] => Err("an integer with a needless leading zero".into()),
        _ => Ok(v),
    }
}

fn fixed32(v: &[u8]) -> Result<[u8; 32], String> {
    if v.len() > 32 {
        return Err("a P-256 signature half over 32 bytes".into());
    }
    let mut out = [0u8; 32];
    out[32 - v.len()..].copy_from_slice(v);
    Ok(out)
}

fn hash<const N: usize>(alg: BCRYPT_ALG_HANDLE, data: &[u8]) -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    let st = unsafe { BCryptHash(alg, std::ptr::null(), 0, data.as_ptr(), data.len() as u32, out.as_mut_ptr(), N as u32) };
    if st < 0 {
        return Err(format!("BCryptHash failed (0x{st:08x})"));
    }
    Ok(out)
}

/// # Safety
/// `T` is a plain header structure with no padding the reader would misread.
unsafe fn as_bytes<T>(v: &T) -> &[u8] {
    std::slice::from_raw_parts(v as *const T as *const u8, std::mem::size_of::<T>())
}

struct Key(BCRYPT_KEY_HANDLE);

impl Key {
    fn import(alg: BCRYPT_ALG_HANDLE, kind: windows_sys::core::PCWSTR, blob: &[u8]) -> Result<Key, String> {
        let mut h: BCRYPT_KEY_HANDLE = null_mut();
        let st = unsafe { BCryptImportKeyPair(alg, null_mut(), kind, &mut h, blob.as_ptr(), blob.len() as u32, 0) };
        if st < 0 {
            return Err(format!("BCryptImportKeyPair failed (0x{st:08x})"));
        }
        Ok(Key(h))
    }

    fn verify(&self, padding: *const c_void, digest: &[u8], sig: &[u8], flags: u32) -> Result<(), String> {
        let st = unsafe {
            BCryptVerifySignature(self.0, padding, digest.as_ptr(), digest.len() as u32, sig.as_ptr(), sig.len() as u32, flags)
        };
        if st < 0 {
            return Err(format!("the signature does not verify (0x{st:08x})"));
        }
        Ok(())
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { BCryptDestroyKey(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::put_string;
    use windows_sys::Win32::Security::Cryptography::{
        BCryptExportKey, BCryptFinalizeKeyPair, BCryptGenerateKeyPair, BCryptSignHash,
    };

    fn s(v: &[u8]) -> Vec<u8> {
        let mut o = Vec::new();
        put_string(&mut o, v);
        o
    }

    fn to_mpint(v: &[u8]) -> Vec<u8> {
        let v = &v[v.iter().position(|&b| b != 0).unwrap_or(v.len())..];
        if v.first().is_some_and(|b| b & 0x80 != 0) {
            [vec![0], v.to_vec()].concat()
        } else {
            v.to_vec()
        }
    }

    const SID: &[u8] = b"an exchange hash";

    fn ed25519() -> (Vec<u8>, ed25519_dalek::SigningKey) {
        let k = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        ([s(b"ssh-ed25519"), s(k.verifying_key().as_bytes())].concat(), k)
    }

    fn ed_sig(sig: &[u8]) -> Vec<u8> {
        [s(b"ssh-ed25519"), s(sig)].concat()
    }

    struct Generated(BCRYPT_KEY_HANDLE);
    impl Drop for Generated {
        fn drop(&mut self) {
            unsafe { BCryptDestroyKey(self.0) };
        }
    }

    fn generate(alg: BCRYPT_ALG_HANDLE, bits: u32) -> Generated {
        let mut h = null_mut();
        assert!(unsafe { BCryptGenerateKeyPair(alg, &mut h, bits, 0) } >= 0);
        assert!(unsafe { BCryptFinalizeKeyPair(h, 0) } >= 0);
        Generated(h)
    }

    fn export(k: &Generated, kind: windows_sys::core::PCWSTR) -> Vec<u8> {
        let mut n = 0u32;
        unsafe { BCryptExportKey(k.0, null_mut(), kind, null_mut(), 0, &mut n, 0) };
        let mut out = vec![0u8; n as usize];
        assert!(unsafe { BCryptExportKey(k.0, null_mut(), kind, out.as_mut_ptr(), n, &mut n, 0) } >= 0);
        out
    }

    fn sign(k: &Generated, padding: *const c_void, digest: &[u8], flags: u32) -> Vec<u8> {
        let mut n = 0u32;
        unsafe { BCryptSignHash(k.0, padding, digest.as_ptr(), digest.len() as u32, null_mut(), 0, &mut n, flags) };
        let mut out = vec![0u8; n as usize];
        assert!(unsafe { BCryptSignHash(k.0, padding, digest.as_ptr(), digest.len() as u32, out.as_mut_ptr(), n, &mut n, flags) } >= 0);
        out.truncate(n as usize);
        out
    }

    fn rsa() -> (Vec<u8>, Generated) {
        let k = generate(BCRYPT_RSA_ALG_HANDLE, 2048);
        let b = export(&k, BCRYPT_RSAPUBLIC_BLOB);
        let h = std::mem::size_of::<BCRYPT_RSAKEY_BLOB>();
        let e_len = u32::from_le_bytes(b[8..12].try_into().unwrap()) as usize;
        let (e, n) = (&b[h..h + e_len], &b[h + e_len..]);
        ([s(b"ssh-rsa"), s(&to_mpint(e)), s(&to_mpint(n))].concat(), k)
    }

    fn rsa_sig(k: &Generated, alg: &[u8], hash_name: windows_sys::core::PCWSTR, digest: &[u8]) -> Vec<u8> {
        let pad = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: hash_name };
        [s(alg), s(&sign(k, &pad as *const _ as *const c_void, digest, BCRYPT_PAD_PKCS1))].concat()
    }

    fn ecdsa() -> (Vec<u8>, Generated) {
        let k = generate(BCRYPT_ECDSA_P256_ALG_HANDLE, 256);
        let b = export(&k, BCRYPT_ECCPUBLIC_BLOB);
        let q = [vec![4], b[8..72].to_vec()].concat();
        ([s(b"ecdsa-sha2-nistp256"), s(b"nistp256"), s(&q)].concat(), k)
    }

    fn ecdsa_sig(k: &Generated, data: &[u8]) -> Vec<u8> {
        let rs = sign(k, std::ptr::null(), &hash::<32>(BCRYPT_SHA256_ALG_HANDLE, data).unwrap(), 0);
        let inner = [s(&to_mpint(&rs[..32])), s(&to_mpint(&rs[32..]))].concat();
        [s(b"ecdsa-sha2-nistp256"), s(&inner)].concat()
    }

    #[test]
    fn each_pinned_type_verifies_a_good_bind_and_refuses_a_bad_one() {
        let (ek, esk) = ed25519();
        let (rk, rsk) = rsa();
        let (ck, csk) = ecdsa();
        let pins = PinnedHosts { keys: vec![ek.clone(), rk.clone(), ck.clone()] };
        use ed25519_dalek::Signer as _;
        assert_eq!(pins.verify_bind(&ek, SID, &ed_sig(&esk.sign(SID).to_bytes())), Ok(()));
        let d512 = hash::<64>(BCRYPT_SHA512_ALG_HANDLE, SID).unwrap();
        let d256 = hash::<32>(BCRYPT_SHA256_ALG_HANDLE, SID).unwrap();
        assert_eq!(pins.verify_bind(&rk, SID, &rsa_sig(&rsk, b"rsa-sha2-512", BCRYPT_SHA512_ALGORITHM, &d512)), Ok(()));
        assert_eq!(pins.verify_bind(&rk, SID, &rsa_sig(&rsk, b"rsa-sha2-256", BCRYPT_SHA256_ALGORITHM, &d256)), Ok(()));
        assert_eq!(pins.verify_bind(&ck, SID, &ecdsa_sig(&csk, SID)), Ok(()));
        // The same signatures over another session id fail.
        assert!(pins.verify_bind(&ek, b"other", &ed_sig(&esk.sign(SID).to_bytes())).is_err());
        assert!(pins.verify_bind(&rk, b"other", &rsa_sig(&rsk, b"rsa-sha2-512", BCRYPT_SHA512_ALGORITHM, &d512)).is_err());
        assert!(pins.verify_bind(&ck, b"other", &ecdsa_sig(&csk, SID)).is_err());
    }

    #[test]
    fn a_valid_signature_by_an_unpinned_key_is_refused_before_any_verifier() {
        let (ek, esk) = ed25519();
        let pins = PinnedHosts { keys: vec![] };
        use ed25519_dalek::Signer as _;
        let e = pins.verify_bind(&ek, SID, &ed_sig(&esk.sign(SID).to_bytes())).unwrap_err();
        assert!(e.contains("not pinned"), "{e}");
        // A blob that would not even parse is refused the same way: it never reaches a parser.
        assert!(pins.verify_bind(b"\xff\xff", SID, b"").unwrap_err().contains("not pinned"));
    }

    #[test]
    fn a_non_canonical_ed25519_signature_is_refused() {
        let (ek, esk) = ed25519();
        use ed25519_dalek::Signer as _;
        let mut sig = esk.sign(SID).to_bytes();
        // S + L, little-endian: the same point equation, a non-canonical scalar.
        const L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut carry = 0u16;
        for i in 0..32 {
            let v = sig[32 + i] as u16 + L[i] as u16 + carry;
            sig[32 + i] = v as u8;
            carry = v >> 8;
        }
        assert_eq!(carry, 0);
        let pins = PinnedHosts { keys: vec![ek.clone()] };
        assert!(pins.verify_bind(&ek, SID, &ed_sig(&sig)).is_err());
    }

    #[test]
    fn an_ssh_rsa_sha1_signature_is_refused_even_over_the_pinned_key() {
        let (rk, rsk) = rsa();
        let pins = PinnedHosts { keys: vec![rk.clone()] };
        let sha1 = crate::digest::sha1(SID).unwrap();
        let sig = rsa_sig(&rsk, b"ssh-rsa", windows_sys::Win32::Security::Cryptography::BCRYPT_SHA1_ALGORITHM, &sha1);
        let e = pins.verify_bind(&rk, SID, &sig).unwrap_err();
        assert!(e.contains("refused"), "{e}");
    }

    #[test]
    fn mpints_are_read_strictly() {
        assert_eq!(mpint(&[0x01, 0x02]), Ok(&[0x01, 0x02][..]));
        assert_eq!(mpint(&[0x00, 0x80]), Ok(&[0x80][..]));
        assert!(mpint(&[0x80]).is_err());
        assert!(mpint(&[0x00, 0x01]).is_err());
        assert!(mpint(&[]).is_err());
        assert!(fixed32(&[1; 33]).is_err());
    }
}
