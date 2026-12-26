//! Everything that talks to the FIDO2 key.
//!
//! One discoverable credential (rpId "poormans-otp", credProtect=3) gives us two
//! secrets per getAssertion, both only with PIN/UV and a touch:
//! - hmac-secret(salt) -> HKDF -> vault key (inner layer: seals the seeds)
//! - largeBlobKey (outer layer: CTAP 2.1 largeBlob entry)
//!
//! The sealed vault lives in the key's largeBlob array, next to other RPs' blobs.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use ciborium::Value;
use ctap_hid_fido2::fidokey::credential_management::credential_management_params::CredentialProtectionPolicy;
use ctap_hid_fido2::fidokey::get_assertion::{Extension as Gext, GetAssertionArgsBuilder};
use ctap_hid_fido2::fidokey::make_credential::{Extension as Mext, MakeCredentialArgsBuilder};
use ctap_hid_fido2::public_key_credential_user_entity::PublicKeyCredentialUserEntity;
use ctap_hid_fido2::{Cfg, FidoKeyHid, FidoKeyHidFactory};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const RP_ID: &str = "poormans-otp";
const SALT_LABEL: &[u8] = b"poormans-otp/vault-key/v1";
const INNER_AAD: &[u8] = b"poormans-otp/v1";
/// CTAP 2.1 guarantees at least this much large-blob storage.
const MIN_LARGE_BLOB: usize = 1024;

#[derive(Clone)]
pub struct Keys {
    lbk: Zeroizing<Vec<u8>>,
    vault_key: Zeroizing<[u8; 32]>,
}

impl Keys {
    /// Fixed keys for the debug-only demo mode (never reachable in release builds).
    pub fn demo() -> Keys {
        Keys { lbk: Zeroizing::new(vec![1; 32]), vault_key: Zeroizing::new([2; 32]) }
    }
}

/// Bytes of large-blob storage in use after a save, and the key's limit.
pub struct Usage {
    pub used: usize,
    pub capacity: usize,
}

pub fn no_vault(e: &anyhow::Error) -> bool {
    format!("{e:#}").contains("NO_CREDENTIALS")
}

fn open_device() -> Result<FidoKeyHid> {
    FidoKeyHidFactory::create(&Cfg::init()).context("no FIDO2 key found (connect exactly one)")
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|e| anyhow!("rng: {e}"))?;
    Ok(b)
}

/// One-time: create the discoverable vault credential (touch).
pub fn create(pin: &str) -> Result<()> {
    let dev = open_device()?;
    let info = dev.get_info()?;
    let has_ext = |n: &str| info.extensions.iter().any(|e| e == n);
    let has_opt = |n: &str| info.options.iter().any(|(k, v)| k == n && *v);
    for (name, ok) in [
        ("hmac-secret", has_ext("hmac-secret")),
        ("largeBlobKey", has_ext("largeBlobKey")),
        ("largeBlobs", has_opt("largeBlobs")),
        ("discoverable credentials", has_opt("rk")),
        ("a PIN (set one first)", has_opt("clientPin")),
    ] {
        if !ok {
            bail!("this key does not support {name}");
        }
    }
    let user = PublicKeyCredentialUserEntity::new(
        Some(&random::<16>()?),
        Some("otp-vault"),
        Some("Poor man's OTP vault"),
    );
    let args = MakeCredentialArgsBuilder::new(RP_ID, &random::<32>()?)
        .pin(pin)
        .resident_key()
        .user_entity(&user)
        .extensions(&[
            Mext::CredProtect(Some(CredentialProtectionPolicy::UserVerificationRequired)),
            Mext::HmacSecret(Some(true)),
            Mext::LargeBlobKey((Some(true), None)),
        ])
        .build();
    let att = dev.make_credential_with_args(&args)?;
    if !att
        .extensions
        .iter()
        .any(|e| matches!(e, Mext::HmacSecret(Some(true))))
    {
        bail!("the key created the credential but did not enable hmac-secret on it");
    }
    Ok(())
}

/// Touch + PIN -> both keys, then read and open our largeBlob entry (empty if none yet).
pub fn unlock(pin: &str) -> Result<(Keys, Zeroizing<Vec<u8>>)> {
    let dev = open_device()?;
    let keys = derive_keys(&dev, pin)?;
    let plain = match read_array(&dev)?.iter().find_map(|e| open_entry(&keys.lbk, e)) {
        Some(inner) => open_inner(&keys.vault_key, &inner)?,
        None => Zeroizing::new(Vec::new()),
    };
    Ok((keys, plain))
}

fn derive_keys(dev: &FidoKeyHid, pin: &str) -> Result<Keys> {
    let salt: [u8; 32] = Sha256::digest(SALT_LABEL).into();
    let args = GetAssertionArgsBuilder::new(RP_ID, &random::<32>()?)
        .pin(pin)
        .extensions(&[Gext::HmacSecret(Some(salt)), Gext::LargeBlobKey((Some(true), None))])
        .build();
    let assertion = dev
        .get_assertion_with_args(&args)?
        .into_iter()
        .next()
        .context("no assertion returned")?;

    let (mut lbk, mut hmac_out) = (None, None);
    for ext in assertion.extensions {
        match ext {
            Gext::LargeBlobKey((_, Some(k))) => lbk = Some(Zeroizing::new(k)),
            Gext::HmacSecret(Some(h)) => hmac_out = Some(Zeroizing::new(h)),
            _ => {}
        }
    }
    let lbk = lbk.context("key returned no largeBlobKey")?;
    let hmac_out = hmac_out.context("key returned no hmac-secret output")?;

    let mut vault_key = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<Sha256>::new(None, &hmac_out[..])
        .expand(b"poormans-otp vault key", &mut vault_key[..])
        .map_err(|_| anyhow!("hkdf"))?;
    Ok(Keys { lbk, vault_key })
}

/// Replace our entry in the largeBlob array, keep everyone else's, then read it
/// back and check that exactly what we wrote is there.
pub fn save(keys: &Keys, pin: &str, plain: &[u8]) -> Result<Usage> {
    let dev = open_device()?;
    let info = dev.get_info()?;
    let capacity = match info.max_serialized_large_blob_array as usize {
        0 => MIN_LARGE_BLOB,
        n => n,
    };

    let mut entries = read_array(&dev)?;
    entries.retain(|e| open_entry(&keys.lbk, e).is_none());
    entries.push(seal_entry(&keys.lbk, &seal_inner(&keys.vault_key, plain)?)?);

    let mut bytes = Vec::new();
    ciborium::into_writer(&Value::Array(entries), &mut bytes)?;
    let used = bytes.len() + 16;
    if used > capacity {
        bail!("vault too large: needs {used} bytes, this key has {capacity}");
    }
    dev.write_large_blob_array(pin, &bytes)
        .context("writing the largeBlob array failed")?;

    // Verify: the write must be readable and decrypt to what we saved.
    let back = read_array(&dev)
        .context("saved, but reading the largeBlob back failed")?
        .iter()
        .find_map(|e| open_entry(&keys.lbk, e))
        .context("saved, but our entry is not in the largeBlob array on read-back")?;
    if open_inner(&keys.vault_key, &back)?[..] != plain[..] {
        bail!("saved, but the entry read back differs from what was written");
    }
    Ok(Usage { used, capacity })
}

fn read_array(dev: &FidoKeyHid) -> Result<Vec<Value>> {
    let raw = dev
        .read_large_blob_array()
        .context("reading the largeBlob array failed")?;
    if raw.len() < 17 {
        bail!("largeBlob array is shorter than its own hash ({} bytes)", raw.len());
    }
    let (array, hash) = raw.split_at(raw.len() - 16);
    if Sha256::digest(array)[..16] != *hash {
        bail!("largeBlob array hash mismatch - storage is corrupt, refusing to touch it");
    }
    match ciborium::from_reader(array)? {
        Value::Array(a) => Ok(a),
        _ => bail!("largeBlob is not a CBOR array"),
    }
}

// --- CTAP 2.1 §6.10.3 largeBlob entry: {1: ciphertext, 2: nonce, 3: origSize},
//     AES-256-GCM(largeBlobKey, DEFLATE(data), AD = "blob" || uint64LE(origSize)).

fn entry_aad(orig: u64) -> Vec<u8> {
    [&b"blob"[..], &orig.to_le_bytes()].concat()
}

fn seal_entry(lbk: &[u8], data: &[u8]) -> Result<Value> {
    let nonce = random::<12>()?;
    let deflated = miniz_oxide::deflate::compress_to_vec(data, 6);
    let ct = Aes256Gcm::new_from_slice(lbk)?
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload { msg: &deflated, aad: &entry_aad(data.len() as u64) },
        )
        .map_err(|_| anyhow!("encrypt"))?;
    Ok(Value::Map(vec![
        (Value::from(1), Value::Bytes(ct)),
        (Value::from(2), Value::Bytes(nonce.to_vec())),
        (Value::from(3), Value::from(data.len() as u64)),
    ]))
}

fn open_entry(lbk: &[u8], entry: &Value) -> Option<Vec<u8>> {
    let map = entry.as_map()?;
    let get = |k: i32| map.iter().find(|(kk, _)| kk.as_integer() == Some(k.into())).map(|(_, v)| v);
    let ct = get(1)?.as_bytes()?;
    let nonce = get(2)?.as_bytes()?;
    let orig: u64 = get(3)?.as_integer()?.try_into().ok()?;
    if nonce.len() != 12 {
        return None;
    }
    let deflated = Aes256Gcm::new_from_slice(lbk)
        .ok()?
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &entry_aad(orig) })
        .ok()?;
    let data = miniz_oxide::inflate::decompress_to_vec(&deflated).ok()?;
    (data.len() as u64 == orig).then_some(data)
}

// --- Inner layer: nonce || AES-256-GCM(HKDF(hmac-secret), seeds)

fn seal_inner(key: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>> {
    let nonce = random::<12>()?;
    let ct = Aes256Gcm::new_from_slice(key)?
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad: INNER_AAD })
        .map_err(|_| anyhow!("encrypt"))?;
    Ok([&nonce[..], &ct].concat())
}

fn open_inner(key: &[u8; 32], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if data.len() < 12 + 16 {
        bail!("vault blob truncated");
    }
    let (nonce, ct) = data.split_at(12);
    Aes256Gcm::new_from_slice(key)?
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: INNER_AAD })
        .map(Zeroizing::new)
        .map_err(|_| anyhow!("vault decryption failed (different PIN/UV state or credential?)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_and_inner_roundtrip() {
        let lbk = [7u8; 32];
        let vk = [9u8; 32];
        let plain = b"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP\n";
        let e = seal_entry(&lbk, &seal_inner(&vk, plain).unwrap()).unwrap();
        // Other credentials' entries must not open with our key.
        assert!(open_entry(&[8u8; 32], &e).is_none());
        let inner = open_entry(&lbk, &e).unwrap();
        assert_eq!(&open_inner(&vk, &inner).unwrap()[..], plain);
        assert!(open_inner(&[1u8; 32], &inner).is_err());
    }

    #[test]
    fn empty_array_with_hash_parses() {
        // A factory-fresh key holds 0x80 followed by the first 16 bytes of SHA-256(0x80).
        let mut raw = vec![0x80];
        raw.extend_from_slice(&Sha256::digest([0x80u8])[..16]);
        assert_eq!(
            hex(&raw),
            "8076be8b528d0075f7aae98d6fa57a6d3c"
        );
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
