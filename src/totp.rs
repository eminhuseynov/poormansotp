//! RFC 6238 TOTP + a tiny otpauth:// parser. Runs on the host.

use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq)]
pub enum Algo {
    Sha1,
    Sha256,
    Sha512,
}

pub struct Account {
    pub label: String,
    pub secret: Zeroizing<Vec<u8>>,
    pub digits: u32,
    pub period: u64,
    pub algo: Algo,
}

fn mac<M: Mac + hmac::digest::KeyInit>(key: &[u8], msg: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut m = <M as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(msg);
    Zeroizing::new(m.finalize().into_bytes().to_vec())
}

impl Account {
    /// Code for the time step containing `now`, plus seconds left in that step.
    pub fn code(&self, now: u64) -> (String, u64) {
        let counter = (now / self.period).to_be_bytes();
        let h = match self.algo {
            Algo::Sha1 => mac::<Hmac<sha1::Sha1>>(&self.secret, &counter),
            Algo::Sha256 => mac::<Hmac<sha2::Sha256>>(&self.secret, &counter),
            Algo::Sha512 => mac::<Hmac<sha2::Sha512>>(&self.secret, &counter),
        };
        let o = (h[h.len() - 1] & 0x0f) as usize;
        let bin = u32::from_be_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]) & 0x7fff_ffff;
        let code = u64::from(bin) % 10u64.pow(self.digits);
        (
            format!("{:0w$}", code, w = self.digits as usize),
            self.period - now % self.period,
        )
    }

    /// `input` is either an otpauth://totp/... URI or a bare base32 secret.
    pub fn parse(label: &str, input: &str) -> Result<Self> {
        let input = input.trim();
        let mut acc = Account {
            label: label.trim().to_string(),
            secret: Zeroizing::new(Vec::new()),
            digits: 6,
            period: 30,
            algo: Algo::Sha1,
        };
        let secret_b32: Zeroizing<String>;
        if let Some(rest) = input.strip_prefix("otpauth://") {
            let rest = rest
                .strip_prefix("totp/")
                .context("only otpauth://totp/ URIs are supported")?;
            let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
            let mut uri_label = pct_decode(path);
            let mut secret = None;
            for kv in query.split('&') {
                let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                let v = pct_decode(v);
                match k.to_ascii_lowercase().as_str() {
                    "secret" => secret = Some(Zeroizing::new(v)),
                    "digits" => acc.digits = v.parse().context("bad digits")?,
                    "period" => acc.period = v.parse().context("bad period")?,
                    "issuer" if !uri_label.contains(':') => uri_label = format!("{v}:{uri_label}"),
                    "algorithm" => {
                        acc.algo = match v.to_ascii_uppercase().as_str() {
                            "SHA1" => Algo::Sha1,
                            "SHA256" => Algo::Sha256,
                            "SHA512" => Algo::Sha512,
                            _ => bail!("unsupported algorithm {v}"),
                        }
                    }
                    _ => {}
                }
            }
            if acc.label.is_empty() {
                acc.label = uri_label;
            }
            secret_b32 = secret.context("URI has no secret")?;
        } else {
            secret_b32 = Zeroizing::new(input.to_string());
        }
        let norm: Zeroizing<String> = Zeroizing::new(
            secret_b32
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '=' && *c != '-')
                .map(|c| c.to_ascii_uppercase())
                .collect(),
        );
        acc.secret = Zeroizing::new(
            data_encoding::BASE32_NOPAD
                .decode(norm.as_bytes())
                .context("secret is not valid base32")?,
        );
        if acc.secret.is_empty() || acc.label.is_empty() {
            bail!("label and secret are required");
        }
        if !(6..=8).contains(&acc.digits) || acc.period == 0 {
            bail!("digits must be 6-8 and period > 0");
        }
        Ok(acc)
    }

    fn to_uri(&self) -> Zeroizing<String> {
        let alg = match self.algo {
            Algo::Sha1 => "SHA1",
            Algo::Sha256 => "SHA256",
            Algo::Sha512 => "SHA512",
        };
        let secret = Zeroizing::new(data_encoding::BASE32_NOPAD.encode(&self.secret));
        Zeroizing::new(format!(
            "otpauth://totp/{}?secret={}&digits={}&period={}&algorithm={alg}",
            pct_encode(&self.label),
            secret.as_str(),
            self.digits,
            self.period
        ))
    }
}

/// Vault plaintext = one otpauth URI per line.
pub fn parse_vault(plain: &[u8]) -> Vec<Account> {
    String::from_utf8_lossy(plain)
        .lines()
        .filter_map(|l| Account::parse("", l).ok())
        .collect()
}

pub fn serialize_vault(accounts: &[Account]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    for a in accounts {
        out.extend_from_slice(a.to_uri().as_bytes());
        out.push(b'\n');
    }
    out
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 3;
                        continue;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn pct_encode(s: &str) -> String {
    s.bytes()
        .map(|c| match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b':' => {
                (c as char).to_string()
            }
            _ => format!("%{c:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B test vectors (8 digits).
    #[test]
    fn rfc6238_vectors() {
        let cases = [
            (Algo::Sha1, &b"12345678901234567890"[..], 59, "94287082"),
            (Algo::Sha1, &b"12345678901234567890"[..], 1111111109, "07081804"),
            (Algo::Sha256, &b"12345678901234567890123456789012"[..], 59, "46119246"),
            (Algo::Sha256, &b"12345678901234567890123456789012"[..], 20000000000, "77737706"),
            (
                Algo::Sha512,
                &b"1234567890123456789012345678901234567890123456789012345678901234"[..],
                20000000000,
                "47863826",
            ),
        ];
        for (algo, key, t, want) in cases {
            let a = Account {
                label: "t".into(),
                secret: Zeroizing::new(key.to_vec()),
                digits: 8,
                period: 30,
                algo,
            };
            assert_eq!(a.code(t).0, want);
        }
    }

    #[test]
    fn uri_roundtrip() {
        let a = Account::parse(
            "",
            "otpauth://totp/Acme%20Co:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme&digits=6",
        )
        .unwrap();
        assert_eq!(a.label, "Acme Co:alice@example.com");
        let v = parse_vault(&serialize_vault(&[a]));
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].label, "Acme Co:alice@example.com");
        assert_eq!(&*v[0].secret, b"Hello!\xde\xad\xbe\xef");
    }
}
