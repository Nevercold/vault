use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

/// Settings for one-time codes (RFC 6238).
#[derive(Clone)]
pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
}

impl Totp {
    /// Accepts an `otpauth://totp/` URI or only the base32 secret.
    pub fn parse(text: &str) -> Result<Totp, Error> {
        let text = text.trim();
        let mut totp = Totp {
            secret: Zeroizing::default(),
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
        };
        let is_uri = text
            .get(..15)
            .is_some_and(|start| start.eq_ignore_ascii_case("otpauth://totp/"));
        if !is_uri {
            totp.secret = decode_base32(text)?;
            return Ok(totp);
        }
        let (_, query) = text.split_once('?').ok_or(Error::InvalidTotp)?;
        let query = query.split('#').next().unwrap_or_default();
        for (name, value) in query.split('&').filter_map(|pair| pair.split_once('=')) {
            let number = || value.parse().map_err(|_| Error::InvalidTotp);
            match name.to_ascii_lowercase().as_str() {
                "secret" => totp.secret = decode_base32(&value.replace("%3D", "="))?,
                "digits" => totp.digits = number()?,
                "period" => totp.period = number()?.into(),
                "algorithm" => {
                    totp.algorithm = match value.to_ascii_uppercase().as_str() {
                        "SHA1" => Algorithm::Sha1,
                        "SHA256" => Algorithm::Sha256,
                        "SHA512" => Algorithm::Sha512,
                        _ => return Err(Error::InvalidTotp),
                    }
                }
                _ => {}
            }
        }
        let valid = !totp.secret.is_empty()
            && (6..=9).contains(&totp.digits)
            && (1..=3600).contains(&totp.period);
        if valid {
            Ok(totp)
        } else {
            Err(Error::InvalidTotp)
        }
    }

    pub fn period(&self) -> u64 {
        self.period
    }

    /// The code at a time in seconds since 1970, and for how many seconds it
    /// remains valid.
    pub fn code(&self, seconds: u64) -> Result<(String, u64), Error> {
        let counter = (seconds / self.period).to_be_bytes();
        let digest = match self.algorithm {
            Algorithm::Sha1 => {
                let mut mac =
                    Hmac::<Sha1>::new_from_slice(&self.secret).map_err(|_| Error::InvalidTotp)?;
                mac.update(&counter);
                mac.finalize().into_bytes().to_vec()
            }
            Algorithm::Sha256 => {
                let mut mac =
                    Hmac::<Sha256>::new_from_slice(&self.secret).map_err(|_| Error::InvalidTotp)?;
                mac.update(&counter);
                mac.finalize().into_bytes().to_vec()
            }
            Algorithm::Sha512 => {
                let mut mac =
                    Hmac::<Sha512>::new_from_slice(&self.secret).map_err(|_| Error::InvalidTotp)?;
                mac.update(&counter);
                mac.finalize().into_bytes().to_vec()
            }
        };
        let offset = usize::from(digest.last().ok_or(Error::InvalidTotp)? & 0xf);
        let word = digest
            .get(offset..)
            .and_then(|rest| rest.first_chunk::<4>())
            .ok_or(Error::InvalidTotp)?;
        let number = (u32::from_be_bytes(*word) & 0x7fff_ffff) % 10u32.pow(self.digits);
        let code = format!("{number:0width$}", width = self.digits as usize);
        Ok((code, self.period - seconds % self.period))
    }
}

/// Ignores spaces, dashes, case and padding.
fn decode_base32(text: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len()));
    let (mut bits, mut count) = (0u32, 0);
    let characters = text.bytes().filter(|b| !matches!(b, b' ' | b'-' | b'='));
    for byte in characters {
        let value = match byte.to_ascii_uppercase() {
            letter @ b'A'..=b'Z' => letter - b'A',
            digit @ b'2'..=b'7' => digit - b'2' + 26,
            _ => return Err(Error::InvalidTotp),
        };
        bits = bits << 5 | u32::from(value);
        count += 5;
        if count >= 8 {
            count -= 8;
            bytes.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    if bytes.is_empty() {
        return Err(Error::InvalidTotp);
    }
    Ok(bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Secrets of the test vectors in RFC 6238, appendix B.
    const SHA1: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const SHA256: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
    const SHA512: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\
                          GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";

    #[test]
    fn codes_match_the_rfc() {
        for (algorithm, secret, first, second) in [
            ("SHA1", SHA1, "94287082", "07081804"),
            ("SHA256", SHA256, "46119246", "68084774"),
            ("SHA512", SHA512, "90693936", "25091201"),
        ] {
            let uri = format!(
                "otpauth://totp/Example:ada?secret={secret}&algorithm={algorithm}&digits=8"
            );
            let totp = Totp::parse(&uri).unwrap();
            assert_eq!(totp.code(59).unwrap(), (first.into(), 1));
            assert_eq!(totp.code(1_111_111_109).unwrap(), (second.into(), 1));
        }
    }

    #[test]
    fn plain_secrets_use_the_defaults() {
        let totp = Totp::parse(" gezd gnbv-gy3t qojq gezd gnbv gy3t qojq ").unwrap();
        assert_eq!(totp.code(59).unwrap().0, "287082");
    }

    #[test]
    fn invalid_settings_are_rejected() {
        for text in [
            "",
            "0189",
            "otpauth://totp/x",
            "otpauth://totp/x?digits=6",
            "otpauth://totp/x?secret=GEZDGNBV&period=0",
            "otpauth://totp/x?secret=GEZDGNBV&digits=20",
            "otpauth://totp/x?secret=GEZDGNBV&algorithm=MD5",
            "otpauth://hotp/x?secret=GEZDGNBV&counter=1",
        ] {
            assert!(Totp::parse(text).is_err(), "{text}");
        }
    }
}
