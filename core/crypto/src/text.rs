//! Text forms of the keys that users write down.

use bip39::Mnemonic;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, RecoveryKey, SecretKey};

/// Crockford's base32 alphabet.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The English BIP-39 list with 2048 words.
pub fn word_list() -> &'static [&'static str; 2048] {
    bip39::Language::English.word_list()
}

fn checksum(key: &SecretKey) -> [u8; 4] {
    let digest: [u8; 32] = Sha256::new()
        .chain_update(b"vault/v1/secret-key\0")
        .chain_update(key.expose())
        .finalize()
        .into();
    let [a, b, c, d, ..] = digest;
    [a, b, c, d]
}

/// Groups of four characters. The length has to be a multiple of five bytes.
pub(crate) fn encode(bytes: &[u8]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for (i, group) in bytes.chunks(5).enumerate() {
        let bits = group.iter().fold(0u64, |bits, b| bits << 8 | u64::from(*b));
        for position in 0..8 {
            if position % 4 == 0 && (i, position) != (0, 0) {
                text.push('-');
            }
            let index = (bits >> (35 - 5 * position)) as usize % 32;
            text.push(char::from(*ALPHABET.get(index).unwrap_or(&b'0')));
        }
    }
    text
}

/// Accepts lower case, any grouping and letters that look like digits.
pub(crate) fn decode(text: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(20));
    let (mut bits, mut count) = (0u32, 0);
    for c in text.chars().filter(|c| *c != '-' && !c.is_whitespace()) {
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        };
        let value = ALPHABET
            .iter()
            .position(|a| char::from(*a) == c)
            .ok_or(Error::KeyText)?;
        bits = bits << 5 | value as u32;
        count += 5;
        if count >= 8 {
            count -= 8;
            bytes.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    if count == 0 {
        Ok(bytes)
    } else {
        Err(Error::KeyText)
    }
}

impl SecretKey {
    /// Eight groups of four characters, including a checksum.
    pub fn to_text(&self) -> Zeroizing<String> {
        let bytes = Zeroizing::new([self.expose().as_slice(), &checksum(self)].concat());
        encode(&bytes)
    }

    /// Accepts lower case, any grouping and letters that look like digits.
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let bytes = decode(text)?;
        let (key, check) = bytes.split_first_chunk().ok_or(Error::KeyText)?;
        let key = SecretKey::from_bytes(*key);
        if check == checksum(&key) {
            Ok(key)
        } else {
            Err(Error::KeyText)
        }
    }
}

impl RecoveryKey {
    /// 24 words from the English BIP-39 list. The last one contains a
    /// checksum.
    pub fn to_words(&self) -> Result<Zeroizing<String>, Error> {
        Mnemonic::from_entropy(self.expose())
            .map(|mnemonic| Zeroizing::new(mnemonic.to_string()))
            .map_err(|_| Error::KeyText)
    }

    pub fn from_words(words: &str) -> Result<Self, Error> {
        let words = Zeroizing::new(words.to_lowercase());
        let mnemonic =
            Mnemonic::parse_normalized(&words.split_whitespace().collect::<Vec<_>>().join(" "))
                .map_err(|_| Error::KeyText)?;
        let entropy = Zeroizing::new(mnemonic.to_entropy());
        let key = entropy.as_slice().try_into().map_err(|_| Error::KeyText)?;
        Ok(RecoveryKey::from_bytes(key))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn secret_keys_survive_being_typed() {
        for _ in 0..100 {
            let key = SecretKey::generate().unwrap();
            let text = key.to_text();
            assert_eq!(text.len(), 39);
            let sloppy = text.to_lowercase().replace('-', " ").replace('0', "o");
            assert_eq!(
                SecretKey::from_text(&sloppy).unwrap().expose(),
                key.expose()
            );
        }
    }

    #[test]
    fn typing_errors_are_detected() {
        let text = SecretKey::from_bytes([7; 16]).to_text();
        assert!(text.starts_with("0W3G-E1R7"), "{}", *text);
        let wrong = text.replacen('3', "4", 1);
        assert_eq!(SecretKey::from_text(&wrong).err(), Some(Error::KeyText));
        let short = text.get(..34).unwrap();
        assert_eq!(SecretKey::from_text(short).err(), Some(Error::KeyText));
        assert_eq!(SecretKey::from_text("").err(), Some(Error::KeyText));
    }

    #[test]
    fn recovery_keys_are_24_words() {
        let key = RecoveryKey::generate().unwrap();
        let words = key.to_words().unwrap();
        assert_eq!(words.split(' ').count(), 24);
        let typed = format!(" {} ", words.to_uppercase().replace(' ', "  "));
        assert_eq!(
            RecoveryKey::from_words(&typed).unwrap().expose(),
            key.expose()
        );
        assert!(RecoveryKey::from_words("abandon abandon").is_err());
    }

    /// From the reference implementation of BIP-39. Printed kits depend on it.
    #[test]
    fn recovery_words_follow_the_standard() {
        let same = |word: &str, last: &str| format!("{}{last}", format!("{word} ").repeat(23));
        let mixed = "hamster diagram private dutch cause delay private meat slide toddler razor \
                     book happy fancy gospel tennis maple dilemma loan word shrug inflict delay \
                     length";
        let mixed_key = [
            0x68, 0xa7, 0x9e, 0xac, 0xa2, 0x32, 0x48, 0x73, 0xea, 0xcc, 0x50, 0xcb, 0x9c, 0x6e,
            0xca, 0x8c, 0xc6, 0x8e, 0xa5, 0xd9, 0x36, 0xf9, 0x87, 0x87, 0xc6, 0x0c, 0x7e, 0xbc,
            0x74, 0xe6, 0xce, 0x7c,
        ];
        for (key, words) in [
            ([0; 32], same("abandon", "art")),
            (
                [0x7f; 32],
                format!(
                    "{}title",
                    "legal winner thank year wave sausage worth useful ".repeat(3)
                )
                .replace("useful title", "title"),
            ),
            ([0xff; 32], same("zoo", "vote")),
            (mixed_key, mixed.to_owned()),
        ] {
            assert_eq!(*RecoveryKey::from_bytes(key).to_words().unwrap(), words);
            assert_eq!(*RecoveryKey::from_words(&words).unwrap().expose(), key);
        }
    }
}
