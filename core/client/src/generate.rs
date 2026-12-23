use vault_crypto::word_list;
use zeroize::Zeroizing;

use crate::Error;

pub(crate) const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
pub(crate) const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
pub(crate) const DIGITS: &str = "0123456789";
pub(crate) const SYMBOLS: &str = "!#$%&*+-.:;=?@_";

/// A number below `limit` without bias.
pub(crate) fn below(limit: usize) -> Result<usize, Error> {
    let limit = u32::try_from(limit)
        .ok()
        .filter(|limit| *limit > 0)
        .ok_or(Error::NotFound)?;
    let end = u32::MAX - u32::MAX % limit;
    loop {
        let number = u32::from_le_bytes(vault_crypto::random()?);
        if number < end {
            return Ok((number % limit) as usize);
        }
    }
}

/// Kinds of characters in a generated password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Characters {
    /// Both upper and lower case.
    pub letters: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Characters {
    pub const ALL: Characters = Characters {
        letters: true,
        digits: true,
        symbols: true,
    };
}

/// Creates a random password with at least one character of each kind. Fails if
/// no kind is selected.
pub fn generate_password(
    length: usize,
    characters: Characters,
) -> Result<Zeroizing<String>, Error> {
    let mut kinds = Vec::new();
    if characters.letters {
        kinds.extend([LOWER, UPPER]);
    }
    if characters.digits {
        kinds.push(DIGITS);
    }
    if characters.symbols {
        kinds.push(SYMBOLS);
    }
    let alphabet: Vec<char> = kinds.iter().flat_map(|kind| kind.chars()).collect();
    let length = length.clamp(8, 128);
    // Starting over keeps all remaining passwords equally likely.
    loop {
        let mut password = Zeroizing::new(String::with_capacity(length));
        for _ in 0..length {
            password.extend(alphabet.get(below(alphabet.len())?));
        }
        if kinds
            .iter()
            .all(|kind| password.contains(|c| kind.contains(c)))
        {
            return Ok(password);
        }
    }
}

/// Creates a passphrase. Each word adds 11 bits.
pub fn generate_passphrase(words: usize) -> Result<Zeroizing<String>, Error> {
    let list = word_list();
    let words = words.clamp(4, 20);
    let mut passphrase = Zeroizing::new(String::with_capacity(words * 9));
    for i in 0..words {
        if i > 0 {
            passphrase.push('-');
        }
        passphrase.push_str(list.get(below(list.len())?).copied().unwrap_or_default());
    }
    Ok(passphrase)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn passwords_contain_every_kind_of_character() {
        for _ in 0..200 {
            let password = generate_password(8, Characters::ALL).unwrap();
            assert_eq!(password.len(), 8);
            for kind in [LOWER, UPPER, DIGITS, SYMBOLS] {
                assert!(password.contains(|c| kind.contains(c)));
            }
        }
    }

    #[test]
    fn passwords_only_contain_selected_kinds() {
        let none = Characters {
            letters: false,
            digits: false,
            symbols: false,
        };
        let only = |characters, kinds: &[&str]| {
            let password = generate_password(40, characters).unwrap();
            password
                .chars()
                .all(|c| kinds.iter().any(|kind| kind.contains(c)))
        };
        let letters = Characters {
            letters: true,
            ..none
        };
        let digits = Characters {
            digits: true,
            ..none
        };
        let symbols = Characters {
            symbols: true,
            ..none
        };
        assert!(only(letters, &[LOWER, UPPER]));
        assert!(only(digits, &[DIGITS]));
        assert!(only(symbols, &[SYMBOLS]));
        assert!(generate_password(40, none).is_err());
    }

    #[test]
    fn passphrases_are_accepted_as_master_passwords() {
        let passphrase = generate_passphrase(6).unwrap();
        assert_eq!(passphrase.split('-').count(), 6);
        crate::check_password(&passphrase, "ada@example.org").unwrap();
    }
}
