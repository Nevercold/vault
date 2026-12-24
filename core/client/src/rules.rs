//! Passwords for websites that only accept some of them.
//!
//! The rules are in the format of the `passwordrules` attribute, for example
//! `minlength: 8; required: lower; required: digit; allowed: [-_]`.

use zeroize::Zeroizing;

use crate::Error;
use crate::generate::{DIGITS, LOWER, SYMBOLS, UPPER, below};

const LENGTH: usize = 20;
const MAX_LENGTH: usize = 128;
/// Rules that are this hard to meet are treated like impossible ones.
const ATTEMPTS: usize = 100_000;

/// Passwords to choose from. Only the first one is always there.
pub struct Suggestions {
    pub strong: Zeroizing<String>,
    /// Without special characters.
    pub alphanumeric: Option<Zeroizing<String>>,
    pub passphrase: Option<Zeroizing<String>>,
}

/// Ignores rules that can't be met, because any password is better than none.
pub fn suggest_passwords(rules: &str) -> Result<Suggestions, Error> {
    let rules = Rules::parse(rules);
    let strong = match rules.generate()? {
        Some(password) => password,
        None => Rules::default().generate()?.ok_or(Error::NotFound)?,
    };
    let alphanumeric = match rules.without_symbols() {
        Some(rules) => rules.generate()?,
        None => None,
    };
    let passphrase = if rules.is_empty() {
        Some(crate::generate_passphrase(6)?)
    } else {
        None
    };
    Ok(Suggestions {
        strong,
        alphanumeric,
        passphrase,
    })
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Rules {
    /// The password needs a character from each of these.
    required: Vec<String>,
    allowed: String,
    min_length: Option<usize>,
    max_length: Option<usize>,
    /// How often a character can be repeated in a row.
    max_consecutive: Option<usize>,
}

impl Rules {
    fn parse(text: &str) -> Rules {
        let mut rules = Rules::default();
        for rule in split(text, ';') {
            let Some((name, value)) = rule.split_once(':') else {
                continue;
            };
            let value = value.trim();
            let number = value.parse().ok().filter(|number| *number > 0);
            // The strictest rule counts if there are several.
            let least = |old: Option<usize>| old.into_iter().chain(number).min();
            match name.trim().to_ascii_lowercase().as_str() {
                "required" => {
                    let characters = characters(value);
                    if !characters.is_empty() {
                        rules.required.push(characters);
                    }
                }
                "allowed" => rules.allowed.push_str(&characters(value)),
                "minlength" => rules.min_length = rules.min_length.max(number),
                "maxlength" => rules.max_length = least(rules.max_length),
                "max-consecutive" => rules.max_consecutive = least(rules.max_consecutive),
                _ => {}
            }
        }
        rules
    }

    fn is_empty(&self) -> bool {
        *self == Rules::default()
    }

    /// The same rules for a password of letters and digits, if there is one.
    fn without_symbols(&self) -> Option<Rules> {
        let mut rules = self.clone();
        if rules.required.is_empty() && rules.allowed.is_empty() {
            rules.required = [LOWER, UPPER, DIGITS].map(str::to_owned).into();
            return Some(rules);
        }
        for set in rules.required.iter_mut().chain([&mut rules.allowed]) {
            set.retain(|c| c.is_ascii_alphanumeric());
        }
        let is_possible = rules.required.iter().all(|set| !set.is_empty());
        (is_possible && rules.alphabet().len() >= 26).then_some(rules)
    }

    fn alphabet(&self) -> Vec<char> {
        let sets = self.required.iter().chain([&self.allowed]);
        let mut alphabet: Vec<char> = sets.flat_map(|set| set.chars()).collect();
        // Every character has to be equally likely.
        alphabet.sort_unstable();
        alphabet.dedup();
        alphabet
    }

    fn generate(&self) -> Result<Option<Zeroizing<String>>, Error> {
        let mut required = self.required.clone();
        if required.is_empty() && self.allowed.is_empty() {
            required = [LOWER, UPPER, DIGITS, SYMBOLS].map(str::to_owned).into();
        }
        let rules = Rules {
            required,
            ..self.clone()
        };
        let alphabet = rules.alphabet();
        let length = LENGTH
            .max(self.min_length.unwrap_or(0))
            .min(self.max_length.unwrap_or(MAX_LENGTH))
            .min(MAX_LENGTH);
        if self.min_length.is_some_and(|min| min > length) {
            return Ok(None);
        }
        // Starting over keeps all remaining passwords equally likely.
        for _ in 0..ATTEMPTS {
            let mut password = Zeroizing::new(String::with_capacity(length));
            for _ in 0..length {
                password.extend(alphabet.get(below(alphabet.len())?));
            }
            if rules.accept(&password) {
                return Ok(Some(password));
            }
        }
        Ok(None)
    }

    fn accept(&self, password: &str) -> bool {
        let mut run = 0;
        let mut last = None;
        for c in password.chars() {
            run = if last == Some(c) { run + 1 } else { 1 };
            last = Some(c);
            if self.max_consecutive.is_some_and(|max| run > max) {
                return false;
            }
        }
        self.min_length.is_none_or(|min| password.len() >= min)
            && self
                .required
                .iter()
                .all(|set| password.contains(|c| set.contains(c)))
    }
}

/// Splits at a separator that is not part of a list like `[;,]`.
fn split(text: &str, separator: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_list = false;
    let mut characters = text.char_indices().peekable();
    while let Some((i, c)) = characters.next() {
        match c {
            '[' => in_list = true,
            // As the last character of a list it stands for itself.
            ']' if characters.peek().is_none_or(|(_, next)| *next != ']') => in_list = false,
            c if c == separator && !in_list => {
                parts.extend(text.get(start..i));
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    parts.extend(text.get(start..));
    parts
}

/// All characters of a list of classes like `lower, digit, [-_]`.
fn characters(classes: &str) -> String {
    let mut all = String::new();
    for class in split(classes, ',') {
        let class = class.trim();
        let list = class.strip_prefix('[').and_then(|c| c.strip_suffix(']'));
        if let Some(list) = list {
            all.extend(list.chars().filter(char::is_ascii_graphic));
            continue;
        }
        match class.to_ascii_lowercase().as_str() {
            "lower" => all.push_str(LOWER),
            "upper" => all.push_str(UPPER),
            "digit" => all.push_str(DIGITS),
            "special" => all.push_str(SYMBOLS),
            "ascii-printable" | "unicode" => {
                all.extend([LOWER, UPPER, DIGITS, SYMBOLS]);
            }
            _ => {}
        }
    }
    all
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn has(password: &str, set: &str) -> bool {
        password.contains(|c| set.contains(c))
    }

    fn only(password: &str, sets: &[&str]) -> bool {
        password.chars().all(|c| sets.iter().any(|s| s.contains(c)))
    }

    #[test]
    fn without_rules_there_are_three_kinds() {
        let suggestions = suggest_passwords("").unwrap();
        assert_eq!(suggestions.strong.len(), LENGTH);
        for set in [LOWER, UPPER, DIGITS, SYMBOLS] {
            assert!(has(&suggestions.strong, set));
        }
        assert!(only(
            &suggestions.alphanumeric.unwrap(),
            &[LOWER, UPPER, DIGITS]
        ));
        assert_eq!(suggestions.passphrase.unwrap().split('-').count(), 6);
    }

    #[test]
    fn rules_are_followed() {
        let rules = "minlength: 8; maxlength: 12; required: lower; required: upper, digit; \
                     allowed: [-;,]]; max-consecutive: 1";
        for _ in 0..200 {
            let suggestions = suggest_passwords(rules).unwrap();
            let password = suggestions.strong;
            assert_eq!(password.len(), 12);
            assert!(only(&password, &[LOWER, UPPER, DIGITS, "-;,]"]));
            assert!(has(&password, LOWER));
            assert!(has(&password, UPPER) || has(&password, DIGITS));
            let bytes = password.as_bytes();
            assert!(bytes.windows(2).all(|pair| pair.first() != pair.last()));
            let simple = suggestions.alphanumeric.unwrap();
            assert!(only(&simple, &[LOWER, UPPER, DIGITS]));
            assert!(suggestions.passphrase.is_none());
        }
        let long = suggest_passwords("minlength: 40").unwrap();
        assert_eq!(long.strong.len(), 40);
        assert_eq!(long.alphanumeric.unwrap().len(), 40);
    }

    #[test]
    fn required_symbols_leave_no_simple_password() {
        let suggestions = suggest_passwords("required: special; allowed: lower").unwrap();
        assert!(only(&suggestions.strong, &[LOWER, SYMBOLS]));
        assert!(suggestions.alphanumeric.is_none());
        let pin = suggest_passwords("required: digit; maxlength: 6").unwrap();
        assert!(only(&pin.strong, &[DIGITS]));
        assert_eq!(pin.strong.len(), 6);
        assert!(pin.alphanumeric.is_none());
    }

    #[test]
    fn nonsense_does_no_harm() {
        for rules in [
            "required",
            "required: [",
            "allowed: ]; ;;: ,",
            "minlength: 99999999999999999999; maxlength: -1",
            "minlength: 9; maxlength: 3",
            "minlength: 5000",
            "required: lower; required: upper; required: digit; maxlength: 2",
        ] {
            assert!(suggest_passwords(rules).unwrap().strong.len() >= LENGTH);
        }
    }
}
