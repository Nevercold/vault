//! The subset of deterministic CBOR (RFC 8949, section 4.2.1) used by signed
//! objects. The decoder accepts exactly one encoding per value.

use crate::Error;

const MAX_DEPTH: u8 = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// Entries must be sorted by key.
    Map(Vec<(u64, Value)>),
    Null,
}

impl Value {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Value::Uint(n) => head(out, 0, *n),
            Value::Bytes(b) => {
                head(out, 2, b.len() as u64);
                out.extend_from_slice(b);
            }
            Value::Text(s) => {
                head(out, 3, s.len() as u64);
                out.extend_from_slice(s.as_bytes());
            }
            Value::Array(items) => {
                head(out, 4, items.len() as u64);
                items.iter().for_each(|v| v.write(out));
            }
            Value::Map(entries) => {
                debug_assert!(entries.is_sorted_by(|a, b| a.0 < b.0));
                head(out, 5, entries.len() as u64);
                for (key, value) in entries {
                    head(out, 0, *key);
                    value.write(out);
                }
            }
            Value::Null => out.push(0xf6),
        }
    }

    pub fn decode(input: &[u8]) -> Result<Value, Error> {
        let mut reader = Reader(input);
        let value = reader.value(0)?;
        if reader.0.is_empty() {
            Ok(value)
        } else {
            Err(Error::Encoding)
        }
    }

    pub(crate) fn uint(self) -> Result<u64, Error> {
        match self {
            Value::Uint(n) => Ok(n),
            _ => Err(Error::Encoding),
        }
    }

    pub(crate) fn bytes(self) -> Result<Vec<u8>, Error> {
        match self {
            Value::Bytes(b) => Ok(b),
            _ => Err(Error::Encoding),
        }
    }

    pub(crate) fn fixed<const N: usize>(self) -> Result<[u8; N], Error> {
        self.bytes()?.try_into().map_err(|_| Error::Encoding)
    }

    pub(crate) fn optional<const N: usize>(self) -> Result<Option<[u8; N]>, Error> {
        match self {
            Value::Null => Ok(None),
            other => other.fixed().map(Some),
        }
    }

    pub(crate) fn array(self) -> Result<Vec<Value>, Error> {
        match self {
            Value::Array(items) => Ok(items),
            _ => Err(Error::Encoding),
        }
    }

    /// Reads a map whose keys are exactly 1 to N.
    pub(crate) fn fields<const N: usize>(self) -> Result<[Value; N], Error> {
        let Value::Map(entries) = self else {
            return Err(Error::Encoding);
        };
        if !entries.iter().map(|(key, _)| *key).eq(1..=N as u64) {
            return Err(Error::Encoding);
        }
        let values: Vec<Value> = entries.into_iter().map(|(_, value)| value).collect();
        values.try_into().map_err(|_| Error::Encoding)
    }
}

/// Builds a map with keys 1, 2, 3 and so on.
pub(crate) fn record<const N: usize>(values: [Value; N]) -> Value {
    Value::Map((1..).zip(values).collect())
}

pub(crate) fn optional(bytes: Option<&[u8]>) -> Value {
    bytes.map_or(Value::Null, |b| Value::Bytes(b.to_vec()))
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let major = major << 5;
    if n < 24 {
        out.push(major | n as u8);
    } else if let Ok(n) = u8::try_from(n) {
        out.extend_from_slice(&[major | 24, n]);
    } else if let Ok(n) = u16::try_from(n) {
        out.push(major | 25);
        out.extend_from_slice(&n.to_be_bytes());
    } else if let Ok(n) = u32::try_from(n) {
        out.push(major | 26);
        out.extend_from_slice(&n.to_be_bytes());
    } else {
        out.push(major | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: u64) -> Result<&'a [u8], Error> {
        let n = usize::try_from(n).map_err(|_| Error::Encoding)?;
        let (taken, rest) = self.0.split_at_checked(n).ok_or(Error::Encoding)?;
        self.0 = rest;
        Ok(taken)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        let (first, rest) = self.0.split_first().ok_or(Error::Encoding)?;
        self.0 = rest;
        Ok(*first)
    }

    fn argument(&mut self, info: u8) -> Result<u64, Error> {
        let (len, min) = match info {
            0..24 => return Ok(info.into()),
            24 => (1, 24),
            25 => (2, 1 << 8),
            26 => (4, 1 << 16),
            27 => (8, 1 << 32),
            _ => return Err(Error::Encoding),
        };
        let n = self
            .take(len)?
            .iter()
            .fold(0, |n, byte| n << 8 | u64::from(*byte));
        if n < min { Err(Error::Encoding) } else { Ok(n) }
    }

    fn value(&mut self, depth: u8) -> Result<Value, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::Encoding);
        }
        let first = self.byte()?;
        if first == 0xf6 {
            return Ok(Value::Null);
        }
        let n = self.argument(first & 0x1f)?;
        match first >> 5 {
            0 => Ok(Value::Uint(n)),
            2 => Ok(Value::Bytes(self.take(n)?.to_vec())),
            3 => String::from_utf8(self.take(n)?.to_vec())
                .map(Value::Text)
                .map_err(|_| Error::Encoding),
            4 => {
                let mut items = Vec::new();
                for _ in 0..n {
                    items.push(self.value(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let mut entries: Vec<(u64, Value)> = Vec::new();
                for _ in 0..n {
                    let key = self.value(depth + 1)?.uint()?;
                    if entries.last().is_some_and(|(last, _)| *last >= key) {
                        return Err(Error::Encoding);
                    }
                    entries.push((key, self.value(depth + 1)?));
                }
                Ok(Value::Map(entries))
            }
            _ => Err(Error::Encoding),
        }
    }
}
