use zeroize::Zeroizing;

use crate::Error;

const MIN: usize = 512;
pub(crate) const PREFIX: usize = 4;

pub(crate) const MAX_ITEM: usize = 1 << 20;
pub(crate) const MAX_BLOCK: usize = 1 << 20;
pub(crate) const MAX_LIST: usize = 1 << 26;

pub(crate) fn pad(content: &[u8], max: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let length = u32::try_from(content.len()).map_err(|_| Error::TooLarge)?;
    let total = (content.len() + PREFIX).next_power_of_two().max(MIN);
    if total > max {
        return Err(Error::TooLarge);
    }
    let mut padded = Zeroizing::new(Vec::with_capacity(total));
    padded.extend_from_slice(&length.to_be_bytes());
    padded.extend_from_slice(content);
    padded.resize(total, 0);
    Ok(padded)
}

pub(crate) fn unpad(padded: &[u8], max: usize) -> Result<&[u8], Error> {
    if padded.len() > max {
        return Err(Error::TooLarge);
    }
    let (prefix, rest) = padded.split_first_chunk().ok_or(Error::Padding)?;
    let length = u32::from_be_bytes(*prefix) as usize;
    let (content, padding) = rest.split_at_checked(length).ok_or(Error::Padding)?;
    let expected = (length + PREFIX).next_power_of_two().max(MIN);
    if padded.len() != expected || padding.iter().any(|b| *b != 0) {
        return Err(Error::Padding);
    }
    Ok(content)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_round_trip() {
        for (length, total) in [
            (0, 512),
            (508, 512),
            (509, 1024),
            (1020, 1024),
            (1021, 2048),
        ] {
            let content = vec![7; length];
            let padded = pad(&content, MAX_ITEM).unwrap();
            assert_eq!(padded.len(), total);
            assert_eq!(unpad(&padded, MAX_ITEM).unwrap(), content);
            assert_eq!(unpad(&padded, total - 1), Err(Error::TooLarge));
        }
        assert_eq!(pad(&vec![0; MAX_ITEM], MAX_ITEM), Err(Error::TooLarge));
    }

    #[test]
    fn altered_padding_is_rejected() {
        let padded = pad(b"content", MAX_ITEM).unwrap();
        let mut nonzero = padded.clone();
        nonzero[511] = 1;
        let mut longer = padded.clone();
        longer.resize(1024, 0);
        let mut wrong_length = padded.clone();
        wrong_length[0] = 0xff;
        for bad in [&nonzero[..], &longer, &wrong_length, &padded[..100], &[]] {
            assert_eq!(unpad(bad, MAX_ITEM), Err(Error::Padding));
        }
    }
}
