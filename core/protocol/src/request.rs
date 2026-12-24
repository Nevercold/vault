use crate::{Call, ErrorCode};

/// Returns the body if it is not larger than `max`. CodeQL knows this function
/// as the check before anything is parsed, see `.github/codeql/extensions`.
pub fn check_size(body: &[u8], max: usize) -> Result<&[u8], ErrorCode> {
    if body.len() > max {
        return Err(ErrorCode::Malformed);
    }
    Ok(body)
}

/// Reads a request from someone who may not be trusted. Its contents still have
/// to be checked.
pub fn parse_request<C: Call>(body: &[u8]) -> Result<C, ErrorCode> {
    let body = check_size(body, C::MAX_REQUEST)?;
    serde_json::from_slice(body).map_err(|_| ErrorCode::Malformed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{FindMissingBlobs, FindUser, MAX_SMALL_REQUEST};

    #[test]
    fn requests_have_a_limit() {
        let request = |length| format!("{{\"email\":\"{}\"}}", "a".repeat(length - 12));
        let parse = |length| parse_request::<FindUser>(request(length).as_bytes());
        assert_eq!(request(100).len(), 100);
        assert!(parse(MAX_SMALL_REQUEST).is_ok());
        assert_eq!(
            parse(MAX_SMALL_REQUEST + 1).unwrap_err(),
            ErrorCode::Malformed
        );

        let large = FindMissingBlobs {
            vault_id: [0; 32].into(),
            hashes: vec![[0; 32].into(); 2000],
        };
        let body = serde_json::to_vec(&large).unwrap();
        assert!(body.len() > MAX_SMALL_REQUEST);
        assert!(parse_request::<FindMissingBlobs>(&body).is_ok());
        assert!(parse_request::<FindUser>(b"{}").is_err());
    }
}
