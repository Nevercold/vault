#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("malformed or non-canonical encoding")]
    Encoding,
    #[error("unsupported format version")]
    Version,
    #[error("signed object has an unexpected type")]
    WrongType,
    #[error("invalid signature")]
    Signature,
    #[error("object belongs to a different vault or user")]
    WrongSubject,
    #[error("organization vaults are not supported yet")]
    Organization,
    #[error("signer is not allowed to make this change")]
    NotPermitted,
    #[error("invalid member list")]
    InvalidMemberList,
    #[error("member lists have diverged")]
    DivergedMemberLists,
    #[error("a member list is missing")]
    MissingMemberList,
    #[error("manifest references an outdated member list")]
    StaleMemberList,
    #[error("a manifest header is missing")]
    MissingHeader,
    #[error("manifest violates the sequence rules")]
    InvalidManifest,
    #[error("invalid account state")]
    InvalidAccountState,
}
