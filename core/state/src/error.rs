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
    #[error("the vault belongs to an organization whose state is not known")]
    Organization,
    #[error("invalid organization state")]
    InvalidOrganization,
    #[error("organization states have diverged")]
    DivergedOrganization,
    #[error("an organization state is missing")]
    MissingOrganizationState,
    #[error("change has not been confirmed by current members of the organization")]
    Unconfirmed,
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
