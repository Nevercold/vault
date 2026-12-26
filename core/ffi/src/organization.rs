//! Organizations and their vaults.

use std::sync::Arc;

use vault_client::{Client, OrgLogin, OrgRole, OrgSso};

use crate::{Result, Role, Session, fingerprint, from_hex, to_hex};

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum OrganizationRole {
    Member,
    Admin,
    Owner,
    /// A service that adds people after they have logged in. It has no vaults.
    Confirmer,
}

impl From<OrgRole> for OrganizationRole {
    fn from(role: OrgRole) -> Self {
        match role {
            OrgRole::Member => OrganizationRole::Member,
            OrgRole::Admin => OrganizationRole::Admin,
            OrgRole::Owner => OrganizationRole::Owner,
            OrgRole::Confirmer => OrganizationRole::Confirmer,
        }
    }
}

impl From<OrganizationRole> for OrgRole {
    fn from(role: OrganizationRole) -> Self {
        match role {
            OrganizationRole::Member => OrgRole::Member,
            OrganizationRole::Admin => OrgRole::Admin,
            OrganizationRole::Owner => OrgRole::Owner,
            OrganizationRole::Confirmer => OrgRole::Confirmer,
        }
    }
}

/// Where the members of an organization log in.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct IdentityProvider {
    /// Address of an OpenID provider.
    pub issuer: String,
    pub client_id: String,
    /// How long a login lasts.
    pub hours: u64,
    /// Address of the server that keeps the keys of new accounts, if there is
    /// one. The organization can open these accounts.
    pub key_server: Option<String>,
}

impl From<OrgSso> for IdentityProvider {
    fn from(sso: OrgSso) -> Self {
        IdentityProvider {
            issuer: sso.issuer,
            client_id: sso.client_id,
            hours: sso.hours,
            key_server: sso.key_server,
        }
    }
}

impl From<IdentityProvider> for OrgSso {
    fn from(provider: IdentityProvider) -> Self {
        OrgSso {
            issuer: provider.issuer,
            client_id: provider.client_id,
            hours: provider.hours,
            key_server: provider.key_server,
        }
    }
}

/// A login that is open in the browser.
#[derive(uniffi::Object)]
pub struct OrganizationLogin(OrgLogin);

#[uniffi::export]
impl OrganizationLogin {
    pub fn url(&self) -> String {
        self.0.url().to_owned()
    }

    /// Takes the address that the browser was sent to and returns a token.
    pub fn finish(&self, callback: &str) -> Result<String> {
        Ok(self.0.finish(callback)?)
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Organization {
    pub id: String,
    pub name: String,
    /// Missing if the user needs a new invitation after they have replaced
    /// their keys.
    pub role: Option<OrganizationRole>,
    pub allow_export: bool,
    /// False if the user was removed or the organization was deleted.
    pub is_available: bool,
    pub members: Vec<OrganizationMember>,
    /// People who have used an invitation of this user.
    pub requests: Vec<JoinRequest>,
    /// Those that nobody has used yet.
    pub invitations: Vec<OrganizationInvitation>,
    pub identity_provider: Option<IdentityProvider>,
    /// Whether this user has to log in there before the vaults can be synced.
    pub login_required: bool,
    /// Names of people who are not members yet, from the identity provider.
    pub expected: Vec<String>,
    pub has_provisioning: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct OrganizationMember {
    pub user_id: String,
    /// Empty if the user is not an admin. From the server, unless this is a
    /// contact.
    pub email: String,
    pub fingerprint: String,
    /// Whether the user has compared the fingerprint with this person.
    pub is_contact: bool,
    pub role: OrganizationRole,
    pub is_self: bool,
    /// Whether the identity provider has ended the access of this person.
    pub is_deactivated: bool,
    /// Whether this person has replaced their keys and needs a new invitation.
    pub has_new_keys: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct JoinRequest {
    pub invitation_id: String,
    pub email: String,
    /// Verified name from the identity provider.
    pub login: Option<String>,
    /// Whom the invitation was for.
    pub note: String,
    /// Role of the member who would get new keys.
    pub replaces: Option<OrganizationRole>,
    /// False if the invitation was for someone else. It can only be declined.
    pub is_expected: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct OrganizationInvitation {
    pub id: String,
    pub note: String,
    /// In seconds since 1970.
    pub expires_at: u64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PendingOrganization {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct OrganizationPreview {
    pub name: String,
    pub member_count: u64,
    pub identity_provider: Option<IdentityProvider>,
}

/// A vault as the owners of its organization see it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct OrganizationVault {
    pub id: String,
    /// Empty if the vault can't be opened.
    pub name: String,
    /// Whether one of its members can still manage it.
    pub is_managed: bool,
    /// Whether this user is a member.
    pub is_member: bool,
}

pub(crate) fn organizations(client: &Client) -> Vec<Organization> {
    let own = client.fingerprint();
    let convert = |organization: vault_client::OrganizationInfo| {
        let members = organization.members.into_iter().map(|member| {
            let is_self = member.fingerprint == own;
            let own_email = is_self.then(|| client.email().to_owned());
            OrganizationMember {
                user_id: to_hex(&member.user_id),
                email: member.email.or(own_email).unwrap_or_default(),
                fingerprint: fingerprint(&member.fingerprint),
                is_contact: member.is_contact,
                role: member.role.into(),
                is_self,
                is_deactivated: member.deactivated,
                has_new_keys: member.has_new_identity,
            }
        });
        let requests = organization.requests.into_iter();
        let invitations = organization.invitations.into_iter();
        Organization {
            id: to_hex(&organization.id),
            name: organization.name,
            role: organization.role.map(OrganizationRole::from),
            allow_export: organization.allow_export,
            is_available: organization.available,
            members: members.collect(),
            requests: requests
                .map(|request| JoinRequest {
                    invitation_id: to_hex(&request.invitation_id),
                    email: request.email,
                    login: request.login,
                    note: request.note,
                    replaces: request.replaces.map(OrganizationRole::from),
                    is_expected: request.is_expected,
                })
                .collect(),
            invitations: invitations
                .map(|invitation| OrganizationInvitation {
                    id: to_hex(&invitation.invitation_id),
                    note: invitation.note,
                    expires_at: invitation.expires_at,
                })
                .collect(),
            identity_provider: organization.sso.map(IdentityProvider::from),
            login_required: organization.login_required,
            expected: organization.expected,
            has_provisioning: organization.provisioning,
        }
    };
    client.organizations().into_iter().map(convert).collect()
}

pub(crate) fn pending(client: &Client) -> Vec<PendingOrganization> {
    let pending = client.pending_organizations().into_iter();
    pending
        .map(|organization| PendingOrganization {
            id: to_hex(&organization.id),
            name: organization.name,
        })
        .collect()
}

#[uniffi::export]
impl Session {
    /// Creates an organization with this user as its only owner.
    pub fn create_organization(&self, name: &str) -> Result<String> {
        let id = self.update(|client| client.create_organization(name))?;
        Ok(to_hex(&id))
    }

    pub fn rename_organization(&self, id: &str, name: &str) -> Result<()> {
        let id = from_hex(id)?;
        self.update(|client| client.rename_organization(&id, name))
    }

    /// Whether ordinary members may export the vaults of the organization.
    pub fn set_allow_export(&self, id: &str, allow: bool) -> Result<()> {
        let id = from_hex(id)?;
        self.update(|client| client.set_allow_export(&id, allow))
    }

    pub fn set_organization_role(
        &self,
        id: &str,
        user_id: &str,
        role: OrganizationRole,
    ) -> Result<()> {
        let (id, user) = (from_hex(id)?, from_hex(user_id)?);
        self.update(|client| client.set_organization_role(&id, &user, role.into()))
    }

    /// The vaults this person had access to get new keys.
    pub fn remove_organization_member(&self, id: &str, user_id: &str) -> Result<()> {
        let (id, user) = (from_hex(id)?, from_hex(user_id)?);
        self.update(|client| client.remove_organization_member(&id, &user))
    }

    /// Owners cannot leave.
    pub fn leave_organization(&self, id: &str) -> Result<()> {
        let id = from_hex(id)?;
        self.update(|client| client.leave_organization(&id))
    }

    /// Removes the local copy of an organization that is not available, or
    /// withdraws the request to join it.
    pub fn forget_organization(&self, id: &str) -> Result<()> {
        let id = from_hex(id)?;
        self.update(|client| client.forget_organization(&id))
    }

    /// Deletes an organization with all its vaults for everyone.
    pub fn delete_organization(&self, id: &str, password: &str) -> Result<()> {
        let id = from_hex(id)?;
        self.update(|client| client.delete_organization(&id, password))
    }

    /// Returns a link for one person. It must not be sent through the server.
    pub fn invite(&self, id: &str, note: &str) -> Result<String> {
        let id = from_hex(id)?;
        self.update(|client| client.invite(&id, note))
    }

    /// Returns a link for a member who has replaced their keys. Owners have to
    /// be removed and invited with [`Self::invite`].
    pub fn invite_again(&self, id: &str, user_id: &str) -> Result<String> {
        let (id, user) = (from_hex(id)?, from_hex(user_id)?);
        self.update(|client| client.invite_again(&id, &user))
    }

    /// Also declines the request of a person who has used the invitation.
    pub fn cancel_invitation(&self, id: &str, invitation_id: &str) -> Result<()> {
        let (id, invitation) = (from_hex(id)?, from_hex(invitation_id)?);
        self.update(|client| client.cancel_invitation(&id, &invitation))
    }

    /// Adds the person who has used an invitation.
    pub fn accept_request(&self, id: &str, invitation_id: &str) -> Result<()> {
        let (id, invitation) = (from_hex(id)?, from_hex(invitation_id)?);
        self.update(|client| client.accept_request(&id, &invitation))
    }

    /// Makes the account that has used an invitation a confirmation service.
    pub fn accept_service(&self, id: &str, invitation_id: &str) -> Result<()> {
        let (id, invitation) = (from_hex(id)?, from_hex(invitation_id)?);
        self.update(|client| client.accept_service(&id, &invitation))
    }

    pub fn preview_invitation(&self, link: &str) -> Result<OrganizationPreview> {
        let preview = self.client().preview_invitation(link)?;
        Ok(OrganizationPreview {
            name: preview.name,
            member_count: preview.members as u64,
            identity_provider: preview.sso.map(IdentityProvider::from),
        })
    }

    /// Asks the person who has sent the link to accept this user. `token` is
    /// from [`Self::start_invitation_login`], if there is an identity provider.
    pub fn join_organization(&self, link: &str, token: Option<String>) -> Result<()> {
        self.update(|client| client.join_organization(link, token))?;
        Ok(())
    }

    /// The app opens the address of the login in a browser.
    pub fn start_invitation_login(&self, link: &str) -> Result<Arc<OrganizationLogin>> {
        let login = self.client().start_invitation_login(link)?;
        Ok(Arc::new(OrganizationLogin(login)))
    }

    pub fn start_organization_login(&self, id: &str) -> Result<Arc<OrganizationLogin>> {
        let login = self.client().start_organization_login(&from_hex(id)?)?;
        Ok(Arc::new(OrganizationLogin(login)))
    }

    /// `token` is from [`Self::start_organization_login`].
    pub fn log_in_to_organization(&self, id: &str, token: String) -> Result<()> {
        let id = from_hex(id)?;
        self.update(|client| client.log_in_to_organization(&id, token))
    }

    /// Everyone except owners has to log in there. Members keep their master
    /// passwords.
    pub fn set_identity_provider(
        &self,
        id: &str,
        provider: Option<IdentityProvider>,
    ) -> Result<()> {
        let id = from_hex(id)?;
        self.update(|client| client.set_sso(&id, provider.map(OrgSso::from)))
    }

    /// Returns a new token with which the identity provider can send a list of
    /// people, or removes the list.
    pub fn set_provisioning(&self, id: &str, enabled: bool) -> Result<Option<String>> {
        let id = from_hex(id)?;
        self.update(|client| client.set_provisioning(&id, enabled))
    }

    pub fn create_organization_vault(&self, id: &str, name: &str) -> Result<String> {
        let id = from_hex(id)?;
        let vault = self.update(|client| client.create_organization_vault(&id, name))?;
        Ok(to_hex(&vault))
    }

    /// Only admins can manage a vault.
    pub fn share_organization_vault(
        &self,
        vault_id: &str,
        user_id: &str,
        role: Role,
    ) -> Result<()> {
        let (vault, user) = (from_hex(vault_id)?, from_hex(user_id)?);
        self.update(|client| client.share_organization_vault(&vault, &user, role.into()))
    }

    /// All vaults of an organization, for its owners.
    pub fn organization_vaults(&self, id: &str) -> Result<Vec<OrganizationVault>> {
        let id = from_hex(id)?;
        let vaults = self.update(|client| client.organization_vaults(&id))?;
        Ok(vaults
            .into_iter()
            .map(|vault| OrganizationVault {
                id: to_hex(&vault.id),
                name: vault.name,
                is_managed: vault.managed,
                is_member: vault.member,
            })
            .collect())
    }

    /// Makes this owner the manager of a vault. Its members can see that.
    pub fn take_over_vault(&self, id: &str, vault_id: &str) -> Result<()> {
        let (id, vault) = (from_hex(id)?, from_hex(vault_id)?);
        self.update(|client| client.take_over_vault(&id, &vault))
    }
}
