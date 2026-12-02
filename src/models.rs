//! Passport's models: `Client`, `Token`, `AuthCode`, `RefreshToken` and `DeviceCode`, on the
//! same tables and columns.

use laravel::model::model;
use laravel::time::Timestamp;

use crate::scope::scope_exists_in;

/// Reads a JSON array column.
pub(crate) fn json_list(value: Option<&str>) -> Vec<String> {
    value
        .and_then(|value| serde_json::from_str(value).ok())
        .unwrap_or_default()
}

/// Writes a JSON array column.
pub(crate) fn to_json_list(values: &[String]) -> String {
    serde_json::to_string(values).unwrap_or_else(|_| "[]".to_owned())
}

/// An OAuth client: Passport's `Client` model, in `oauth_clients`.
#[model(table = "oauth_clients")]
pub struct Client {
    /// The client's id, a UUID.
    pub id: String,
    /// The owner's morph name, for clients a user created.
    pub owner_type: Option<String>,
    /// The owner's key.
    pub owner_id: Option<i64>,
    /// The client's name.
    pub name: String,
    /// The secret, hashed. Public clients have none.
    #[serde(skip)]
    pub secret: Option<String>,
    /// The user provider of password grant clients.
    pub provider: Option<String>,
    /// The redirect URIs, as a JSON array.
    pub redirect_uris: String,
    /// The grant types, as a JSON array.
    pub grant_types: String,
    /// Whether the client is revoked.
    pub revoked: bool,
    /// `created_at`.
    pub created_at: Option<Timestamp>,
    /// `updated_at`.
    pub updated_at: Option<Timestamp>,
}

impl Client {
    /// The redirect URIs: `redirect_uris`.
    #[must_use]
    pub fn redirect_uri_list(&self) -> Vec<String> {
        json_list(Some(&self.redirect_uris))
    }

    /// The grant types: `grant_types`.
    #[must_use]
    pub fn grant_type_list(&self) -> Vec<String> {
        json_list(Some(&self.grant_types))
    }

    /// Whether the client has a secret: `confidential()`.
    #[must_use]
    pub fn confidential(&self) -> bool {
        self.secret.as_deref().is_some_and(|secret| !secret.is_empty())
    }

    /// Whether the client belongs to the application rather than a user: `firstParty()`.
    #[must_use]
    pub fn first_party(&self) -> bool {
        self.owner_id.is_none()
    }

    /// Whether the client may use a grant type: `hasGrantType()`.
    #[must_use]
    pub fn has_grant_type(&self, grant_type: &str) -> bool {
        self.grant_type_list().iter().any(|grant| grant == grant_type)
    }

    /// Whether the client may request a scope: `hasScope()`. Clients have no scope list in the
    /// default schema, so every scope is allowed.
    #[must_use]
    pub fn has_scope(&self, _scope: &str) -> bool {
        true
    }
}

/// An access token: Passport's `Token` model, in `oauth_access_tokens`.
#[model(table = "oauth_access_tokens")]
pub struct Token {
    /// The token's id: the JWT's `jti`.
    pub id: String,
    /// The user's key, `None` for client credentials tokens.
    pub user_id: Option<i64>,
    /// The client's id.
    pub client_id: String,
    /// The name of a personal access token.
    pub name: Option<String>,
    /// The scopes, as a JSON array.
    pub scopes: Option<String>,
    /// Whether the token is revoked.
    pub revoked: bool,
    /// `created_at`.
    pub created_at: Option<Timestamp>,
    /// `updated_at`.
    pub updated_at: Option<Timestamp>,
    /// When the token expires.
    pub expires_at: Option<Timestamp>,
}

impl Token {
    /// The scopes: `scopes`.
    #[must_use]
    pub fn scope_list(&self) -> Vec<String> {
        json_list(self.scopes.as_deref())
    }

    /// Whether the token has a scope: `can()`. `*` has every scope.
    #[must_use]
    pub fn can(&self, scope: &str) -> bool {
        let scopes = self.scope_list();
        if scopes.is_empty() {
            return false;
        }
        scopes.iter().any(|item| item == "*") || scope_exists_in(scope, &scopes)
    }

    /// `cant()`.
    #[must_use]
    pub fn cant(&self, scope: &str) -> bool {
        !self.can(scope)
    }

    /// Revokes the token: `revoke()`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn revoke(&mut self) -> laravel::Result<()> {
        laravel::model::update!(self { revoked: true }).await?;
        Ok(())
    }

    /// The token's client: `client`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn client(&self) -> laravel::Result<Option<Client>> {
        Client::query()
            .filter(Client::id.eq(self.client_id.clone()))
            .first()
            .await
    }

    /// The token's refresh token: `refreshToken`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn refresh_token(&self) -> laravel::Result<Option<RefreshToken>> {
        RefreshToken::query()
            .filter(RefreshToken::access_token_id.eq(self.id.clone()))
            .first()
            .await
    }
}

/// An authorization code: Passport's `AuthCode` model, in `oauth_auth_codes`.
#[model(table = "oauth_auth_codes")]
pub struct AuthCode {
    /// The code's id.
    pub id: String,
    /// The user's key.
    pub user_id: i64,
    /// The client's id.
    pub client_id: String,
    /// The scopes, as a JSON array.
    pub scopes: Option<String>,
    /// Whether the code is revoked (used).
    pub revoked: bool,
    /// When the code expires.
    pub expires_at: Option<Timestamp>,
}

/// A refresh token: Passport's `RefreshToken` model, in `oauth_refresh_tokens`.
#[model(table = "oauth_refresh_tokens")]
pub struct RefreshToken {
    /// The refresh token's id.
    pub id: String,
    /// The access token's id.
    pub access_token_id: String,
    /// Whether the refresh token is revoked.
    pub revoked: bool,
    /// When the refresh token expires.
    pub expires_at: Option<Timestamp>,
}

impl RefreshToken {
    /// Revokes the refresh token: `revoke()`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn revoke(&mut self) -> laravel::Result<()> {
        laravel::model::update!(self { revoked: true }).await?;
        Ok(())
    }
}

/// A device code: Passport's `DeviceCode` model, in `oauth_device_codes`.
#[model(table = "oauth_device_codes")]
pub struct DeviceCode {
    /// The device code's id.
    pub id: String,
    /// The user who approved or denied it.
    pub user_id: Option<i64>,
    /// The client's id.
    pub client_id: String,
    /// The code the user enters.
    pub user_code: String,
    /// The scopes, as a JSON array.
    pub scopes: String,
    /// Whether the code is revoked (denied or used).
    pub revoked: bool,
    /// When the user approved it.
    pub user_approved_at: Option<Timestamp>,
    /// When the device last polled.
    pub last_polled_at: Option<Timestamp>,
    /// When the code expires.
    pub expires_at: Option<Timestamp>,
}

impl DeviceCode {
    /// The scopes: `scopes`.
    #[must_use]
    pub fn scope_list(&self) -> Vec<String> {
        json_list(Some(&self.scopes))
    }
}
