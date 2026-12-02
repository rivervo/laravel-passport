//! Passport's events.

use laravel::event::Event;

/// An access token was created: `AccessTokenCreated`.
#[derive(Debug, Clone, Event)]
pub struct AccessTokenCreated {
    /// The token's id.
    pub token_id: String,
    /// The user's key.
    pub user_id: Option<String>,
    /// The client's id.
    pub client_id: String,
}

/// An access token was revoked: `AccessTokenRevoked`.
#[derive(Debug, Clone, Event)]
pub struct AccessTokenRevoked {
    /// The token's id.
    pub token_id: String,
}

/// A refresh token was created: `RefreshTokenCreated`.
#[derive(Debug, Clone, Event)]
pub struct RefreshTokenCreated {
    /// The refresh token's id.
    pub refresh_token_id: String,
    /// The access token's id.
    pub access_token_id: String,
}
