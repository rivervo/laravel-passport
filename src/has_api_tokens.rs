//! `HasApiTokens`: the user model's tokens and personal access tokens.

use laravel::auth::Authenticatable;
use laravel::model::Model;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::guard::current_access_token;
use crate::models::{Client, Token};
use crate::server::{TokenRequest, respond_to_personal_access_token_request};

/// A new personal access token: `PersonalAccessTokenResult`, with the camel case keys PHP
/// serializes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersonalAccessTokenResult {
    /// `Bearer`.
    pub token_type: String,
    /// Seconds until the token expires.
    pub expires_in: i64,
    /// The token, a JWT to give the user.
    pub access_token: String,
    /// The stored token's id.
    pub access_token_id: String,
}

impl PersonalAccessTokenResult {
    /// The stored token: `$result->token`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn token(&self) -> laravel::Result<Option<Token>> {
        Token::query()
            .filter(Token::id.eq(self.access_token_id.clone()))
            .first()
            .await
    }
}

fn key_string(value: Value) -> String {
    match value {
        Value::String(id) => id,
        other => other.to_string(),
    }
}

/// A user model with Passport tokens: Passport's `HasApiTokens` trait. Implement it with an empty
/// `impl HasApiTokens for User {}`.
pub trait HasApiTokens: Authenticatable + Model {
    /// The user provider's name, which personal access clients are created for:
    /// `getProviderName()`.
    fn provider_name() -> &'static str {
        "users"
    }

    /// The user's tokens that aren't revoked or expired: `TokenRepository::forUser()`.
    fn tokens(&self) -> impl Future<Output = laravel::Result<Vec<Token>>> + Send {
        let user_id = key_string(serde_json::to_value(self.auth_id()).unwrap_or(Value::Null));
        async move {
            Token::query()
                .filter(Token::user_id.eq(user_id.parse::<i64>().ok()))
                .filter(Token::revoked.eq(false))
                .filter(Token::expires_at.gt(Some(laravel::now().timestamp())))
                .get()
                .await
        }
    }

    /// The token the request was authenticated with: `token()` and `currentAccessToken()`.
    fn token(&self) -> Option<crate::AccessToken> {
        current_access_token()
    }

    /// Whether the current token has a scope: `tokenCan()`.
    ///
    /// Call it as `HasApiTokens::token_can(&user, scope)`. Laravel Rust's `Authenticatable` has a
    /// `token_can` too, so `user.token_can(..)` is ambiguous for a type that implements
    /// `Authenticatable` by hand, and is Laravel's method for one that derives it. The two agree
    /// on a user from `request.user()` behind [`authenticate`](crate::authenticate) without
    /// inherited scopes, but elsewhere Laravel's allows every scope.
    fn token_can(&self, scope: &str) -> bool {
        current_access_token().is_some_and(|token| token.can(scope))
    }

    /// `tokenCant()`.
    fn token_cant(&self, scope: &str) -> bool {
        !HasApiTokens::token_can(self, scope)
    }

    /// Creates a personal access token: `createToken()`.
    ///
    /// # Errors
    ///
    /// Fails when no personal access client exists or a query fails.
    fn create_token(
        &self,
        name: &str,
        scopes: &[&str],
    ) -> impl Future<Output = laravel::Result<PersonalAccessTokenResult>> + Send {
        let user_id = key_string(serde_json::to_value(self.auth_id()).unwrap_or(Value::Null));
        let mut params = Map::new();
        params.insert("grant_type".to_owned(), Value::String("personal_access".to_owned()));
        params.insert("provider".to_owned(), Value::String(Self::provider_name().to_owned()));
        params.insert("user_id".to_owned(), Value::String(user_id));
        params.insert("scope".to_owned(), Value::String(scopes.join(" ")));
        params.insert("name".to_owned(), Value::String(name.to_owned()));
        async move {
            let response = respond_to_personal_access_token_request(&TokenRequest {
                params,
                authorization: None,
            })
            .await
            .map_err(|error| laravel::Error::new(error.http_status_code, error))?;
            let claims = crate::jwt::decode(&response.access_token).map_err(|error| laravel::Error::new(500, error))?;
            Ok(PersonalAccessTokenResult {
                token_type: response.token_type,
                expires_in: response.expires_in,
                access_token: response.access_token,
                access_token_id: claims.jti,
            })
        }
    }

    /// The clients the user created: `oauthApps()`.
    fn oauth_apps(&self) -> impl Future<Output = laravel::Result<Vec<Client>>> + Send {
        let user_id = key_string(serde_json::to_value(self.auth_id()).unwrap_or(Value::Null));
        async move {
            Client::query()
                .filter(Client::owner_type.eq(Some(Self::META.morph.to_owned())))
                .filter(Client::owner_id.eq(user_id.parse::<i64>().ok()))
                .filter(Client::revoked.eq(false))
                .order_by(Client::name.asc())
                .get()
                .await
        }
    }
}
