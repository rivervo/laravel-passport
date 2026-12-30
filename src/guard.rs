//! The `passport` guard: Passport's `TokenGuard`, the request's current access token, and the
//! `laravel_token` cookie of `CreateFreshApiToken`.

use std::fmt;
use std::marker::PhantomData;

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use laravel::auth::{Authenticatable, AuthenticateVia, RequestGuard, Scopes};
use laravel::http::{Middleware, Next, Request, Response};
use laravel::model::{__query, Model};
use laravel::str::Uuid;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config;
use crate::models::Client;
use crate::scope::scope_exists_in;

const TOKEN_KEY: &str = "laravel_passport.access_token";

/// The token a request was authenticated with: Passport's `AccessToken` (from a bearer token) or
/// `TransientToken` (from the `laravel_token` cookie), both `ScopeAuthorizable`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessToken {
    /// A bearer token's claims: `oauth_access_token_id`, `oauth_client_id`, `oauth_user_id` and
    /// `oauth_scopes`.
    Bearer {
        /// `oauth_access_token_id`.
        oauth_access_token_id: Option<String>,
        /// `oauth_client_id`.
        oauth_client_id: Option<String>,
        /// `oauth_user_id`.
        oauth_user_id: Option<String>,
        /// `oauth_scopes`.
        oauth_scopes: Vec<String>,
    },
    /// The cookie's token, which can do anything: `TransientToken`.
    Transient,
}

impl AccessToken {
    /// Whether the token has a scope: `can()`.
    #[must_use]
    pub fn can(&self, scope: &str) -> bool {
        match self {
            Self::Transient => true,
            Self::Bearer { oauth_scopes, .. } => {
                !oauth_scopes.is_empty()
                    && (oauth_scopes.iter().any(|item| item == "*") || scope_exists_in(scope, oauth_scopes))
            }
        }
    }

    /// `cant()`.
    #[must_use]
    pub fn cant(&self, scope: &str) -> bool {
        !self.can(scope)
    }

    /// Whether this is the cookie's token: `transient()`.
    #[must_use]
    pub fn transient(&self) -> bool {
        matches!(self, Self::Transient)
    }

    /// The stored token: `$token->token`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn token(&self) -> laravel::Result<Option<crate::Token>> {
        let Self::Bearer {
            oauth_access_token_id: Some(id),
            ..
        } = self
        else {
            return Ok(None);
        };
        crate::Token::query()
            .filter(crate::Token::id.eq(id.clone()))
            .first()
            .await
    }

    /// Revokes the stored token: `revoke()`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn revoke(&self) -> laravel::Result<bool> {
        let Self::Bearer {
            oauth_access_token_id: Some(id),
            ..
        } = self
        else {
            return Ok(false);
        };
        let updated = crate::Token::query()
            .filter(crate::Token::id.eq(id.clone()))
            .update()
            .revoked(true)
            .await?;
        Ok(updated > 0)
    }
}

/// The access token of the current request: `$request->user()->token()`.
#[must_use]
pub fn current_access_token() -> Option<AccessToken> {
    laravel::context::Context::current()?;
    laravel::context::get_hidden::<AccessToken>(TOKEN_KEY)
}

pub(crate) fn set_current_access_token(token: &AccessToken) {
    laravel::context::add_hidden(TOKEN_KEY, token.clone());
}

/// `ResourceServer::validateAuthenticatedRequest()`: the claims of the request's bearer token.
pub(crate) async fn validate_authenticated_request(
    request: &Request,
) -> Result<AccessToken, crate::OAuthServerException> {
    let Some(header) = request.header("authorization") else {
        return Err(crate::OAuthServerException::access_denied(
            Some("Missing \"Authorization\" header".to_owned()),
            None,
        ));
    };
    let jwt = header.trim();
    let jwt = if jwt.len() >= 7 && jwt[..7].eq_ignore_ascii_case("Bearer ") {
        jwt[7..].trim()
    } else {
        jwt
    };
    if jwt.is_empty() {
        return Err(crate::OAuthServerException::access_denied(
            Some("Missing \"Bearer\" token".to_owned()),
            None,
        ));
    }
    let claims = crate::jwt::decode(jwt)?;
    let revoked = crate::Token::query()
        .filter(crate::Token::id.eq(claims.jti.clone()))
        .filter(crate::Token::revoked.eq(false))
        .first()
        .await
        .map_err(crate::OAuthServerException::unexpected)?
        .is_none();
    if revoked {
        return Err(crate::OAuthServerException::access_denied(
            Some("Access token has been revoked".to_owned()),
            None,
        ));
    }
    Ok(AccessToken::Bearer {
        oauth_access_token_id: Some(claims.jti.clone()),
        oauth_client_id: claims.client_id(),
        oauth_user_id: Some(claims.sub.clone()),
        oauth_scopes: claims.scopes,
    })
}

/// The `laravel_token` cookie's claims.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CookieClaims {
    sub: Value,
    csrf: String,
    exp: i64,
}

/// `Passport::tokenEncryptionKey()`: the encrypter's key.
pub(crate) fn token_encryption_key(request: &Request) -> Vec<u8> {
    request
        .encrypter()
        .map(|encrypter| encrypter.key().to_vec())
        .unwrap_or_default()
}

/// `ApiTokenCookieFactory::createToken()`: an HS256 JWT of the user, the CSRF token and the
/// expiry.
#[must_use]
pub fn api_token_cookie_value(user_id: &Value, csrf_token: &str, expiration: i64, key: &[u8]) -> String {
    let claims = CookieClaims {
        sub: user_id.clone(),
        csrf: csrf_token.to_owned(),
        exp: expiration,
    };
    match EncodingKey::from_secret(key) {
        Ok(key) => jsonwebtoken::encode(&Header::new(Algorithm::HS256), &claims, &key).unwrap_or_default(),
        Err(_) => String::new(),
    }
}

/// `TokenGuard::getTokenViaCookie()`: the cookie's claims, when the CSRF header matches.
fn token_via_cookie(request: &Request) -> Option<CookieClaims> {
    let config = config::current();
    let raw = request.cookie(&config.cookie)?;
    let encrypter = request.encrypter().ok()?;
    // On API routes `EncryptCookies` doesn't run, so the cookie is still encrypted:
    // `Passport::$decryptsCookies`.
    let jwt = laravel_http::cookie::decrypt_value(&config.cookie, &raw, encrypter).unwrap_or(raw);
    let data = jsonwebtoken::decode::<CookieClaims>(
        &jwt,
        &DecodingKey::from_secret(encrypter.key()).ok()?,
        &Validation::new(Algorithm::HS256),
    )
    .ok()?;
    let token = data.claims;
    if laravel::now().timestamp().as_second() >= token.exp {
        return None;
    }
    if !config.ignore_csrf_token {
        let header = request.header("x-csrf-token").map(str::to_owned).or_else(|| {
            let xsrf = request.header("x-xsrf-token")?;
            laravel_http::cookie::decrypt_value("XSRF-TOKEN", xsrf, encrypter)
        })?;
        if !bool::from(subtle::ConstantTimeEq::ct_eq(token.csrf.as_bytes(), header.as_bytes())) {
            return None;
        }
    }
    Some(token)
}

fn parse_key<K: serde::de::DeserializeOwned>(id: &str) -> Option<K> {
    serde_json::from_str(id)
        .ok()
        .or_else(|| serde_json::from_value(Value::String(id.to_owned())).ok())
}

/// The `passport` guard for the user model `U`: Passport's `TokenGuard`, which Laravel Rust runs
/// as a request guard. It authenticates the bearer token of the `Authorization` header, or the
/// `laravel_token` cookie of [`CreateFreshApiToken`].
pub struct TokenGuard<U> {
    /// The user provider's name: `HasApiTokens::provider_name()`.
    provider: &'static str,
    marker: PhantomData<fn() -> U>,
}

impl<U> TokenGuard<U> {
    pub(crate) fn new(provider: &'static str) -> Self {
        Self {
            provider,
            marker: PhantomData,
        }
    }
}

impl<U> fmt::Debug for TokenGuard<U> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("TokenGuard")
            .field(&std::any::type_name::<U>())
            .field(&self.provider)
            .finish()
    }
}

impl<U: Authenticatable + Model> RequestGuard for TokenGuard<U> {
    type User = U;

    async fn user(&self, request: &mut Request) -> laravel::Result<Option<U>> {
        if let Ok(acting) = laravel::resolve::<crate::testing::ActingAs>().await
            && let Some((user, token)) = acting.user::<U>()
        {
            authenticated_with(request, &token);
            return Ok(Some(user));
        }
        if request.bearer_token().is_some() {
            let Ok(token) = validate_authenticated_request(request).await else {
                return Ok(None);
            };
            let AccessToken::Bearer {
                oauth_client_id: Some(client_id),
                oauth_user_id,
                ..
            } = &token
            else {
                return Ok(None);
            };
            let Some(client) = crate::server::find_active_client(client_id).await? else {
                return Ok(None);
            };
            // A client of another user provider issues tokens for that provider's users.
            if client
                .provider
                .as_deref()
                .is_some_and(|provider| !provider.is_empty() && provider != self.provider)
            {
                return Ok(None);
            }
            let user_id = oauth_user_id.clone().unwrap_or_default();
            let is_client = Uuid::parse_str(&user_id).is_ok_and(|id| id == client.id);
            if user_id.is_empty() || (is_client && client.has_grant_type("client_credentials")) {
                return Ok(None);
            }
            let Some(key) = parse_key::<U::Key>(&user_id) else {
                return Ok(None);
            };
            let user = __query::<U>().find(key).await?;
            if user.is_some() {
                authenticated_with(request, &token);
            }
            return Ok(user);
        }
        if let Some(token) = token_via_cookie(request) {
            let id = match &token.sub {
                Value::String(id) => id.clone(),
                other => other.to_string(),
            };
            let Some(key) = parse_key::<U::Key>(&id) else {
                return Ok(None);
            };
            let user = __query::<U>().find(key).await?;
            if user.is_some() {
                authenticated_with(request, &AccessToken::Transient);
            }
            return Ok(user);
        }
        Ok(None)
    }
}

/// Keeps the token the request was authenticated with, for [`current_access_token`], and gives
/// Laravel its scopes as the request's `Scopes`. Laravel's own scope checks, such as the
/// `token_can` that `#[derive(Authenticatable)]` adds to a user type and `RequireScopes`, read
/// them, and allow every scope without them.
fn authenticated_with(request: &mut Request, token: &AccessToken) {
    set_current_access_token(token);
    request.extensions_mut().insert(scopes(token));
}

/// The token's scopes, as Laravel's: every scope for the cookie's token and a token with `*`.
/// Laravel's list has no inherited scopes, so with them on, `admin` doesn't grant `admin:read`
/// to Laravel's checks.
fn scopes(token: &AccessToken) -> Scopes {
    match token {
        AccessToken::Transient => Scopes::All,
        AccessToken::Bearer { oauth_scopes, .. } => oauth_scopes.iter().map(String::as_str).collect(),
    }
}

/// `auth:api` with the `passport` guard: authenticates routes by Passport tokens.
pub fn authenticate<U: Authenticatable + Model>() -> AuthenticateVia<TokenGuard<U>> {
    laravel::auth::Authenticate::via::<TokenGuard<U>>()
}

/// The client of the request's bearer token: `TokenGuard::client()`.
///
/// # Errors
///
/// Fails when the query fails.
pub async fn client(request: &Request) -> laravel::Result<Option<Client>> {
    if request.bearer_token().is_some() {
        let Ok(AccessToken::Bearer {
            oauth_client_id: Some(client_id),
            ..
        }) = validate_authenticated_request(request).await
        else {
            return Ok(None);
        };
        return crate::server::find_active_client(&client_id).await;
    }
    Ok(None)
}

/// Adds the `laravel_token` cookie to `GET` responses for logged-in users, so your JavaScript
/// can call your API: Passport's `CreateFreshApiToken`. Add it to the `web` group after the
/// session starts. `U` is your user model.
#[derive(Debug)]
pub struct CreateFreshApiToken<U> {
    marker: PhantomData<fn() -> U>,
}

impl<U> Default for CreateFreshApiToken<U> {
    fn default() -> Self {
        Self { marker: PhantomData }
    }
}

impl<U> Clone for CreateFreshApiToken<U> {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl<U: Authenticatable> Middleware for CreateFreshApiToken<U> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let is_get = request.method() == laravel::http::Method::GET;
        let key = token_encryption_key(&request);
        let user = if is_get { request.user::<U>().await? } else { None };
        let csrf = laravel::session::csrf_token().ok();
        let mut response = next.run(request).await;
        let config = config::current();
        let (Some(user), Some(csrf)) = (user, csrf) else {
            return Ok(response);
        };
        let already = response
            .headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .any(|value| {
                value
                    .to_str()
                    .is_ok_and(|value| value.starts_with(&format!("{}=", config.cookie)))
            });
        if already {
            return Ok(response);
        }
        let lifetime_minutes = 120;
        let expiration = laravel::now().timestamp().as_second() + lifetime_minutes * 60;
        let user_id = serde_json::to_value(user.auth_id()).unwrap_or(Value::Null);
        let value = api_token_cookie_value(&user_id, &csrf, expiration, &key);
        let cookie = format!(
            "{}={value}; Max-Age={}; Path=/; HttpOnly; SameSite=Lax",
            config.cookie,
            lifetime_minutes * 60
        );
        if let Ok(header) = http::HeaderValue::from_str(&cookie) {
            response.headers_mut().append(http::header::SET_COOKIE, header);
        }
        Ok(response)
    }
}
