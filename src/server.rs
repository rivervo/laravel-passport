//! The authorization server: league/oauth2-server's `AuthorizationServer` and grants, with
//! Passport's repositories (`Bridge\*`).

use std::sync::{Arc, OnceLock};

use futures_util::future::BoxFuture;
use laravel::model::create;
use laravel::str::Uuid;
use laravel::time::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::config::{self, PassportConfig};
use crate::error::OAuthServerException;
use crate::events::{AccessTokenCreated, AccessTokenRevoked, RefreshTokenCreated};
use crate::models::{AuthCode, Client, RefreshToken, Token, to_json_list};
use crate::support::{basic_auth_credentials, generate_unique_identifier, parse_param, scopes_from_string};

/// Finds the user of a password grant: `findAndValidateForPassport`, or by `email` and the
/// password hash. Returns the user's key.
pub type ValidateUser =
    Arc<dyn Fn(String, String, Client) -> BoxFuture<'static, laravel::Result<Option<i64>>> + Send + Sync>;

static VALIDATE_USER: OnceLock<ValidateUser> = OnceLock::new();

pub(crate) fn set_validate_user(validate: ValidateUser) {
    let _ = VALIDATE_USER.set(validate);
}

/// How long authorization codes and device codes live: `PT10M`.
pub(crate) const CODE_TTL: i64 = 600;

/// A token response: league/oauth2-server's `BearerTokenResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenResponse {
    /// `Bearer`.
    pub token_type: String,
    /// Seconds until the access token expires.
    pub expires_in: i64,
    /// The access token, a JWT.
    pub access_token: String,
    /// The refresh token, encrypted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
}

impl TokenResponse {
    /// The response: status `200`, `no-store`, JSON.
    pub fn into_http(self) -> laravel::http::Response {
        let body = serde_json::to_string(&self).unwrap_or_default();
        let mut response = laravel::http::Response::new(body);
        let headers = response.headers_mut();
        headers.insert(http::header::PRAGMA, http::HeaderValue::from_static("no-cache"));
        headers.insert(http::header::CACHE_CONTROL, http::HeaderValue::from_static("no-store"));
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json; charset=UTF-8"),
        );
        response
    }
}

/// An issued access token, before it becomes a response.
#[derive(Debug, Clone)]
pub(crate) struct IssuedToken {
    pub id: String,
    pub client_id: String,
    pub user_id: Option<String>,
    pub scopes: Vec<String>,
    pub expires_at: Timestamp,
}

impl IssuedToken {
    pub(crate) fn jwt(&self) -> laravel::Result<String> {
        let subject = self.user_id.clone().unwrap_or_else(|| self.client_id.clone());
        crate::jwt::encode(&self.client_id, &self.id, self.expires_at, &subject, &self.scopes)
    }
}

/// The parameters of a token request, its body and `Authorization` header.
#[derive(Debug, Clone, Default)]
pub struct TokenRequest {
    /// The body's parameters.
    pub params: Map<String, Value>,
    /// The `Authorization` header.
    pub authorization: Option<String>,
}

impl TokenRequest {
    fn param(&self, name: &str) -> Option<String> {
        parse_param(&self.params, name, None)
    }

    fn param_or(&self, name: &str, default: &str) -> Option<String> {
        parse_param(&self.params, name, Some(default))
    }
}

fn later(seconds: i64) -> Timestamp {
    laravel::now()
        .timestamp()
        .checked_add(SignedDuration::from_secs(seconds))
        .unwrap_or_else(|_| laravel::now().timestamp())
}

/// `ClientModelRepository::findActive()`.
pub(crate) async fn find_active_client(id: &str) -> laravel::Result<Option<Client>> {
    match Uuid::parse_str(id) {
        Ok(id) => active_client(id).await,
        Err(_) => Ok(None),
    }
}

/// The client with `id` unless revoked.
pub(crate) async fn active_client(id: Uuid) -> laravel::Result<Option<Client>> {
    Ok(Client::query()
        .filter(Client::id.eq(id))
        .first()
        .await?
        .filter(|client| !client.revoked))
}

/// Whether `id`, a client id from a code or refresh token payload, is `client`'s.
fn same_client(id: &str, client: &Client) -> bool {
    Uuid::parse_str(id).is_ok_and(|id| id == client.id)
}

/// `getClientEntityOrFail()`.
pub(crate) async fn client_or_fail(
    client_id: &str,
    grant: &str,
    authorization: Option<&str>,
) -> Result<Client, OAuthServerException> {
    let client = find_active_client(client_id)
        .await
        .map_err(OAuthServerException::unexpected)?
        .ok_or_else(|| OAuthServerException::invalid_client(authorization))?;
    if !client.has_grant_type(grant) {
        return Err(OAuthServerException::unauthorized_client(None));
    }
    Ok(client)
}

/// `validateClient()`: the client of a token request, checking a confidential client's secret.
async fn validate_client(request: &TokenRequest, grant: &str) -> Result<Client, OAuthServerException> {
    let (basic_user, basic_password) = basic_auth_credentials(request.authorization.as_deref());
    let client_id = parse_param(&request.params, "client_id", basic_user.as_deref())
        .ok_or_else(|| OAuthServerException::invalid_request("client_id", None))?;
    let client_secret = parse_param(&request.params, "client_secret", basic_password.as_deref()).unwrap_or_default();
    let client = client_or_fail(&client_id, grant, request.authorization.as_deref()).await?;
    if client.confidential() {
        if client_secret.is_empty() {
            return Err(OAuthServerException::invalid_request("client_secret", None));
        }
        let hash = client.secret.clone().unwrap_or_default();
        if !laravel::hash::check(&client_secret, &hash).await {
            return Err(OAuthServerException::invalid_client(request.authorization.as_deref()));
        }
    }
    Ok(client)
}

/// `validateScopes()`: every requested scope must exist.
pub(crate) fn validate_scopes(
    scopes: Option<&str>,
    redirect_uri: Option<String>,
) -> Result<Vec<String>, OAuthServerException> {
    let config = config::current();
    let scopes = scopes.map(scopes_from_string).unwrap_or_default();
    for scope in &scopes {
        if !config.has_scope(scope) {
            return Err(OAuthServerException::invalid_scope(scope, redirect_uri));
        }
    }
    Ok(scopes)
}

/// `ScopeRepository::finalizeScopes()`: `*` only for the password, personal access and client
/// credentials grants, defined scopes only, and scopes the client allows.
pub(crate) fn finalize_scopes(scopes: Vec<String>, grant: &str, client: &Client) -> Vec<String> {
    let config = config::current();
    scopes
        .into_iter()
        .filter(|scope| ["password", "personal_access", "client_credentials"].contains(&grant) || scope != "*")
        .filter(|scope| config.has_scope(scope))
        .filter(|scope| client.has_scope(scope))
        .collect()
}

/// `issueAccessToken()` and `AccessTokenRepository::persistNewAccessToken()`.
pub(crate) async fn issue_access_token(
    ttl: i64,
    client: &Client,
    user_id: Option<String>,
    scopes: Vec<String>,
) -> laravel::Result<IssuedToken> {
    let token = IssuedToken {
        id: generate_unique_identifier(),
        client_id: client.id.to_string(),
        user_id,
        scopes,
        expires_at: later(ttl),
    };
    create!(Token {
        id: token.id.clone(),
        user_id: token.user_id.as_deref().and_then(|id| id.parse::<i64>().ok()),
        client_id: client.id,
        name: None,
        scopes: Some(to_json_list(&token.scopes)),
        revoked: false,
        expires_at: Some(token.expires_at),
    })
    .await?;
    laravel::event::dispatch(AccessTokenCreated {
        token_id: token.id.clone(),
        user_id: token.user_id.clone(),
        client_id: token.client_id.clone(),
    })
    .await?;
    Ok(token)
}

/// `issueRefreshToken()`: a refresh token when the client may use the refresh token grant.
pub(crate) async fn issue_refresh_token(
    token: &IssuedToken,
    client: &Client,
    config: &PassportConfig,
) -> laravel::Result<Option<String>> {
    if !client.has_grant_type("refresh_token") {
        return Ok(None);
    }
    let id = generate_unique_identifier();
    let expires_at = later(config.refresh_tokens_expire_in);
    create!(RefreshToken {
        id: id.clone(),
        access_token_id: token.id.clone(),
        revoked: false,
        expires_at: Some(expires_at),
    })
    .await?;
    laravel::event::dispatch(RefreshTokenCreated {
        refresh_token_id: id.clone(),
        access_token_id: token.id.clone(),
    })
    .await?;
    let payload = json!({
        "client_id": token.client_id,
        "refresh_token_id": id,
        "access_token_id": token.id,
        "scopes": token.scopes,
        "user_id": token.user_id,
        "expire_time": expires_at.as_second(),
    });
    Ok(Some(laravel::crypt::encrypt_string(&payload.to_string())?))
}

/// `BearerTokenResponse::generateHttpResponse()`.
pub(crate) fn bearer_response(token: &IssuedToken, refresh_token: Option<String>) -> laravel::Result<TokenResponse> {
    Ok(TokenResponse {
        token_type: "Bearer".to_owned(),
        expires_in: token.expires_at.as_second() - laravel::now().timestamp().as_second(),
        access_token: token.jwt()?,
        refresh_token,
    })
}

/// Handles a token request: `AuthorizationServer::respondToAccessTokenRequest()`.
///
/// # Errors
///
/// Fails with the grant's [`OAuthServerException`].
pub async fn respond_to_access_token_request(request: &TokenRequest) -> Result<TokenResponse, OAuthServerException> {
    let config = config::current();
    let grant = request.param("grant_type").unwrap_or_default();
    match grant.as_str() {
        "authorization_code" => auth_code_grant(request, &config).await,
        "client_credentials" => client_credentials_grant(request, &config).await,
        "password" if config.password_grant_enabled => password_grant(request, &config).await,
        "refresh_token" => refresh_token_grant(request, &config).await,
        "urn:ietf:params:oauth:grant-type:device_code" if config.device_code_grant_enabled => {
            crate::device::device_code_grant(request, &config).await
        }
        _ => Err(OAuthServerException::unsupported_grant_type()),
    }
}

#[derive(Debug, Deserialize)]
struct AuthCodePayload {
    client_id: String,
    redirect_uri: Option<String>,
    auth_code_id: String,
    scopes: Vec<String>,
    user_id: String,
    expire_time: i64,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
}

fn is_rfc7636(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "-._~".contains(character))
}

/// `S256Verifier`: `base64url(sha256(verifier)) == challenge`, compared in constant time.
fn verify_s256(verifier: &str, challenge: &str) -> bool {
    use base64::Engine as _;
    let hash = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    subtle::ConstantTimeEq::ct_eq(hash.as_bytes(), challenge.as_bytes()).into()
}

/// `AuthCodeGrant::respondToAccessTokenRequest()`.
async fn auth_code_grant(
    request: &TokenRequest,
    config: &PassportConfig,
) -> Result<TokenResponse, OAuthServerException> {
    let client = validate_client(request, "authorization_code").await?;
    let encrypted = request
        .param("code")
        .ok_or_else(|| OAuthServerException::invalid_request("code", None))?;
    let decrypted = laravel::crypt::decrypt_string(&encrypted).map_err(|_| {
        OAuthServerException::invalid_request("code", Some("Issue decrypting the authorization code".to_owned()))
    })?;
    let payload: AuthCodePayload = serde_json::from_str(&decrypted)
        .map_err(|_| OAuthServerException::invalid_request("code", Some("Authorization code malformed".to_owned())))?;

    if laravel::now().timestamp().as_second() > payload.expire_time {
        return Err(OAuthServerException::invalid_grant("Authorization code has expired"));
    }
    let revoked = AuthCode::query()
        .filter(AuthCode::id.eq(payload.auth_code_id.clone()))
        .filter(AuthCode::revoked.eq(false))
        .first()
        .await
        .map_err(OAuthServerException::unexpected)?
        .is_none();
    if revoked {
        return Err(OAuthServerException::invalid_grant(
            "Authorization code has been revoked",
        ));
    }
    if !same_client(&payload.client_id, &client) {
        return Err(OAuthServerException::invalid_request(
            "code",
            Some("Authorization code was not issued to this client".to_owned()),
        ));
    }
    let redirect_uri = request.param("redirect_uri");
    if payload.redirect_uri.is_some() && redirect_uri.is_none() {
        return Err(OAuthServerException::invalid_request("redirect_uri", None));
    }
    if redirect_uri.is_some() && payload.redirect_uri != redirect_uri {
        return Err(OAuthServerException::invalid_request(
            "redirect_uri",
            Some("Invalid redirect URI".to_owned()),
        ));
    }

    let joined = payload.scopes.join(" ");
    let scopes = validate_scopes(Some(&joined), None)
        .map_err(|_| OAuthServerException::invalid_grant("Cannot validate the provided authorization code"))?;
    let scopes = finalize_scopes(scopes, "authorization_code", &client);

    let verifier = request.param("code_verifier");
    if payload.code_challenge.is_none() && verifier.is_some() {
        return Err(OAuthServerException::invalid_request(
            "code_challenge",
            Some("code_verifier received when no code_challenge is present".to_owned()),
        ));
    }
    if let Some(challenge) = &payload.code_challenge {
        let verifier = verifier.ok_or_else(|| OAuthServerException::invalid_request("code_verifier", None))?;
        if !is_rfc7636(&verifier) {
            return Err(OAuthServerException::invalid_request(
                "code_verifier",
                Some("Code Verifier must follow the specifications of RFC-7636.".to_owned()),
            ));
        }
        let method = payload
            .code_challenge_method
            .clone()
            .unwrap_or_else(|| "plain".to_owned());
        let verified = match method.as_str() {
            "S256" => verify_s256(&verifier, challenge),
            "plain" => subtle::ConstantTimeEq::ct_eq(verifier.as_bytes(), challenge.as_bytes()).into(),
            other => {
                return Err(OAuthServerException::server_error(&format!(
                    "Unsupported code challenge method `{other}`"
                )));
            }
        };
        if !verified {
            return Err(OAuthServerException::invalid_grant("Failed to verify `code_verifier`."));
        }
    }

    // `revokeAuthCode()`, only when the code wasn't revoked yet, so two concurrent requests can't
    // both exchange the same code. It runs in one transaction with issuing the tokens: league
    // revokes the code after issuing them, so a failure leaves the code usable, and statements in
    // a transaction aren't run again after a lost connection.
    let response = laravel::db::transaction(async |_| {
        let claimed = AuthCode::query()
            .filter(AuthCode::id.eq(payload.auth_code_id))
            .filter(AuthCode::revoked.eq(false))
            .update()
            .revoked(true)
            .await?;
        if claimed == 0 {
            return Ok(None);
        }
        let token = issue_access_token(config.tokens_expire_in, &client, Some(payload.user_id), scopes).await?;
        let refresh = issue_refresh_token(&token, &client, config).await?;
        bearer_response(&token, refresh).map(Some)
    })
    .await
    .map_err(OAuthServerException::unexpected)?;
    response.ok_or_else(|| OAuthServerException::invalid_grant("Authorization code has been revoked"))
}

/// `ClientCredentialsGrant::respondToAccessTokenRequest()`.
async fn client_credentials_grant(
    request: &TokenRequest,
    config: &PassportConfig,
) -> Result<TokenResponse, OAuthServerException> {
    let client = validate_client(request, "client_credentials").await?;
    if !client.confidential() {
        return Err(OAuthServerException::invalid_client(request.authorization.as_deref()));
    }
    let scopes = validate_scopes(request.param_or("scope", &config.default_scope).as_deref(), None)?;
    let scopes = finalize_scopes(scopes, "client_credentials", &client);
    let token = issue_access_token(config.client_credentials_ttl(), &client, None, scopes)
        .await
        .map_err(OAuthServerException::unexpected)?;
    bearer_response(&token, None).map_err(OAuthServerException::unexpected)
}

/// `PasswordGrant::respondToAccessTokenRequest()`.
async fn password_grant(
    request: &TokenRequest,
    config: &PassportConfig,
) -> Result<TokenResponse, OAuthServerException> {
    let client = validate_client(request, "password").await?;
    let scopes = validate_scopes(request.param_or("scope", &config.default_scope).as_deref(), None)?;
    let username = request
        .param("username")
        .ok_or_else(|| OAuthServerException::invalid_request("username", None))?;
    let password = request
        .param("password")
        .ok_or_else(|| OAuthServerException::invalid_request("password", None))?;
    let validate = VALIDATE_USER.get().ok_or_else(|| {
        OAuthServerException::server_error("Unable to determine authentication model from configuration.")
    })?;
    let user = validate(username, password, client.clone())
        .await
        .map_err(OAuthServerException::unexpected)?
        .ok_or_else(OAuthServerException::invalid_credentials)?;
    let scopes = finalize_scopes(scopes, "password", &client);
    let token = issue_access_token(config.tokens_expire_in, &client, Some(user.to_string()), scopes)
        .await
        .map_err(OAuthServerException::unexpected)?;
    let refresh = issue_refresh_token(&token, &client, config)
        .await
        .map_err(OAuthServerException::unexpected)?;
    bearer_response(&token, refresh).map_err(OAuthServerException::unexpected)
}

#[derive(Debug, Deserialize)]
struct RefreshPayload {
    client_id: String,
    refresh_token_id: String,
    access_token_id: String,
    scopes: Vec<String>,
    user_id: Option<Value>,
    expire_time: i64,
}

/// `RefreshTokenGrant::respondToAccessTokenRequest()`.
async fn refresh_token_grant(
    request: &TokenRequest,
    config: &PassportConfig,
) -> Result<TokenResponse, OAuthServerException> {
    let client = validate_client(request, "refresh_token").await?;
    let encrypted = request
        .param("refresh_token")
        .ok_or_else(|| OAuthServerException::invalid_request("refresh_token", None))?;
    let decrypted = laravel::crypt::decrypt_string(&encrypted).map_err(|_| {
        OAuthServerException::invalid_refresh_token(Some("Cannot decrypt the refresh token".to_owned()))
    })?;
    let old: RefreshPayload = serde_json::from_str(&decrypted).map_err(|_| {
        OAuthServerException::invalid_refresh_token(Some("Cannot decrypt the refresh token".to_owned()))
    })?;
    if !same_client(&old.client_id, &client) {
        return Err(OAuthServerException::invalid_refresh_token(Some(
            "Token is not linked to client".to_owned(),
        )));
    }
    if old.expire_time < laravel::now().timestamp().as_second() {
        return Err(OAuthServerException::invalid_refresh_token(Some(
            "Token has expired".to_owned(),
        )));
    }
    let revoked = RefreshToken::query()
        .filter(RefreshToken::id.eq(old.refresh_token_id.clone()))
        .filter(RefreshToken::revoked.eq(false))
        .first()
        .await
        .map_err(OAuthServerException::unexpected)?
        .is_none();
    if revoked {
        return Err(OAuthServerException::invalid_refresh_token(Some(
            "Token has been revoked".to_owned(),
        )));
    }

    let scopes = validate_scopes(request.param_or("scope", &old.scopes.join(" ")).as_deref(), None)?;
    for scope in &scopes {
        if !old.scopes.contains(scope) {
            return Err(OAuthServerException::invalid_scope(scope, None));
        }
    }
    let user_id = match old.user_id {
        Some(Value::String(id)) => Some(id),
        Some(Value::Number(id)) => Some(id.to_string()),
        _ => None,
    };
    let scopes = finalize_scopes(scopes, "refresh_token", &client);

    // `revokeRefreshToken()`, only when the token wasn't revoked yet, so two concurrent requests
    // can't both rotate the same refresh token. It runs in one transaction with issuing the new
    // tokens, so statements aren't run again after a lost connection, and a failure leaves the
    // old tokens as they were.
    let response = laravel::db::transaction(async |_| {
        if config.revoke_refresh_token_after_use {
            let claimed = RefreshToken::query()
                .filter(RefreshToken::id.eq(old.refresh_token_id))
                .filter(RefreshToken::revoked.eq(false))
                .update()
                .revoked(true)
                .await?;
            if claimed == 0 {
                return Ok(None);
            }
        }
        revoke_access_token(&old.access_token_id).await?;
        let token = issue_access_token(config.tokens_expire_in, &client, user_id, scopes).await?;
        let refresh = issue_refresh_token(&token, &client, config).await?;
        bearer_response(&token, refresh).map(Some)
    })
    .await
    .map_err(OAuthServerException::unexpected)?;
    response.ok_or_else(|| OAuthServerException::invalid_refresh_token(Some("Token has been revoked".to_owned())))
}

/// `AccessTokenRepository::revokeAccessToken()`.
pub(crate) async fn revoke_access_token(id: &str) -> laravel::Result<()> {
    let updated = Token::query()
        .filter(Token::id.eq(id.to_owned()))
        .update()
        .revoked(true)
        .await?;
    if updated > 0 {
        laravel::event::dispatch(AccessTokenRevoked {
            token_id: id.to_owned(),
        })
        .await?;
    }
    Ok(())
}

/// The newest active client with the personal access grant for `provider`:
/// `ClientRepository::personalAccessClient()`.
pub(crate) async fn personal_access_client(provider: Option<&str>) -> laravel::Result<Client> {
    let clients = Client::query()
        .filter(Client::revoked.eq(false))
        .order_by(Client::created_at.desc())
        .get()
        .await?;
    clients
        .into_iter()
        .find(|client| {
            client.has_grant_type("personal_access")
                && (client.provider.as_deref() == provider || client.provider.is_none())
        })
        .ok_or_else(|| {
            laravel::Error::msg(format!(
                "Personal access client not found for '{}' user provider. Please create one.",
                provider.unwrap_or("users")
            ))
        })
}

/// Issues a personal access token: the separate authorization server PHP gives
/// `PersonalAccessTokenFactory`, the only one with `PersonalAccessGrant` enabled. The token
/// endpoint ([`respond_to_access_token_request`]) doesn't accept `personal_access`.
pub(crate) async fn respond_to_personal_access_token_request(
    request: &TokenRequest,
) -> Result<TokenResponse, OAuthServerException> {
    if request.param("grant_type").as_deref() != Some("personal_access") {
        return Err(OAuthServerException::unsupported_grant_type());
    }
    personal_access_grant(request, &config::current()).await
}

/// `PersonalAccessGrant::respondToAccessTokenRequest()`.
async fn personal_access_grant(
    request: &TokenRequest,
    config: &PassportConfig,
) -> Result<TokenResponse, OAuthServerException> {
    let user_id = request
        .param("user_id")
        .ok_or_else(|| OAuthServerException::invalid_request("user_id", None))?;
    let provider = request
        .param("provider")
        .ok_or_else(|| OAuthServerException::invalid_request("provider", None))?;
    let client = personal_access_client(Some(&provider))
        .await
        .map_err(OAuthServerException::unexpected)?;
    let scopes = validate_scopes(request.param_or("scope", &config.default_scope).as_deref(), None)?;
    let scopes = finalize_scopes(scopes, "personal_access", &client);
    let token = issue_access_token(config.personal_access_tokens_expire_in, &client, Some(user_id), scopes)
        .await
        .map_err(OAuthServerException::unexpected)?;
    Token::query()
        .filter(Token::id.eq(token.id.clone()))
        .update()
        .name(request.param("name"))
        .await
        .map_err(OAuthServerException::unexpected)?;
    bearer_response(&token, None).map_err(OAuthServerException::unexpected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_the_rfc_7636_example() {
        use base64::Engine as _;
        let hash = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
        assert_eq!(hash, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        assert!(verify_s256(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
    }
}
