//! The authorization endpoint: `AuthorizationController`, `ApproveAuthorizationController` and
//! `DenyAuthorizationController`, with the authorization code and implicit grants'
//! `validateAuthorizationRequest()` and `completeAuthorizationRequest()`.

use std::sync::{Arc, OnceLock};

use laravel::auth::{Auth, Authenticatable};
use laravel::http::{IntoResponse, Request, Response};
use laravel::model::create;
use laravel::session::Session;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::config;
use crate::error::{InvalidAuthTokenException, OAuthServerException};
use crate::models::{AuthCode, Client, Token, to_json_list};
use crate::server::{CODE_TTL, client_or_fail, finalize_scopes, issue_access_token, validate_scopes};
use crate::support::{http_build_query, parse_param};

/// Decides whether a client skips the consent screen: `Client::skipsAuthorization()`. Called
/// with the client, the user's key and the requested scopes.
pub type SkipsAuthorization = Arc<dyn Fn(&Client, &str, &[crate::Scope]) -> bool + Send + Sync>;

static SKIPS_AUTHORIZATION: OnceLock<SkipsAuthorization> = OnceLock::new();

pub(crate) fn set_skips_authorization(skips: SkipsAuthorization) {
    let _ = SKIPS_AUTHORIZATION.set(skips);
}

/// A validated authorization request, kept in the session between the consent screen and the
/// approval: league/oauth2-server's `AuthorizationRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    /// `authorization_code` or `implicit`.
    pub grant_type_id: String,
    /// The client's id.
    pub client_id: String,
    /// The redirect URI the request gave.
    pub redirect_uri: Option<String>,
    /// The client's first redirect URI, used when the request gave none.
    pub client_redirect_uri: String,
    /// The `state` parameter.
    pub state: Option<String>,
    /// The requested scopes.
    pub scopes: Vec<String>,
    /// The PKCE challenge.
    pub code_challenge: Option<String>,
    /// The PKCE challenge method.
    pub code_challenge_method: Option<String>,
    /// The approving user's key.
    pub user_id: Option<String>,
}

impl AuthorizationRequest {
    fn final_redirect_uri(&self) -> String {
        self.redirect_uri
            .clone()
            .unwrap_or_else(|| self.client_redirect_uri.clone())
    }

    fn is_implicit(&self) -> bool {
        self.grant_type_id == "implicit"
    }
}

/// `makeRedirectUri()`.
fn make_redirect_uri(uri: &str, params: &Map<String, Value>, delimiter: char) -> String {
    let separator = if uri.contains(delimiter) { '&' } else { delimiter };
    format!("{uri}{separator}{}", http_build_query(params))
}

fn query_params(request: &Request) -> Map<String, Value> {
    request
        .uri()
        .query()
        .map(|query| {
            form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .map(|(key, value)| (key, Value::String(value)))
                .collect()
        })
        .unwrap_or_default()
}

/// The parts of a loopback redirect URI (`http://127.0.0.1` or `http://[::1]`) without its port,
/// as `parse_url()` gives them: the host and everything after the authority. `None` when the URI
/// isn't a loopback URI, such as `http://127.0.0.1:80@example.com/`, whose host is `example.com`.
fn loopback_without_port(uri: &str) -> Option<(&str, &str)> {
    let rest = uri.strip_prefix("http://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let (host, port) = if authority.starts_with('[') {
        let close = authority.find(']')?;
        (&authority[..=close], &authority[close + 1..])
    } else {
        authority
            .find(':')
            .map_or((authority, ""), |colon| authority.split_at(colon))
    };
    let port_is_valid = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()));
    ((host == "127.0.0.1" || host == "[::1]") && port_is_valid).then_some((host, tail))
}

/// `RedirectUriValidator::validateRedirectUri()`: exact match, or ignoring the port for
/// `http://127.0.0.1` and `http://[::1]`.
pub(crate) fn validate_redirect_uri(redirect_uri: &str, allowed: &[String]) -> bool {
    if let Some(target) = loopback_without_port(redirect_uri) {
        return allowed.iter().any(|uri| loopback_without_port(uri) == Some(target));
    }
    allowed.iter().any(|uri| uri == redirect_uri)
}

fn is_rfc7636(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "-._~".contains(character))
}

/// `AuthCodeGrant::validateAuthorizationRequest()` and `ImplicitGrant::validateAuthorizationRequest()`.
///
/// # Errors
///
/// Fails with the grant's [`OAuthServerException`].
pub async fn validate_authorization_request(request: &Request) -> Result<AuthorizationRequest, OAuthServerException> {
    let config = config::current();
    let params = query_params(request);
    let response_type = params
        .get("response_type")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let grant = match response_type.as_str() {
        "code" if params.contains_key("client_id") => "authorization_code",
        "token" if params.contains_key("client_id") && config.implicit_grant_enabled => "implicit",
        _ => return Err(OAuthServerException::unsupported_grant_type()),
    };
    let implicit = grant == "implicit";
    let authorization = request.header("authorization");
    let client_id = parse_param(&params, "client_id", None)
        .ok_or_else(|| OAuthServerException::invalid_request("client_id", None))?;
    let client = client_or_fail(&client_id, grant, authorization).await?;
    let client_redirect_uris = client.redirect_uri_list();
    let redirect_uri = parse_param(&params, "redirect_uri", None);
    match &redirect_uri {
        Some(uri) => {
            if !validate_redirect_uri(uri, &client_redirect_uris) {
                return Err(OAuthServerException::invalid_client(authorization));
            }
        }
        None if client_redirect_uris.len() != 1 => return Err(OAuthServerException::invalid_client(authorization)),
        None => {}
    }
    let client_redirect_uri = client_redirect_uris.first().cloned().unwrap_or_default();
    let state = parse_param(&params, "state", None);
    let mut state_params = Map::new();
    if let Some(state) = &state {
        state_params.insert("state".to_owned(), Value::String(state.clone()));
    }
    let error_redirect = make_redirect_uri(
        redirect_uri.as_deref().unwrap_or(&client_redirect_uri),
        &state_params,
        if implicit { '#' } else { '?' },
    );
    let scopes = validate_scopes(
        parse_param(&params, "scope", Some(&config.default_scope)).as_deref(),
        Some(error_redirect),
    )
    .map_err(|error| {
        let uri = error.redirect_uri.clone();
        error.with_redirect(uri, implicit)
    })?;

    let mut authorization_request = AuthorizationRequest {
        grant_type_id: grant.to_owned(),
        client_id: client.id.clone(),
        redirect_uri,
        client_redirect_uri,
        state,
        scopes,
        code_challenge: None,
        code_challenge_method: None,
        user_id: None,
    };

    if !implicit {
        if let Some(challenge) = parse_param(&params, "code_challenge", None) {
            let method = parse_param(&params, "code_challenge_method", Some("plain")).ok_or_else(|| {
                OAuthServerException::invalid_request(
                    "code_challenge_method",
                    Some("Code challenge method must be provided when `code_challenge` is set.".to_owned()),
                )
            })?;
            if method != "S256" && method != "plain" {
                return Err(OAuthServerException::invalid_request(
                    "code_challenge_method",
                    Some("Code challenge method must be one of `S256`, `plain`".to_owned()),
                ));
            }
            if !is_rfc7636(&challenge) {
                return Err(OAuthServerException::invalid_request(
                    "code_challenge",
                    Some("Code challenge must follow the specifications of RFC-7636.".to_owned()),
                ));
            }
            authorization_request.code_challenge = Some(challenge);
            authorization_request.code_challenge_method = Some(method);
        } else if !client.confidential() {
            return Err(OAuthServerException::invalid_request(
                "code_challenge",
                Some("Code challenge must be provided for public clients".to_owned()),
            ));
        }
    }
    Ok(authorization_request)
}

/// `completeAuthorizationRequest()`: a redirect with the code (or the token, for the implicit
/// grant), or an `access_denied` error.
///
/// # Errors
///
/// Fails with an `access_denied` error when not approved, and a `server_error` when storing fails.
pub async fn complete_authorization_request(
    request: &AuthorizationRequest,
    approved: bool,
) -> Result<Response, OAuthServerException> {
    let implicit = request.is_implicit();
    let delimiter = if implicit { '#' } else { '?' };
    let final_redirect_uri = request.final_redirect_uri();
    let user_id = request.user_id.clone().unwrap_or_default();

    if !approved {
        let mut params = Map::new();
        params.insert(
            "state".to_owned(),
            request.state.clone().map_or(Value::Null, Value::String),
        );
        return Err(OAuthServerException::access_denied(
            Some("The user denied the request".to_owned()),
            Some(make_redirect_uri(&final_redirect_uri, &params, delimiter)),
        )
        .with_redirect(Some(make_redirect_uri(&final_redirect_uri, &params, delimiter)), false));
    }

    let server_error = |error: laravel::Error| OAuthServerException::server_error(&error.to_string());
    let client = crate::server::find_active_client(&request.client_id)
        .await
        .map_err(server_error)?
        .ok_or_else(|| OAuthServerException::invalid_client(None))?;

    let mut params = Map::new();
    if implicit {
        let config = config::current();
        let scopes = finalize_scopes(request.scopes.clone(), "implicit", &client);
        let token = issue_access_token(config.tokens_expire_in, &client, Some(user_id), scopes)
            .await
            .map_err(server_error)?;
        params.insert(
            "access_token".to_owned(),
            Value::String(token.jwt().map_err(server_error)?),
        );
        params.insert("token_type".to_owned(), Value::String("Bearer".to_owned()));
        params.insert(
            "expires_in".to_owned(),
            json!(token.expires_at.as_second() - laravel::now().timestamp().as_second()),
        );
    } else {
        let code_id = crate::support::generate_unique_identifier();
        let expires_at = laravel::now()
            .timestamp()
            .checked_add(laravel::time::SignedDuration::from_secs(CODE_TTL))
            .map_err(|error| OAuthServerException::server_error(&error.to_string()))?;
        create!(AuthCode {
            id: code_id.clone(),
            user_id: user_id.parse::<i64>().unwrap_or_default(),
            client_id: client.id.clone(),
            scopes: Some(to_json_list(&request.scopes)),
            revoked: false,
            expires_at: Some(expires_at),
        })
        .await
        .map_err(server_error)?;
        let payload = json!({
            "client_id": client.id,
            "redirect_uri": request.redirect_uri,
            "auth_code_id": code_id,
            "scopes": request.scopes,
            "user_id": user_id,
            "expire_time": expires_at.as_second(),
            "code_challenge": request.code_challenge,
            "code_challenge_method": request.code_challenge_method,
        });
        let code = laravel::crypt::encrypt_string(&payload.to_string()).map_err(server_error)?;
        params.insert("code".to_owned(), Value::String(code));
    }
    params.insert(
        "state".to_owned(),
        request.state.clone().map_or(Value::Null, Value::String),
    );
    Ok(laravel::http::Redirect::to(make_redirect_uri(&final_redirect_uri, &params, delimiter)).into_response())
}

/// `HandlesOAuthErrors::withErrorHandling()`: an OAuth error as its response.
fn oauth_response(result: Result<Response, OAuthServerException>, implicit: bool) -> Response {
    match result {
        Ok(response) => response,
        Err(mut error) => {
            if implicit && error.redirect_uri.is_some() {
                error.use_fragment = true;
            }
            error.generate_http_response()
        }
    }
}

/// `OAuthServerException::loginRequired()` and `consentRequired()`.
fn prompt_error(request: &AuthorizationRequest, login: bool) -> OAuthServerException {
    let (message, error_type, hint) = if login {
        (
            "The authorization server requires end-user authentication.",
            "login_required",
            Some("The user is not authenticated".to_owned()),
        )
    } else {
        (
            "The authorization server requires end-user consent.",
            "consent_required",
            None,
        )
    };
    let mut error = OAuthServerException::new(message, 9, error_type, 401, hint, Some(request.final_redirect_uri()));
    error.state = Some(request.state.clone());
    error.use_fragment = request.is_implicit();
    error
}

/// `AuthorizationController::hasGrantedScopes()`.
async fn has_granted_scopes(user_id: &str, client: &Client, scopes: &[crate::Scope]) -> laravel::Result<bool> {
    let tokens = Token::query()
        .filter(Token::client_id.eq(client.id.clone()))
        .filter(Token::user_id.eq(user_id.parse::<i64>().ok()))
        .filter(Token::revoked.eq(false))
        .filter(Token::expires_at.gt(Some(laravel::now().timestamp())))
        .get()
        .await?;
    if scopes.is_empty() {
        return Ok(!tokens.is_empty());
    }
    let granted: Vec<String> = tokens.iter().flat_map(Token::scope_list).collect();
    Ok(scopes.iter().all(|scope| granted.contains(&scope.id)))
}

/// `GET /oauth/authorize`: `AuthorizationController::authorize()`.
///
/// # Errors
///
/// Fails with a `401` for a guest (redirecting a browser to the login page).
pub async fn authorize<U>(auth: Auth<U>, session: Session, request: Request) -> laravel::Result<Response>
where
    U: Authenticatable,
{
    let validated = validate_authorization_request(&request).await;
    let implicit = query_params(&request).get("response_type").and_then(Value::as_str) == Some("token");
    let mut authorization_request = match validated {
        Ok(authorization_request) => authorization_request,
        Err(error) => return Ok(oauth_response(Err(error), implicit)),
    };

    let prompt_param = query_params(&request)
        .get("prompt")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let mut prompt: Vec<String> = prompt_param
        .split(' ')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect();
    if prompt.iter().any(|part| part == "none") {
        prompt = vec!["none".to_owned()];
    }

    let user = auth.user().await?;
    let Some(user) = user else {
        if prompt.iter().any(|part| part == "none") {
            return Ok(prompt_error(&authorization_request, true).generate_http_response());
        }
        session.put("promptedForLogin", true);
        return Err(laravel_http::auth::unauthenticated());
    };

    if prompt.iter().any(|part| part == "login") && !session.get::<bool>("promptedForLogin").unwrap_or(false) {
        auth.logout().await?;
        session.invalidate()?;
        session.regenerate_token()?;
        session.put("promptedForLogin", true);
        return Err(laravel_http::auth::unauthenticated());
    }
    session.forget("promptedForLogin");

    let user_id = serde_json::to_value(user.auth_id())
        .ok()
        .map(|id| match id {
            Value::String(id) => id,
            other => other.to_string(),
        })
        .unwrap_or_default();
    authorization_request.user_id = Some(user_id.clone());
    let mut unique = authorization_request.scopes.clone();
    unique.dedup();
    let scopes = config::current().scopes_for(&unique);
    let client = crate::server::find_active_client(&authorization_request.client_id)
        .await?
        .ok_or_else(|| laravel::abort(404))?;

    let skips = SKIPS_AUTHORIZATION
        .get()
        .is_some_and(|skips| skips(&client, &user_id, &scopes));
    if !prompt.iter().any(|part| part == "consent") && (skips || has_granted_scopes(&user_id, &client, &scopes).await?)
    {
        let implicit = authorization_request.is_implicit();
        return Ok(oauth_response(
            complete_authorization_request(&authorization_request, true).await,
            implicit,
        ));
    }
    if prompt.iter().any(|part| part == "none") {
        return Ok(prompt_error(&authorization_request, false).generate_http_response());
    }

    let auth_token = laravel::str::random(40);
    session.put("authToken", &auth_token);
    session.put("authRequest", &authorization_request);
    let view = config::current().authorization_view.ok_or_else(|| {
        laravel::Error::msg("Passport's authorization view isn't set: call PassportServiceProvider::authorization_view")
    })?;
    let data = json!({
        "client": client,
        "user": serde_json::to_value(user.auth_id()).unwrap_or(Value::Null),
        "scopes": scopes,
        "request": { "state": authorization_request.state, "client_id": authorization_request.client_id },
        "authToken": auth_token,
        "auth_token": auth_token,
    });
    Ok(laravel::view::view(view, data).into_response())
}

/// `RetrievesAuthRequestFromSession::getAuthRequestFromSession()`.
fn auth_request_from_session(session: &Session, request: &Request) -> laravel::Result<AuthorizationRequest> {
    // `$request->get('auth_token')`: the body's field, or else the query string's.
    let token = crate::query_input::input(request)?
        .get("auth_token")
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty())
        .map(str::to_owned);
    let stored = session.pull::<String>("authToken");
    if token.is_none() || stored != token {
        session.forget("authToken");
        session.forget("authRequest");
        return Err(laravel::Error::new(403, InvalidAuthTokenException));
    }
    session
        .pull::<AuthorizationRequest>("authRequest")
        .ok_or_else(|| laravel::Error::msg("Authorization request was not present in the session."))
}

/// `POST /oauth/authorize`: `ApproveAuthorizationController::approve()`.
///
/// # Errors
///
/// Fails with a `403` when the `auth_token` doesn't match the session's.
pub async fn approve(session: Session, request: Request) -> laravel::Result<Response> {
    let authorization_request = auth_request_from_session(&session, &request)?;
    let implicit = authorization_request.is_implicit();
    Ok(oauth_response(
        complete_authorization_request(&authorization_request, true).await,
        implicit,
    ))
}

/// `DELETE /oauth/authorize`: `DenyAuthorizationController::deny()`.
///
/// # Errors
///
/// As [`approve`].
pub async fn deny(session: Session, request: Request) -> laravel::Result<Response> {
    let authorization_request = auth_request_from_session(&session, &request)?;
    let implicit = authorization_request.is_implicit();
    Ok(oauth_response(
        complete_authorization_request(&authorization_request, false).await,
        implicit,
    ))
}

#[cfg(test)]
mod tests {
    use super::validate_redirect_uri;

    #[test]
    fn loopback_redirect_uris_ignore_only_the_port() {
        let allowed = [
            "http://127.0.0.1/callback".to_owned(),
            "http://[::1]/callback".to_owned(),
        ];
        assert!(validate_redirect_uri("http://127.0.0.1:8123/callback", &allowed));
        assert!(validate_redirect_uri("http://127.0.0.1/callback", &allowed));
        assert!(validate_redirect_uri("http://[::1]:9000/callback", &allowed));
        assert!(!validate_redirect_uri("http://127.0.0.1:8123/other", &allowed));
    }

    #[test]
    fn loopback_redirect_uris_with_user_info_point_elsewhere() {
        let allowed = [
            "http://127.0.0.1/callback".to_owned(),
            "http://[::1]/callback".to_owned(),
        ];
        assert!(!validate_redirect_uri(
            "http://127.0.0.1:80@attacker.test/callback",
            &allowed
        ));
        assert!(!validate_redirect_uri(
            "http://127.0.0.1:@attacker.test/callback",
            &allowed
        ));
        assert!(!validate_redirect_uri(
            "http://[::1]:80@attacker.test/callback",
            &allowed
        ));
        assert!(!validate_redirect_uri(
            "http://127.0.0.1.attacker.test/callback",
            &allowed
        ));
        assert!(!validate_redirect_uri(
            "http://127.0.0.1:8080/callback/../x",
            &["http://127.0.0.1/callback".to_owned()]
        ));
    }

    #[test]
    fn other_redirect_uris_match_exactly() {
        let allowed = ["https://third.party/callback".to_owned()];
        assert!(validate_redirect_uri("https://third.party/callback", &allowed));
        assert!(!validate_redirect_uri("https://third.party:443/callback", &allowed));
        assert!(!validate_redirect_uri("https://third.party/callback?x=1", &allowed));
    }
}
