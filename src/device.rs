//! The device authorization grant: league/oauth2-server's `DeviceCodeGrant` and Passport's device
//! controllers.

use laravel::auth::{Auth, Authenticatable};
use laravel::http::{IntoResponse, Redirect, Request, Response};
use laravel::model::create;
use laravel::session::Session;
use laravel::time::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::config::{self, PassportConfig};
use crate::error::{InvalidAuthTokenException, OAuthServerException};
use crate::models::{DeviceCode, to_json_list};
use crate::server::{
    CODE_TTL, TokenRequest, TokenResponse, bearer_response, client_or_fail, finalize_scopes, issue_access_token,
    validate_scopes,
};
use crate::support::{basic_auth_credentials, generate_unique_identifier, parse_param};

/// Seconds between polls: the grant's `retryInterval`.
const RETRY_INTERVAL: i64 = 5;

/// The device authorization response: `DeviceCodeResponse`, with `interval`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCodeResponse {
    /// The device code the device polls with.
    pub device_code: String,
    /// The code the user enters.
    pub user_code: String,
    /// Where the user enters it: `/oauth/device`.
    pub verification_uri: String,
    /// Seconds until the codes expire.
    pub expires_in: i64,
    /// Seconds between polls.
    pub interval: i64,
}

/// `generateUserCode()`: 8 characters from `BCDFGHJKLMNPQRSTVWXZ`.
fn generate_user_code() -> String {
    const CHARACTERS: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
    // `random_int(0, 19)`: bytes of 240 and up are skipped so every character is equally likely.
    let mut code = String::with_capacity(8);
    while code.len() < 8 {
        let mut byte = [0u8; 1];
        getrandom::fill(&mut byte).expect("random bytes");
        if usize::from(byte[0]) < 240 {
            code.push(CHARACTERS[usize::from(byte[0]) % CHARACTERS.len()] as char);
        }
    }
    code
}

/// `POST /oauth/device/code`: `DeviceCodeGrant::respondToDeviceAuthorizationRequest()`.
///
/// # Errors
///
/// Fails with the grant's [`OAuthServerException`].
pub async fn respond_to_device_authorization_request(
    request: &TokenRequest,
) -> Result<DeviceCodeResponse, OAuthServerException> {
    let config = config::current();
    let (basic_user, _) = basic_auth_credentials(request.authorization.as_deref());
    let client_id = parse_param(&request.params, "client_id", basic_user.as_deref())
        .ok_or_else(|| OAuthServerException::invalid_request("client_id", None))?;
    let client = client_or_fail(
        &client_id,
        "urn:ietf:params:oauth:grant-type:device_code",
        request.authorization.as_deref(),
    )
    .await?;
    let scopes = validate_scopes(
        parse_param(&request.params, "scope", Some(&config.default_scope)).as_deref(),
        None,
    )?;
    let expires_at = laravel::now()
        .timestamp()
        .checked_add(SignedDuration::from_secs(CODE_TTL))
        .map_err(OAuthServerException::unexpected)?;
    let id = generate_unique_identifier();
    let user_code = generate_user_code();
    create!(DeviceCode {
        id: id.clone(),
        user_id: None,
        client_id: client.id,
        user_code: user_code.clone(),
        scopes: to_json_list(&scopes),
        revoked: false,
        user_approved_at: None,
        last_polled_at: None,
        expires_at: Some(expires_at),
    })
    .await
    .map_err(OAuthServerException::unexpected)?;
    Ok(DeviceCodeResponse {
        device_code: id,
        user_code,
        verification_uri: laravel::url::to("/oauth/device"),
        expires_in: expires_at.as_second() - laravel::now().timestamp().as_second(),
        interval: RETRY_INTERVAL,
    })
}

/// `DeviceCodeGrant::respondToAccessTokenRequest()`.
pub(crate) async fn device_code_grant(
    request: &TokenRequest,
    config: &PassportConfig,
) -> Result<TokenResponse, OAuthServerException> {
    let grant = "urn:ietf:params:oauth:grant-type:device_code";
    let (basic_user, basic_password) = basic_auth_credentials(request.authorization.as_deref());
    let client_id = parse_param(&request.params, "client_id", basic_user.as_deref())
        .ok_or_else(|| OAuthServerException::invalid_request("client_id", None))?;
    let client_secret = parse_param(&request.params, "client_secret", basic_password.as_deref()).unwrap_or_default();
    let client = client_or_fail(&client_id, grant, request.authorization.as_deref()).await?;
    if client.confidential() {
        if client_secret.is_empty() {
            return Err(OAuthServerException::invalid_request("client_secret", None));
        }
        if !laravel::hash::check(&client_secret, client.secret.as_deref().unwrap_or_default()).await {
            return Err(OAuthServerException::invalid_client(request.authorization.as_deref()));
        }
    }

    let device_code = parse_param(&request.params, "device_code", None)
        .ok_or_else(|| OAuthServerException::invalid_request("device_code", None))?;
    let Some(mut code) = DeviceCode::query()
        .filter(DeviceCode::id.eq(device_code.clone()))
        .filter(DeviceCode::revoked.eq(false))
        .first()
        .await
        .map_err(OAuthServerException::unexpected)?
    else {
        return Err(OAuthServerException::invalid_grant(""));
    };
    let now = laravel::now().timestamp();
    if code.expires_at.is_some_and(|expires_at| now > expires_at) {
        return Err(OAuthServerException::expired_token(Some("device_code".to_owned())));
    }
    if code.client_id != client.id {
        return Err(OAuthServerException::invalid_request(
            "device_code",
            Some("Device code was not issued to this client".to_owned()),
        ));
    }

    let Some(user_id) = code.user_id else {
        let too_soon = code
            .last_polled_at
            .is_some_and(|last| last.as_second() + RETRY_INTERVAL > now.as_second());
        laravel::model::update!(code {
            last_polled_at: Some(now)
        })
        .await
        .map_err(OAuthServerException::unexpected)?;
        if too_soon {
            return Err(OAuthServerException::slow_down(""));
        }
        return Err(OAuthServerException::authorization_pending(""));
    };
    if code.user_approved_at.is_none() {
        return Err(OAuthServerException::access_denied(None, None));
    }

    let scopes = finalize_scopes(code.scope_list(), grant, &client);
    // `revokeDeviceCode()`, only when the code wasn't revoked yet, so two concurrent polls can't
    // both get tokens for the same code. It runs in one transaction with issuing the tokens: league
    // revokes the code after issuing them, so a failure leaves the code usable, and statements in a
    // transaction aren't run again after a lost connection.
    let response = laravel::db::transaction(async |_| {
        let claimed = DeviceCode::query()
            .filter(DeviceCode::id.eq(code.id.clone()))
            .filter(DeviceCode::revoked.eq(false))
            .update()
            .revoked(true)
            .await?;
        if claimed == 0 {
            return Ok(None);
        }
        let token = issue_access_token(config.tokens_expire_in, &client, Some(user_id.to_string()), scopes).await?;
        let refresh = crate::server::issue_refresh_token(&token, &client, config).await?;
        bearer_response(&token, refresh).map(Some)
    })
    .await
    .map_err(OAuthServerException::unexpected)?;
    response.ok_or_else(|| OAuthServerException::invalid_grant(""))
}

fn json_response<T: Serialize>(value: &T) -> Response {
    let mut response = Response::new(serde_json::to_string(value).unwrap_or_default());
    let headers = response.headers_mut();
    headers.insert(http::header::PRAGMA, http::HeaderValue::from_static("no-cache"));
    headers.insert(http::header::CACHE_CONTROL, http::HeaderValue::from_static("no-store"));
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json; charset=UTF-8"),
    );
    response
}

/// `POST /oauth/device/code`: `DeviceCodeController`.
///
/// # Errors
///
/// Fails when the body can't be read.
pub async fn device_code(request: Request) -> laravel::Result<Response> {
    let token_request = crate::http::token_request(&request)?;
    Ok(match respond_to_device_authorization_request(&token_request).await {
        Ok(response) => json_response(&response),
        Err(error) => error.generate_http_response(),
    })
}

fn user_code_param(request: &Request) -> Option<String> {
    let query = request.uri().query()?;
    form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == "user_code")
        .map(|(_, value)| value.into_owned())
        .filter(|value| !value.is_empty())
}

/// `GET /oauth/device`: `DeviceUserCodeController`, the page where the user enters the code.
///
/// # Errors
///
/// Fails when the user code view isn't set.
pub async fn user_code(request: Request) -> laravel::Result<Response> {
    if let Some(user_code) = user_code_param(&request) {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("user_code", &user_code)
            .finish();
        return Ok(Redirect::to(format!("/oauth/device/authorize?{query}")).into_response());
    }
    let view = config::current().device_user_code_view.ok_or_else(|| {
        laravel::Error::msg(
            "Passport's device user code view isn't set: call PassportServiceProvider::device_user_code_view",
        )
    })?;
    Ok(laravel::view::view(view, json!({ "request": {} })).into_response())
}

/// The device code waiting for approval in the session.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionDeviceCode {
    id: String,
    user_id: String,
}

/// `GET /oauth/device/authorize`: `DeviceAuthorizationController`, the consent page.
///
/// # Errors
///
/// Fails when the view isn't set or a query fails.
pub async fn authorize<U: Authenticatable>(
    auth: Auth<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let Some(user_code) = user_code_param(&request) else {
        return Ok(Redirect::to("/oauth/device").into_response());
    };
    let code = DeviceCode::query()
        .filter(DeviceCode::user_code.eq(user_code.replace('-', "")))
        .filter(DeviceCode::user_id.is_null())
        .filter(DeviceCode::expires_at.gt(Some(laravel::now().timestamp())))
        .filter(DeviceCode::revoked.eq(false))
        .first()
        .await?;
    let Some(code) = code else {
        let mut errors = Map::new();
        errors.insert("user_code".to_owned(), Value::String("Incorrect code.".to_owned()));
        session.flash("errors", json!({ "user_code": ["Incorrect code."] }));
        session.flash("_old_input", json!({ "user_code": user_code }));
        return Ok(Redirect::to("/oauth/device").into_response());
    };
    let user = auth.user().await?.ok_or_else(laravel_http::auth::unauthenticated)?;
    let user_id = match serde_json::to_value(user.auth_id()).unwrap_or(Value::Null) {
        Value::String(id) => id,
        other => other.to_string(),
    };
    let mut scopes = code.scope_list();
    scopes.dedup();
    let scopes = config::current().scopes_for(&scopes);
    let client = crate::server::active_client(code.client_id).await?;
    let auth_token = laravel::str::random(40);
    session.put("authToken", &auth_token);
    session.put(
        "deviceCode",
        &SessionDeviceCode {
            id: code.id.clone(),
            user_id: user_id.clone(),
        },
    );
    let view = config::current().device_authorization_view.ok_or_else(|| {
        laravel::Error::msg(
            "Passport's device authorization view isn't set: call PassportServiceProvider::device_authorization_view",
        )
    })?;
    let data = json!({
        "client": client,
        "user": user_id,
        "scopes": scopes,
        "request": { "user_code": user_code },
        "authToken": auth_token,
        "auth_token": auth_token,
    });
    Ok(laravel::view::view(view, data).into_response())
}

/// `RetrievesDeviceCodeFromSession::getDeviceCodeFromSession()`.
fn device_code_from_session(session: &Session, request: &Request) -> laravel::Result<SessionDeviceCode> {
    // `$request->get('auth_token')`: the body's field, or else the query string's.
    let token = crate::query_input::input(request)?
        .get("auth_token")
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty())
        .map(str::to_owned);
    if token.is_none() || session.pull::<String>("authToken") != token {
        session.forget("authToken");
        session.forget("deviceCode");
        return Err(laravel::Error::new(403, InvalidAuthTokenException));
    }
    session
        .pull::<SessionDeviceCode>("deviceCode")
        .ok_or_else(|| laravel::Error::msg("Device code was not present in the session."))
}

/// `completeDeviceAuthorizationRequest()` and `DeviceCodeRepository::persistDeviceCode()`.
async fn complete(code: &SessionDeviceCode, approved: bool) -> laravel::Result<()> {
    let Some(mut device_code) = DeviceCode::query()
        .filter(DeviceCode::id.eq(code.id.clone()))
        .filter(DeviceCode::revoked.eq(false))
        .first()
        .await?
    else {
        return Err(laravel::Error::new(
            400,
            OAuthServerException::invalid_request("device_code", Some("Device code does not exist".to_owned())),
        ));
    };
    let approved_at = approved.then(|| laravel::now().timestamp());
    laravel::model::update!(device_code {
        user_id: code.user_id.parse::<i64>().ok(),
        user_approved_at: approved_at
    })
    .await?;
    Ok(())
}

/// `POST /oauth/device/authorize`: `ApproveDeviceAuthorizationController`.
///
/// # Errors
///
/// Fails with a `403` when the `auth_token` doesn't match the session's.
pub async fn approve(session: Session, request: Request) -> laravel::Result<Response> {
    let code = device_code_from_session(&session, &request)?;
    complete(&code, true).await?;
    Ok(Redirect::to("/oauth/device")
        .with("status", "authorization-approved")
        .into_response())
}

/// `DELETE /oauth/device/authorize`: `DenyDeviceAuthorizationController`.
///
/// # Errors
///
/// As [`approve`].
pub async fn deny(session: Session, request: Request) -> laravel::Result<Response> {
    let code = device_code_from_session(&session, &request)?;
    complete(&code, false).await?;
    Ok(Redirect::to("/oauth/device")
        .with("status", "authorization-denied")
        .into_response())
}
