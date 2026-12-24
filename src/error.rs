//! `OAuthServerException`: league/oauth2-server's error, with the same codes, types, messages
//! and hints, and Passport's exceptions.

use std::fmt;

use laravel::http::{IntoResponse, Response};
use serde_json::{Map, Value};

/// An OAuth 2.0 error: league/oauth2-server's `OAuthServerException`, which Passport turns into
/// its JSON response or redirect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthServerException {
    /// The message: `getMessage()`, the `error_description`.
    pub message: String,
    /// The numeric code: `getCode()`.
    pub code: u16,
    /// The error type, such as `invalid_request`: `getErrorType()`.
    pub error_type: String,
    /// The HTTP status: `getHttpStatusCode()`.
    pub http_status_code: u16,
    /// The hint: `getHint()`.
    pub hint: Option<String>,
    /// Where to send the error instead of a JSON response: `getRedirectUri()`.
    pub redirect_uri: Option<String>,
    /// Whether the redirect puts the error in the fragment, as the implicit grant does.
    pub use_fragment: bool,
    /// The `WWW-Authenticate` header of an `invalid_client` error, when the request had an
    /// `Authorization` header.
    pub www_authenticate: Option<String>,
    /// Extra payload fields.
    pub extra: Map<String, Value>,
    /// A `state` first in the payload, as Passport's `loginRequired()` and `consentRequired()`
    /// put it.
    pub state: Option<Option<String>>,
}

impl fmt::Display for OAuthServerException {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for OAuthServerException {}

impl OAuthServerException {
    /// A new error.
    #[must_use]
    pub fn new(
        message: impl Into<String>,
        code: u16,
        error_type: impl Into<String>,
        http_status_code: u16,
        hint: Option<String>,
        redirect_uri: Option<String>,
    ) -> Self {
        Self {
            message: message.into(),
            code,
            error_type: error_type.into(),
            http_status_code,
            hint,
            redirect_uri,
            use_fragment: false,
            www_authenticate: None,
            extra: Map::new(),
            state: None,
        }
    }

    /// `unsupportedGrantType()`.
    #[must_use]
    pub fn unsupported_grant_type() -> Self {
        Self::new(
            "The authorization grant type is not supported by the authorization server.",
            2,
            "unsupported_grant_type",
            400,
            Some("Check that all required parameters have been provided".to_owned()),
            None,
        )
    }

    /// `invalidRequest()`.
    #[must_use]
    pub fn invalid_request(parameter: &str, hint: Option<String>) -> Self {
        Self::new(
            "The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed.",
            3,
            "invalid_request",
            400,
            Some(hint.unwrap_or_else(|| format!("Check the `{parameter}` parameter"))),
            None,
        )
    }

    /// `invalidClient()`. `authorization` is the request's `Authorization` header.
    #[must_use]
    pub fn invalid_client(authorization: Option<&str>) -> Self {
        let mut error = Self::new("Client authentication failed", 4, "invalid_client", 401, None, None);
        if let Some(header) = authorization.filter(|header| !header.is_empty()) {
            let scheme = if header.starts_with("Bearer") {
                "Bearer"
            } else {
                "Basic"
            };
            error.www_authenticate = Some(format!("{scheme} realm=\"OAuth\""));
        }
        error
    }

    /// `invalidScope()`.
    #[must_use]
    pub fn invalid_scope(scope: &str, redirect_uri: Option<String>) -> Self {
        let hint = if scope.is_empty() {
            "Specify a scope in the request or set a default scope".to_owned()
        } else {
            format!("Check the `{}` scope", html_escape(scope))
        };
        Self::new(
            "The requested scope is invalid, unknown, or malformed",
            5,
            "invalid_scope",
            400,
            Some(hint),
            redirect_uri,
        )
    }

    /// `invalidCredentials()`.
    #[must_use]
    pub fn invalid_credentials() -> Self {
        Self::new(
            "The user credentials were incorrect.",
            6,
            "invalid_grant",
            400,
            None,
            None,
        )
    }

    /// `serverError()`.
    #[must_use]
    pub fn server_error(hint: &str) -> Self {
        Self::new(
            format!(
                "The authorization server encountered an unexpected condition which prevented it from fulfilling the request: {hint}"
            ),
            7,
            "server_error",
            500,
            None,
            None,
        )
    }

    /// A `server_error` for a failure the client can't act on, such as a failed query or an
    /// unreadable key. The failure is reported and kept out of the response: PHP leaves these to
    /// Laravel's exception handler, whose 500 doesn't describe them outside debug mode.
    #[must_use]
    pub(crate) fn unexpected(error: impl Into<laravel::Error>) -> Self {
        laravel::report(error);
        Self::new(
            "The authorization server encountered an unexpected condition which prevented it from fulfilling the request.",
            7,
            "server_error",
            500,
            None,
            None,
        )
    }

    /// `invalidRefreshToken()`.
    #[must_use]
    pub fn invalid_refresh_token(hint: Option<String>) -> Self {
        Self::new("The refresh token is invalid.", 8, "invalid_grant", 400, hint, None)
    }

    /// `accessDenied()`.
    #[must_use]
    pub fn access_denied(hint: Option<String>, redirect_uri: Option<String>) -> Self {
        Self::new(
            "The resource owner or authorization server denied the request.",
            9,
            "access_denied",
            401,
            hint,
            redirect_uri,
        )
    }

    /// `invalidGrant()`.
    #[must_use]
    pub fn invalid_grant(hint: &str) -> Self {
        Self::new(
            "The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client.",
            10,
            "invalid_grant",
            400,
            Some(hint.to_owned()),
            None,
        )
    }

    /// `expiredToken()`.
    #[must_use]
    pub fn expired_token(hint: Option<String>) -> Self {
        Self::new(
            "The `device_code` has expired and the device authorization session has concluded.",
            11,
            "expired_token",
            400,
            hint,
            None,
        )
    }

    /// `authorizationPending()`.
    #[must_use]
    pub fn authorization_pending(hint: &str) -> Self {
        Self::new(
            "The authorization request is still pending as the end user hasn't yet completed the user interaction steps. The client SHOULD repeat the Access Token Request to the token endpoint",
            12,
            "authorization_pending",
            400,
            Some(hint.to_owned()),
            None,
        )
    }

    /// `slowDown()`.
    #[must_use]
    pub fn slow_down(hint: &str) -> Self {
        Self::new(
            "The authorization request is still pending and polling should continue, but the interval MUST be increased by 5 seconds for this and all subsequent requests.",
            13,
            "slow_down",
            400,
            Some(hint.to_owned()),
            None,
        )
    }

    /// `unauthorizedClient()`.
    #[must_use]
    pub fn unauthorized_client(hint: Option<String>) -> Self {
        Self::new(
            "The authenticated client is not authorized to use this authorization grant type.",
            14,
            "unauthorized_client",
            400,
            hint,
            None,
        )
    }

    /// Sends the error to `redirect_uri` instead of as JSON, in the query or the fragment.
    #[must_use]
    pub fn with_redirect(mut self, redirect_uri: Option<String>, use_fragment: bool) -> Self {
        self.redirect_uri = redirect_uri;
        self.use_fragment = use_fragment;
        self
    }

    /// The JSON payload: `getPayload()`, `error`, `error_description` and the hint.
    #[must_use]
    pub fn payload(&self) -> Map<String, Value> {
        let mut payload = Map::new();
        if let Some(state) = &self.state {
            payload.insert("state".to_owned(), state.clone().map_or(Value::Null, Value::String));
        }
        payload.insert("error".to_owned(), Value::String(self.error_type.clone()));
        payload.insert("error_description".to_owned(), Value::String(self.message.clone()));
        if let Some(hint) = &self.hint {
            payload.insert("hint".to_owned(), Value::String(hint.clone()));
        }
        payload.extend(self.extra.clone());
        payload
    }

    /// Whether the error redirects: `hasRedirect()`.
    #[must_use]
    pub fn has_redirect(&self) -> bool {
        self.redirect_uri.is_some()
    }

    /// The response: `generateHttpResponse()`, a redirect with the payload or JSON with the status.
    pub fn generate_http_response(&self) -> Response {
        let payload = self.payload();
        if let Some(redirect_uri) = &self.redirect_uri {
            let separator = if self.use_fragment {
                if redirect_uri.contains('#') { '&' } else { '#' }
            } else if redirect_uri.contains('?') {
                '&'
            } else {
                '?'
            };
            let query = crate::support::http_build_query(&payload);
            let location = format!("{redirect_uri}{separator}{query}");
            return laravel::http::Redirect::to(location).into_response();
        }
        let body = serde_json::to_string(&payload).unwrap_or_else(|_| "JSON encoding of payload failed".to_owned());
        let mut response = Response::new(body).with_status(self.http_status_code);
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        );
        if let Some(value) = &self.www_authenticate
            && let Ok(value) = http::HeaderValue::from_str(value)
        {
            response.headers_mut().insert(http::header::WWW_AUTHENTICATE, value);
        }
        response
    }
}

impl IntoResponse for OAuthServerException {
    fn into_response(self) -> Response {
        self.generate_http_response()
    }
}

/// PHP's `htmlspecialchars($value, ENT_QUOTES, 'UTF-8', false)`.
fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('\'', "&#039;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The token lacks a scope a route requires: Passport's `MissingScopeException`, a `403`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Invalid scope(s) provided.")]
pub struct MissingScopeException {
    /// The scopes that were required.
    pub scopes: Vec<String>,
}

/// The authorization request in the session doesn't match the approval: Passport's
/// `InvalidAuthTokenException`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("The provided auth token for the request is different from the session auth token.")]
pub struct InvalidAuthTokenException;
