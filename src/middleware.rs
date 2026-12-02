//! The scope middleware: `CheckToken` (`scopes`), `CheckTokenForAnyScope` (`scope`) and
//! `EnsureClientIsResourceOwner`.

use laravel::http::{Next, Request, Response, middleware};

use crate::error::MissingScopeException;
use crate::guard::{AccessToken, current_access_token, validate_authenticated_request};

/// The scopes a route requires.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scopes(pub Vec<String>);

impl<S: Into<String>, const N: usize> From<[S; N]> for Scopes {
    fn from(scopes: [S; N]) -> Self {
        Self(scopes.into_iter().map(Into::into).collect())
    }
}

/// `ValidateToken::validateToken()`: the authenticated user's token, or the request's bearer token.
async fn validate_token(request: &Request) -> laravel::Result<AccessToken> {
    if let Some(token) = current_access_token() {
        return Ok(token);
    }
    if let Ok(acting) = laravel::resolve::<crate::testing::ActingAs>().await
        && let Some(token) = acting.token()
    {
        return Ok(token);
    }
    validate_authenticated_request(request)
        .await
        .map_err(|_| laravel_http::auth::unauthenticated())
}

fn missing(scopes: Vec<String>) -> laravel::Error {
    laravel::Error::new(403, MissingScopeException { scopes })
}

/// Requires every scope: `CheckToken`, the `scopes` middleware.
///
/// ```ignore
/// route.get("/orders", orders::index).middleware(laravel_passport::check_token(Scopes::from(["check-status", "place-orders"])));
/// ```
#[middleware]
pub async fn check_token(request: Request, next: Next, scopes: Scopes) -> laravel::Result<Response> {
    let token = validate_token(&request).await?;
    for scope in &scopes.0 {
        if token.cant(scope) {
            return Err(missing(vec![scope.clone()]));
        }
    }
    Ok(next.run(request).await)
}

/// Requires any of the scopes: `CheckTokenForAnyScope`, the `scope` middleware.
#[middleware]
pub async fn check_token_for_any_scope(request: Request, next: Next, scopes: Scopes) -> laravel::Result<Response> {
    let token = validate_token(&request).await?;
    if scopes.0.iter().any(|scope| token.can(scope)) {
        return Ok(next.run(request).await);
    }
    Err(missing(scopes.0))
}

/// Requires a client credentials token (no user) with every scope: `EnsureClientIsResourceOwner`.
#[middleware]
pub async fn ensure_client_is_resource_owner(
    request: Request,
    next: Next,
    scopes: Scopes,
) -> laravel::Result<Response> {
    let token = validate_token(&request).await?;
    if let AccessToken::Bearer {
        oauth_user_id: Some(user),
        oauth_client_id,
        ..
    } = &token
        && Some(user) != oauth_client_id.as_ref()
    {
        return Err(laravel_http::auth::unauthenticated());
    }
    for scope in &scopes.0 {
        if token.cant(scope) {
            return Err(missing(vec![scope.clone()]));
        }
    }
    Ok(next.run(request).await)
}
