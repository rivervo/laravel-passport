//! Passport's routes and controllers: `routes/web.php`, `AccessTokenController`,
//! `TransientTokenController` and the JSON API controllers.

use laravel::auth::{Auth, Authenticatable};
use laravel::http::{IntoResponse, Json, Request, Response};
use laravel::model::Model;
use laravel::routing::{Params, Router};
use serde_json::{Map, Value, json};

use crate::clients::{ClientRepository, Owner};
use crate::config;
use crate::has_api_tokens::HasApiTokens;
use crate::models::{Client, Token};
use crate::server::{TokenRequest, respond_to_access_token_request};

/// The parameters and `Authorization` header of a token request.
pub(crate) fn token_request(request: &Request) -> laravel::Result<TokenRequest> {
    let params: Map<String, Value> = request.parse()?;
    Ok(TokenRequest {
        params,
        authorization: request.header("authorization").map(str::to_owned),
    })
}

/// `POST /oauth/token`: `AccessTokenController::issueToken()`.
///
/// # Errors
///
/// Fails when the body can't be read.
pub async fn issue_token(request: Request) -> laravel::Result<Response> {
    let token_request = token_request(&request)?;
    Ok(match respond_to_access_token_request(&token_request).await {
        Ok(response) => response.into_http(),
        Err(error) => error.generate_http_response(),
    })
}

/// `POST /oauth/token/refresh`: `TransientTokenController::refresh()`, a fresh `laravel_token`.
///
/// # Errors
///
/// Fails with a `401` for a guest.
pub async fn refresh_transient_token<U: Authenticatable>(auth: Auth<U>, request: Request) -> laravel::Result<Response> {
    let user = auth.user().await?.ok_or_else(laravel_http::auth::unauthenticated)?;
    let csrf = laravel::session::csrf_token()?;
    let expiration = laravel::now().timestamp().as_second() + 120 * 60;
    let key = crate::guard::token_encryption_key(&request);
    let value = crate::guard::api_token_cookie_value(
        &serde_json::to_value(user.auth_id()).unwrap_or(Value::Null),
        &csrf,
        expiration,
        &key,
    );
    let mut response = Response::new("Refreshed.");
    let cookie = format!(
        "{}={value}; Max-Age=7200; Path=/; HttpOnly; SameSite=Lax",
        config::current().cookie
    );
    if let Ok(header) = http::HeaderValue::from_str(&cookie) {
        response.headers_mut().append(http::header::SET_COOKIE, header);
    }
    Ok(response)
}

fn user_key<U: Authenticatable>(user: &U) -> i64 {
    match serde_json::to_value(user.auth_id()).unwrap_or(Value::Null) {
        Value::Number(number) => number.as_i64().unwrap_or_default(),
        Value::String(text) => text.parse().unwrap_or_default(),
        _ => 0,
    }
}

async fn current_user<U: Authenticatable>(auth: &Auth<U>) -> laravel::Result<U> {
    auth.user().await?.ok_or_else(laravel_http::auth::unauthenticated)
}

/// `GET /oauth/clients`: `ClientController::forUser()`.
///
/// # Errors
///
/// Fails with a `401` for a guest.
pub async fn clients_for_user<U: Authenticatable + Model>(auth: Auth<U>) -> laravel::Result<Json<Vec<Client>>> {
    let user = current_user(&auth).await?;
    Ok(Json(ClientRepository.for_user(&Owner::of::<U>(user_key(&user))).await?))
}

#[laravel::input]
#[validate(authenticated)]
struct StoreClient {
    #[validate(required, max_length(255))]
    name: String,
    #[validate(required)]
    redirect: String,
    confidential: Option<bool>,
}

#[laravel::input]
#[validate(authenticated)]
struct UpdateClient {
    #[validate(required, max_length(255))]
    name: String,
    #[validate(required)]
    redirect: String,
}

/// `RedirectRule`: each comma separated URI must be a URL.
fn redirect_uris(redirect: &str) -> laravel::Result<Vec<String>> {
    let uris: Vec<String> = redirect.split(',').map(str::to_owned).collect();
    for uri in &uris {
        let valid = uri
            .split_once("://")
            .is_some_and(|(scheme, rest)| !scheme.is_empty() && !rest.is_empty());
        if !valid {
            return Err(laravel::validation::InvalidInput::new()
                .with("redirect", "The redirect must be a valid URL.")
                .into());
        }
    }
    Ok(uris)
}

/// `POST /oauth/clients`: `ClientController::store()`, an authorization code client.
///
/// # Errors
///
/// Fails with a validation error or a `401`.
pub async fn store_client<U: Authenticatable + Model>(auth: Auth<U>, request: Request) -> laravel::Result<Json<Value>> {
    let user = current_user(&auth).await?;
    let input: StoreClient = request.validate().await?;
    let uris = redirect_uris(&input.redirect)?;
    let confidential = input.confidential.unwrap_or(true);
    let owner = Owner::of::<U>(user_key(&user));
    let new = ClientRepository
        .create_authorization_code_grant_client(&input.name, &uris, confidential, Some(&owner), false)
        .await?;
    let mut value = serde_json::to_value(&new.client).unwrap_or(Value::Null);
    if confidential && let Value::Object(map) = &mut value {
        map.insert("plain_secret".to_owned(), json!(new.plain_secret));
    }
    Ok(Json(value))
}

/// `PUT /oauth/clients/{client_id}`: `ClientController::update()`.
///
/// # Errors
///
/// Fails with a validation error or a `401`.
pub async fn update_client<U: Authenticatable + Model>(
    auth: Auth<U>,
    Params(client_id): Params<String>,
    request: Request,
) -> laravel::Result<Response> {
    let user = current_user(&auth).await?;
    let Some(mut client) = ClientRepository
        .find_for_user(&client_id, &Owner::of::<U>(user_key(&user)))
        .await?
    else {
        return Ok(Response::new("").with_status(404));
    };
    let input: UpdateClient = request.validate().await?;
    let uris = redirect_uris(&input.redirect)?;
    ClientRepository.update(&mut client, &input.name, &uris).await?;
    Ok(Json(client).into_response())
}

/// `DELETE /oauth/clients/{client_id}`: `ClientController::destroy()`.
///
/// # Errors
///
/// Fails with a `401` for a guest.
pub async fn destroy_client<U: Authenticatable + Model>(
    auth: Auth<U>,
    Params(client_id): Params<String>,
) -> laravel::Result<Response> {
    let user = current_user(&auth).await?;
    let Some(mut client) = ClientRepository
        .find_for_user(&client_id, &Owner::of::<U>(user_key(&user)))
        .await?
    else {
        return Ok(Response::new("").with_status(404));
    };
    ClientRepository.delete(&mut client).await?;
    Ok(Response::new("").with_status(204))
}

/// `GET /oauth/scopes`: `ScopeController::all()`.
pub async fn scopes() -> Json<Vec<crate::Scope>> {
    Json(config::current().all_scopes())
}

async fn tokens_with_clients<U: HasApiTokens>(user: &U) -> laravel::Result<Vec<(Token, Client)>> {
    let mut pairs = Vec::new();
    for token in user.tokens().await? {
        if let Some(client) = token.client().await? {
            pairs.push((token, client));
        }
    }
    Ok(pairs)
}

fn with_client(token: &Token, client: &Client) -> Value {
    let mut value = serde_json::to_value(token).unwrap_or(Value::Null);
    if let Value::Object(map) = &mut value {
        map.insert("scopes".to_owned(), json!(token.scope_list()));
        map.insert("client".to_owned(), serde_json::to_value(client).unwrap_or(Value::Null));
    }
    value
}

/// `GET /oauth/tokens`: `AuthorizedAccessTokenController::forUser()`, tokens of third party clients.
///
/// # Errors
///
/// Fails with a `401` for a guest.
pub async fn tokens_for_user<U: HasApiTokens>(auth: Auth<U>) -> laravel::Result<Json<Vec<Value>>> {
    let user = current_user(&auth).await?;
    let tokens = tokens_with_clients(&user)
        .await?
        .into_iter()
        .filter(|(_, client)| !client.revoked && !client.first_party())
        .map(|(token, client)| with_client(&token, &client))
        .collect();
    Ok(Json(tokens))
}

async fn find_token_for_user<U: HasApiTokens>(user: &U, token_id: &str) -> laravel::Result<Option<Token>> {
    Ok(user.tokens().await?.into_iter().find(|token| token.id == token_id))
}

/// `DELETE /oauth/tokens/{token_id}`: `AuthorizedAccessTokenController::destroy()`.
///
/// # Errors
///
/// Fails with a `401` for a guest.
pub async fn destroy_token<U: HasApiTokens>(
    auth: Auth<U>,
    Params(token_id): Params<String>,
) -> laravel::Result<Response> {
    let user = current_user(&auth).await?;
    let Some(mut token) = find_token_for_user(&user, &token_id).await? else {
        return Ok(Response::new("").with_status(404));
    };
    token.revoke().await?;
    if let Some(mut refresh) = token.refresh_token().await? {
        refresh.revoke().await?;
    }
    Ok(Response::new("").with_status(204))
}

/// `GET /oauth/personal-access-tokens`: `PersonalAccessTokenController::forUser()`.
///
/// # Errors
///
/// Fails with a `401` for a guest.
pub async fn personal_tokens_for_user<U: HasApiTokens>(auth: Auth<U>) -> laravel::Result<Json<Vec<Value>>> {
    let user = current_user(&auth).await?;
    let tokens = tokens_with_clients(&user)
        .await?
        .into_iter()
        .filter(|(_, client)| !client.revoked && client.has_grant_type("personal_access"))
        .map(|(token, client)| with_client(&token, &client))
        .collect();
    Ok(Json(tokens))
}

#[laravel::input]
#[validate(authenticated)]
struct StorePersonalToken {
    #[validate(required, max_length(255))]
    name: String,
    scopes: Option<Vec<String>>,
}

/// `POST /oauth/personal-access-tokens`: `PersonalAccessTokenController::store()`.
///
/// # Errors
///
/// Fails with a validation error or a `401`.
pub async fn store_personal_token<U: HasApiTokens>(
    auth: Auth<U>,
    request: Request,
) -> laravel::Result<Json<crate::PersonalAccessTokenResult>> {
    let user = current_user(&auth).await?;
    let input: StorePersonalToken = request.validate().await?;
    let scopes = input.scopes.unwrap_or_default();
    let config = config::current();
    if scopes.iter().any(|scope| !config.scopes.contains_key(scope)) {
        return Err(laravel::validation::InvalidInput::new()
            .with("scopes", "The selected scopes is invalid.")
            .into());
    }
    let scopes: Vec<&str> = scopes.iter().map(String::as_str).collect();
    Ok(Json(user.create_token(&input.name, &scopes).await?))
}

/// `DELETE /oauth/personal-access-tokens/{token_id}`: `PersonalAccessTokenController::destroy()`.
///
/// # Errors
///
/// Fails with a `401` for a guest.
pub async fn destroy_personal_token<U: HasApiTokens>(
    auth: Auth<U>,
    Params(token_id): Params<String>,
) -> laravel::Result<Response> {
    let user = current_user(&auth).await?;
    let Some(mut token) = find_token_for_user(&user, &token_id).await? else {
        return Ok(Response::new("").with_status(404));
    };
    token.revoke().await?;
    Ok(Response::new("").with_status(204))
}

/// Registers Passport's routes under `/oauth` for the user model `U`: `routes/web.php`.
///
/// ```ignore
/// .with_routing(|routing, _| {
///     laravel_passport::routes::<User>(routing);
/// })
/// ```
pub fn routes<U: HasApiTokens>(router: &mut Router) {
    routes_with::<U>(router, &config::current());
}

/// [`routes`] with the given settings, as the service provider registers them.
pub fn routes_with<U: HasApiTokens>(router: &mut Router, config: &crate::PassportConfig) {
    let config = config.clone();
    router.prefix("/oauth").group(|route| {
        route.post("/token", issue_token);
        route.get("/authorize", crate::authorize::authorize::<U>);
        if config.device_code_grant_enabled {
            route.get("/device", crate::device::user_code);
            route.post("/device/code", crate::device::device_code);
        }
        route.middleware(laravel::auth::Authenticate).group(|route| {
            route.post("/token/refresh", refresh_transient_token::<U>);
            route.post("/authorize", crate::authorize::approve);
            route.delete("/authorize", crate::authorize::deny);
            if config.device_code_grant_enabled {
                route.get("/device/authorize", crate::device::authorize::<U>);
                route.post("/device/authorize", crate::device::approve);
                route.delete("/device/authorize", crate::device::deny);
            }
            if config.registers_json_api_routes {
                route.get("/tokens", tokens_for_user::<U>);
                route.delete("/tokens/{token_id}", destroy_token::<U>);
                route.get("/clients", clients_for_user::<U>);
                route.post("/clients", store_client::<U>);
                route.put("/clients/{client_id}", update_client::<U>);
                route.delete("/clients/{client_id}", destroy_client::<U>);
                route.get("/scopes", scopes);
                route.get("/personal-access-tokens", personal_tokens_for_user::<U>);
                route.post("/personal-access-tokens", store_personal_token::<U>);
                route.delete("/personal-access-tokens/{token_id}", destroy_personal_token::<U>);
            }
        });
    });
}
