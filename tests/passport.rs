//! A port of the PHP package's feature tests, where they map: the token endpoint and its grants,
//! the authorization and device flows, the guard, the scope middleware, the JSON API and the
//! commands.

use std::sync::OnceLock;

use laravel::auth::{Authenticatable, Authenticated, RememberToken};
use laravel::hash::PasswordHash;
use laravel::model::{self, create, model};
use laravel::routing::Params;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_passport::{
    ClientRepository, HasApiTokens, PassportConfig, PassportServiceProvider, Scopes, Token, check_token,
    check_token_for_any_scope,
};
use serde_json::{Value, json};

laravel::db::migrations!(fn test_migrations = "tests/database/migrations");

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl HasApiTokens for User {}

/// RSA keys for the tests, made once.
fn keys() -> &'static (String, String) {
    static KEYS: OnceLock<(String, String)> = OnceLock::new();
    KEYS.get_or_init(|| laravel_passport::keys::generate(2048).expect("keys"))
}

async fn log_in(auth: laravel::auth::Auth<User>, Params(id): Params<i64>) -> laravel::Result<&'static str> {
    let user = User::query().find_or_fail(id).await?;
    auth.login(&user).await?;
    Ok("logged in")
}

async fn me(user: Authenticated<User>) -> String {
    let token = user.token().map(|token| token.transient());
    // `user.token_can` is the method `#[derive(Authenticatable)]` adds, which reads the scopes
    // the guard gives Laravel; Passport's own must agree with it.
    let laravel = user.token_can("place-orders");
    assert_eq!(laravel, HasApiTokens::token_can(&*user, "place-orders"));
    format!("{} {:?} {laravel}", user.email, token)
}

/// SQLite in memory, or the database in `PASSPORT_TEST_DATABASE_URL`, such as a PostgreSQL one
/// (run with `--features postgres -- --test-threads=1`).
fn database_url() -> String {
    std::env::var("PASSPORT_TEST_DATABASE_URL").unwrap_or_else(|_| "sqlite::memory:".to_owned())
}

fn app() -> Application {
    let (private, public) = keys().clone();
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", database_url())
        .with_envs([
            ("APP_URL", "http://localhost"),
            ("APP_KEY", "base64:2fl+Ktvkfl+Fuz4Qp/A75G2RTiWVA/ZoKZvp6fiiM10="),
        ])
        .with_providers(|providers| {
            providers.add(
                PassportServiceProvider::new()
                    .user::<User>()
                    .tokens_can([("place-orders", "Place orders"), ("check-status", "Check order status")])
                    .enable_password_grant()
                    .enable_implicit_grant()
                    .with_json_api_routes()
                    .authorization_view("oauth.authorize")
                    .device_authorization_view("oauth.device_authorize")
                    .device_user_code_view("oauth.user_code"),
            );
        })
        .with_config(move |settings, _| {
            let passport = settings.section_mut::<PassportConfig>();
            passport.private_key = Some(private.clone());
            passport.public_key = Some(public.clone());
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/login/{id}", log_in);
                route
                    .get("/page", async || laravel::session::csrf_token())
                    .middleware(laravel_passport::CreateFreshApiToken::<User>::default());
            });
            routing.api(|route| {
                route
                    .middleware(laravel_passport::authenticate::<User>())
                    .group(|route| {
                        route.get("/me", me);
                        route
                            .get("/orders", async || "orders")
                            .middleware(check_token(Scopes::from(["place-orders"])));
                        route
                            .get("/status", async || "status")
                            .middleware(check_token_for_any_scope(Scopes::from([
                                "check-status",
                                "place-orders",
                            ])));
                    });
            });
        })
        .with_migrations(test_migrations())
        .refresh_database()
        .create()
}

/// An application that creates the `oauth_*` tables itself.
fn app_with_own_tables() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", database_url())
        .with_providers(|providers| {
            providers.add(PassportServiceProvider::new().ignore_migrations());
        })
        .with_migrations(test_migrations())
        .refresh_database()
        .create()
}

#[laravel::test(app = app_with_own_tables)]
async fn migrations_can_be_left_to_the_application(_app: Application) -> laravel::Result<()> {
    assert_eq!(laravel::db::table("users").count().await?, 0);
    assert!(laravel::db::table("oauth_clients").count().await.is_err());
    Ok(())
}

async fn user() -> User {
    create!(User {
        name: "Taylor",
        email: "taylor@laravel.com",
        password: "secret"
    })
    .await
    .expect("a user")
}

fn token_of(response: &laravel::testing::TestResponse) -> String {
    response.json()["access_token"]
        .as_str()
        .expect("an access token")
        .to_owned()
}

#[laravel::test(app = app)]
async fn client_credentials_grant(app: Application) -> laravel::Result<()> {
    let client = ClientRepository
        .create_client_credentials_grant_client("Machine")
        .await?;
    let response = app
        .post("/oauth/token")
        .form([
            ("grant_type", "client_credentials"),
            ("client_id", client.client.id.to_string().as_str()),
            ("client_secret", client.plain_secret.as_deref().unwrap()),
            ("scope", "check-status"),
        ])
        .await;
    response.assert_ok().assert_header("cache-control", "no-store");
    let body = response.json();
    assert_eq!(body["token_type"], "Bearer");
    assert!(body.get("refresh_token").is_none());
    let claims = laravel_passport::jwt::decode(&token_of(&response)).unwrap();
    assert_eq!(claims.sub, client.client.id.to_string());
    assert_eq!(claims.scopes, ["check-status"]);

    app.post("/oauth/token")
        .form([
            ("grant_type", "client_credentials"),
            ("client_id", client.client.id.to_string().as_str()),
            ("client_secret", "wrong"),
        ])
        .await
        .assert_status(401)
        .assert_json(json!({ "error": "invalid_client", "error_description": "Client authentication failed" }));
    app.post("/oauth/token")
        .form([("grant_type", "nope")])
        .await
        .assert_status(400)
        .assert_json_path("error", "unsupported_grant_type");
    Ok(())
}

#[laravel::test(app = app)]
async fn password_grant_refresh_and_the_guard(app: Application) -> laravel::Result<()> {
    user().await;
    let client = ClientRepository
        .create_password_grant_client("App", Some("users"), true)
        .await?;
    let id = client.client.id.to_string();
    let id = id.as_str();
    let secret = client.plain_secret.as_deref().unwrap();
    let response = app
        .post("/oauth/token")
        .form([
            ("grant_type", "password"),
            ("client_id", id),
            ("client_secret", secret),
            ("username", "taylor@laravel.com"),
            ("password", "secret"),
            ("scope", "place-orders"),
        ])
        .await;
    response.assert_ok();
    let access = token_of(&response);
    let refresh = response.json()["refresh_token"].as_str().unwrap().to_owned();

    app.get("/api/me")
        .header("authorization", format!("Bearer {}", access))
        .await
        .assert_ok()
        .assert_see("taylor@laravel.com Some(false) true");
    app.get("/api/orders")
        .header("authorization", format!("Bearer {}", access))
        .await
        .assert_ok();
    app.get("/api/status")
        .header("authorization", format!("Bearer {}", access))
        .await
        .assert_ok();
    app.get("/api/me")
        .header("authorization", format!("Bearer {}", "not-a-token"))
        .await
        .assert_unauthorized();

    app.post("/oauth/token")
        .form([
            ("grant_type", "password"),
            ("client_id", id),
            ("client_secret", secret),
            ("username", "taylor@laravel.com"),
            ("password", "wrong"),
        ])
        .await
        .assert_status(400)
        .assert_json_path("error_description", "The user credentials were incorrect.");

    let refreshed = app
        .post("/oauth/token")
        .form([
            ("grant_type", "refresh_token"),
            ("client_id", id),
            ("client_secret", secret),
            ("refresh_token", refresh.as_str()),
        ])
        .await;
    refreshed.assert_ok();
    app.get("/api/me")
        .header("authorization", format!("Bearer {}", access))
        .await
        .assert_unauthorized();
    app.get("/api/me")
        .header("authorization", format!("Bearer {}", token_of(&refreshed)))
        .await
        .assert_ok();
    app.post("/oauth/token")
        .form([
            ("grant_type", "refresh_token"),
            ("client_id", id),
            ("client_secret", secret),
            ("refresh_token", refresh.as_str()),
        ])
        .await
        .assert_status(400)
        .assert_json_path("hint", "Token has been revoked");
    Ok(())
}

#[laravel::test(app = app)]
async fn personal_access_tokens_and_scopes(app: Application) -> laravel::Result<()> {
    let user = user().await;
    ClientRepository
        .create_personal_access_grant_client("Personal", Some("users"))
        .await?;
    let result = user.create_token("CLI", &["check-status"]).await?;
    let token = result.token().await?.expect("the stored token");
    assert_eq!(token.name.as_deref(), Some("CLI"));
    assert!(token.can("check-status") && token.cant("place-orders"));

    app.get("/api/status")
        .header("authorization", format!("Bearer {}", result.access_token))
        .await
        .assert_ok();
    app.get("/api/orders")
        .header("authorization", format!("Bearer {}", result.access_token))
        .await
        .assert_forbidden();
    assert_eq!(user.tokens().await?.len(), 1);
    Ok(())
}

fn query(pairs: &[(&str, &str)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

fn location_param(location: &str, name: &str) -> Option<String> {
    let query = location.split_once(['?', '#'])?.1;
    form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

#[laravel::test(app = app)]
async fn authorization_code_grant_with_pkce(app: Application) -> laravel::Result<()> {
    let user = user().await;
    let client = ClientRepository
        .create_authorization_code_grant_client(
            "Third party",
            &["https://third.party/callback".to_owned()],
            false,
            None,
            false,
        )
        .await?;
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let url = format!(
        "/oauth/authorize?{}",
        query(&[
            ("client_id", client.client.id.to_string().as_str()),
            ("redirect_uri", "https://third.party/callback"),
            ("response_type", "code"),
            ("scope", "place-orders"),
            ("state", "xyz"),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
        ])
    );

    app.get(&url).await.assert_status(401);
    let login = app.get(format!("/login/{}", user.id)).await;
    let consent = app.get(&url).with_cookies_from(&login).await;
    consent.assert_ok().assert_see("consent for Third party: place-orders");
    let auth_token = consent.text().split("token=").nth(1).unwrap().trim().to_owned();

    let approved = app
        .post("/oauth/authorize")
        .form([("auth_token", auth_token.as_str())])
        .with_cookies_from(&consent)
        .await;
    approved.assert_redirect();
    let location = approved.header("location").unwrap().to_owned();
    assert!(location.starts_with("https://third.party/callback?"));
    assert_eq!(location_param(&location, "state").as_deref(), Some("xyz"));
    let code = location_param(&location, "code").unwrap();

    let response = app
        .post("/oauth/token")
        .form([
            ("grant_type", "authorization_code"),
            ("client_id", client.client.id.to_string().as_str()),
            ("redirect_uri", "https://third.party/callback"),
            ("code_verifier", verifier),
            ("code", code.as_str()),
        ])
        .await;
    response.assert_ok();
    assert!(response.json()["refresh_token"].is_string());
    app.get("/api/me")
        .header("authorization", format!("Bearer {}", token_of(&response)))
        .await
        .assert_ok();

    app.post("/oauth/token")
        .form([
            ("grant_type", "authorization_code"),
            ("client_id", client.client.id.to_string().as_str()),
            ("redirect_uri", "https://third.party/callback"),
            ("code_verifier", verifier),
            ("code", code.as_str()),
        ])
        .await
        .assert_status(400)
        .assert_json_path("hint", "Authorization code has been revoked");

    // A second request skips the consent screen: the user already granted the scopes.
    let again = app.get(&url).with_cookies_from(&login).await;
    again.assert_redirect();
    Ok(())
}

#[laravel::test(app = app)]
async fn authorization_errors_and_denial(app: Application) -> laravel::Result<()> {
    let user = user().await;
    let client = ClientRepository
        .create_authorization_code_grant_client("Confidential", &["https://app.test/cb".to_owned()], true, None, false)
        .await?;
    let id = client.client.id.to_string();
    let id = id.as_str();
    let login = app.get(format!("/login/{}", user.id)).await;

    let bad_scope = app
        .get(format!(
            "/oauth/authorize?{}",
            query(&[
                ("client_id", id),
                ("response_type", "code"),
                ("scope", "unknown"),
                ("state", "s")
            ])
        ))
        .with_cookies_from(&login)
        .await;
    bad_scope.assert_redirect();
    let location = bad_scope.header("location").unwrap().to_owned();
    assert_eq!(location_param(&location, "error").as_deref(), Some("invalid_scope"));

    let none = app
        .get(format!(
            "/oauth/authorize?{}",
            query(&[("client_id", id), ("response_type", "code"), ("prompt", "none")])
        ))
        .with_cookies_from(&login)
        .await;
    assert_eq!(
        location_param(none.header("location").unwrap(), "error").as_deref(),
        Some("consent_required")
    );

    let consent = app
        .get(format!(
            "/oauth/authorize?{}",
            query(&[("client_id", id), ("response_type", "code"), ("state", "abc")])
        ))
        .with_cookies_from(&login)
        .await;
    let auth_token = consent.text().split("token=").nth(1).unwrap().trim().to_owned();
    let denied = app
        .delete("/oauth/authorize")
        .form([("auth_token", auth_token.as_str())])
        .with_cookies_from(&consent)
        .await;
    let location = denied.header("location").unwrap().to_owned();
    assert_eq!(location_param(&location, "error").as_deref(), Some("access_denied"));
    assert_eq!(location_param(&location, "state").as_deref(), Some("abc"));

    app.post("/oauth/authorize")
        .form([("auth_token", "wrong")])
        .with_cookies_from(&consent)
        .await
        .assert_forbidden();
    Ok(())
}

/// PHP reads `auth_token` with `$request->get()`, so it may come in the query string too.
#[laravel::test(app = app)]
async fn the_auth_token_may_come_in_the_query_string(app: Application) -> laravel::Result<()> {
    let user = user().await;
    let client = ClientRepository
        .create_authorization_code_grant_client("Confidential", &["https://app.test/cb".to_owned()], true, None, false)
        .await?;
    let id = client.client.id.to_string();
    let id = id.as_str();
    let login = app.get(format!("/login/{}", user.id)).await;

    let consent = app
        .get(format!(
            "/oauth/authorize?{}",
            query(&[("client_id", id), ("response_type", "code"), ("state", "abc")])
        ))
        .with_cookies_from(&login)
        .await;
    let auth_token = consent.text().split("token=").nth(1).unwrap().trim().to_owned();
    let denied = app
        .delete(format!(
            "/oauth/authorize?{}",
            query(&[("auth_token", auth_token.as_str())])
        ))
        .with_cookies_from(&consent)
        .await;
    let location = denied.header("location").unwrap().to_owned();
    assert_eq!(location_param(&location, "error").as_deref(), Some("access_denied"));

    let device = ClientRepository
        .create_device_authorization_grant_client("TV", false, None)
        .await?;
    let codes = app
        .post("/oauth/device/code")
        .form([
            ("client_id", device.client.id.to_string().as_str()),
            ("scope", "check-status"),
        ])
        .await;
    let user_code = codes.json()["user_code"].as_str().unwrap().to_owned();
    let consent = app
        .get(format!("/oauth/device/authorize?user_code={user_code}"))
        .with_cookies_from(&login)
        .await;
    let auth_token = consent.text().split("token=").nth(1).unwrap().trim().to_owned();
    app.post(format!(
        "/oauth/device/authorize?{}",
        query(&[("auth_token", auth_token.as_str())])
    ))
    .with_cookies_from(&consent)
    .await
    .assert_redirect_to("/oauth/device");
    Ok(())
}

#[laravel::test(app = app)]
async fn implicit_grant(app: Application) -> laravel::Result<()> {
    let user = user().await;
    let client = ClientRepository
        .create_implicit_grant_client("SPA", &["https://spa.test/cb".to_owned()])
        .await?;
    let login = app.get(format!("/login/{}", user.id)).await;
    let consent = app
        .get(format!(
            "/oauth/authorize?{}",
            query(&[
                ("client_id", client.client.id.to_string().as_str()),
                ("response_type", "token"),
                ("state", "st")
            ])
        ))
        .with_cookies_from(&login)
        .await;
    let auth_token = consent.text().split("token=").nth(1).unwrap().trim().to_owned();
    let approved = app
        .post("/oauth/authorize")
        .form([("auth_token", auth_token.as_str())])
        .with_cookies_from(&consent)
        .await;
    let location = approved.header("location").unwrap().to_owned();
    assert!(location.starts_with("https://spa.test/cb#access_token="));
    assert_eq!(location_param(&location, "token_type").as_deref(), Some("Bearer"));
    Ok(())
}

#[laravel::test(app = app)]
async fn device_authorization_grant(app: Application) -> laravel::Result<()> {
    let user = user().await;
    let client = ClientRepository
        .create_device_authorization_grant_client("TV", false, None)
        .await?;
    let id = client.client.id.to_string();
    let id = id.as_str();
    let codes = app
        .post("/oauth/device/code")
        .form([("client_id", id), ("scope", "check-status")])
        .await;
    codes.assert_ok();
    let body = codes.json();
    assert_eq!(body["interval"], 5);
    assert_eq!(body["verification_uri"], "http://localhost/oauth/device");
    let device_code = body["device_code"].as_str().unwrap().to_owned();
    let user_code = body["user_code"].as_str().unwrap().to_owned();
    assert_eq!(user_code.len(), 8);

    let poll = || {
        app.post("/oauth/token").form([
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("client_id", id),
            ("device_code", device_code.as_str()),
        ])
    };
    poll()
        .await
        .assert_status(400)
        .assert_json_path("error", "authorization_pending");
    poll().await.assert_status(400).assert_json_path("error", "slow_down");

    let login = app.get(format!("/login/{}", user.id)).await;
    let consent = app
        .get(format!("/oauth/device/authorize?user_code={user_code}"))
        .with_cookies_from(&login)
        .await;
    consent.assert_ok().assert_see("check-status");
    let auth_token = consent.text().split("token=").nth(1).unwrap().trim().to_owned();
    app.post("/oauth/device/authorize")
        .form([("auth_token", auth_token.as_str())])
        .with_cookies_from(&consent)
        .await
        .assert_redirect_to("/oauth/device");

    let issued = poll().await;
    issued.assert_ok();
    app.get("/api/me")
        .header("authorization", format!("Bearer {}", token_of(&issued)))
        .await
        .assert_ok();
    Ok(())
}

#[laravel::test(app = app)]
async fn json_api(app: Application) -> laravel::Result<()> {
    let user = user().await;
    ClientRepository
        .create_personal_access_grant_client("Personal", Some("users"))
        .await?;
    let login = app.get(format!("/login/{}", user.id)).await;

    let created = app
        .post("/oauth/clients")
        .header("accept", "application/json")
        .json(json!({ "name": "My App", "redirect": "https://my.app/cb" }))
        .with_cookies_from(&login)
        .await;
    created.assert_ok();
    let client_id = created.json()["id"].as_str().unwrap().to_owned();
    assert!(created.json()["plain_secret"].is_string());
    let list = app.get("/oauth/clients").with_cookies_from(&login).await;
    assert_eq!(list.json().as_array().unwrap().len(), 1);
    app.put(format!("/oauth/clients/{client_id}"))
        .json(json!({ "name": "Renamed", "redirect": "https://my.app/cb2" }))
        .with_cookies_from(&login)
        .await
        .assert_json_path("name", "Renamed");
    app.get("/oauth/scopes")
        .with_cookies_from(&login)
        .await
        .assert_json(json!([
            { "id": "place-orders", "description": "Place orders" },
            { "id": "check-status", "description": "Check order status" }
        ]));

    let token = app
        .post("/oauth/personal-access-tokens")
        .json(json!({ "name": "CLI", "scopes": ["check-status"] }))
        .with_cookies_from(&login)
        .await;
    token.assert_ok();
    assert!(token.json()["accessToken"].is_string());
    let tokens = app.get("/oauth/personal-access-tokens").with_cookies_from(&login).await;
    let token_id = tokens.json()[0]["id"].as_str().unwrap().to_owned();
    app.delete(format!("/oauth/personal-access-tokens/{token_id}"))
        .with_cookies_from(&login)
        .await
        .assert_status(204);
    app.delete(format!("/oauth/clients/{client_id}"))
        .with_cookies_from(&login)
        .await
        .assert_status(204);
    app.delete("/oauth/clients/not-a-client")
        .with_cookies_from(&login)
        .await
        .assert_not_found();
    assert!(Token::query().filter(Token::revoked.eq(false)).get().await?.is_empty());
    Ok(())
}

#[laravel::test(app = app)]
async fn commands(app: Application) -> laravel::Result<()> {
    app.command("passport:client --client --name=Machine")
        .await
        .assert_successful();
    app.command("passport:client --personal --name=Personal")
        .await
        .assert_successful();
    app.command("passport:purge").await.assert_successful();
    app.command("passport:hash --force").await.assert_successful();
    let value: Value = json!(laravel_passport::Client::query().count().await?);
    assert_eq!(value, json!(2));
    Ok(())
}

#[laravel::test(app = app)]
async fn the_api_token_cookie_authenticates_javascript_requests(app: Application) -> laravel::Result<()> {
    let user = user().await;
    let login = app.get(format!("/login/{}", user.id)).await;
    let page = app.get("/page").with_cookies_from(&login).await;
    page.assert_ok();
    let csrf = page.text();
    app.get("/api/me")
        .header("x-csrf-token", &csrf)
        .with_cookies_from(&page)
        .await
        .assert_ok()
        .assert_see("taylor@laravel.com Some(true) true");
    app.get("/api/me").with_cookies_from(&page).await.assert_unauthorized();
    Ok(())
}

#[laravel::test(app = app)]
async fn acting_as_users_and_clients(app: Application) -> laravel::Result<()> {
    let user = user().await;
    laravel_passport::Passport::acting_as(&user, &["check-status"], None).await?;
    app.get("/api/me")
        .await
        .assert_ok()
        .assert_see("taylor@laravel.com Some(false) false");
    app.get("/api/status").await.assert_ok();
    app.get("/api/orders").await.assert_forbidden();
    Ok(())
}

#[laravel::test(app = app)]
async fn the_token_endpoint_does_not_issue_personal_access_tokens(app: Application) -> laravel::Result<()> {
    let user = user().await;
    ClientRepository
        .create_personal_access_grant_client("Personal", Some("users"))
        .await?;
    let id = user.id.to_string();
    app.post("/oauth/token")
        .form([
            ("grant_type", "personal_access"),
            ("provider", "users"),
            ("user_id", id.as_str()),
            ("scope", "*"),
            ("name", "Stolen"),
        ])
        .await
        .assert_status(400)
        .assert_json_path("error", "unsupported_grant_type");
    assert!(Token::query().get().await?.is_empty());

    // `createToken()` still issues them.
    let result = user.create_token("CLI", &["check-status"]).await?;
    app.get("/api/status")
        .header("authorization", format!("Bearer {}", result.access_token))
        .await
        .assert_ok();
    Ok(())
}

#[laravel::test(app = app)]
async fn loopback_redirect_uris_with_user_info_are_rejected(app: Application) -> laravel::Result<()> {
    let user = user().await;
    let client = ClientRepository
        .create_authorization_code_grant_client("CLI", &["http://127.0.0.1/callback".to_owned()], false, None, false)
        .await?;
    let login = app.get(format!("/login/{}", user.id)).await;
    let authorize = |redirect_uri: &'static str| {
        format!(
            "/oauth/authorize?{}",
            query(&[
                ("client_id", client.client.id.to_string().as_str()),
                ("redirect_uri", redirect_uri),
                ("response_type", "code"),
                ("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
                ("code_challenge_method", "S256"),
            ])
        )
    };
    app.get(authorize("http://127.0.0.1:80@attacker.test/callback"))
        .with_cookies_from(&login)
        .await
        .assert_status(401)
        .assert_json_path("error", "invalid_client");
    app.get(authorize("http://127.0.0.1:43123/callback"))
        .with_cookies_from(&login)
        .await
        .assert_ok();
    Ok(())
}

#[laravel::test(app = app)]
async fn tokens_of_another_providers_client_do_not_authenticate(app: Application) -> laravel::Result<()> {
    user().await;
    let client = ClientRepository
        .create_password_grant_client("Admin app", Some("admins"), true)
        .await?;
    let response = app
        .post("/oauth/token")
        .form([
            ("grant_type", "password"),
            ("client_id", client.client.id.to_string().as_str()),
            ("client_secret", client.plain_secret.as_deref().unwrap()),
            ("username", "taylor@laravel.com"),
            ("password", "secret"),
        ])
        .await;
    response.assert_ok();
    app.get("/api/me")
        .header("authorization", format!("Bearer {}", token_of(&response)))
        .await
        .assert_unauthorized();
    Ok(())
}

#[laravel::test(app = app)]
async fn a_refresh_token_rotates_once_under_concurrent_requests(app: Application) -> laravel::Result<()> {
    user().await;
    let client = ClientRepository
        .create_password_grant_client("App", Some("users"), true)
        .await?;
    let id = client.client.id.to_string();
    let id = id.as_str();
    let secret = client.plain_secret.as_deref().unwrap();
    let response = app
        .post("/oauth/token")
        .form([
            ("grant_type", "password"),
            ("client_id", id),
            ("client_secret", secret),
            ("username", "taylor@laravel.com"),
            ("password", "secret"),
        ])
        .await;
    let refresh = response.json()["refresh_token"].as_str().unwrap().to_owned();
    let request = || {
        app.post("/oauth/token").form([
            ("grant_type", "refresh_token"),
            ("client_id", id),
            ("client_secret", secret),
            ("refresh_token", refresh.as_str()),
        ])
    };
    let responses = futures_util::future::join_all((0..4).map(|_| async { request().await })).await;
    let succeeded = responses.iter().filter(|response| response.status() == 200).count();
    assert_eq!(succeeded, 1);
    Ok(())
}

#[laravel::test(app = app)]
async fn an_unexpected_failure_is_reported_but_not_described_to_the_client(app: Application) -> laravel::Result<()> {
    let user = user().await;
    let client = ClientRepository
        .create_authorization_code_grant_client(
            "Third party",
            &["https://third.party/callback".to_owned()],
            false,
            None,
            false,
        )
        .await?;
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let url = format!(
        "/oauth/authorize?{}",
        query(&[
            ("client_id", client.client.id.to_string().as_str()),
            ("redirect_uri", "https://third.party/callback"),
            ("response_type", "code"),
            ("scope", "place-orders"),
            ("state", "xyz"),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
        ])
    );

    app.get(&url).await.assert_status(401);
    let login = app.get(format!("/login/{}", user.id)).await;
    let consent = app.get(&url).with_cookies_from(&login).await;
    consent.assert_ok().assert_see("consent for Third party: place-orders");
    let auth_token = consent.text().split("token=").nth(1).unwrap().trim().to_owned();

    let approved = app
        .post("/oauth/authorize")
        .form([("auth_token", auth_token.as_str())])
        .with_cookies_from(&consent)
        .await;
    approved.assert_redirect();
    let location = approved.header("location").unwrap().to_owned();
    assert!(location.starts_with("https://third.party/callback?"));
    assert_eq!(location_param(&location, "state").as_deref(), Some("xyz"));
    let code = location_param(&location, "code").unwrap();

    laravel::db::query!(
        "CREATE TRIGGER fail_token BEFORE INSERT ON oauth_access_tokens BEGIN SELECT RAISE(ABORT, 'simulated failure'); END"
    )
    .statement()
    .await?;
    let response = app
        .post("/oauth/token")
        .form([
            ("grant_type", "authorization_code"),
            ("client_id", client.client.id.to_string().as_str()),
            ("redirect_uri", "https://third.party/callback"),
            ("code_verifier", verifier),
            ("code", code.as_str()),
        ])
        .await;

    response
        .assert_status(500)
        .assert_json_path("error", "server_error")
        .assert_json_path(
            "error_description",
            "The authorization server encountered an unexpected condition which prevented it from fulfilling the request.",
        );
    assert!(!response.text().contains("simulated failure"), "{}", response.text());

    // The failed exchange didn't use up the code: league revokes it after issuing the tokens.
    laravel::db::query!("DROP TRIGGER fail_token").statement().await?;
    app.post("/oauth/token")
        .form([
            ("grant_type", "authorization_code"),
            ("client_id", client.client.id.to_string().as_str()),
            ("redirect_uri", "https://third.party/callback"),
            ("code_verifier", verifier),
            ("code", code.as_str()),
        ])
        .await
        .assert_ok();
    Ok(())
}

async fn fail_token_inserts() -> laravel::Result<()> {
    laravel::db::query!(
        "CREATE TRIGGER fail_token BEFORE INSERT ON oauth_access_tokens BEGIN SELECT RAISE(ABORT, 'simulated failure'); END"
    )
    .statement()
    .await?;
    Ok(())
}

#[laravel::test(app = app)]
async fn a_failed_device_code_exchange_leaves_the_code_usable(app: Application) -> laravel::Result<()> {
    let user = user().await;
    let client = ClientRepository
        .create_device_authorization_grant_client("TV", false, None)
        .await?;
    let id = client.client.id.to_string();
    let id = id.as_str();
    let codes = app
        .post("/oauth/device/code")
        .form([("client_id", id), ("scope", "check-status")])
        .await;
    let device_code = codes.json()["device_code"].as_str().unwrap().to_owned();
    let user_code = codes.json()["user_code"].as_str().unwrap().to_owned();
    let login = app.get(format!("/login/{}", user.id)).await;
    let consent = app
        .get(format!("/oauth/device/authorize?user_code={user_code}"))
        .with_cookies_from(&login)
        .await;
    let auth_token = consent.text().split("token=").nth(1).unwrap().trim().to_owned();
    app.post("/oauth/device/authorize")
        .form([("auth_token", auth_token.as_str())])
        .with_cookies_from(&consent)
        .await
        .assert_redirect_to("/oauth/device");
    let poll = || {
        app.post("/oauth/token").form([
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("client_id", id),
            ("device_code", device_code.as_str()),
        ])
    };

    fail_token_inserts().await?;
    poll()
        .await
        .assert_status(500)
        .assert_json_path("error", "server_error");
    laravel::db::query!("DROP TRIGGER fail_token").statement().await?;

    poll().await.assert_ok();
    poll()
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_grant");
    Ok(())
}

#[laravel::test(app = app)]
async fn a_failed_refresh_leaves_the_refresh_token_usable(app: Application) -> laravel::Result<()> {
    user().await;
    let client = ClientRepository
        .create_password_grant_client("App", Some("users"), true)
        .await?;
    let id = client.client.id.to_string();
    let id = id.as_str();
    let secret = client.plain_secret.as_deref().unwrap();
    let response = app
        .post("/oauth/token")
        .form([
            ("grant_type", "password"),
            ("client_id", id),
            ("client_secret", secret),
            ("username", "taylor@laravel.com"),
            ("password", "secret"),
        ])
        .await;
    let access = token_of(&response);
    let refresh = response.json()["refresh_token"].as_str().unwrap().to_owned();
    let request = || {
        app.post("/oauth/token").form([
            ("grant_type", "refresh_token"),
            ("client_id", id),
            ("client_secret", secret),
            ("refresh_token", refresh.as_str()),
        ])
    };

    fail_token_inserts().await?;
    request()
        .await
        .assert_status(500)
        .assert_json_path("error", "server_error");
    laravel::db::query!("DROP TRIGGER fail_token").statement().await?;
    // The rollback also kept the old access token.
    app.get("/api/me")
        .header("authorization", format!("Bearer {access}"))
        .await
        .assert_ok();

    request().await.assert_ok();
    request().await.assert_status(400);
    Ok(())
}
