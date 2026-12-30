# Passport for Laravel Rust

`laravel-passport` is a port of [laravel/passport](https://github.com/laravel/passport) to [Laravel Rust](https://crates.io/crates/laravel-rust), with the parts of [league/oauth2-server](https://github.com/thephpleague/oauth2-server) it runs on. It is a full OAuth 2.0 server: the authorization code grant with PKCE, client credentials, password, implicit, refresh token, device authorization and personal access tokens, a consent screen, scopes and a token guard.

> [!NOTE]
> This is a community port maintained by [Rivervo](https://github.com/rivervo). It is not an official Laravel package. It follows laravel/passport **13.12.0** and league/oauth2-server **9.5.0**: the same tables and columns, routes, grants and their checks, error types, messages and hints, token responses, JWT claims (RS256 with `oauth-private.key`), scopes, JSON API and `passport:*` commands, with Rust naming. All credit for the design goes to Taylor Otwell, Alex Bilbie and the packages' contributors.

- [Installation](#installation)
- [Configuration](#configuration)
- [Issuing access tokens](#issuing-access-tokens)
- [Personal access tokens](#personal-access-tokens)
- [Protecting routes](#protecting-routes)
- [Token scopes](#token-scopes)
- [Consuming your API with JavaScript](#consuming-your-api-with-javascript)
- [Managing clients](#managing-clients)
- [Events](#events)
- [Testing](#testing)
- [Differences from PHP](#differences-from-php)
- [License](#license)

## Installation

```shell
cargo add laravel-passport
```

Register the service provider in `src/app.rs` with your user model, implement `HasApiTokens` on the model, then run your migrations and create the keys:

```rust
use laravel_passport::{HasApiTokens, PassportServiceProvider};

impl HasApiTokens for User {}

Application::configure()
    .with_providers(|providers| {
        providers.add(
            PassportServiceProvider::new()
                .user::<User>()
                .tokens_can([("place-orders", "Place orders"), ("check-status", "Check order status")])
                .authorization_view("auth.oauth.authorize"),
        );
    })
```

```shell
laravel migrate
laravel passport:keys
laravel passport:client --personal
```

`passport:install` runs `passport:keys` and creates the personal access client. The keys are written to `storage/oauth-private.key` and `storage/oauth-public.key`; set `PASSPORT_PRIVATE_KEY` and `PASSPORT_PUBLIC_KEY` instead to keep them in the environment, or `load_keys_from(path)` to load them from elsewhere.

## Configuration

`PassportServiceProvider` has PHP's `Passport::*` settings as methods, and the `PassportConfig` section holds them:

| PHP | Rust |
| --- | --- |
| `Passport::tokensCan()` | `tokens_can([...])` |
| `Passport::setDefaultScope()` | `default_scopes(&[...])` |
| `Passport::tokensExpireIn()`, `refreshTokensExpireIn()`, `personalAccessTokensExpireIn()` | `tokens_expire_in(seconds)`, `refresh_tokens_expire_in`, `personal_access_tokens_expire_in` |
| `Passport::enablePasswordGrant()`, `enableImplicitGrant()` | `enable_password_grant()`, `enable_implicit_grant()` |
| `Passport::$registersJsonApiRoutes` | `with_json_api_routes()` |
| `Passport::ignoreRoutes()` | `ignore_routes()` |
| `Passport::authorizationView()`, `deviceAuthorizationView()`, `deviceUserCodeView()` | `authorization_view(..)`, `device_authorization_view(..)`, `device_user_code_view(..)` |
| `Passport::loadKeysFrom()` | `load_keys_from(..)` |
| `Client::skipsAuthorization()` | `skips_authorization(|client, user_id, scopes| ...)` |
| (PHP publishes the migrations to the application) | `ignore_migrations()`, when the application creates the `oauth_*` tables itself |

Tokens live one year by default, authorization and device codes ten minutes, as in PHP.

## Issuing access tokens

The routes are under `/oauth`, as `routes/web.php` registers them: `POST /oauth/token`, `GET /oauth/authorize` with `POST` (approve) and `DELETE` (deny), the device routes `/oauth/device`, `/oauth/device/code` and `/oauth/device/authorize`, and `POST /oauth/token/refresh`.

The consent page renders your `authorization_view` with `client`, `user`, `scopes`, `request` and `authToken`; its form posts or deletes to `/oauth/authorize` with `auth_token`. `GET /oauth/authorize` supports `prompt=none`, `prompt=login` and `prompt=consent`, and skips the consent page when the user already granted the scopes or `skips_authorization` says so.

```shell
curl -X POST https://app.test/oauth/token \
  -d grant_type=client_credentials -d client_id=... -d client_secret=... -d scope=check-status
```

## Personal access tokens

```rust
let result = user.create_token("CLI", &["check-status"]).await?;
result.access_token;           // give this to the user
result.token().await?;         // the stored token
user.tokens().await?;          // the user's active tokens
```

## Protecting routes

```rust
route.middleware(laravel_passport::authenticate::<User>()).group(|route| {
    route.get("/user", user::show);
});
```

The guard authenticates the `Authorization: Bearer` token or the `laravel_token` cookie. In a handler, `user.token()` is the token, `HasApiTokens::token_can(&user, "place-orders")` checks a scope, and `laravel_passport::client(&request)` is the token's client.

Laravel Rust's `Authenticatable` has a `token_can` method too, hence the full path. On a type that implements `Authenticatable` by hand, `user.token_can(..)` doesn't compile. On a type that derives it, `user.token_can(..)` is Laravel's method: the guard gives Laravel the token's scopes, so it agrees with Passport's for a user from `request.user()` (or `Authenticated<User>`) behind `authenticate`, except that it doesn't know inherited scopes (`PassportConfig::with_inherited_scopes`). Elsewhere, such as in a job or a test without a request, it **allows every scope**, where Passport's allows none. `token_cant` is Passport's alone.

## Token scopes

```rust
use laravel_passport::{Scopes, check_token, check_token_for_any_scope, ensure_client_is_resource_owner};

route.get("/orders", orders::index).middleware(check_token(Scopes::from(["check-status", "place-orders"])));  // scopes
route.get("/status", orders::status).middleware(check_token_for_any_scope(Scopes::from(["check-status", "place-orders"]))); // scope
route.get("/machine", machine::show).middleware(ensure_client_is_resource_owner(Scopes::from(["check-status"])));
```

A missing scope gives a `403` with `MissingScopeException`'s "Invalid scope(s) provided.".

## Consuming your API with JavaScript

Add `CreateFreshApiToken` to the `web` group. `GET` pages for logged-in users then set the `laravel_token` cookie, and requests from your JavaScript that send it with the `X-CSRF-TOKEN` (or `X-XSRF-TOKEN`) header are authenticated:

```rust
.with_middleware(|middleware, _| {
    middleware.web(|web| {
        web.append(laravel_passport::CreateFreshApiToken::<User>::default());
    });
})
```

## Managing clients

```shell
laravel passport:client                 # authorization code client
laravel passport:client --client        # client credentials
laravel passport:client --password      # password grant
laravel passport:client --implicit
laravel passport:client --device
laravel passport:client --personal
laravel passport:client --public        # without a secret
laravel passport:purge                  # revoked and expired tokens and codes
laravel passport:hash --force           # hash existing secrets
```

`ClientRepository` creates, updates, regenerates the secret of and deletes clients in code. Secrets are hashed; the plain secret is returned once. With `with_json_api_routes()`, the JSON API is registered for logged-in users: `/oauth/clients`, `/oauth/tokens`, `/oauth/scopes` and `/oauth/personal-access-tokens`.

## Events

`laravel_passport::events` has `AccessTokenCreated`, `AccessTokenRevoked` and `RefreshTokenCreated`.

## Testing

`Passport::acting_as(&user, &["check-status"], None)` and `Passport::acting_as_client(&client, &[...])` authenticate the following test requests without issuing tokens, as PHP's `Passport::actingAs()` and `actingAsClient()`.

```shell
cargo test --all-features
```

## Differences from PHP

- Refresh tokens and authorization codes are encrypted with Laravel Rust's encryption, so a PHP and a Rust server can't redeem each other's. Access tokens are standard RS256 JWTs and work across both with the same keys.
- The `laravel_token` cookie lives two hours and is encrypted by `EncryptCookies`; PHP takes the session lifetime.
- The authorization request waits in the session as JSON instead of a serialized PHP object.
- Laravel Rust has one session guard, so `Passport::actingAs()` has no guard argument and the `passport.guard` setting isn't needed.
- Exchanging an authorization code, a device code or a refresh token is atomic: marking it used and issuing the new tokens run in one transaction. If issuing fails, nothing is revoked, so the client may retry with the same code, and after a failed refresh the old refresh token and access token stay valid. League revokes a refresh token (and the old access token) before issuing the new ones, so in PHP a failed refresh leaves the client without a usable refresh token. Two concurrent requests still can't both exchange the same code or refresh token.
- Unexpected failures (a failed query, an unreadable key) answer `server_error` with league's generic description and are reported, without their text. PHP leaves them to Laravel's exception handler, a generic 500 outside debug mode.
- Custom models (`useClientModel()` and the others), a custom access token entity and response type, `Passport::$clientUuids = false` and cookie serialization settings aren't offered: the default schema and behaviour are what the port provides.

## License

MIT. See [LICENSE.md](LICENSE.md).
