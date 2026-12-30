# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## 0.7.0 — 2026-12-30

### Changed

- Requires laravel-rust 0.7 (`laravel-rust = "0.7"`, `laravel-rust-http = "0.7"`), skipping 0.6. The `oauth_*` tables keep their explicit names, and none of them has an IP address column. The password grant checks the password itself, without Laravel's `attempt`, so laravel-rust 0.6's login throttling doesn't apply to it, as league/oauth2-server has none. Applications on laravel-rust 0.5 keep using 0.6.x. Applications follow the [laravel-rust upgrade guide](https://github.com/laravel/rust-framework/blob/v0.7.0/docs/upgrade.md), through its 0.6 section.
- **`token_can` on the user.** laravel-rust 0.6 added its own `token_can` to `Authenticatable`, and `#[derive(Authenticatable)]` adds it to the user type. On a derived user, `user.token_can(..)` now calls Laravel's method. The `passport` guard now gives Laravel the token's scopes as the request's `Scopes` (every scope for the `laravel_token` cookie and for a token with `*`), so on a route behind `laravel_passport::authenticate` it answers as Passport does, and Laravel's `RequireScopes` sees the scopes too. Laravel's method doesn't know inherited scopes (`with_inherited_scopes`), and outside such a request, as in a job or a test without a request, it allows every scope. Call `HasApiTokens::token_can(&user, ..)` to get Passport's answer everywhere. On a type that implements `Authenticatable` by hand, `user.token_can(..)` no longer compiles; write the same. `token_cant` is unchanged.
- Dependency updates in the lockfile, including tokio 1.55.1, reqwest 0.13.6 and thiserror 2.0.27.

## 0.6.0 — 2026-12-24

### Security

- Unexpected failures, such as a failed query or an unreadable key, no longer put their text (SQL, connection, driver or key path) in OAuth error responses. They're reported through `laravel::report`, and the client gets `server_error` with league's generic description, as PHP's exception handler gives a generic 500 outside debug mode. On PostgreSQL a client could cause such a failure with a NUL byte in `device_code`. Thanks @tpharaoh for the report and the fix.

### Changed

- Requires laravel-rust 0.5 (`laravel-rust = "0.5"`, `laravel-rust-http = "0.5"`). The crate uses none of the APIs 0.5 changed. Applications on laravel-rust 0.4 keep using 0.5.x. Thanks @tpharaoh, #5. Applications follow the [laravel-rust upgrade guide](https://github.com/laravel/rust-framework/blob/v0.5.0/docs/upgrade.md).

### Fixed

- A failed authorization-code or device-code exchange no longer uses up the code (#6, thanks @tpharaoh). Marking the code used now runs in one transaction with issuing the tokens, so a failure rolls it back and the client can retry, as in league/oauth2-server, which revokes the code after issuing the tokens. The concurrent-exchange guard stays. The refresh token grant runs in a transaction too: a failed refresh leaves the old refresh and access tokens usable. In a transaction, laravel-rust 0.5 doesn't run a statement again after a lost connection, so a claim whose reply was lost no longer answers `invalid_grant`. laravel-rust delivers `AccessTokenCreated` and `RefreshTokenCreated` after the commit (listeners marked `at_dispatch` run inside the transaction), and drops them when the exchange fails.

## 0.5.0 — 2026-12-17

### Changed

- Requires laravel-rust 0.4 (`laravel-rust = "0.4"`, `laravel-rust-http = "0.4"`). Applications on laravel-rust 0.3 keep using 0.4.x. Thanks @MElkmeshi, #4.
- `TokenGuard`'s `RequestGuard::user` takes `&mut Request`, as the trait does in laravel-rust 0.4. Code that calls it directly passes `&mut request`.
- Remember me: the authorization (consent) routes and the `laravel_token` cookie rely on the user's web session. In laravel-rust 0.4 the session guard's remember cookie carries its expiry, and cookies issued before the upgrade no longer log anyone in, so a user who was kept signed in only by an old remember cookie is sent to the login page by `GET /oauth/authorize` once their session expires. Access and refresh tokens, and `laravel_token` cookies, are not affected. Stored client and token ids are UUIDs and random strings, not ULIDs, so laravel-rust 0.4's lowercase ULIDs need no data migration.
- Dependency updates in the lockfile, including `indexmap` 2.15.0 (#3).

## 0.4.0 — 2026-12-09

### Changed

- Requires laravel-rust 0.3 (unified database API without sqlx; migrations take `laravel::db::Transaction`), and laravel-rust-http 0.3. Applications on laravel-rust 0.2 keep using 0.3.x.

## 0.3.0 — 2026-12-07

### Fixed

- PostgreSQL: `oauth_clients.id` and the `client_id` columns of `oauth_access_tokens`, `oauth_auth_codes` and `oauth_device_codes` are `uuid` columns, but the models bound their values as text, which PostgreSQL refuses (`column "id" is of type uuid but expression is of type text`). Creating a client, and every grant, failed there. `Client::id`, `Token::client_id`, `AuthCode::client_id` and `DeviceCode::client_id` are now `laravel::str::Uuid`, which binds as a native UUID on PostgreSQL and as text elsewhere.

### Added

- `PassportServiceProvider::ignore_migrations()`, for applications whose `oauth_*` tables come from their own migrations or schema.

### Changed

- **Breaking:** the four fields above changed from `String` to `Uuid`. Call `.to_string()` where a string is needed. `AuthorizationRequest::client_id`, the events' `client_id` and the JWT claims stay strings.

## 0.2.0 — 2026-12-04

### Changed

- Requires laravel-rust 0.2 (`laravel::db::migrations!` is now declared at module level). Applications on laravel-rust 0.1 keep using 0.1.x.
- Dependencies: base64 0.23 (#1).

## 0.1.2 — 2026-12-02

- Fixed: approving or denying an authorization request (`POST`/`DELETE /oauth/authorize`) or a device (`POST`/`DELETE /oauth/device/authorize`) read `auth_token` from the body only. It now also reads it from the query string, as PHP's `$request->get('auth_token')` does.

## 0.1.1 — 2026-12-02

### Security

- The token endpoint (`POST /oauth/token`) no longer accepts the `personal_access` grant. Personal access tokens are issued only through `HasApiTokens::create_token()`, as PHP issues them through a separate authorization server. Upgrade immediately: in 0.1.0 the endpoint issued personal access tokens without authenticating the caller.
- Loopback redirect URIs (`http://127.0.0.1` and `http://[::1]`) now ignore only the port, as league/oauth2-server compares them. 0.1.0 also accepted URIs whose host was somewhere else, which let an authorization code or token be sent to another host.
- An authorization code, a refresh token (with `revoke_refresh_token_after_use`) and a device code are now marked used before the new tokens are issued, and only one of several concurrent requests with the same code or token succeeds.
- The `passport` guard rejects tokens issued by a client of another user provider, as PHP's `TokenGuard` does.
- Device user codes are drawn uniformly from the 20 letters, as `random_int()` draws them.

## 0.1.0 — 2026-12-02

First release.
