# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

- Requires laravel-rust 0.4, whose `RequestGuard::user` takes `&mut Request`. Applications on laravel-rust 0.3 keep using the previous release.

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
