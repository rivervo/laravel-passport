//! A full OAuth2 server for Laravel Rust: a port of [laravel/passport](https://github.com/laravel/passport)
//! and the parts of league/oauth2-server it runs on. See the
//! [README](https://github.com/rivervo/laravel-passport) for the guide.

// `OAuthServerException` keeps every field of league/oauth2-server's exception, so results that
// carry it are large; they are returned once per request.
#![allow(clippy::result_large_err)]

pub mod authorize;
mod clients;
mod commands;
mod config;
pub mod device;
mod error;
pub mod events;
mod guard;
mod has_api_tokens;
pub mod http;
pub mod jwt;
pub mod keys;
mod middleware;
mod models;
mod provider;
mod query_input;
mod scope;
pub mod server;
mod support;
mod testing;

pub use crate::authorize::AuthorizationRequest;
pub use crate::clients::{ClientRepository, NewClient, Owner};
pub use crate::config::PassportConfig;
pub use crate::error::{InvalidAuthTokenException, MissingScopeException, OAuthServerException};
pub use crate::guard::{AccessToken, CreateFreshApiToken, TokenGuard, authenticate, client, current_access_token};
pub use crate::has_api_tokens::{HasApiTokens, PersonalAccessTokenResult};
pub use crate::http::routes;
pub use crate::middleware::{Scopes, check_token, check_token_for_any_scope, ensure_client_is_resource_owner};
pub use crate::models::{AuthCode, Client, DeviceCode, RefreshToken, Token};
pub use crate::provider::PassportServiceProvider;
pub use crate::scope::Scope;
pub use crate::server::{TokenRequest, TokenResponse};
pub use crate::testing::Passport;
