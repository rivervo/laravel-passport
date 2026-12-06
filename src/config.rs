//! The package's settings: `config/passport.php` and the static settings of PHP's `Passport`
//! class.

use indexmap::IndexMap;
use laravel::config::Section;

/// The package's settings: `config/passport.php` (`private_key`, `public_key`, `connection`)
/// and the settings PHP keeps on the `Passport` class, such as `Passport::tokensCan()` and
/// `Passport::tokensExpireIn()`. Change them with `with_config` or
/// [`PassportServiceProvider`](crate::PassportServiceProvider)'s methods of the same names.
#[derive(Debug, Clone, Section)]
pub struct PassportConfig {
    /// The private key's PEM, instead of `storage/oauth-private.key`: `private_key`,
    /// `PASSPORT_PRIVATE_KEY`.
    #[env("PASSPORT_PRIVATE_KEY")]
    pub private_key: Option<String>,

    /// The public key's PEM, instead of `storage/oauth-public.key`: `public_key`,
    /// `PASSPORT_PUBLIC_KEY`.
    #[env("PASSPORT_PUBLIC_KEY")]
    pub public_key: Option<String>,

    /// The directory of the key files: `Passport::loadKeysFrom()`. `None` is `storage`.
    pub key_path: Option<String>,

    /// The scopes and their descriptions: `Passport::tokensCan()`.
    #[section(default = IndexMap::new())]
    pub scopes: IndexMap<String, String>,

    /// The scopes a token gets when none are requested: `Passport::setDefaultScope()`.
    #[section(default = String::new())]
    pub default_scope: String,

    /// How long access tokens live, in seconds: `Passport::tokensExpireIn()`. One year.
    #[section(default = 31_536_000)]
    pub tokens_expire_in: i64,

    /// How long refresh tokens live: `Passport::refreshTokensExpireIn()`. One year.
    #[section(default = 31_536_000)]
    pub refresh_tokens_expire_in: i64,

    /// How long personal access tokens live: `Passport::personalAccessTokensExpireIn()`. One year.
    #[section(default = 31_536_000)]
    pub personal_access_tokens_expire_in: i64,

    /// How long client credentials tokens live: `Passport::clientCredentialsTokensExpireIn()`.
    /// `None` is `tokens_expire_in`.
    pub client_credentials_tokens_expire_in: Option<i64>,

    /// Revoke a refresh token once it's used: `Passport::$revokeRefreshTokenAfterUse`.
    #[section(default = true)]
    pub revoke_refresh_token_after_use: bool,

    /// Enable the device authorization grant: `Passport::$deviceCodeGrantEnabled`.
    #[section(default = true)]
    pub device_code_grant_enabled: bool,

    /// Enable the implicit grant: `Passport::enableImplicitGrant()`.
    #[section(default = false)]
    pub implicit_grant_enabled: bool,

    /// Enable the password grant: `Passport::enablePasswordGrant()`.
    #[section(default = false)]
    pub password_grant_enabled: bool,

    /// The name of the API token cookie: `Passport::cookie()`.
    #[section(default = "laravel_token".to_owned())]
    pub cookie: String,

    /// Accept the API token cookie without the CSRF header: `Passport::ignoreCsrfToken()`.
    #[section(default = false)]
    pub ignore_csrf_token: bool,

    /// Register the JSON API routes for clients and tokens: `Passport::$registersJsonApiRoutes`.
    #[section(default = false)]
    pub registers_json_api_routes: bool,

    /// Register Passport's routes under `/oauth`: `Passport::$registersRoutes`.
    #[section(default = true)]
    pub registers_routes: bool,

    /// Register Passport's migrations. Turn it off with
    /// [`ignore_migrations`](crate::PassportServiceProvider::ignore_migrations) when the `oauth_*`
    /// tables already exist under other migrations, such as an application's own copies.
    #[section(default = true)]
    pub registers_migrations: bool,

    /// A token with a scope like `admin` also has `admin:read`: `Passport::$withInheritedScopes`.
    #[section(default = false)]
    pub with_inherited_scopes: bool,

    /// The view of the authorization (consent) page: `Passport::authorizationView()`.
    pub authorization_view: Option<String>,

    /// The view of the device authorization page: `Passport::deviceAuthorizationView()`.
    pub device_authorization_view: Option<String>,

    /// The view where a user enters a device's code: `Passport::deviceUserCodeView()`.
    pub device_user_code_view: Option<String>,
}

impl PassportConfig {
    /// `Passport::defaultScopes()`.
    #[must_use]
    pub fn default_scopes(&self) -> Vec<String> {
        if self.default_scope.is_empty() {
            Vec::new()
        } else {
            self.default_scope.split(' ').map(str::to_owned).collect()
        }
    }

    /// `Passport::hasScope()`: `*` or a defined scope.
    #[must_use]
    pub fn has_scope(&self, id: &str) -> bool {
        id == "*" || self.scopes.contains_key(id)
    }

    /// `Passport::validScopes()`: the defined scopes among `scopes`, once each.
    #[must_use]
    pub fn valid_scopes(&self, scopes: &[String]) -> Vec<String> {
        let mut valid: Vec<String> = Vec::new();
        for scope in scopes {
            if self.scopes.contains_key(scope) && !valid.contains(scope) {
                valid.push(scope.clone());
            }
        }
        valid
    }

    /// `Passport::scopesFor()`: the defined scopes among `ids`, with their descriptions.
    #[must_use]
    pub fn scopes_for(&self, ids: &[String]) -> Vec<crate::Scope> {
        ids.iter()
            .filter_map(|id| {
                self.scopes
                    .get(id)
                    .map(|description| crate::Scope::new(id, description))
            })
            .collect()
    }

    /// `Passport::scopes()`: every defined scope.
    #[must_use]
    pub fn all_scopes(&self) -> Vec<crate::Scope> {
        self.scopes
            .iter()
            .map(|(id, description)| crate::Scope::new(id, description))
            .collect()
    }

    /// `clientCredentialsTokensExpireIn()`.
    #[must_use]
    pub fn client_credentials_ttl(&self) -> i64 {
        self.client_credentials_tokens_expire_in
            .unwrap_or(self.tokens_expire_in)
    }

    /// `Passport::keyPath()`.
    #[must_use]
    pub fn key_file(&self, file: &str) -> std::path::PathBuf {
        let file = file.trim_start_matches(['/', '\\']);
        match &self.key_path {
            Some(path) => std::path::Path::new(path.trim_end_matches(['/', '\\'])).join(file),
            None => laravel::config().app.base_path.join("storage").join(file),
        }
    }
}

/// The application's settings, or the defaults outside an application.
pub(crate) fn current() -> PassportConfig {
    if laravel::context::Context::current().is_none() {
        return PassportConfig::default();
    }

    laravel::config().get::<PassportConfig>().cloned().unwrap_or_default()
}
