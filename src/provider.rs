//! The service provider: `PassportServiceProvider`.

use std::sync::Arc;

use laravel::auth::Authenticatable;
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::model::{__query, Model};

use crate::config::PassportConfig;
use crate::guard::TokenGuard;
use crate::has_api_tokens::HasApiTokens;

laravel::db::migrations!(fn migrations = "database/migrations");

type Register = fn(&mut Registrar, &PassportConfig);
type Setting = Arc<dyn Fn(&mut PassportConfig) + Send + Sync>;

/// Registers the [`PassportConfig`](crate::PassportConfig) section, the migrations, the
/// `passport` guard and routes for your user model, and the `passport:*` commands:
///
/// ```ignore
/// Application::configure()
///     .with_providers(|providers| {
///         providers.add(
///             PassportServiceProvider::new()
///                 .user::<User>()
///                 .tokens_can([("place-orders", "Place orders"), ("check-status", "Check order status")])
///                 .authorization_view("auth.oauth.authorize"),
///         );
///     })
/// ```
#[derive(Clone, Default)]
pub struct PassportServiceProvider {
    register_user: Option<Register>,
    settings: Vec<Setting>,
    skips_authorization: Option<crate::authorize::SkipsAuthorization>,
}

impl PassportServiceProvider {
    /// Creates the provider.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The user model: registers the `passport` guard, the password grant's user lookup and the
    /// routes for `U`.
    #[must_use]
    pub fn user<U: HasApiTokens>(mut self) -> Self
    where
        U::Key: serde::de::DeserializeOwned,
    {
        self.register_user = Some(|app, config| {
            app.singleton(async |_| Ok(TokenGuard::<U>::new(U::provider_name())));
            crate::server::set_validate_user(Arc::new(|username, password, _client| {
                Box::pin(async move {
                    let user = __query::<U>()
                        .filter(laravel::db::col(U::LOGIN_FIELD).eq(username))
                        .first()
                        .await?;
                    let Some(user) = user else { return Ok(None) };
                    let valid = match user.auth_password() {
                        Some(hash) => laravel::hash::check(&password, hash.as_str()).await,
                        None => false,
                    };
                    if !valid {
                        return Ok(None);
                    }
                    Ok(match serde_json::to_value(user.auth_id()).unwrap_or_default() {
                        serde_json::Value::Number(number) => number.as_i64(),
                        serde_json::Value::String(text) => text.parse().ok(),
                        _ => None,
                    })
                })
            }));
            if config.registers_routes {
                let config = config.clone();
                app.routing()
                    .web(move |route| crate::http::routes_with::<U>(route, &config));
            }
        });
        self
    }

    fn setting(mut self, setting: impl Fn(&mut PassportConfig) + Send + Sync + 'static) -> Self {
        self.settings.push(Arc::new(setting));
        self
    }

    /// The scopes and their descriptions: `Passport::tokensCan()`.
    #[must_use]
    pub fn tokens_can<K: Into<String>, V: Into<String>>(self, scopes: impl IntoIterator<Item = (K, V)>) -> Self {
        let scopes: Vec<(String, String)> = scopes
            .into_iter()
            .map(|(id, description)| (id.into(), description.into()))
            .collect();
        self.setting(move |config| config.scopes = scopes.iter().cloned().collect())
    }

    /// `Passport::setDefaultScope()`.
    #[must_use]
    pub fn default_scopes(self, scopes: &[&str]) -> Self {
        let scope = scopes.join(" ");
        self.setting(move |config| config.default_scope.clone_from(&scope))
    }

    /// `Passport::tokensExpireIn()`, in seconds.
    #[must_use]
    pub fn tokens_expire_in(self, seconds: i64) -> Self {
        self.setting(move |config| config.tokens_expire_in = seconds)
    }

    /// `Passport::refreshTokensExpireIn()`, in seconds.
    #[must_use]
    pub fn refresh_tokens_expire_in(self, seconds: i64) -> Self {
        self.setting(move |config| config.refresh_tokens_expire_in = seconds)
    }

    /// `Passport::personalAccessTokensExpireIn()`, in seconds.
    #[must_use]
    pub fn personal_access_tokens_expire_in(self, seconds: i64) -> Self {
        self.setting(move |config| config.personal_access_tokens_expire_in = seconds)
    }

    /// `Passport::enablePasswordGrant()`.
    #[must_use]
    pub fn enable_password_grant(self) -> Self {
        self.setting(|config| config.password_grant_enabled = true)
    }

    /// `Passport::enableImplicitGrant()`.
    #[must_use]
    pub fn enable_implicit_grant(self) -> Self {
        self.setting(|config| config.implicit_grant_enabled = true)
    }

    /// Registers the JSON API routes: `Passport::$registersJsonApiRoutes = true`.
    #[must_use]
    pub fn with_json_api_routes(self) -> Self {
        self.setting(|config| config.registers_json_api_routes = true)
    }

    /// `Passport::ignoreRoutes()`.
    #[must_use]
    pub fn ignore_routes(self) -> Self {
        self.setting(|config| config.registers_routes = false)
    }

    /// Don't register Passport's migrations, for an application whose `oauth_*` tables come from
    /// its own migrations or schema, as PHP applications publish and own them.
    #[must_use]
    pub fn ignore_migrations(self) -> Self {
        self.setting(|config| config.registers_migrations = false)
    }

    /// `Passport::authorizationView()`.
    #[must_use]
    pub fn authorization_view(self, view: &str) -> Self {
        let view = view.to_owned();
        self.setting(move |config| config.authorization_view = Some(view.clone()))
    }

    /// `Passport::deviceAuthorizationView()`.
    #[must_use]
    pub fn device_authorization_view(self, view: &str) -> Self {
        let view = view.to_owned();
        self.setting(move |config| config.device_authorization_view = Some(view.clone()))
    }

    /// `Passport::deviceUserCodeView()`.
    #[must_use]
    pub fn device_user_code_view(self, view: &str) -> Self {
        let view = view.to_owned();
        self.setting(move |config| config.device_user_code_view = Some(view.clone()))
    }

    /// `Passport::loadKeysFrom()`.
    #[must_use]
    pub fn load_keys_from(self, path: &str) -> Self {
        let path = path.to_owned();
        self.setting(move |config| config.key_path = Some(path.clone()))
    }

    /// Lets a client skip the consent screen: a `Client::skipsAuthorization()` override.
    #[must_use]
    pub fn skips_authorization(
        mut self,
        skips: impl Fn(&crate::Client, &str, &[crate::Scope]) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.skips_authorization = Some(Arc::new(skips));
        self
    }
}

impl ServiceProvider for PassportServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
        let section = config.section_mut::<PassportConfig>();
        for setting in &self.settings {
            setting(section);
        }
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(crate::testing::ActingAs::default());
        let config = app.config().section::<PassportConfig>().clone();
        if config.registers_migrations {
            app.migrations().add(migrations());
        }
        app.discover(env!("CARGO_CRATE_NAME"));
        if let Some(skips) = &self.skips_authorization {
            crate::authorize::set_skips_authorization(skips.clone());
        }
        if let Some(register) = self.register_user {
            register(app, &config);
        }
    }
}

#[allow(dead_code)]
fn _assert_model<U: Authenticatable + Model>() {}
