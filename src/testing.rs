//! `Passport::actingAs()` and `Passport::actingAsClient()`: authenticate test requests without
//! issuing tokens.

use std::any::Any;
use std::sync::{Arc, Mutex, PoisonError};

use laravel::auth::Authenticatable;

use crate::guard::AccessToken;
use crate::models::Client;

/// Who the tests act as, which the application holds.
#[derive(Default)]
pub(crate) struct ActingAs(Mutex<Option<Acting>>);

struct Acting {
    user: Option<Arc<dyn Any + Send + Sync>>,
    token: AccessToken,
}

impl ActingAs {
    pub(crate) fn user<U: Clone + 'static>(&self) -> Option<(U, AccessToken)> {
        let acting = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let acting = acting.as_ref()?;
        let user = acting.user.as_ref()?.downcast_ref::<U>()?.clone();
        Some((user, acting.token.clone()))
    }

    pub(crate) fn token(&self) -> Option<AccessToken> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|acting| acting.token.clone())
    }
}

fn key_string<U: Authenticatable>(user: &U) -> String {
    match serde_json::to_value(user.auth_id()).unwrap_or_default() {
        serde_json::Value::String(id) => id,
        other => other.to_string(),
    }
}

/// The testing helpers of PHP's `Passport` class.
pub struct Passport;

impl Passport {
    /// Authenticates the following requests of the test as `user`, with a token that has `scopes`
    /// (and the client, when given): `Passport::actingAs()`.
    ///
    /// # Errors
    ///
    /// Fails outside an application.
    pub async fn acting_as<U: Authenticatable>(
        user: &U,
        scopes: &[&str],
        client: Option<&Client>,
    ) -> laravel::Result<U> {
        let acting = laravel::resolve::<ActingAs>().await?;
        *acting.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(Acting {
            user: Some(Arc::new(user.clone())),
            token: AccessToken::Bearer {
                oauth_access_token_id: None,
                oauth_client_id: client.map(|client| client.id.to_string()),
                oauth_user_id: Some(key_string(user)),
                oauth_scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            },
        });
        Ok(user.clone())
    }

    /// Authenticates the following requests of the test as `client`, a client credentials token
    /// with `scopes`: `Passport::actingAsClient()`.
    ///
    /// # Errors
    ///
    /// Fails outside an application.
    pub async fn acting_as_client(client: &Client, scopes: &[&str]) -> laravel::Result<Client> {
        let acting = laravel::resolve::<ActingAs>().await?;
        *acting.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(Acting {
            user: None,
            token: AccessToken::Bearer {
                oauth_access_token_id: None,
                oauth_client_id: Some(client.id.to_string()),
                oauth_user_id: None,
                oauth_scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            },
        });
        Ok(client.clone())
    }
}
