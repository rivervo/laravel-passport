//! `ClientRepository`: creating, updating and deleting clients.

use laravel::model::{Model, create, update};
use serde::Serialize;

use crate::models::{Client, Token, to_json_list};

/// A new client with its secret in plain text, which is shown once: the client with
/// `plain_secret`.
#[derive(Debug, Clone, Serialize)]
pub struct NewClient {
    /// The client.
    #[serde(flatten)]
    pub client: Client,
    /// The secret in plain text: `plain_secret`. `None` for public clients.
    pub plain_secret: Option<String>,
}

/// An owner of clients: the user who created them.
#[derive(Debug, Clone)]
pub struct Owner {
    /// The owner's morph name.
    pub owner_type: String,
    /// The owner's key.
    pub owner_id: i64,
}

impl Owner {
    /// The owner for a user model.
    #[must_use]
    pub fn of<U: Model>(user_id: i64) -> Self {
        Self {
            owner_type: U::META.morph.to_owned(),
            owner_id: user_id,
        }
    }
}

/// Creates, updates and deletes clients: Passport's `ClientRepository`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClientRepository;

impl ClientRepository {
    /// The client with `id`: `find()`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn find(&self, id: &str) -> laravel::Result<Option<Client>> {
        if uuid::Uuid::parse_str(id).is_err() {
            return Ok(None);
        }
        Client::query().filter(Client::id.eq(id.to_owned())).first().await
    }

    /// The client with `id` unless revoked: `findActive()`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn find_active(&self, id: &str) -> laravel::Result<Option<Client>> {
        crate::server::find_active_client(id).await
    }

    /// The owner's active client with `id`: `findForUser()`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn find_for_user(&self, id: &str, owner: &Owner) -> laravel::Result<Option<Client>> {
        Ok(self.find_active(id).await?.filter(|client| {
            client.owner_type.as_deref() == Some(owner.owner_type.as_str()) && client.owner_id == Some(owner.owner_id)
        }))
    }

    /// The owner's active clients by name: `forUser()`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn for_user(&self, owner: &Owner) -> laravel::Result<Vec<Client>> {
        Client::query()
            .filter(Client::owner_type.eq(Some(owner.owner_type.clone())))
            .filter(Client::owner_id.eq(Some(owner.owner_id)))
            .filter(Client::revoked.eq(false))
            .order_by(Client::name.asc())
            .get()
            .await
    }

    /// `create()`: a client with a 40 character secret when confidential, hashed.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn create(
        &self,
        name: &str,
        grant_types: &[&str],
        redirect_uris: &[String],
        provider: Option<&str>,
        confidential: bool,
        owner: Option<&Owner>,
    ) -> laravel::Result<NewClient> {
        let plain_secret = confidential.then(|| laravel::str::random(40));
        let secret = match &plain_secret {
            Some(secret) => Some(laravel::hash::make(secret).await?.as_str().to_owned()),
            None => None,
        };
        let grant_types: Vec<String> = grant_types.iter().map(|grant| (*grant).to_owned()).collect();
        let client = create!(Client {
            id: uuid::Uuid::new_v4().to_string(),
            owner_type: owner.map(|owner| owner.owner_type.clone()),
            owner_id: owner.map(|owner| owner.owner_id),
            name: name.to_owned(),
            secret,
            provider: provider.map(str::to_owned),
            redirect_uris: to_json_list(redirect_uris),
            grant_types: to_json_list(&grant_types),
            revoked: false,
        })
        .await?;
        Ok(NewClient { client, plain_secret })
    }

    /// `createPersonalAccessGrantClient()`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn create_personal_access_grant_client(
        &self,
        name: &str,
        provider: Option<&str>,
    ) -> laravel::Result<NewClient> {
        self.create(name, &["personal_access"], &[], provider, true, None).await
    }

    /// `createPasswordGrantClient()`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn create_password_grant_client(
        &self,
        name: &str,
        provider: Option<&str>,
        confidential: bool,
    ) -> laravel::Result<NewClient> {
        self.create(name, &["password", "refresh_token"], &[], provider, confidential, None)
            .await
    }

    /// `createClientCredentialsGrantClient()`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn create_client_credentials_grant_client(&self, name: &str) -> laravel::Result<NewClient> {
        self.create(name, &["client_credentials"], &[], None, true, None).await
    }

    /// `createImplicitGrantClient()`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn create_implicit_grant_client(
        &self,
        name: &str,
        redirect_uris: &[String],
    ) -> laravel::Result<NewClient> {
        self.create(name, &["implicit"], redirect_uris, None, false, None).await
    }

    /// `createDeviceAuthorizationGrantClient()`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn create_device_authorization_grant_client(
        &self,
        name: &str,
        confidential: bool,
        owner: Option<&Owner>,
    ) -> laravel::Result<NewClient> {
        self.create(
            name,
            &["urn:ietf:params:oauth:grant-type:device_code", "refresh_token"],
            &[],
            None,
            confidential,
            owner,
        )
        .await
    }

    /// `createAuthorizationCodeGrantClient()`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn create_authorization_code_grant_client(
        &self,
        name: &str,
        redirect_uris: &[String],
        confidential: bool,
        owner: Option<&Owner>,
        enable_device_flow: bool,
    ) -> laravel::Result<NewClient> {
        let mut grants = vec!["authorization_code", "refresh_token"];
        if enable_device_flow {
            grants.push("urn:ietf:params:oauth:grant-type:device_code");
        }
        self.create(name, &grants, redirect_uris, None, confidential, owner)
            .await
    }

    /// Renames a client and replaces its redirect URIs: `update()`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn update(&self, client: &mut Client, name: &str, redirect_uris: &[String]) -> laravel::Result<()> {
        update!(client {
            name: name.to_owned(),
            redirect_uris: to_json_list(redirect_uris)
        })
        .await?;
        Ok(())
    }

    /// Gives a client a new secret, returned in plain text: `regenerateSecret()`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn regenerate_secret(&self, client: &mut Client) -> laravel::Result<String> {
        let plain = laravel::str::random(40);
        let hashed = laravel::hash::make(&plain).await?.as_str().to_owned();
        update!(client { secret: Some(hashed) }).await?;
        Ok(plain)
    }

    /// Revokes a client and its tokens: `delete()`.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn delete(&self, client: &mut Client) -> laravel::Result<()> {
        for mut token in Token::query()
            .filter(Token::client_id.eq(client.id.clone()))
            .get()
            .await?
        {
            if let Some(mut refresh) = token.refresh_token().await? {
                refresh.revoke().await?;
            }
            token.revoke().await?;
        }
        update!(client { revoked: true }).await?;
        Ok(())
    }
}
