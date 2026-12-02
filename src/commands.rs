//! The `passport:*` commands.

use laravel::console::{Console, command};

use crate::clients::{ClientRepository, NewClient};
use crate::config;
use crate::models::{AuthCode, Client, DeviceCode, RefreshToken, Token};

/// Create the encryption keys for API authentication.
#[command("passport:keys")]
pub async fn keys(
    /// Overwrite keys they already exist
    #[arg(long)]
    force: bool,
    /// The length of the private key
    #[arg(long, default_value_t = 4096)]
    length: usize,
    console: &mut Console,
) -> laravel::Result<u8> {
    let config = config::current();
    let public = config.key_file("oauth-public.key");
    let private = config.key_file("oauth-private.key");
    if (public.exists() || private.exists()) && !force {
        console.error("Encryption keys already exist. Use the --force option to overwrite them.");
        return Ok(1);
    }
    let (private_pem, public_pem) = crate::keys::generate(length)?;
    if let Some(parent) = private.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&public, public_pem)?;
    std::fs::write(&private, private_pem)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o660))?;
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600))?;
    }
    console.info("Encryption keys generated successfully.");
    Ok(0)
}

/// Run the commands necessary to prepare Passport for use.
#[command("passport:install")]
pub async fn install(
    /// Overwrite keys they already exist
    #[arg(long)]
    force: bool,
    /// The length of the private key
    #[arg(long, default_value_t = 4096)]
    length: usize,
    console: &mut Console,
) -> laravel::Result<u8> {
    let _ = keys(force, length, console).await?;
    if console
        .confirm("Would you like to create the \"personal access\" grant client?")
        .default(true)
        .await
        .unwrap_or(true)
    {
        let name = laravel::config().app.name.clone();
        ClientRepository
            .create_personal_access_grant_client(&name, Some("users"))
            .await?;
        console.info("New client created successfully.");
    }
    Ok(0)
}

fn print_client(console: &mut Console, new: &NewClient) {
    console.line(format!(
        "Client ID ........................................ {}",
        new.client.id
    ));
    if let Some(secret) = &new.plain_secret {
        console.line(format!("Client Secret .................................... {secret}"));
        console.warn("The client secret will not be shown again, so don't lose it!");
    }
}

async fn ask_redirect(console: &mut Console, redirect_uri: Option<String>) -> laravel::Result<String> {
    match redirect_uri {
        Some(uri) => Ok(uri),
        None => console
            .ask("Where should we redirect the request after authorization?")
            .default(laravel::url::to("/auth/callback"))
            .await
            .map_err(|error| laravel::Error::msg(error.to_string())),
    }
}

/// Create a client for issuing access tokens.
#[command("passport:client")]
#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
pub async fn client(
    /// Create a personal access token client
    #[arg(long)]
    personal: bool,
    /// Create a password grant client
    #[arg(long)]
    password: bool,
    /// Create a client credentials grant client
    #[arg(long)]
    client: bool,
    /// Create an implicit grant client
    #[arg(long)]
    implicit: bool,
    /// Create a device authorization grant client
    #[arg(long)]
    device: bool,
    /// The name of the client
    #[arg(long)]
    name: Option<String>,
    /// The name of the user provider
    #[arg(long)]
    provider: Option<String>,
    /// The URI to redirect to after authorization
    #[arg(long = "redirect_uri")]
    redirect_uri: Option<String>,
    /// Create a public client (without secret)
    #[arg(long)]
    public: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    let app_name = laravel::config().app.name.clone();
    let name = match name {
        Some(name) => name,
        None => console
            .ask("What should we name the client?")
            .default(app_name)
            .await
            .map_err(|error| laravel::Error::msg(error.to_string()))?,
    };
    let provider = provider.unwrap_or_else(|| "users".to_owned());
    let created = if personal {
        ClientRepository
            .create_personal_access_grant_client(&name, Some(&provider))
            .await?;
        None
    } else if password {
        Some(
            ClientRepository
                .create_password_grant_client(&name, Some(&provider), !public)
                .await?,
        )
    } else if client {
        Some(ClientRepository.create_client_credentials_grant_client(&name).await?)
    } else if implicit {
        let uris: Vec<String> = ask_redirect(console, redirect_uri)
            .await?
            .split(',')
            .map(str::to_owned)
            .collect();
        Some(ClientRepository.create_implicit_grant_client(&name, &uris).await?)
    } else if device {
        Some(
            ClientRepository
                .create_device_authorization_grant_client(&name, !public, None)
                .await?,
        )
    } else {
        let uris: Vec<String> = ask_redirect(console, redirect_uri)
            .await?
            .split(',')
            .map(str::to_owned)
            .collect();
        let device_flow = config::current().device_code_grant_enabled
            && console
                .confirm("Would you like to enable the device authorization flow for this client?")
                .default(false)
                .await
                .unwrap_or(false);
        Some(
            ClientRepository
                .create_authorization_code_grant_client(&name, &uris, !public, None, device_flow)
                .await?,
        )
    };
    console.info("New client created successfully.");
    if let Some(new) = created {
        print_client(console, &new);
    }
    Ok(0)
}

/// Purge revoked and / or expired tokens and authentication codes.
#[command("passport:purge")]
pub async fn purge(
    /// Only purge revoked tokens and authentication codes
    #[arg(long)]
    revoked: bool,
    /// Only purge expired tokens and authentication codes
    #[arg(long)]
    expired: bool,
    /// The number of hours to retain expired tokens
    #[arg(long, default_value_t = 168)]
    hours: i64,
    console: &mut Console,
) -> laravel::Result<u8> {
    let purge_revoked = revoked || !expired;
    let purge_expired = expired || !revoked;
    let before = laravel::now()
        .timestamp()
        .checked_sub(laravel::time::SignedDuration::from_hours(hours))
        .map_err(|error| laravel::Error::msg(error.to_string()))?;
    let now = laravel::now().timestamp();
    let matches = |is_revoked: bool, expires_at: Option<laravel::time::Timestamp>| {
        (purge_revoked && is_revoked) || (purge_expired && expires_at.is_some_and(|expires| expires < before))
    };

    let refresh_tokens = RefreshToken::query().get().await?;
    for token in Token::query().get().await? {
        if !matches(token.revoked, token.expires_at) {
            continue;
        }
        let has_active_refresh = refresh_tokens.iter().any(|refresh| {
            refresh.access_token_id == token.id
                && !refresh.revoked
                && refresh.expires_at.is_none_or(|expires| expires > now)
        });
        if !has_active_refresh {
            token.delete().await?;
        }
    }
    for code in AuthCode::query().get().await? {
        if matches(code.revoked, code.expires_at) {
            code.delete().await?;
        }
    }
    for refresh in refresh_tokens {
        if matches(refresh.revoked, refresh.expires_at) {
            refresh.delete().await?;
        }
    }
    if config::current().device_code_grant_enabled {
        for code in DeviceCode::query().get().await? {
            if matches(code.revoked, code.expires_at) {
                code.delete().await?;
            }
        }
    }

    let mut parts = Vec::new();
    if purge_revoked {
        parts.push("revoked items".to_owned());
    }
    if purge_expired {
        let days = hours / 24;
        let span = if hours % 24 == 0 && days > 0 {
            format!("{days} {}", if days == 1 { "day" } else { "days" })
        } else {
            format!("{hours} {}", if hours == 1 { "hour" } else { "hours" })
        };
        parts.push(format!("items expired for more than {span}"));
    }
    console.info(format!("Purged {}.", parts.join(" and ")));
    Ok(0)
}

/// Hash all of the existing secrets in the clients table.
#[command("passport:hash")]
pub async fn hash(
    /// Force the operation to run without confirmation prompt
    #[arg(long)]
    force: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    let confirmed = force
        || console
            .confirm("Are you sure you want to hash all client secrets? This cannot be undone.")
            .await
            .unwrap_or(false);
    if !confirmed {
        return Ok(0);
    }
    for mut client in Client::query().filter(Client::secret.is_not_null()).get().await? {
        let secret = client.secret.clone().unwrap_or_default();
        if secret.starts_with("$2y$") || secret.starts_with("$2b$") || secret.starts_with("$argon2") {
            continue;
        }
        let hashed = laravel::hash::make(&secret).await?.as_str().to_owned();
        laravel::model::update!(client { secret: Some(hashed) }).await?;
    }
    console.info("All client secrets were successfully hashed.");
    Ok(0)
}
