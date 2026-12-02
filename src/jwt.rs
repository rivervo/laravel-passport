//! Access tokens as JWTs: league/oauth2-server's `AccessTokenTrait` and `BearerTokenValidator`,
//! signed with RS256 and the same claims as lcobucci/jwt writes them.

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::OAuthServerException;

/// The claims of an access token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// The client's id: `aud`, one audience written as a string.
    pub aud: Value,
    /// The token's id: `jti`.
    pub jti: String,
    /// Issued at, in seconds with microseconds.
    pub iat: f64,
    /// Not before.
    pub nbf: f64,
    /// Expires at.
    pub exp: f64,
    /// The user's key, or the client's id for client credentials tokens: `sub`.
    pub sub: String,
    /// The scopes.
    pub scopes: Vec<String>,
}

impl Claims {
    /// The client's id: `aud[0]`.
    #[must_use]
    pub fn client_id(&self) -> Option<String> {
        match &self.aud {
            Value::String(aud) => Some(aud.clone()),
            Value::Array(items) => items.first().and_then(Value::as_str).map(str::to_owned),
            _ => None,
        }
    }
}

fn seconds(timestamp: laravel::time::Timestamp) -> f64 {
    let micros = timestamp.as_microsecond();
    let value = micros as f64 / 1_000_000.0;
    // lcobucci writes whole seconds as integers.
    if micros % 1_000_000 == 0 { value.trunc() } else { value }
}

/// Signs an access token: `AccessTokenTrait::toString()`.
///
/// # Errors
///
/// Fails when the private key is missing or invalid.
pub fn encode(
    client_id: &str,
    token_id: &str,
    expires_at: laravel::time::Timestamp,
    subject: &str,
    scopes: &[String],
) -> laravel::Result<String> {
    let now = laravel::now().timestamp();
    let claims = json!({
        "aud": client_id,
        "jti": token_id,
        "iat": seconds(now),
        "nbf": seconds(now),
        "exp": seconds(expires_at),
        "sub": subject,
        "scopes": scopes,
    });
    let key = crate::keys::private_key()?;
    if key.is_empty() {
        return Err(laravel::Error::msg("Private key is empty"));
    }
    let encoding = EncodingKey::from_rsa_pem(key.as_bytes()).map_err(|error| laravel::Error::msg(error.to_string()))?;
    let mut header = Header::new(Algorithm::RS256);
    header.typ = Some("JWT".to_owned());
    jsonwebtoken::encode(&header, &claims, &encoding).map_err(|error| laravel::Error::msg(error.to_string()))
}

/// Verifies an access token's signature and times: the `BearerTokenValidator` constraints.
///
/// # Errors
///
/// Fails with an `access_denied` error as league/oauth2-server does.
pub fn decode(jwt: &str) -> Result<Claims, OAuthServerException> {
    let key = crate::keys::public_key().map_err(|error| OAuthServerException::server_error(&error.to_string()))?;
    let decoding = DecodingKey::from_rsa_pem(key.as_bytes())
        .map_err(|error| OAuthServerException::server_error(&error.to_string()))?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.validate_exp = false;
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    let data = jsonwebtoken::decode::<Claims>(jwt, &decoding, &validation).map_err(|error| match error.kind() {
        jsonwebtoken::errors::ErrorKind::InvalidSignature => {
            OAuthServerException::access_denied(Some("Access token could not be verified".to_owned()), None)
        }
        _ => OAuthServerException::access_denied(Some(error.to_string()), None),
    })?;
    let now = laravel::now().timestamp().as_microsecond() as f64 / 1_000_000.0;
    let claims = data.claims;
    if claims.iat > now || claims.nbf > now || claims.exp <= now {
        return Err(OAuthServerException::access_denied(
            Some("Access token could not be verified".to_owned()),
            None,
        ));
    }
    Ok(claims)
}
