//! The RSA keys that sign and verify access tokens: `oauth-private.key` and `oauth-public.key`.

use crate::config::{self, PassportConfig};

/// The private key's PEM: `PASSPORT_PRIVATE_KEY` or `storage/oauth-private.key`.
///
/// # Errors
///
/// Fails when neither is set.
pub fn private_key() -> laravel::Result<String> {
    key(&config::current(), true)
}

/// The public key's PEM: `PASSPORT_PUBLIC_KEY` or `storage/oauth-public.key`.
///
/// # Errors
///
/// Fails when neither is set.
pub fn public_key() -> laravel::Result<String> {
    key(&config::current(), false)
}

fn key(config: &PassportConfig, private: bool) -> laravel::Result<String> {
    let configured = if private {
        &config.private_key
    } else {
        &config.public_key
    };
    if let Some(pem) = configured.as_ref().filter(|pem| !pem.is_empty()) {
        return Ok(pem.replace("\\n", "\n"));
    }
    let file = config.key_file(if private {
        "oauth-private.key"
    } else {
        "oauth-public.key"
    });
    std::fs::read_to_string(&file).map_err(|_| {
        laravel::Error::msg(format!(
            "Key path \"file://{}\" does not exist or is not readable",
            file.display()
        ))
    })
}

/// Generates a 4096-bit RSA key pair as PKCS#8 and SPKI PEMs, as `passport:keys` does.
///
/// # Errors
///
/// Fails when the key can't be generated or encoded.
pub fn generate(bits: usize) -> laravel::Result<(String, String)> {
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};

    let mut rng = getrandom::SysRng;
    let private = rsa::PrivateKey::new(&mut rng, bits).map_err(|error| laravel::Error::msg(error.to_string()))?;
    let public = rsa::PublicKey::from(&private);
    let private_pem = private
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|error| laravel::Error::msg(error.to_string()))?
        .to_string();
    let public_pem = public
        .to_public_key_pem(LineEnding::LF)
        .map_err(|error| laravel::Error::msg(error.to_string()))?;
    Ok((private_pem, public_pem))
}
