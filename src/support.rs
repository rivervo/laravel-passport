//! Helpers that league/oauth2-server and PHP give Passport.

use base64::Engine as _;
use serde_json::{Map, Value};

/// PHP's `http_build_query()` of a flat payload.
#[must_use]
pub fn http_build_query(payload: &Map<String, Value>) -> String {
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    for (key, value) in payload {
        let text = match value {
            Value::Null => continue,
            Value::String(text) => text.clone(),
            Value::Bool(true) => "1".to_owned(),
            Value::Bool(false) => "0".to_owned(),
            other => other.to_string(),
        };
        serializer.append_pair(key, &text);
    }
    serializer.finish()
}

/// `generateUniqueIdentifier()`: 40 random bytes as 80 hex characters.
#[must_use]
pub fn generate_unique_identifier() -> String {
    let mut bytes = [0u8; 40];
    getrandom::fill(&mut bytes).expect("random bytes");
    hex::encode(bytes)
}

/// `getBasicAuthCredentials()`: the user and password of a `Basic` `Authorization` header.
#[must_use]
pub fn basic_auth_credentials(header: Option<&str>) -> (Option<String>, Option<String>) {
    let Some(header) = header else {
        return (None, None);
    };
    if header.len() < 6 || !header[..6].eq_ignore_ascii_case("Basic ") {
        return (None, None);
    }
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(header[6..].trim()) else {
        return (None, None);
    };
    let Ok(decoded) = String::from_utf8(decoded) else {
        return (None, None);
    };
    let Some((user, password)) = decoded.split_once(':') else {
        return (None, None);
    };
    if user.is_empty() {
        return (None, None);
    }
    (Some(user.to_owned()), Some(password.to_owned()))
}

/// `parseParam()`: a trimmed parameter, or the default, or `None` when empty.
#[must_use]
pub fn parse_param(params: &Map<String, Value>, name: &str, default: Option<&str>) -> Option<String> {
    let value = match params.get(name) {
        Some(Value::String(text)) => text.trim().to_owned(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(true)) => "1".to_owned(),
        _ => String::new(),
    };
    if value.is_empty() {
        return default
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
    }
    Some(value)
}

/// `convertScopesQueryStringToArray()`.
#[must_use]
pub fn scopes_from_string(scopes: &str) -> Vec<String> {
    scopes
        .trim()
        .split(' ')
        .filter(|scope| !scope.is_empty())
        .map(str::to_owned)
        .collect()
}
