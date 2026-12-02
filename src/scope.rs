//! `Scope`: a scope and its description.

use serde::Serialize;

/// A scope: Passport's `Scope` class, which serializes as `{"id": "...", "description": "..."}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Scope {
    /// The scope's id, such as `place-orders`.
    pub id: String,
    /// What the scope allows.
    pub description: String,
}

impl Scope {
    /// A scope.
    #[must_use]
    pub fn new(id: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            description: description.into(),
        }
    }
}

/// `ResolvesInheritedScopes::scopeExistsIn()`: whether `scope` is in `haystack`, or with
/// inherited scopes a parent of it is, such as `admin` for `admin:read`.
#[must_use]
pub(crate) fn scope_exists_in(scope: &str, haystack: &[String]) -> bool {
    let scopes = if crate::config::current().with_inherited_scopes {
        resolve_inherited_scopes(scope)
    } else {
        vec![scope.to_owned()]
    };
    scopes.iter().any(|scope| haystack.contains(scope))
}

/// `resolveInheritedScopes()`: `a:b:c` gives `a`, `a:b` and `a:b:c`.
fn resolve_inherited_scopes(scope: &str) -> Vec<String> {
    let parts: Vec<&str> = scope.split(':').collect();
    (0..parts.len()).map(|index| parts[..=index].join(":")).collect()
}
