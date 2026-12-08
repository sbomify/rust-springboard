//! Deterministic TEA UUIDs (v5, fixed namespace), so every object keeps its UUID across restarts and
//! rebuilds of the database.

use uuid::Uuid;

/// Namespace of every UUID this server mints.
pub const NAMESPACE: Uuid = Uuid::from_u128(0x5b0f_2c1e_8d4a_4e57_9a3c_6f21_d8e4_b790);

fn v5(name: &str) -> Uuid {
    Uuid::new_v5(&NAMESPACE, name.as_bytes())
}

/// A product, by its unversioned PURL (`pkg:maven/com.example/app`).
#[must_use]
pub fn product(product_purl: &str) -> Uuid {
    v5(product_purl)
}

/// A product release: its product's PURL at `version`.
#[must_use]
pub fn product_release(product_purl: &str, version: &str) -> Uuid {
    v5(&format!("{product_purl}@{version}"))
}

/// A component (one jar, or one actuator target at one version), by its component key.
#[must_use]
pub fn component(key: &str) -> Uuid {
    v5(&format!("component:{key}"))
}

/// The one release of a component.
#[must_use]
pub fn component_release(key: &str) -> Uuid {
    v5(&format!("component-release:{key}"))
}

/// The download of a component release.
#[must_use]
pub fn distribution(key: &str) -> Uuid {
    v5(&format!("distribution:{key}"))
}

/// An SBOM found in a component, by its path (jar member or actuator id).
#[must_use]
pub fn artifact(key: &str, path: &str) -> Uuid {
    v5(&format!("sbom:{key}:{path}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_distinct() {
        let key = "maven:com.example:app:1.0:jar";
        assert_eq!(component(key), component(key));
        assert_ne!(component(key), component_release(key));
        assert_ne!(component_release(key), distribution(key));
        assert_ne!(artifact(key, "a"), artifact(key, "b"));
        assert_ne!(
            product("pkg:maven/com.example/app"),
            product_release("pkg:maven/com.example/app", "1.0")
        );
    }
}
