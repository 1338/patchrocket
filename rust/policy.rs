use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Deserialize)]
pub struct ApprovalPolicy {
    strategies: Strategies,
    independent: bool,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Strategies {
    List(Vec<String>),
    Keyed(std::collections::BTreeMap<String, String>),
}

impl Strategies {
    fn allows(&self, strategy: &str) -> bool {
        match self {
            Self::List(strategies) => strategies.iter().any(|allowed| allowed == strategy),
            Self::Keyed(strategies) => strategies.values().any(|allowed| allowed == strategy),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct IndependentProof {
    #[serde(default)]
    passed: Value,
    #[serde(default)]
    patch_sha256: Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ApprovalHold {
    pub code: &'static str,
    pub reason: &'static str,
}

const STRATEGY_HELD: ApprovalHold = ApprovalHold {
    code: "strategy_held",
    reason: "This remediation strategy is held by the repository approval policy.",
};

const INDEPENDENT_VERIFICATION_REQUIRED: ApprovalHold = ApprovalHold {
    code: "independent_verification_required",
    reason: "The repository policy requires a passing independent verification of this patch.",
};

impl ApprovalPolicy {
    pub(crate) fn requires_independent_verification(&self) -> bool {
        self.independent
    }

    pub fn hold<E>(
        &self,
        strategy: &str,
        patch_sha256: Option<&Value>,
        read_latest_proof: impl FnOnce() -> Result<Option<IndependentProof>, E>,
    ) -> Result<Option<ApprovalHold>, E> {
        if !self.strategies.allows(strategy) {
            return Ok(Some(STRATEGY_HELD));
        }
        if !self.independent {
            return Ok(None);
        }

        let proof = read_latest_proof()?;
        let patch_sha256 = patch_sha256.and_then(Value::as_str);
        let verified = patch_sha256.is_some_and(|digest| {
            !digest.is_empty()
                && proof.is_some_and(|proof| {
                    php_truthy(&proof.passed) && proof.patch_sha256.as_str() == Some(digest)
                })
        });
        Ok((!verified).then_some(INDEPENDENT_VERIFICATION_REQUIRED))
    }
}

// Older records may encode the passing flag as an integer or string.
fn php_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64().is_some_and(|number| number != 0.0),
        Value::String(value) => !value.is_empty() && value != "0",
        Value::Array(values) => !values.is_empty(),
        Value::Object(values) => !values.is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_proof_only_for_allowed_strategies_that_require_it() {
        for (independent, strategy, expected) in [
            (false, "composer", None),
            (true, "npm", Some(STRATEGY_HELD)),
        ] {
            let policy: ApprovalPolicy = serde_json::from_value(
                json!({"strategies": ["composer"], "independent": independent}),
            )
            .unwrap();
            let hold = policy.hold::<()>(strategy, None, || panic!("proof was queried"));
            assert_eq!(hold.unwrap(), expected);
        }
    }

    #[test]
    fn requires_passing_independent_proof_for_the_exact_string_digest() {
        let policy: ApprovalPolicy =
            serde_json::from_value(json!({"strategies": {"2": "composer"}, "independent": true}))
                .unwrap();

        for (digest, proof, verified) in [
            (
                json!("17"),
                json!({"passed": true, "patch_sha256": "17"}),
                true,
            ),
            (
                json!("18"),
                json!({"passed": true, "patch_sha256": "17"}),
                false,
            ),
            (
                json!(17),
                json!({"passed": true, "patch_sha256": "17"}),
                false,
            ),
            (
                json!(""),
                json!({"passed": true, "patch_sha256": ""}),
                false,
            ),
            (
                json!("17"),
                json!({"passed": true, "patch_sha256": 17}),
                false,
            ),
            (
                json!("17"),
                json!({"passed": false, "patch_sha256": "17"}),
                false,
            ),
            (
                json!("17"),
                json!({"passed": 1, "patch_sha256": "17"}),
                true,
            ),
            (
                json!("17"),
                json!({"passed": "0", "patch_sha256": "17"}),
                false,
            ),
            (json!("17"), json!({"passed": true}), false),
            (Value::Null, Value::Null, false),
        ] {
            let proof = serde_json::from_value::<Option<IndependentProof>>(proof).unwrap();
            let hold = policy.hold::<()>("composer", Some(&digest), || Ok(proof));
            assert_eq!(
                hold.unwrap(),
                (!verified).then_some(INDEPENDENT_VERIFICATION_REQUIRED)
            );
        }
    }
}
