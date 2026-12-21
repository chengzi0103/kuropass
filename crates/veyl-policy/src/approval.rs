use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use veyl_crypto::{sign_ed25519, verify_ed25519, SecretBytes32};

use crate::PolicyError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalChallenge {
    pub challenge_id: String,
    pub nonce: String,
    pub requester_process: String,
    pub item_id: String,
    pub item_title: String,
    pub target_host: String,
    pub http_method: String,
    pub http_path: String,
    pub reason: String,
    pub suggested_ttl_sec: u64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approve,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalDecisionPayload {
    pub challenge_id: String,
    pub nonce: String,
    pub decision: ApprovalDecision,
    pub granted_ttl_sec: u64,
    pub max_uses: Option<u64>,
    pub decided_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedApprovalResponse {
    pub device_id: String,
    pub payload: ApprovalDecisionPayload,
    pub signature: Vec<u8>,
}

fn canonical_decision_bytes(p: &ApprovalDecisionPayload) -> Vec<u8> {
    let decision_str = match p.decision {
        ApprovalDecision::Approve => "approve",
        ApprovalDecision::Deny => "deny",
    };
    format!(
        "veyl:v1:approve|{}|{}|{}|{}|{}|{}",
        p.challenge_id,
        p.nonce,
        decision_str,
        p.granted_ttl_sec,
        p.max_uses
            .map(|m| m.to_string())
            .unwrap_or_else(|| "none".to_string()),
        p.decided_at
    )
    .into_bytes()
}

pub fn sign_approval_decision(
    device_id: &str,
    device_sign_sk: &SecretBytes32,
    payload: ApprovalDecisionPayload,
) -> SignedApprovalResponse {
    let msg = canonical_decision_bytes(&payload);
    let sig = sign_ed25519(device_sign_sk, &msg);
    SignedApprovalResponse {
        device_id: device_id.to_string(),
        payload,
        signature: sig.to_vec(),
    }
}

#[derive(Default)]
pub struct ApprovalVerifier {
    consumed_nonces: HashSet<String>,
}

impl ApprovalVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn verify_response(
        &mut self,
        challenge: &ApprovalChallenge,
        resp: &SignedApprovalResponse,
        trusted_device_sign_pk: &[u8; 32],
        now_ts: i64,
    ) -> Result<ApprovalDecisionPayload, PolicyError> {
        if resp.payload.challenge_id != challenge.challenge_id
            || resp.payload.nonce != challenge.nonce
        {
            return Err(PolicyError::ApprovalMismatch);
        }
        if self.consumed_nonces.contains(&challenge.nonce) {
            return Err(PolicyError::ApprovalReplayed);
        }
        if now_ts > challenge.expires_at {
            return Err(PolicyError::ApprovalExpired);
        }

        let msg = canonical_decision_bytes(&resp.payload);
        verify_ed25519(trusted_device_sign_pk, &msg, &resp.signature)
            .map_err(|_| PolicyError::InvalidApprovalSignature)?;

        self.consumed_nonces.insert(challenge.nonce.clone());

        if resp.payload.decision != ApprovalDecision::Approve {
            return Err(PolicyError::ApprovalDeniedByUser);
        }
        Ok(resp.payload.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veyl_crypto::ed25519_public_from_seed;

    fn sample_challenge(expires_at: i64) -> ApprovalChallenge {
        ApprovalChallenge {
            challenge_id: "ch-1".into(),
            nonce: "nonce-xyz".into(),
            requester_process: "claude".into(),
            item_id: "item-stripe".into(),
            item_title: "Stripe Live".into(),
            target_host: "api.stripe.com".into(),
            http_method: "POST".into(),
            http_path: "/v1/refunds".into(),
            reason: "Refund order".into(),
            suggested_ttl_sec: 300,
            expires_at,
        }
    }

    #[test]
    fn sec05_approval_forged_tampered_expired_replayed_rejected() {
        let iphone_sk = SecretBytes32::random();
        let iphone_pk = ed25519_public_from_seed(&iphone_sk);
        let attacker_sk = SecretBytes32::random();
        let challenge = sample_challenge(2000);

        let payload = ApprovalDecisionPayload {
            challenge_id: "ch-1".into(),
            nonce: "nonce-xyz".into(),
            decision: ApprovalDecision::Approve,
            granted_ttl_sec: 300,
            max_uses: Some(3),
            decided_at: 1900,
        };

        let mut verifier = ApprovalVerifier::new();

        // (a) Forged key signature rejected
        let forged = sign_approval_decision("iphone-1", &attacker_sk, payload.clone());
        assert_eq!(
            verifier.verify_response(&challenge, &forged, &iphone_pk, 1905),
            Err(PolicyError::InvalidApprovalSignature)
        );

        // (b) Tampered granted_ttl_sec rejected
        let mut tampered = sign_approval_decision("iphone-1", &iphone_sk, payload.clone());
        tampered.payload.granted_ttl_sec = 86400;
        assert_eq!(
            verifier.verify_response(&challenge, &tampered, &iphone_pk, 1905),
            Err(PolicyError::InvalidApprovalSignature)
        );

        // (c) Expired challenge rejected
        let valid = sign_approval_decision("iphone-1", &iphone_sk, payload);
        assert_eq!(
            verifier.verify_response(&challenge, &valid, &iphone_pk, 2001),
            Err(PolicyError::ApprovalExpired)
        );

        // (d) Valid once, second replay rejected
        let approved = verifier
            .verify_response(&challenge, &valid, &iphone_pk, 1910)
            .expect("valid approval passes once");
        assert_eq!(approved.granted_ttl_sec, 300);

        assert_eq!(
            verifier.verify_response(&challenge, &valid, &iphone_pk, 1911),
            Err(PolicyError::ApprovalReplayed)
        );
    }
}
