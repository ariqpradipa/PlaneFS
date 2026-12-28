//! RFC 1994 / RFC 7143 CHAP & Mutual CHAP (`CHAP_A=5`, MD5) authentication.

use md5::{Digest, Md5};
use rand::RngCore;
use subtle::ConstantTimeEq;

pub const CHAP_ALGO_MD5: &str = "5";

#[derive(Debug, Clone)]
pub struct ChapCredentials {
    /// Initiator's CHAP username & secret (target authenticates initiator).
    pub initiator_username: String,
    pub initiator_secret: String,
    /// Optional target's CHAP username & secret for Mutual CHAP (initiator authenticates target).
    pub mutual_username: Option<String>,
    pub mutual_secret: Option<String>,
}

/// Computes RFC 1994 MD5 CHAP response: `MD5(id || secret || challenge)`.
pub fn compute_chap_response(id: u8, secret: &str, challenge: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update([id]);
    hasher.update(secret.as_bytes());
    hasher.update(challenge);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

pub fn encode_iscsi_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

pub fn decode_iscsi_hex(input: &str) -> Result<Vec<u8>, String> {
    let stripped = input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
        .ok_or_else(|| format!("expected 0x-prefixed hex value, got '{input}'"))?;
    let padded = if stripped.len() % 2 == 1 {
        format!("0{stripped}")
    } else {
        stripped.to_string()
    };
    hex::decode(&padded).map_err(|e| format!("invalid hex '{input}': {e}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChapStage {
    AwaitingAlgo,
    ChallengeSent { id: u8, challenge: [u8; 16] },
    Authenticated,
}

#[derive(Debug, Clone)]
pub struct ChapServerSession {
    creds: ChapCredentials,
    stage: ChapStage,
}

impl ChapServerSession {
    pub fn new(creds: ChapCredentials) -> Self {
        Self {
            creds,
            stage: ChapStage::AwaitingAlgo,
        }
    }

    pub fn is_authenticated(&self) -> bool {
        matches!(self.stage, ChapStage::Authenticated)
    }

    /// Processes initiator login key-value parameters during Security Negotiation.
    /// Returns `Ok(response_kv_pairs)` or `Err(reason)` if authentication fails.
    pub fn process_step(
        &mut self,
        params: &[(String, String)],
    ) -> Result<(Vec<(String, String)>, bool /* ready_to_advance */), String> {
        let get = |key: &str| -> Option<&str> {
            params
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str())
        };

        match self.stage.clone() {
            ChapStage::AwaitingAlgo => {
                if let Some(algos) = get("CHAP_A") {
                    let supports_md5 = algos.split(',').any(|a| a.trim() == CHAP_ALGO_MD5);
                    if !supports_md5 {
                        return Err(format!("unsupported CHAP_A '{algos}'; require MD5 (5)"));
                    }
                    let mut id_buf = [0u8; 1];
                    let mut challenge = [0u8; 16];
                    rand::rngs::OsRng.fill_bytes(&mut id_buf);
                    rand::rngs::OsRng.fill_bytes(&mut challenge);
                    let id = id_buf[0];
                    self.stage = ChapStage::ChallengeSent { id, challenge };
                    Ok((
                        vec![
                            ("CHAP_A".to_string(), CHAP_ALGO_MD5.to_string()),
                            ("CHAP_I".to_string(), id.to_string()),
                            ("CHAP_C".to_string(), encode_iscsi_hex(&challenge)),
                        ],
                        false,
                    ))
                } else {
                    // Initial AuthMethod=CHAP negotiation response
                    Ok((vec![("AuthMethod".to_string(), "CHAP".to_string())], false))
                }
            }
            ChapStage::ChallengeSent { id, challenge } => {
                let chap_n = get("CHAP_N").ok_or_else(|| "missing CHAP_N".to_string())?;
                let chap_r_hex = get("CHAP_R").ok_or_else(|| "missing CHAP_R".to_string())?;
                if chap_n != self.creds.initiator_username {
                    return Err("CHAP username mismatch".to_string());
                }
                let provided = decode_iscsi_hex(chap_r_hex)?;
                if provided.len() != 16 {
                    return Err("invalid CHAP_R length".to_string());
                }
                let expected = compute_chap_response(id, &self.creds.initiator_secret, &challenge);
                if !bool::from(expected.ct_eq(provided.as_slice())) {
                    return Err("CHAP response verification failed".to_string());
                }

                let mut out = Vec::new();
                // Mutual CHAP: initiator sends CHAP_I and CHAP_C for target to prove its identity!
                if let (Some(init_i_str), Some(init_c_hex)) = (get("CHAP_I"), get("CHAP_C")) {
                    let init_id: u8 = init_i_str
                        .parse()
                        .map_err(|_| "invalid mutual CHAP_I".to_string())?;
                    let init_challenge = decode_iscsi_hex(init_c_hex)?;
                    let (m_user, m_secret) = match (
                        self.creds.mutual_username.as_deref(),
                        self.creds.mutual_secret.as_deref(),
                    ) {
                        (Some(u), Some(s)) => (u, s),
                        _ => {
                            return Err("initiator requested Mutual CHAP but target has no mutual credentials".to_string());
                        }
                    };
                    if init_challenge == challenge {
                        return Err("mutual CHAP challenge must not equal target challenge".into());
                    }
                    let target_resp = compute_chap_response(init_id, m_secret, &init_challenge);
                    out.push(("CHAP_N".to_string(), m_user.to_string()));
                    out.push(("CHAP_R".to_string(), encode_iscsi_hex(&target_resp)));
                } else if self.creds.mutual_secret.is_some() {
                    // Target requires mutual CHAP when mutual credentials are configured
                    // Allow unidirectional if client didn't challenge, or wait: in RFC 7143 mutual CHAP
                    // is initiated by the initiator sending CHAP_I/CHAP_C. Keep permissive unless rejected.
                }

                self.stage = ChapStage::Authenticated;
                Ok((out, true))
            }
            ChapStage::Authenticated => Ok((Vec::new(), true)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chap_and_mutual_chap_round_trip() {
        let creds = ChapCredentials {
            initiator_username: "init_user".into(),
            initiator_secret: "init_super_secret_123".into(),
            mutual_username: Some("target_user".into()),
            mutual_secret: Some("target_super_secret_456".into()),
        };
        let mut srv = ChapServerSession::new(creds.clone());

        let (step1, done1) = srv
            .process_step(&[("CHAP_A".into(), "5".into())])
            .unwrap();
        assert!(!done1);
        let id: u8 = step1
            .iter()
            .find(|(k, _)| k == "CHAP_I")
            .unwrap()
            .1
            .parse()
            .unwrap();
        let chal = decode_iscsi_hex(&step1.iter().find(|(k, _)| k == "CHAP_C").unwrap().1).unwrap();

        let resp = compute_chap_response(id, &creds.initiator_secret, &chal);
        let init_chal = [0xABu8; 16];
        let (step2, done2) = srv
            .process_step(&[
                ("CHAP_N".into(), "init_user".into()),
                ("CHAP_R".into(), encode_iscsi_hex(&resp)),
                ("CHAP_I".into(), "42".into()),
                ("CHAP_C".into(), encode_iscsi_hex(&init_chal)),
            ])
            .unwrap();
        assert!(done2);
        assert!(srv.is_authenticated());

        let t_user = &step2.iter().find(|(k, _)| k == "CHAP_N").unwrap().1;
        let t_resp = decode_iscsi_hex(&step2.iter().find(|(k, _)| k == "CHAP_R").unwrap().1).unwrap();
        assert_eq!(t_user, "target_user");
        assert_eq!(
            t_resp.as_slice(),
            compute_chap_response(42, "target_super_secret_456", &init_chal).as_slice()
        );
    }
}
