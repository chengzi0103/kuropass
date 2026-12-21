use std::fs;
use std::path::Path;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;
use veyl_store::{ItemPayload, VaultStore};

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

#[derive(Clone)]
struct SshIdentity {
    comment: String,
    pub_blob: Vec<u8>,
    seed: [u8; 32],
}

#[cfg(unix)]
pub async fn run_ssh_agent(sock_path: &Path, store: Option<Arc<Mutex<VaultStore>>>) -> anyhow::Result<()> {
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    if sock_path.exists() {
        let _ = fs::remove_file(sock_path);
    }
    let listener = UnixListener::bind(sock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600));
    }

    loop {
        let (stream, _) = listener.accept().await?;
        let st = store.clone();
        tokio::spawn(async move {
            let _ = handle_client(stream, st).await;
        });
    }
}

#[cfg(not(unix))]
pub async fn run_ssh_agent(
    _sock_path: &Path,
    _store: Option<Arc<Mutex<VaultStore>>>,
) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(unix)]
async fn handle_client(mut stream: UnixStream, store: Option<Arc<Mutex<VaultStore>>>) -> anyhow::Result<()> {
    let mut len_buf = [0u8; 4];
    loop {
        if stream.read_exact(&mut len_buf).await.is_err() {
            break;
        }
        let msg_len = u32::from_be_bytes(len_buf) as usize;
        if msg_len == 0 || msg_len > 1024 * 1024 {
            break;
        }
        let mut msg = vec![0u8; msg_len];
        stream.read_exact(&mut msg).await?;

        let identities = load_ssh_identities(store.as_ref()).await;
        let reply = process_agent_message(&msg, &identities);
        let reply_len = (reply.len() as u32).to_be_bytes();
        stream.write_all(&reply_len).await?;
        stream.write_all(&reply).await?;
    }
    Ok(())
}

#[cfg_attr(not(unix), allow(dead_code))]
async fn load_ssh_identities(store: Option<&Arc<Mutex<VaultStore>>>) -> Vec<SshIdentity> {
    let Some(store_arc) = store else {
        return Vec::new();
    };
    let guard = store_arc.lock().await;
    let Ok(items) = guard.all_unlocked_items() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (_id, _vid, _vt, payload) in items {
        if let ItemPayload::SshKey(ssh) = payload {
            if let Some((pub_blob, seed)) = parse_openssh_ed25519(&ssh.public_key, &ssh.private_key)
            {
                out.push(SshIdentity {
                    comment: ssh.title,
                    pub_blob,
                    seed,
                });
            }
        }
    }
    out
}

fn process_agent_message(msg: &[u8], identities: &[SshIdentity]) -> Vec<u8> {
    if msg.is_empty() {
        return vec![SSH_AGENT_FAILURE];
    }
    match msg[0] {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            let mut resp = vec![SSH_AGENT_IDENTITIES_ANSWER];
            resp.extend_from_slice(&(identities.len() as u32).to_be_bytes());
            for id in identities {
                push_ssh_string(&mut resp, &id.pub_blob);
                push_ssh_string(&mut resp, id.comment.as_bytes());
            }
            resp
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let payload = &msg[1..];
            let Some((req_blob, rest)) = read_ssh_string(payload) else {
                return vec![SSH_AGENT_FAILURE];
            };
            let Some((data, _rest2)) = read_ssh_string(rest) else {
                return vec![SSH_AGENT_FAILURE];
            };
            let Some(id) = identities.iter().find(|i| i.pub_blob.as_slice() == req_blob) else {
                return vec![SSH_AGENT_FAILURE];
            };
            let sk = SigningKey::from_bytes(&id.seed);
            let sig = sk.sign(data);

            let mut sig_blob = Vec::new();
            push_ssh_string(&mut sig_blob, b"ssh-ed25519");
            push_ssh_string(&mut sig_blob, &sig.to_bytes());

            let mut resp = vec![SSH_AGENT_SIGN_RESPONSE];
            push_ssh_string(&mut resp, &sig_blob);
            resp
        }
        _ => vec![SSH_AGENT_FAILURE],
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
fn parse_openssh_ed25519(public_key_line: &str, private_key_pem: &str) -> Option<(Vec<u8>, [u8; 32])> {
    let b64_pub = public_key_line.split_whitespace().nth(1)?;
    let pub_blob = STANDARD.decode(b64_pub).ok()?;

    // Extract unencrypted openssh-key-v1 ed25519 64-byte private key (seed32 || pub32)
    let b64_priv: String = private_key_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect();
    let priv_bytes = STANDARD.decode(b64_priv).ok()?;
    let magic = b"openssh-key-v1\0";
    if !priv_bytes.starts_with(magic) {
        return None;
    }
    let mut cur = &priv_bytes[magic.len()..];
    let (cipher, next) = read_ssh_string(cur)?;
    cur = next;
    if cipher != b"none" {
        return None;
    }
    let (_kdfname, next) = read_ssh_string(cur)?;
    cur = next;
    let (_kdfopts, next) = read_ssh_string(cur)?;
    cur = next;
    if cur.len() < 4 {
        return None;
    }
    let num_keys = u32::from_be_bytes(cur[..4].try_into().ok()?);
    cur = &cur[4..];
    for _ in 0..num_keys {
        let (_pk, next) = read_ssh_string(cur)?;
        cur = next;
    }
    let (priv_section, _) = read_ssh_string(cur)?;
    if priv_section.len() < 8 {
        return None;
    }
    // checkint1(4) + checkint2(4) + keytype + pubkey + priv64
    let p_cur = &priv_section[8..];
    let (ktype, p_cur) = read_ssh_string(p_cur)?;
    if ktype != b"ssh-ed25519" {
        return None;
    }
    let (_pk_copy, p_cur) = read_ssh_string(p_cur)?;
    let (sk64, _) = read_ssh_string(p_cur)?;
    if sk64.len() != 64 {
        return None;
    }
    let seed: [u8; 32] = sk64[..32].try_into().ok()?;
    Some((pub_blob, seed))
}

fn push_ssh_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn read_ssh_string(input: &[u8]) -> Option<(&[u8], &[u8])> {
    if input.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes(input[..4].try_into().ok()?) as usize;
    if input.len() < 4 + len {
        return None;
    }
    Some((&input[4..4 + len], &input[4 + len..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Verifier;

    #[test]
    fn ssh_agent_identities_and_sign_request() {
        let seed = [7u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let pk_bytes = sk.verifying_key().to_bytes();

        let mut pub_blob = Vec::new();
        push_ssh_string(&mut pub_blob, b"ssh-ed25519");
        push_ssh_string(&mut pub_blob, &pk_bytes);

        let id = SshIdentity {
            comment: "veyl-test-key".into(),
            pub_blob: pub_blob.clone(),
            seed,
        };

        let list_resp = process_agent_message(&[SSH_AGENTC_REQUEST_IDENTITIES], &[id.clone()]);
        assert_eq!(list_resp[0], SSH_AGENT_IDENTITIES_ANSWER);
        let count = u32::from_be_bytes(list_resp[1..5].try_into().unwrap());
        assert_eq!(count, 1);

        let mut sign_req = vec![SSH_AGENTC_SIGN_REQUEST];
        push_ssh_string(&mut sign_req, &pub_blob);
        push_ssh_string(&mut sign_req, b"git-commit-payload");
        sign_req.extend_from_slice(&0u32.to_be_bytes());

        let sign_resp = process_agent_message(&sign_req, &[id]);
        assert_eq!(sign_resp[0], SSH_AGENT_SIGN_RESPONSE);
        let (sig_blob, _) = read_ssh_string(&sign_resp[1..]).unwrap();
        let (alg, rest) = read_ssh_string(sig_blob).unwrap();
        assert_eq!(alg, b"ssh-ed25519");
        let (raw_sig, _) = read_ssh_string(rest).unwrap();
        let sig = ed25519_dalek::Signature::from_slice(raw_sig).unwrap();
        sk.verifying_key()
            .verify(b"git-commit-payload", &sig)
            .expect("valid ssh-ed25519 agent signature");
    }
}
