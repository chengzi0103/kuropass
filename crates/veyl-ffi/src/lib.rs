mod classifier;
mod embedded_daemon;
mod qr_decode;
mod totp;

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Value};
use url::Url;
use veyl_crypto::{
    derive_account_keys, derive_recovery_keys, evaluate_password_strength, generate_share_key,
    inspect_share_drop_version, validate_email, validate_master_password, KdfParams, RecoveryCode,
};
#[cfg(feature = "local-ssh")]
use veyl_store::ssh_import;
use veyl_store::{
    bitwarden, AccountSharePubkeyBundle, ItemPayload, SyncAccountBundle, SyncBlobRecord,
    SyncItemRecord, SyncVaultRecord, VaultStore,
};

pub struct VeylHandle {
    store: embedded_daemon::SharedStore,
    embedded_daemon: embedded_daemon::EmbeddedDaemonController,
    db_path: String,
}

impl Drop for VeylHandle {
    fn drop(&mut self) {
        let _ = self.embedded_daemon.stop();
    }
}

#[derive(Deserialize)]
struct FfiRequest {
    cmd: String,
    #[serde(default)]
    args: Value,
}

#[no_mangle]
pub extern "C" fn veyl_open(db_path: *const c_char) -> *mut VeylHandle {
    if db_path.is_null() {
        return std::ptr::null_mut();
    }
    let Ok(path_str) = unsafe { CStr::from_ptr(db_path) }.to_str() else {
        return std::ptr::null_mut();
    };
    let store = match VaultStore::open(Path::new(path_str)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[veyl-ffi] veyl_open failed for {path_str}: {e}");
            return std::ptr::null_mut();
        }
    };
    let handle = Box::new(VeylHandle {
        store: embedded_daemon::new_shared_store(store),
        embedded_daemon: embedded_daemon::EmbeddedDaemonController::new(),
        db_path: path_str.to_string(),
    });
    Box::into_raw(handle)
}

#[no_mangle]
pub extern "C" fn veyl_call(handle: *mut VeylHandle, req_json: *const c_char) -> *mut c_char {
    let resp = if handle.is_null() || req_json.is_null() {
        json!({ "ok": false, "error": "null FFI pointer" })
    } else {
        let h = unsafe { &*handle };
        match unsafe { CStr::from_ptr(req_json) }.to_str() {
            Ok(raw) => match serde_json::from_str::<FfiRequest>(raw) {
                Ok(req) => match dispatch_command(h, req) {
                    Ok(data) => json!({ "ok": true, "data": data }),
                    Err(e) => json!({ "ok": false, "error": e }),
                },
                Err(e) => json!({ "ok": false, "error": format!("invalid request JSON: {e}") }),
            },
            Err(_) => json!({ "ok": false, "error": "invalid UTF-8 request" }),
        }
    };

    let c_str = CString::new(resp.to_string())
        .unwrap_or_else(|_| CString::new(r#"{"ok":false,"error":"cstr encoding"}"#).unwrap());
    c_str.into_raw()
}

#[no_mangle]
pub extern "C" fn veyl_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}

#[no_mangle]
pub extern "C" fn veyl_close(handle: *mut VeylHandle) {
    if !handle.is_null() {
        unsafe {
            let _ = Box::from_raw(handle);
        }
    }
}

fn dispatch_command(h: &VeylHandle, req: FfiRequest) -> Result<Value, String> {
    let args = req.args;
    match req.cmd.as_str() {
        "embedded_daemon_start" => {
            let bind_addr = args["bind_addr"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("127.0.0.1:4789");
            let ca_dir = args["ca_dir"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(Path::new);
            let allow_locked = args["allow_locked"].as_bool().unwrap_or(false);
            return h
                .embedded_daemon
                .start(h.store.clone(), bind_addr, ca_dir, allow_locked);
        }
        "embedded_daemon_stop" => return Ok(h.embedded_daemon.stop()),
        "embedded_daemon_status" => return Ok(h.embedded_daemon.status()),
        _ => {}
    }

    let cmd_name = req.cmd.clone();
    let result = {
        let mut store = embedded_daemon::lock_store(&h.store);
        dispatch_store_command(h, &mut store, &cmd_name, args)
    };

    if result.is_ok() {
        match cmd_name.as_str() {
            "lock" | "reset_local_vault" => {
                let _ = h.embedded_daemon.stop();
            }
            "put_item"
            | "delete_item"
            | "import_env"
            | "import_bitwarden"
            | "accept_share_inline"
            | "accept_direct_share"
            | "attach_file"
            | "remove_attachment"
            | "store_file_blob"
            | "delete_file_blob"
            | "sync_apply_pull"
            | "sync_apply_blob"
            | "sync_import_account" => {
                let _ = h.embedded_daemon.sync_routes();
            }
            _ => {}
        }
    }

    result
}

fn dispatch_store_command(
    h: &VeylHandle,
    store: &mut VaultStore,
    cmd: &str,
    args: Value,
) -> Result<Value, String> {
    match cmd {
        "status" => {
            let initialized = store.is_initialized().map_err(|e| e.to_string())?;
            let unlocked = store.is_unlocked();
            let ident = store.locked_account_identity().ok().flatten();
            let account_id = ident.as_ref().map(|(id, _, _)| id.clone());
            let account_tag = ident
                .as_ref()
                .map(|(id, _, _)| veyl_crypto::compute_lan_account_tag(id));
            let email = store
                .account_email()
                .ok()
                .or_else(|| ident.as_ref().map(|(_, em, _)| em.clone()));
            let email_hint = email
                .as_deref()
                .map(veyl_crypto::mask_email_hint);
            let has_recovery_code = store.has_recovery_code().unwrap_or(false);
            let password_hint = store.password_hint().ok().flatten();
            let item_count = if unlocked {
                store.list_summaries(None, None).map(|v| v.len()).unwrap_or(0)
            } else {
                store.stored_item_count().unwrap_or(0)
            };
            Ok(json!({
                "initialized": initialized,
                "unlocked": unlocked,
                "account_id": account_id,
                "account_tag": account_tag,
                "email": email,
                "email_hint": email_hint,
                "item_count": item_count,
                "db_path": h.db_path,
                "has_recovery_code": has_recovery_code,
                "password_hint": password_hint,
            }))
        }
        "init_account" => {
            let email = req_str(&args, "email")?;
            let password = req_str(&args, "master_password")?;
            validate_master_password(&password, Some(&email)).map_err(|e| e.to_string())?;
            let hint = args["password_hint"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(h) = hint {
                if h == password {
                    return Err("密码提示词不能与主密码相同".into());
                }
                if h.chars().count() > 120 {
                    return Err("密码提示词最多 120 个字符".into());
                }
            }
            let device_name = args["device_name"].as_str().unwrap_or("VeylApp");
            let platform = args["platform"].as_str().unwrap_or(std::env::consts::OS);
            let account_id = store
                .init_account(&email, &password, device_name, platform)
                .map_err(|e| e.to_string())?;
            if let Some(h) = hint {
                store.set_password_hint(Some(h)).map_err(|e| e.to_string())?;
            }
            Ok(json!({
                "account_id": account_id,
                "password_hint": hint,
            }))
        }
        "check_password_strength" => {
            let password = args["password"].as_str().unwrap_or("");
            let email_str = args["email"]
                .as_str()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let mut extra_owned: Vec<String> = Vec::new();
            if !email_str.is_empty() {
                extra_owned.push(email_str.clone());
                if let Some((local, domain)) = email_str.split_once('@') {
                    if !local.is_empty() {
                        extra_owned.push(local.to_string());
                    }
                    if !domain.is_empty() {
                        extra_owned.push(domain.to_string());
                    }
                }
            }
            if let Some(arr) = args["user_inputs"].as_array() {
                for v in arr {
                    if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        extra_owned.push(s.to_string());
                    }
                }
            }
            let mut refs: Vec<&str> = vec!["kuropass", "veyl"];
            for s in &extra_owned {
                refs.push(s.as_str());
            }
            let report = evaluate_password_strength(password, &refs);
            serde_json::to_value(report).map_err(|e| e.to_string())
        }
        "validate_email" => {
            let email = args["email"].as_str().unwrap_or("");
            match validate_email(email) {
                Ok(norm) => Ok(json!({ "valid": true, "normalized": norm })),
                Err(e) => Ok(json!({ "valid": false, "error": e.to_string() })),
            }
        }
        "prepare_password_change" => {
            let current_password = req_str(&args, "current_password")?;
            let new_password = req_str(&args, "new_password")?;
            let email = store.account_email().ok();
            validate_master_password(&new_password, email.as_deref())
                .map_err(|e| e.to_string())?;
            let res = store
                .prepare_master_password_change(&current_password, &new_password)
                .map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "commit_password_change" => {
            let res = store
                .commit_master_password_change()
                .map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "cancel_password_change" => {
            store.cancel_master_password_change();
            Ok(json!({ "cancelled": true }))
        }
        "change_master_password" => {
            let current_password = req_str(&args, "current_password")?;
            let new_password = req_str(&args, "new_password")?;
            let email = store.account_email().ok();
            validate_master_password(&new_password, email.as_deref())
                .map_err(|e| e.to_string())?;
            store
                .prepare_master_password_change(&current_password, &new_password)
                .map_err(|e| e.to_string())?;
            let res = store
                .commit_master_password_change()
                .map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "set_password_hint" => {
            let hint = args["hint"].as_str();
            store.set_password_hint(hint).map_err(|e| e.to_string())?;
            Ok(json!({
                "password_hint": store.password_hint().ok().flatten(),
            }))
        }
        "setup_recovery_code" => {
            let res = store.setup_recovery_code().map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "prepare_biometric_password_reset" => {
            let new_password = req_str(&args, "new_password")?;
            let hint = args["password_hint"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(h) = hint {
                if h == new_password {
                    return Err("密码提示词不能与主密码相同".into());
                }
                if h.chars().count() > 120 {
                    return Err("密码提示词最多 120 个字符".into());
                }
            }
            let email = store.account_email().ok();
            validate_master_password(&new_password, email.as_deref()).map_err(|e| e.to_string())?;
            let mut res = store
                .prepare_unlocked_password_reset(&new_password)
                .map_err(|e| e.to_string())?;
            if let Some(h) = hint {
                res.bundle.password_hint = Some(h.to_string());
            }
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "prepare_recovery_with_code" => {
            let raw_code = req_str(&args, "recovery_code")?;
            let code = RecoveryCode::parse(&raw_code).map_err(|e| e.to_string())?;
            let new_password = req_str(&args, "new_password")?;
            let email = store.account_email().ok();
            validate_master_password(&new_password, email.as_deref()).map_err(|e| e.to_string())?;
            let res = store
                .prepare_recovery_with_code(&code, &new_password)
                .map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "commit_recovery_password_change" => {
            let res = store
                .commit_recovery_password_change()
                .map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "derive_recovery_auth" => {
            let raw_code = req_str(&args, "recovery_code")?;
            let code = RecoveryCode::parse(&raw_code).map_err(|e| e.to_string())?;
            let salt_b64 = req_str(&args, "recovery_salt_b64")?;
            let salt_vec = STANDARD
                .decode(salt_b64.trim())
                .map_err(|e| format!("invalid recovery salt: {e}"))?;
            let salt: [u8; 32] = salt_vec
                .try_into()
                .map_err(|_| "invalid recovery salt length".to_string())?;
            let keys = derive_recovery_keys(&code, &salt).map_err(|e| e.to_string())?;
            Ok(json!({ "recovery_auth_token_b64": STANDARD.encode(keys.auth_key.0) }))
        }
        "recover_remote_account" => {
            let raw_code = req_str(&args, "recovery_code")?;
            let code = RecoveryCode::parse(&raw_code).map_err(|e| e.to_string())?;
            let new_password = req_str(&args, "new_password")?;
            let bundle: SyncAccountBundle =
                serde_json::from_value(args["bundle"].clone()).map_err(|e| e.to_string())?;
            validate_master_password(&new_password, Some(&bundle.email))
                .map_err(|e| e.to_string())?;
            let vaults: Vec<SyncVaultRecord> = serde_json::from_value(
                args.get("vaults").cloned().unwrap_or_else(|| json!([])),
            )
            .map_err(|e| e.to_string())?;
            let items: Vec<SyncItemRecord> = serde_json::from_value(
                args.get("items").cloned().unwrap_or_else(|| json!([])),
            )
            .map_err(|e| e.to_string())?;
            let cursor = args["cursor"].as_i64().unwrap_or(0);
            let device_name = args["device_name"].as_str().unwrap_or("VeylApp");
            let platform = args["platform"].as_str().unwrap_or(std::env::consts::OS);
            let relay_url = args["relay_url"].as_str();

            let (chg, imported_count) = store
                .recover_remote_account_with_code(
                    &bundle,
                    &vaults,
                    &items,
                    cursor,
                    &code,
                    &new_password,
                    device_name,
                    platform,
                    relay_url,
                )
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "change_result": chg,
                "imported_count": imported_count,
            }))
        }
        "reset_local_vault" => {
            if args["confirm"].as_bool() != Some(true) {
                return Err("重置本地保险库需要传入 confirm: true".into());
            }
            store.reset_local_vault().map_err(|e| e.to_string())?;
            Ok(json!({ "reset": true }))
        }
        "unlock" => {
            let password = req_str(&args, "master_password")?;
            store.unlock(&password).map_err(|e| e.to_string())?;
            let email = store.account_email().ok();
            let item_count = store.list_summaries(None, None).map(|v| v.len()).unwrap_or(0);
            Ok(json!({
                "unlocked": true,
                "email": email,
                "item_count": item_count,
            }))
        }
        "export_biometric_key" => {
            let bundle = store
                .export_biometric_unlock_bundle()
                .map_err(|e| e.to_string())?;
            serde_json::to_value(bundle).map_err(|e| e.to_string())
        }
        "remote_unlock_compute_code" => {
            let challenge_id = req_str(&args, "challenge_id")?;
            let ephemeral_pk_b64 = req_str(&args, "ephemeral_pk_b64")?;
            let pk_vec = STANDARD
                .decode(ephemeral_pk_b64.trim())
                .map_err(|_| "invalid ephemeral_pk_b64".to_string())?;
            let pk: [u8; 32] = pk_vec
                .try_into()
                .map_err(|_| "invalid ephemeral public key length".to_string())?;
            let code = veyl_crypto::compute_remote_unlock_code(&challenge_id, &pk);
            Ok(json!({ "verification_code": code }))
        }
        "remote_unlock_seal_approval" => {
            let challenge_id = req_str(&args, "challenge_id")?;
            let expected_account_id = req_str(&args, "account_id")?;
            let ephemeral_pk_b64 = req_str(&args, "ephemeral_pk_b64")?;
            let expected_ver = args["keyset_version"]
                .as_u64()
                .ok_or_else(|| "missing `keyset_version`".to_string())? as u32;
            let bundle = store
                .export_biometric_unlock_bundle()
                .map_err(|e| e.to_string())?;
            if bundle.account_id != expected_account_id {
                return Err(format!(
                    "手机当前登录账号 ({}) 与电脑请求的账号不一致，无法远程解锁",
                    bundle.email
                ));
            }
            if bundle.keyset_version != expected_ver {
                return Err("手机与电脑的密钥版本不一致，请先两端同步后再试".to_string());
            }
            let (sealed_b64, verification_code) = veyl_crypto::seal_remote_unlock_bundle(
                &challenge_id,
                &bundle.account_id,
                bundle.keyset_version,
                &ephemeral_pk_b64,
                &bundle.auk_b64,
                &bundle.server_auth_key_b64,
            )
            .map_err(|e| e.to_string())?;
            Ok(json!({
                "sealed_b64": sealed_b64,
                "verification_code": verification_code,
                "email": bundle.email,
            }))
        }
        "unlock_biometric" => {
            let auk_b64 = req_str(&args, "auk_b64")?;
            let server_auth_key_b64 = req_str(&args, "server_auth_key_b64")?;
            let expected_ver = args["keyset_version"].as_u64().map(|v| v as u32);
            store
                .unlock_with_biometric_bundle(&auk_b64, &server_auth_key_b64, expected_ver)
                .map_err(|e| e.to_string())?;
            let email = store.account_email().ok();
            let item_count = store.list_summaries(None, None).map(|v| v.len()).unwrap_or(0);
            Ok(json!({
                "unlocked": true,
                "email": email,
                "item_count": item_count,
            }))
        }
        "lock" => {
            store.lock();
            Ok(json!({ "locked": true }))
        }
        "list_items" => {
            let query = args["query"].as_str();
            let env_f = args["env"].as_str();
            let kind_f = args["kind"].as_str();
            let project_f = args["project"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let mut items = store.list_summaries(query, env_f).map_err(|e| e.to_string())?;
            if let Some(k) = kind_f {
                match k {
                    "ssh_key" => items.retain(|it| {
                        it.kind == "ssh_key" || it.tags.iter().any(|t| t == "ssh-host")
                    }),
                    "login" => items.retain(|it| {
                        it.kind == "login" && !it.tags.iter().any(|t| t == "ssh-host")
                    }),
                    other => items.retain(|it| it.kind == other),
                }
            }
            if let Some(proj) = project_f {
                if proj == "__unassigned__" {
                    items.retain(|it| it.project.is_none());
                } else {
                    items.retain(|it| {
                        it.project
                            .as_deref()
                            .map(|p| p.eq_ignore_ascii_case(proj))
                            == Some(true)
                    });
                }
            }
            Ok(json!({ "items": items }))
        }
        "get_item" => {
            let item_id = req_str(&args, "item_id")?;
            let payload = store.get_item(&item_id).map_err(|e| e.to_string())?;
            Ok(json!({ "item_id": item_id, "payload": payload }))
        }
        "put_item" => {
            let item_id = args["item_id"].as_str();
            let payload: ItemPayload =
                serde_json::from_value(args["payload"].clone()).map_err(|e| e.to_string())?;
            let title = payload.title().to_string();
            let vault_id = store
                .default_personal_vault_id()
                .map_err(|e| e.to_string())?;
            let id = store
                .put_item(&vault_id, item_id, payload)
                .map_err(|e| e.to_string())?;
            let _ = store.append_audit(
                "app",
                "item_saved",
                Some(&id),
                None,
                None,
                None,
                Some(200),
                &json!({ "title": title }).to_string(),
            );
            Ok(json!({ "item_id": id }))
        }
        "delete_item" => {
            let item_id = req_str(&args, "item_id")?;
            store.delete_item(&item_id).map_err(|e| e.to_string())?;
            let _ = store.append_audit(
                "app",
                "item_deleted",
                Some(&item_id),
                None,
                None,
                None,
                Some(200),
                "{}",
            );
            Ok(json!({ "deleted": true }))
        }
        "import_env" => {
            let content = req_str(&args, "content")?;
            let env_name = args["env"].as_str().unwrap_or("dev");
            let repo_id = args["repo_id"].as_str();
            let project = args["project"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let vault_id = store
                .default_personal_vault_id()
                .map_err(|e| e.to_string())?;
            let result = veyl_store::import_dotenv_for_project(
                store,
                &vault_id,
                &content,
                env_name,
                repo_id,
                project,
                "imported-env",
            )
            .map_err(|e| e.to_string())?;
            let secret_count = result.api_secrets.len();
            let bundle_count = result.bundle_entries;
            let _ = store.append_audit(
                "app",
                "import_env",
                None,
                None,
                None,
                None,
                Some(200),
                &json!({ "api_secrets": secret_count, "bundle_entries": bundle_count }).to_string(),
            );
            Ok(json!({ "api_secrets": secret_count, "bundle_entries": bundle_count }))
        }
        "generate_share_key" => Ok(json!({ "share_key": generate_share_key() })),
        "export_share_inline" => {
            let (item_ids, repo_id) = extract_share_target(&args)?;
            let title = args["title"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let expires_at = args["expires_at"].as_i64();
            let share_key = args["share_key"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let require_share_key =
                args["require_share_key"].as_bool().unwrap_or(false) || share_key.is_some();
            let res = store
                .export_protected_share_bytes(
                    item_ids.as_deref(),
                    repo_id.as_deref(),
                    title,
                    expires_at,
                    share_key,
                    require_share_key,
                )
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "count": res.count,
                "share_scope": res.share_scope,
                "repo_id": res.repo_id,
                "title": res.title,
                "sealed_b64": STANDARD.encode(&res.sealed_bytes),
                "fragment_key": res.fragment_key,
                "share_key": res.share_key,
                "requires_share_key": require_share_key,
                "expires_at": res.expires_at,
            }))
        }
        "preview_share_inline" => {
            let sealed_b64 = req_str(&args, "sealed_b64")?;
            let fragment_key = req_str(&args, "fragment_key")?;
            let share_key = args["share_key"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let sealed = STANDARD
                .decode(sealed_b64.trim())
                .map_err(|e| format!("invalid base64 share payload: {e}"))?;
            let ver = inspect_share_drop_version(&sealed)
                .map_err(|_| "invalid share envelope".to_string())?;
            if ver == 2 && share_key.is_none() {
                return Ok(json!({
                    "requires_share_key": true,
                    "unlocked": false,
                }));
            }
            let preview = store
                .preview_share_bytes(&sealed, &fragment_key, share_key)
                .map_err(|e| e.to_string())?;
            let mut v = serde_json::to_value(preview).map_err(|e| e.to_string())?;
            if let Some(obj) = v.as_object_mut() {
                obj.insert("requires_share_key".into(), json!(ver == 2));
                obj.insert("unlocked".into(), json!(true));
            }
            Ok(v)
        }
        "accept_share_inline" => {
            let sealed_b64 = req_str(&args, "sealed_b64")?;
            let fragment_key = req_str(&args, "fragment_key")?;
            let share_key = args["share_key"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let sealed = STANDARD
                .decode(sealed_b64.trim())
                .map_err(|e| format!("invalid base64 share payload: {e}"))?;
            let res = store
                .accept_share_bytes_with_key(&sealed, &fragment_key, share_key)
                .map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "account_share_pubkey" => {
            let (pubkey, auth_token_b64) = store
                .export_share_pubkey_bundle()
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "pubkey": pubkey,
                "auth_token_b64": auth_token_b64,
            }))
        }
        "seal_direct_share" => {
            let (item_ids, repo_id) = extract_share_target(&args)?;
            let title = args["title"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let expires_at = args["expires_at"].as_i64();
            let share_key = args["share_key"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let require_share_key =
                args["require_share_key"].as_bool().unwrap_or(false) || share_key.is_some();
            let recipient: AccountSharePubkeyBundle =
                serde_json::from_value(args["recipient_pubkey"].clone())
                    .map_err(|e| format!("invalid recipient_pubkey: {e}"))?;
            let (sealed, resolved_key) = store
                .seal_direct_share_with_key(
                    item_ids.as_deref(),
                    repo_id.as_deref(),
                    title,
                    expires_at,
                    share_key,
                    require_share_key,
                    &recipient,
                )
                .map_err(|e| e.to_string())?;
            let mut v = serde_json::to_value(sealed).map_err(|e| e.to_string())?;
            if let Some(k) = resolved_key {
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("share_key".into(), json!(k));
                }
            }
            Ok(v)
        }
        "preview_direct_share" => {
            let share_id = req_str(&args, "share_id")?;
            let sender_account_id = req_str(&args, "sender_account_id")?;
            let sender_email = req_str(&args, "sender_email")?;
            let sender_sign_pk_b64 = req_str(&args, "sender_sign_pk_b64")?;
            let sealed_b64 = req_str(&args, "sealed_b64")?;
            let sender_sig_b64 = req_str(&args, "sender_sig_b64")?;
            let share_key = args["share_key"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let preview = store
                .preview_direct_share_with_key(
                    &share_id,
                    &sender_account_id,
                    &sender_email,
                    &sender_sign_pk_b64,
                    &sealed_b64,
                    &sender_sig_b64,
                    share_key,
                )
                .map_err(|e| e.to_string())?;
            serde_json::to_value(preview).map_err(|e| e.to_string())
        }
        "accept_direct_share" => {
            let share_id = req_str(&args, "share_id")?;
            let sender_account_id = req_str(&args, "sender_account_id")?;
            let sender_email = req_str(&args, "sender_email")?;
            let sender_sign_pk_b64 = req_str(&args, "sender_sign_pk_b64")?;
            let sealed_b64 = req_str(&args, "sealed_b64")?;
            let sender_sig_b64 = req_str(&args, "sender_sig_b64")?;
            let share_key = args["share_key"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let res = store
                .accept_direct_share_with_key(
                    &share_id,
                    &sender_account_id,
                    &sender_email,
                    &sender_sign_pk_b64,
                    &sealed_b64,
                    &sender_sig_b64,
                    share_key,
                )
                .map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "generate_password" => {
            let length = args["length"].as_u64().unwrap_or(20).clamp(8, 64) as usize;
            let symbols = args["symbols"].as_bool().unwrap_or(true);
            let pw = generate_strong_password(length, symbols);
            let mut draft_id = None;
            if args["save_draft"].as_bool().unwrap_or(false) && store.is_unlocked() {
                let domain = args["domain"].as_str().unwrap_or("manual");
                let dev = args["device"].as_str().unwrap_or("VeylApp");
                if let Ok(did) = store.save_generator_draft(domain, &pw, dev) {
                    draft_id = Some(did);
                }
            }
            Ok(json!({ "password": pw, "draft_id": draft_id }))
        }
        "list_generator_drafts" => {
            let limit = args["limit"].as_u64().unwrap_or(20) as usize;
            let drafts = store
                .list_generator_drafts(limit)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "drafts": drafts }))
        }
        "compute_totp" => {
            let secret_b32 = req_str(&args, "secret_b32")?;
            let digits = args["digits"].as_u64().unwrap_or(6) as u8;
            let period = args["period"].as_u64().unwrap_or(30);
            let alg = args["algorithm"].as_str().unwrap_or("SHA1");
            let (code, remaining_sec) = totp::compute_totp_code(&secret_b32, digits, period, alg)?;
            Ok(json!({
                "code": code,
                "remaining_sec": remaining_sec,
                "period": period.max(1),
                "algorithm": alg,
            }))
        }
        "parse_otpauth" => {
            let uri = req_str(&args, "uri")?;
            let entries = totp::parse_otpauth_uri(&uri)?;
            Ok(json!({ "entries": entries }))
        }
        "build_otpauth" => {
            let item_id = req_str(&args, "item_id")?;
            let payload = store.get_item(&item_id).map_err(|e| e.to_string())?;
            let ItemPayload::Login(l) = payload else {
                return Err("只有网页登录条目支持生成 2FA 二维码链接".into());
            };
            let cfg = l
                .totp
                .as_ref()
                .ok_or("该条目尚未配置 TOTP 密钥")?;
            let uri = totp::build_otpauth_uri(&l.title, &l.username, cfg);
            Ok(json!({ "uri": uri }))
        }
        "list_totp_items" => {
            let raw_items = store.list_totp_items().map_err(|e| e.to_string())?;
            let mut out = Vec::with_capacity(raw_items.len());
            for item in raw_items {
                let (code, remaining_sec) = totp::compute_totp_code(
                    &item.secret_b32,
                    item.digits,
                    item.period,
                    &item.algorithm,
                )
                .unwrap_or_else(|_| ("------".into(), item.period.max(1)));
                out.push(json!({
                    "item_id": item.item_id,
                    "title": item.title,
                    "username": item.username,
                    "issuer": item.issuer,
                    "account": item.account,
                    "secret_b32": item.secret_b32,
                    "digits": item.digits,
                    "period": item.period.max(1),
                    "algorithm": item.algorithm,
                    "tags": item.tags,
                    "code": code,
                    "remaining_sec": remaining_sec,
                }));
            }
            Ok(json!({ "items": out }))
        }
        "decode_qr_image" => {
            let codes = if let Some(path) = args["path"].as_str().filter(|s| !s.trim().is_empty()) {
                qr_decode::decode_qr_from_file(Path::new(path))?
            } else if let Some(b64) = args["image_b64"].as_str().filter(|s| !s.trim().is_empty()) {
                let bytes = STANDARD
                    .decode(b64.trim())
                    .map_err(|e| format!("图片 Base64 无效: {e}"))?;
                qr_decode::decode_qr_from_bytes(&bytes)?
            } else {
                return Err("请提供图片路径 path 或 Base64 数据 image_b64".into());
            };
            Ok(json!({ "codes": codes }))
        }
        "preview_bitwarden" => {
            let content = req_str(&args, "content")?;
            let pw = args["password"].as_str();
            let preview = bitwarden::preview_bitwarden(&content, pw)?;
            Ok(serde_json::to_value(preview).map_err(|e| e.to_string())?)
        }
        "import_bitwarden" => {
            let content = req_str(&args, "content")?;
            let pw = args["password"].as_str();
            let (preview, payloads) = bitwarden::parse_bitwarden_items(&content, pw)?;
            let vault_id = store
                .default_personal_vault_id()
                .map_err(|e| e.to_string())?;
            let mut count = 0usize;
            for p in payloads {
                store.put_item(&vault_id, None, p).map_err(|e| e.to_string())?;
                count += 1;
            }
            let _ = store.append_audit(
                "app",
                "import_bitwarden",
                None,
                None,
                None,
                None,
                Some(200),
                &json!({ "format": preview.format, "imported_count": count, "totp_count": preview.totp_count }).to_string(),
            );
            Ok(json!({
                "preview": preview,
                "imported_count": count,
            }))
        }
        #[cfg(feature = "local-ssh")]
        "preview_local_ssh" => {
            let dir = if let Some(raw) = args["ssh_dir"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                std::path::PathBuf::from(raw)
            } else {
                ssh_import::default_ssh_dir()
                    .ok_or_else(|| "无法解析当前用户 ~/.ssh 目录路径".to_string())?
            };
            let preview = ssh_import::preview_local_ssh(
                if store.is_unlocked() { Some(&*store) } else { None },
                &dir,
            )?;
            Ok(serde_json::to_value(preview).map_err(|e| e.to_string())?)
        }
        #[cfg(feature = "local-ssh")]
        "import_local_ssh" => {
            let dir = if let Some(raw) = args["ssh_dir"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                std::path::PathBuf::from(raw)
            } else {
                ssh_import::default_ssh_dir()
                    .ok_or_else(|| "无法解析当前用户 ~/.ssh 目录路径".to_string())?
            };
            let res = ssh_import::import_local_ssh_into_vault(store, &dir)?;
            Ok(serde_json::to_value(res).map_err(|e| e.to_string())?)
        }
        "sync_status" => {
            let meta = store.get_sync_meta().map_err(|e| e.to_string())?;
            Ok(json!({
                "initialized": store.is_initialized().unwrap_or(false),
                "unlocked": store.is_unlocked(),
                "relay_url": meta.relay_url,
                "cursor": meta.cursor,
                "last_sync_at": meta.last_sync_at,
                "dirty_count": meta.dirty_count,
                "account_id": meta.account_id,
                "email": meta.email,
            }))
        }
        "sync_set_relay" => {
            let url = req_str(&args, "relay_url")?;
            store.set_sync_relay_url(&url).map_err(|e| e.to_string())?;
            Ok(json!({ "relay_url": url.trim().trim_end_matches('/') }))
        }
        "sync_export" => {
            let include_all = args["include_all"].as_bool().unwrap_or(false);
            let exp = store.export_sync_state(include_all).map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(exp).map_err(|e| e.to_string())?)
        }
        "sync_mark_pushed" => {
            let accepted_arr = args["accepted"].as_array().cloned().unwrap_or_default();
            let mut accepted = Vec::with_capacity(accepted_arr.len());
            for entry in accepted_arr {
                if let Some(pair) = entry.as_array() {
                    if pair.len() == 2 {
                        if let (Some(id), Some(rev)) = (pair[0].as_str(), pair[1].as_u64()) {
                            accepted.push((id.to_string(), rev));
                        }
                    }
                }
            }
            let cursor = args["cursor"].as_i64();
            store
                .mark_items_synced(&accepted, cursor)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "marked": accepted.len() }))
        }
        "sync_apply_pull" => {
            let vaults: Vec<SyncVaultRecord> = serde_json::from_value(
                args.get("vaults").cloned().unwrap_or_else(|| json!([])),
            )
            .map_err(|e| e.to_string())?;
            let items: Vec<SyncItemRecord> = serde_json::from_value(
                args.get("items").cloned().unwrap_or_else(|| json!([])),
            )
            .map_err(|e| e.to_string())?;
            let cursor = args["cursor"].as_i64().unwrap_or(0);
            let device_name = args["device_name"].as_str().unwrap_or("LocalDevice");
            let res = store
                .apply_remote_sync_items(&vaults, &items, cursor, device_name)
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(res).map_err(|e| e.to_string())?)
        }
        "sync_derive_login_auth" => {
            let email = req_str(&args, "email")?.trim().to_ascii_lowercase();
            let pw = req_str(&args, "master_password")?;
            let salt_b64 = req_str(&args, "account_salt_b64")?;
            let kdf_json = req_str(&args, "kdf_params_json")?;

            let salt_vec = STANDARD
                .decode(salt_b64.trim())
                .map_err(|e| format!("invalid salt: {e}"))?;
            let salt: [u8; 32] = salt_vec
                .try_into()
                .map_err(|_| "invalid salt length".to_string())?;
            let kdf_params: KdfParams = serde_json::from_str(&kdf_json).map_err(|e| e.to_string())?;
            let derived =
                derive_account_keys(&pw, &email, &salt, &kdf_params, None)
                    .map_err(|e| e.to_string())?;
            Ok(json!({
                "auth_token_b64": STANDARD.encode(derived.server_auth_key.0),
                "device_id": uuid::Uuid::now_v7().to_string(),
            }))
        }
        "sync_import_account" => {
            let bundle: SyncAccountBundle =
                serde_json::from_value(args["bundle"].clone()).map_err(|e| e.to_string())?;
            let vaults: Vec<SyncVaultRecord> = serde_json::from_value(
                args.get("vaults").cloned().unwrap_or_else(|| json!([])),
            )
            .map_err(|e| e.to_string())?;
            let items: Vec<SyncItemRecord> = serde_json::from_value(
                args.get("items").cloned().unwrap_or_else(|| json!([])),
            )
            .map_err(|e| e.to_string())?;
            let cursor = args["cursor"].as_i64().unwrap_or(0);
            let pw = req_str(&args, "master_password")?;
            let device_name = args["device_name"].as_str().unwrap_or("VeylApp");
            let platform = args["platform"].as_str().unwrap_or(std::env::consts::OS);
            let relay_url = args["relay_url"].as_str();
            let device_id = args["device_id"].as_str();

            let count = store
                .import_remote_account_bundle_with_device_id(
                    &bundle,
                    &vaults,
                    &items,
                    cursor,
                    &pw,
                    device_name,
                    platform,
                    relay_url,
                    device_id,
                )
                .map_err(|e| e.to_string())?;
            Ok(json!({ "imported_count": count }))
        }
        "sync_build_pairing_uri" => {
            let relay_url = req_str(&args, "relay_url")?.trim().trim_end_matches('/').to_string();
            let email = store.account_email().map_err(|e| e.to_string())?;
            let mut u = Url::parse("kuropasssync://pair").map_err(|e| e.to_string())?;
            u.query_pairs_mut()
                .append_pair("relay", &relay_url)
                .append_pair("email", &email);
            Ok(json!({ "uri": u.to_string(), "email": email, "relay_url": relay_url }))
        }
        "sync_parse_pairing_uri" => {
            let raw = req_str(&args, "uri")?;
            let u = Url::parse(raw.trim()).map_err(|e| format!("无效配对链接: {e}"))?;
            if u.scheme() != "kuropasssync" && u.scheme() != "veylsync" {
                return Err("链接必须以 kuropasssync:// 开头".into());
            }
            let mut relay_url = String::new();
            let mut email = String::new();
            for (k, v) in u.query_pairs() {
                if k == "relay" {
                    relay_url = v.trim().trim_end_matches('/').to_string();
                } else if k == "email" {
                    email = v.trim().to_string();
                }
            }
            if relay_url.is_empty() || email.is_empty() {
                return Err("配对链接缺少 relay 或 email 参数".into());
            }
            Ok(json!({
                "relay_url": relay_url,
                "email": email,
            }))
        }
        "list_audit" => {
            let limit = args["limit"].as_u64().unwrap_or(100) as usize;
            let entries = store.list_audit_entries(limit).map_err(|e| e.to_string())?;
            Ok(json!({ "entries": entries }))
        }
        "verify_audit" => {
            let count = store.verify_audit_chain().map_err(|e| e.to_string())?;
            Ok(json!({ "valid": true, "count": count }))
        }
        "inspect_raw_blobs" => {
            let limit = args["limit"].as_u64().unwrap_or(20) as usize;
            let blobs = store
                .inspect_raw_ciphertext_blobs(limit)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "blobs": blobs }))
        }
        "storage_usage" => {
            let usage = store.storage_usage().map_err(|e| e.to_string())?;
            serde_json::to_value(usage).map_err(|e| e.to_string())
        }
        "store_file_blob" => {
            let vault_id = store
                .default_personal_vault_id()
                .map_err(|e| e.to_string())?;
            let mime_type = args["mime_type"].as_str();
            let att = if let Some(path) = args["path"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                store
                    .store_file_blob_from_path(
                        &vault_id,
                        Path::new(path),
                        args["file_name"].as_str(),
                        mime_type,
                    )
                    .map_err(|e| e.to_string())?
            } else {
                let file_name = req_str(&args, "file_name")?;
                let data_b64 = req_str(&args, "data_b64")?;
                let data = STANDARD
                    .decode(data_b64.trim())
                    .map_err(|e| format!("invalid data_b64: {e}"))?;
                store
                    .store_file_blob(&vault_id, &file_name, mime_type, &data)
                    .map_err(|e| e.to_string())?
            };
            Ok(json!({ "attachment": att }))
        }
        "delete_file_blob" => {
            let blob_id = req_str(&args, "blob_id")?;
            store
                .delete_file_blob(&blob_id)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "deleted": true }))
        }
        "attach_file" => {
            let item_id = req_str(&args, "item_id")?;
            let mime_type = args["mime_type"].as_str();
            let (att, payload) = if let Some(path) =
                args["path"].as_str().map(str::trim).filter(|s| !s.is_empty())
            {
                store
                    .attach_file_to_item_from_path(
                        &item_id,
                        Path::new(path),
                        args["file_name"].as_str(),
                        mime_type,
                    )
                    .map_err(|e| e.to_string())?
            } else {
                let file_name = req_str(&args, "file_name")?;
                let data_b64 = req_str(&args, "data_b64")?;
                let data = STANDARD
                    .decode(data_b64.trim())
                    .map_err(|e| format!("invalid data_b64: {e}"))?;
                store
                    .attach_file_to_item(&item_id, &file_name, mime_type, &data)
                    .map_err(|e| e.to_string())?
            };
            Ok(json!({ "attachment": att, "payload": payload }))
        }
        "remove_attachment" => {
            let item_id = req_str(&args, "item_id")?;
            let blob_id = req_str(&args, "blob_id")?;
            let payload = store
                .remove_attachment_from_item(&item_id, &blob_id)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "payload": payload }))
        }
        "read_file_blob" => {
            let blob_id = req_str(&args, "blob_id")?;
            let max_preview = args["max_preview_bytes"].as_u64().map(|v| v as usize);
            let pt = store.read_file_blob(&blob_id).map_err(|e| e.to_string())?;
            let size_bytes = pt.len();
            let (slice, truncated) = match max_preview {
                Some(lim) if size_bytes > lim => (&pt[..lim], true),
                _ => (&pt[..], false),
            };
            Ok(json!({
                "data_b64": STANDARD.encode(slice),
                "size_bytes": size_bytes,
                "truncated": truncated,
            }))
        }
        "export_file_blob" => {
            let blob_id = req_str(&args, "blob_id")?;
            let dest_path = req_str(&args, "dest_path")?;
            let exported_bytes = store
                .export_file_blob_to_path(&blob_id, Path::new(&dest_path))
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "exported_bytes": exported_bytes,
                "size_bytes": exported_bytes,
                "dest_path": dest_path,
            }))
        }
        "sync_dirty_blobs" => {
            let include_all = args["include_all"].as_bool().unwrap_or(false);
            let blobs = store
                .list_dirty_blobs(include_all)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "blobs": blobs }))
        }
        "sync_mark_blob_synced" => {
            let blob_id = req_str(&args, "blob_id")?;
            store
                .mark_blob_synced(&blob_id)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "marked": true }))
        }
        "sync_missing_blobs" => {
            let blob_ids = store
                .missing_local_blob_ids()
                .map_err(|e| e.to_string())?;
            Ok(json!({ "blob_ids": blob_ids }))
        }
        "sync_apply_blob" => {
            let rec: SyncBlobRecord = serde_json::from_value(args["blob"].clone())
                .map_err(|e| format!("invalid blob record: {e}"))?;
            store.apply_remote_blob(&rec).map_err(|e| e.to_string())?;
            Ok(json!({ "applied": true }))
        }
        other => Err(format!("unknown FFI command `{other}`")),
    }
}

fn extract_share_target(args: &Value) -> Result<(Option<Vec<String>>, Option<String>), String> {
    let mut ids = Vec::new();
    if let Some(arr) = args["item_ids"].as_array() {
        for v in arr {
            if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                ids.push(s.to_string());
            }
        }
    }
    if ids.is_empty() {
        if let Some(s) = args["item_id"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
            ids.push(s.to_string());
        }
    }
    let item_ids = if ids.is_empty() { None } else { Some(ids) };
    let repo_id = args["repo_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    if item_ids.is_none() && repo_id.is_none() {
        return Err("missing required field: item_ids/item_id or repo_id".into());
    }
    Ok((item_ids, repo_id))
}

fn req_str(args: &Value, key: &str) -> Result<String, String> {
    args[key]
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("missing string argument `{key}`"))
}

fn generate_strong_password(length: usize, symbols: bool) -> String {
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const DIGIT: &[u8] = b"23456789";
    const SYM: &[u8] = b"!@#$%^&*-_=+";

    let mut rng = rand::thread_rng();
    let mut pool = Vec::new();
    pool.extend_from_slice(LOWER);
    pool.extend_from_slice(UPPER);
    pool.extend_from_slice(DIGIT);
    if symbols {
        pool.extend_from_slice(SYM);
    }

    let mut chars = Vec::with_capacity(length);
    chars.push(LOWER[rng.gen_range(0..LOWER.len())]);
    chars.push(UPPER[rng.gen_range(0..UPPER.len())]);
    chars.push(DIGIT[rng.gen_range(0..DIGIT.len())]);
    if symbols {
        chars.push(SYM[rng.gen_range(0..SYM.len())]);
    }
    while chars.len() < length {
        chars.push(pool[rng.gen_range(0..pool.len())]);
    }
    for i in (1..chars.len()).rev() {
        let j = rng.gen_range(0..=i);
        chars.swap(i, j);
    }
    String::from_utf8(chars).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use tempfile::TempDir;

    fn call_ffi(handle: *mut VeylHandle, req: Value) -> Value {
        let c_req = CString::new(req.to_string()).unwrap();
        let raw_ptr = veyl_call(handle, c_req.as_ptr());
        let resp_str = unsafe { CStr::from_ptr(raw_ptr) }.to_str().unwrap().to_string();
        veyl_free_string(raw_ptr);
        serde_json::from_str(&resp_str).unwrap()
    }

    #[test]
    fn ffi_full_roundtrip_and_zero_knowledge_inspector() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("veyl_ffi_test.db");
        let c_db = CString::new(db.to_string_lossy().as_ref()).unwrap();
        let handle = veyl_open(c_db.as_ptr());
        assert!(!handle.is_null());

        let init = call_ffi(
            handle,
            json!({
                "cmd": "init_account",
                "args": { "email": "chenzi@veyl.sh", "master_password": "TestPassword123!" }
            }),
        );
        assert_eq!(init["ok"], true);
        assert!(!init["data"]["account_id"].as_str().unwrap().is_empty());

        // Add Stripe secret with body constraint + GitHub repo binding
        let put = call_ffi(
            handle,
            json!({
                "cmd": "put_item",
                "args": {
                    "payload": {
                        "kind": "api_secret",
                        "title": "Stripe Prod",
                        "env": "prod",
                        "tags": ["billing"],
                        "value": "sk_live_ffi_secret_987",
                        "env_var": "STRIPE_API_KEY",
                        "inject_mode": "header",
                        "header_name": "Authorization",
                        "header_prefix": "Bearer ",
                        "allowed_hosts": ["api.stripe.com"],
                        "risk_tier": "high",
                        "git_repos": [{ "repo_id": "github.com/chenzi/veyl-demo", "branch_env_map": {}, "auto_inject_mode": "proxy_placeholder" }],
                        "rules": [{
                            "methods": ["POST"],
                            "path_prefix": "/v1/refunds",
                            "action": "require_approval",
                            "max_ttl_sec": 300,
                            "body_constraints": [{ "json_path": "$.amount", "max_number": 50000 }]
                        }]
                    }
                }
            }),
        );
        assert_eq!(put["ok"], true);
        assert!(!put["data"]["item_id"].as_str().unwrap().is_empty());

        // TOTP works
        let totp = call_ffi(
            handle,
            json!({ "cmd": "compute_totp", "args": { "secret_b32": "JBSWY3DPEHPK3PXP" } }),
        );
        assert_eq!(totp["ok"], true);
        assert_eq!(totp["data"]["code"].as_str().unwrap().len(), 6);

        // Zero-Knowledge Inspector shows encrypted blobs & intact audit chain
        let blobs = call_ffi(handle, json!({ "cmd": "inspect_raw_blobs", "args": { "limit": 5 } }));
        assert_eq!(blobs["ok"], true);
        assert_eq!(blobs["data"]["blobs"].as_array().unwrap().len(), 1);

        let audit = call_ffi(handle, json!({ "cmd": "verify_audit" }));
        assert_eq!(audit["ok"], true);
        assert_eq!(audit["data"]["valid"], true);

        // Share export/accept inline works
        let share = call_ffi(
            handle,
            json!({ "cmd": "export_share_inline", "args": { "repo_id": "github.com/chenzi/veyl-demo" } }),
        );
        assert_eq!(share["ok"], true);
        assert_eq!(share["data"]["count"], 1);

        // Bitwarden import + TOTP listing + Sync pairing URI roundtrip
        let bw_csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,1,login,Vercel,,\"\",0,https://vercel.com,chenzi,pw123,otpauth://totp/Vercel:chenzi?secret=JBSWY3DPEHPK3PXP&issuer=Vercel\n";
        let bw_imp = call_ffi(
            handle,
            json!({ "cmd": "import_bitwarden", "args": { "content": bw_csv } }),
        );
        assert_eq!(bw_imp["ok"], true);
        assert_eq!(bw_imp["data"]["imported_count"], 1);

        let totp_items = call_ffi(handle, json!({ "cmd": "list_totp_items" }));
        assert_eq!(totp_items["ok"], true);
        assert_eq!(totp_items["data"]["items"].as_array().unwrap().len(), 1);

        let pair = call_ffi(
            handle,
            json!({ "cmd": "sync_build_pairing_uri", "args": { "relay_url": "http://192.168.1.10:4789/" } }),
        );
        assert_eq!(pair["ok"], true);
        let pair_uri = pair["data"]["uri"].as_str().unwrap();
        assert!(!pair_uri.contains('#'));
        let parsed_pair = call_ffi(
            handle,
            json!({ "cmd": "sync_parse_pairing_uri", "args": { "uri": pair_uri } }),
        );
        assert_eq!(parsed_pair["ok"], true);
        assert_eq!(parsed_pair["data"]["email"], "chenzi@veyl.sh");
        assert_eq!(parsed_pair["data"]["relay_url"], "http://192.168.1.10:4789");
        assert!(parsed_pair["data"].get("secret_key").is_none());

        veyl_close(handle);
    }

    #[test]
    fn ffi_password_strength_rotation_and_reset() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("veyl_ffi_pw.db");
        let c_db = CString::new(db.to_string_lossy().as_ref()).unwrap();
        let handle = veyl_open(c_db.as_ptr());
        assert!(!handle.is_null());

        let bad_email = call_ffi(
            handle,
            json!({ "cmd": "validate_email", "args": { "email": "not-an-email" } }),
        );
        assert_eq!(bad_email["data"]["valid"], false);

        let weak = call_ffi(
            handle,
            json!({ "cmd": "check_password_strength", "args": { "password": "password", "email": "alice@kuropass.com" } }),
        );
        assert_eq!(weak["ok"], true);
        assert_eq!(weak["data"]["meets_master_policy"], false);

        let weak_init = call_ffi(
            handle,
            json!({ "cmd": "init_account", "args": { "email": "alice@kuropass.com", "master_password": "password123" } }),
        );
        assert_eq!(weak_init["ok"], false);

        let init = call_ffi(
            handle,
            json!({ "cmd": "init_account", "args": { "email": "alice@kuropass.com", "master_password": "Correct-Horse#2026" } }),
        );
        assert_eq!(init["ok"], true);

        // Reject weak rotation password
        let bad_prep = call_ffi(
            handle,
            json!({
                "cmd": "prepare_password_change",
                "args": { "current_password": "Correct-Horse#2026", "new_password": "12345678" }
            }),
        );
        assert_eq!(bad_prep["ok"], false);

        // Two-phase prepare + commit succeeds without SecretKey
        let prep = call_ffi(
            handle,
            json!({
                "cmd": "prepare_password_change",
                "args": { "current_password": "Correct-Horse#2026", "new_password": "Violet-Falcon#2027!" }
            }),
        );
        assert_eq!(prep["ok"], true);
        assert_eq!(prep["data"]["keyset_version"], 2);

        let commit = call_ffi(handle, json!({ "cmd": "commit_password_change", "args": {} }));
        assert_eq!(commit["ok"], true);
        assert_eq!(commit["data"]["keyset_version"], 2);

        let _ = call_ffi(handle, json!({ "cmd": "lock" }));
        let old_unlock = call_ffi(
            handle,
            json!({ "cmd": "unlock", "args": { "master_password": "Correct-Horse#2026" } }),
        );
        assert_eq!(old_unlock["ok"], false);

        let new_unlock = call_ffi(
            handle,
            json!({ "cmd": "unlock", "args": { "master_password": "Violet-Falcon#2027!" } }),
        );
        assert_eq!(new_unlock["ok"], true);

        let reset = call_ffi(
            handle,
            json!({ "cmd": "reset_local_vault", "args": { "confirm": true } }),
        );
        assert_eq!(reset["ok"], true);
        let st = call_ffi(handle, json!({ "cmd": "status" }));
        assert_eq!(st["data"]["initialized"], false);

        veyl_close(handle);
    }

    #[test]
    fn ffi_direct_share_roundtrip() {
        let dir = TempDir::new().unwrap();
        let db_a = dir.path().join("acct_a.db");
        let db_b = dir.path().join("acct_b.db");
        let c_a = CString::new(db_a.to_string_lossy().as_ref()).unwrap();
        let c_b = CString::new(db_b.to_string_lossy().as_ref()).unwrap();
        let handle_a = veyl_open(c_a.as_ptr());
        let handle_b = veyl_open(c_b.as_ptr());
        assert!(!handle_a.is_null() && !handle_b.is_null());

        assert_eq!(
            call_ffi(
                handle_a,
                json!({ "cmd": "init_account", "args": { "email": "main@kuropass.com", "master_password": "MainFfiPass#2026!" } })
            )["ok"],
            true
        );
        assert_eq!(
            call_ffi(
                handle_b,
                json!({ "cmd": "init_account", "args": { "email": "sharer@kuropass.com", "master_password": "ShareFfiPass#2026!" } })
            )["ok"],
            true
        );

        let put_b = call_ffi(
            handle_b,
            json!({
                "cmd": "put_item",
                "args": {
                    "payload": {
                        "kind": "api_secret",
                        "title": "OpenAI Dev",
                        "env": "dev",
                        "tags": [],
                        "value": "sk-proj-ffi-shared-secret",
                        "env_var": "OPENAI_API_KEY",
                        "inject_mode": "header",
                        "header_name": "Authorization",
                        "header_prefix": "Bearer ",
                        "allowed_hosts": ["api.openai.com"],
                        "risk_tier": "medium",
                        "git_repos": [{ "repo_id": "github.com/openai/openai-quickstart-node", "branch_env_map": {}, "auto_inject_mode": "proxy_placeholder" }],
                        "rules": []
                    }
                }
            }),
        );
        assert_eq!(put_b["ok"], true);

        let a_pub = call_ffi(handle_a, json!({ "cmd": "account_share_pubkey" }));
        assert_eq!(a_pub["ok"], true);

        let sealed = call_ffi(
            handle_b,
            json!({
                "cmd": "seal_direct_share",
                "args": {
                    "repo_id": "github.com/openai/openai-quickstart-node",
                    "title": "OpenAI Node",
                    "recipient_pubkey": a_pub["data"]["pubkey"],
                }
            }),
        );
        assert_eq!(sealed["ok"], true);

        let preview = call_ffi(
            handle_a,
            json!({
                "cmd": "preview_direct_share",
                "args": sealed["data"],
            }),
        );
        assert_eq!(preview["ok"], true);
        assert_eq!(
            preview["data"]["repo_id"],
            "github.com/openai/openai-quickstart-node"
        );
        assert_eq!(preview["data"]["env_vars"][0], "OPENAI_API_KEY");

        let accepted = call_ffi(
            handle_a,
            json!({
                "cmd": "accept_direct_share",
                "args": sealed["data"],
            }),
        );
        assert_eq!(accepted["ok"], true);
        assert_eq!(accepted["data"]["imported_count"], 1);

        veyl_close(handle_a);
        veyl_close(handle_b);
    }

    #[test]
    fn ffi_password_only_biometric_unlock() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("veyl_ffi_pwonly.db");
        let c_db = CString::new(db.to_string_lossy().as_ref()).unwrap();
        let handle = veyl_open(c_db.as_ptr());
        assert!(!handle.is_null());

        let init = call_ffi(
            handle,
            json!({
                "cmd": "init_account",
                "args": { "email": "faceid@kuropass.com", "master_password": "PasswordOnly#2026!" }
            }),
        );
        assert_eq!(init["ok"], true);

        let st = call_ffi(handle, json!({ "cmd": "status" }));
        assert_eq!(st["ok"], true);
        assert_eq!(st["data"]["initialized"], true);

        // Export biometric bundle, lock, and unlock with biometric key
        let bio = call_ffi(handle, json!({ "cmd": "export_biometric_key" }));
        assert_eq!(bio["ok"], true);
        assert_eq!(call_ffi(handle, json!({ "cmd": "lock" }))["ok"], true);

        let bio_unlock = call_ffi(handle, json!({ "cmd": "unlock_biometric", "args": bio["data"] }));
        assert_eq!(bio_unlock["ok"], true);
        assert_eq!(bio_unlock["data"]["unlocked"], true);

        // Rotating password invalidates old biometric bundle
        let chg = call_ffi(
            handle,
            json!({
                "cmd": "change_master_password",
                "args": {
                    "current_password": "PasswordOnly#2026!",
                    "new_password": "RotatedPasswordOnly#2027!"
                }
            }),
        );
        assert_eq!(chg["ok"], true);

        let _ = call_ffi(handle, json!({ "cmd": "lock" }));
        let stale = call_ffi(handle, json!({ "cmd": "unlock_biometric", "args": bio["data"] }));
        assert_eq!(stale["ok"], false);

        assert_eq!(
            call_ffi(
                handle,
                json!({ "cmd": "unlock", "args": { "master_password": "RotatedPasswordOnly#2027!" } })
            )["ok"],
            true
        );

        veyl_close(handle);
    }

    #[test]
    fn ffi_biometric_reset_recovery_code_and_hint() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("veyl_ffi_recovery.db");
        let c_db = CString::new(db.to_string_lossy().as_ref()).unwrap();
        let handle = veyl_open(c_db.as_ptr());
        assert!(!handle.is_null());

        // Hint matching password is rejected
        let bad_init = call_ffi(
            handle,
            json!({
                "cmd": "init_account",
                "args": {
                    "email": "rec@kuropass.com",
                    "master_password": "StrongRecovery#2026!",
                    "password_hint": "StrongRecovery#2026!"
                }
            }),
        );
        assert_eq!(bad_init["ok"], false);

        let init = call_ffi(
            handle,
            json!({
                "cmd": "init_account",
                "args": {
                    "email": "rec@kuropass.com",
                    "master_password": "StrongRecovery#2026!",
                    "password_hint": "cat name + 2026"
                }
            }),
        );
        assert_eq!(init["ok"], true);

        let put = call_ffi(
            handle,
            json!({
                "cmd": "put_item",
                "args": {
                    "payload": {
                        "kind": "secure_note",
                        "title": "KeepMeAlive",
                        "tags": [],
                        "markdown": "important-data",
                        "custom_fields": []
                    }
                }
            }),
        );
        let item_id = put["data"]["item_id"].as_str().unwrap().to_string();

        let rec = call_ffi(handle, json!({ "cmd": "setup_recovery_code" }));
        assert_eq!(rec["ok"], true);
        let rec_code = rec["data"]["recovery_code"].as_str().unwrap().to_string();
        let rec_salt_b64 = rec["data"]["recovery_salt_b64"].as_str().unwrap().to_string();
        assert!(rec_code.starts_with("KPR1-"));

        let st = call_ffi(handle, json!({ "cmd": "status" }));
        assert_eq!(st["data"]["has_recovery_code"], true);
        assert_eq!(st["data"]["password_hint"], "cat name + 2026");

        // Biometric reset while unlocked
        let bio_prep = call_ffi(
            handle,
            json!({
                "cmd": "prepare_biometric_password_reset",
                "args": { "new_password": "BiometricReset#2027!" }
            }),
        );
        assert_eq!(bio_prep["ok"], true);
        assert_eq!(bio_prep["data"]["keyset_version"], 2);
        assert_eq!(call_ffi(handle, json!({ "cmd": "commit_password_change", "args": {} }))["ok"], true);

        // Lock & recover via KPR1 code
        assert_eq!(call_ffi(handle, json!({ "cmd": "lock" }))["ok"], true);
        let derived_auth = call_ffi(
            handle,
            json!({
                "cmd": "derive_recovery_auth",
                "args": { "recovery_code": rec_code, "recovery_salt_b64": rec_salt_b64 }
            }),
        );
        assert_eq!(derived_auth["ok"], true);
        assert_eq!(
            derived_auth["data"]["recovery_auth_token_b64"],
            rec["data"]["recovery_auth_token_b64"]
        );

        let prep_rec = call_ffi(
            handle,
            json!({
                "cmd": "prepare_recovery_with_code",
                "args": { "recovery_code": rec_code, "new_password": "RecoveredMaster#2028!" }
            }),
        );
        assert_eq!(prep_rec["ok"], true);
        assert_eq!(prep_rec["data"]["keyset_version"], 3);
        assert_eq!(
            call_ffi(handle, json!({ "cmd": "commit_recovery_password_change", "args": {} }))["ok"],
            true
        );

        let item = call_ffi(handle, json!({ "cmd": "get_item", "args": { "item_id": item_id } }));
        assert_eq!(item["ok"], true);
        assert_eq!(item["data"]["payload"]["title"], "KeepMeAlive");

        veyl_close(handle);
    }
    #[test]
    fn ffi_secure_file_attachments_quota_and_export_roundtrip() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("veyl_ffi_files.db");
        let c_db = CString::new(db.to_string_lossy().as_ref()).unwrap();
        let handle = veyl_open(c_db.as_ptr());
        assert!(!handle.is_null());

        assert_eq!(
            call_ffi(
                handle,
                json!({ "cmd": "init_account", "args": { "email": "files@kuropass.com", "master_password": "FilesFfiPass#2026!" } })
            )["ok"],
            true
        );

        let src_path = dir.path().join("kubeconfig.yaml");
        let kube_bytes = b"apiVersion: v1\nkind: Config\nclusters: []\n";
        std::fs::write(&src_path, kube_bytes).unwrap();

        let stored = call_ffi(
            handle,
            json!({
                "cmd": "store_file_blob",
                "args": { "path": src_path.to_string_lossy() }
            }),
        );
        assert_eq!(stored["ok"], true);
        let att = stored["data"]["attachment"].clone();
        let blob_id = att["blob_id"].as_str().unwrap().to_string();
        assert_eq!(att["file_name"], "kubeconfig.yaml");

        let put_file = call_ffi(
            handle,
            json!({
                "cmd": "put_item",
                "args": {
                    "payload": {
                        "kind": "secure_file",
                        "title": "Prod Kubeconfig",
                        "project": "outuo-global",
                        "env": "prod",
                        "tags": ["k8s"],
                        "file": att,
                        "notes": "EU cluster"
                    }
                }
            }),
        );
        assert_eq!(put_file["ok"], true);
        let file_item_id = put_file["data"]["item_id"].as_str().unwrap().to_string();

        // Read preview + export roundtrip
        let read_res = call_ffi(
            handle,
            json!({ "cmd": "read_file_blob", "args": { "blob_id": blob_id, "max_preview_bytes": 14 } }),
        );
        assert_eq!(read_res["ok"], true);
        assert_eq!(read_res["data"]["truncated"], true);
        assert_eq!(read_res["data"]["size_bytes"], kube_bytes.len());

        let export_path = dir.path().join("exported/kubeconfig.yaml");
        let exp_res = call_ffi(
            handle,
            json!({
                "cmd": "export_file_blob",
                "args": { "blob_id": blob_id, "dest_path": export_path.to_string_lossy() }
            }),
        );
        assert_eq!(exp_res["ok"], true);
        assert_eq!(std::fs::read(&export_path).unwrap(), kube_bytes);

        // Attach file to a login item & then remove it
        let put_login = call_ffi(
            handle,
            json!({
                "cmd": "put_item",
                "args": {
                    "payload": {
                        "kind": "login",
                        "title": "AWS Root",
                        "tags": [],
                        "username": "root",
                        "password": "pw",
                        "uris": []
                    }
                }
            }),
        );
        let login_id = put_login["data"]["item_id"].as_str().unwrap().to_string();
        let attach_res = call_ffi(
            handle,
            json!({
                "cmd": "attach_file",
                "args": {
                    "item_id": login_id,
                    "file_name": "backup.txt",
                    "data_b64": STANDARD.encode(b"backup-code-123"),
                }
            }),
        );
        assert_eq!(attach_res["ok"], true);
        let att2_id = attach_res["data"]["attachment"]["blob_id"].as_str().unwrap().to_string();

        let usage = call_ffi(handle, json!({ "cmd": "storage_usage" }));
        assert_eq!(usage["ok"], true);
        assert_eq!(usage["data"]["file_count"], 2);
        assert_eq!(
            usage["data"]["used_bytes"].as_u64().unwrap(),
            (kube_bytes.len() + b"backup-code-123".len()) as u64
        );

        let list = call_ffi(handle, json!({ "cmd": "list_items", "args": {} }));
        assert_eq!(list["ok"], true);
        let items = list["data"]["items"].as_array().unwrap();
        let file_sum = items.iter().find(|i| i["item_id"] == file_item_id).unwrap();
        assert_eq!(file_sum["kind"], "secure_file");
        assert_eq!(file_sum["file_name"], "kubeconfig.yaml");
        assert_eq!(file_sum["attachment_count"], 1);

        let rm_res = call_ffi(
            handle,
            json!({ "cmd": "remove_attachment", "args": { "item_id": login_id, "blob_id": att2_id } }),
        );
        assert_eq!(rm_res["ok"], true);

        let dirty = call_ffi(handle, json!({ "cmd": "sync_dirty_blobs", "args": {} }));
        assert_eq!(dirty["ok"], true);
        assert_eq!(dirty["data"]["blobs"].as_array().unwrap().len(), 2);

        veyl_close(handle);
    }

    #[cfg(all(feature = "embedded-daemon", not(any(target_os = "ios", target_os = "android"))))]
    #[test]
    fn ffi_embedded_daemon_lifecycle_routes_and_external_detection() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("veyl_ffi_embedded.db");
        let ca_dir = dir.path().join("ca");
        let c_db = CString::new(db.to_string_lossy().as_ref()).unwrap();
        let handle = veyl_open(c_db.as_ptr());
        assert!(!handle.is_null());

        let init = call_ffi(
            handle,
            json!({
                "cmd": "init_account",
                "args": { "email": "embedded@kuropass.com", "master_password": "EmbedPass#2026!" }
            }),
        );
        assert_eq!(init["ok"], true);

        let locked = call_ffi(handle, json!({ "cmd": "lock" }));
        assert_eq!(locked["ok"], true);

        // Starting while locked must fail cleanly.
        let fail_start = call_ffi(
            handle,
            json!({
                "cmd": "embedded_daemon_start",
                "args": { "bind_addr": "127.0.0.1:0", "ca_dir": ca_dir.to_string_lossy() }
            }),
        );
        assert_eq!(fail_start["ok"], false);

        let unlock = call_ffi(
            handle,
            json!({
                "cmd": "unlock",
                "args": { "master_password": "EmbedPass#2026!" }
            }),
        );
        assert_eq!(unlock["ok"], true);

        let start = call_ffi(
            handle,
            json!({
                "cmd": "embedded_daemon_start",
                "args": { "bind_addr": "127.0.0.1:0", "ca_dir": ca_dir.to_string_lossy() }
            }),
        );
        assert_eq!(start["ok"], true, "start failed: {start}");
        assert_eq!(start["data"]["mode"], "embedded");
        assert_eq!(start["data"]["source"], "kuropass-app");
        let url = start["data"]["url"].as_str().unwrap().to_string();
        let bind_addr = start["data"]["bind_addr"].as_str().unwrap().to_string();

        let rt = tokio::runtime::Runtime::new().unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let health: Value = rt
            .block_on(async {
                client
                    .get(format!("{url}/_veyl/health"))
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap()
            });
        assert_eq!(health["unlocked"], true);
        assert_eq!(health["source"], "kuropass-app");
        assert_eq!(health["routes_count"], 0);

        // Add API secret + Secure File via FFI -> live routes, projects & files update without secrets.
        let put_api = call_ffi(
            handle,
            json!({
                "cmd": "put_item",
                "args": {
                    "payload": {
                        "kind": "api_secret",
                        "title": "Embedded OpenAI",
                        "project": "outuo",
                        "env": "prod",
                        "tags": [],
                        "value": "sk-live-EMBEDDED-SECRET-NEVER-LEAK",
                        "env_var": "OPENAI_API_KEY",
                        "inject_mode": "header",
                        "header_name": "Authorization",
                        "header_prefix": "Bearer ",
                        "allowed_hosts": ["api.openai.com"],
                        "risk_tier": "medium",
                        "git_repos": [],
                        "rules": []
                    }
                }
            }),
        );
        assert_eq!(put_api["ok"], true);

        let stored_blob = call_ffi(
            handle,
            json!({
                "cmd": "store_file_blob",
                "args": {
                    "file_name": "prod.env",
                    "mime_type": "text/plain",
                    "data_b64": STANDARD.encode(b"SECRET_ENV=TOP_SECRET_FILE_DATA")
                }
            }),
        );
        assert_eq!(stored_blob["ok"], true);
        let put_file = call_ffi(
            handle,
            json!({
                "cmd": "put_item",
                "args": {
                    "payload": {
                        "kind": "secure_file",
                        "title": "Prod Env File",
                        "project": "outuo",
                        "env": "prod",
                        "tags": [],
                        "file": stored_blob["data"]["attachment"],
                        "notes": "prod secrets",
                        "attachments": []
                    }
                }
            }),
        );
        assert_eq!(put_file["ok"], true);

        let routes_txt = rt.block_on(async {
            client
                .get(format!("{url}/_veyl/routes?project=outuo"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
        });
        assert!(!routes_txt.contains("sk-live-EMBEDDED-SECRET-NEVER-LEAK"));
        let routes_v: Value = serde_json::from_str(&routes_txt).unwrap();
        assert_eq!(routes_v["routes"].as_array().unwrap().len(), 1);
        assert_eq!(routes_v["routes"][0]["project"], "outuo");

        let projects: Value = rt.block_on(async {
            client
                .get(format!("{url}/_veyl/projects"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap()
        });
        assert_eq!(projects["projects"][0]["project"], "outuo");
        assert_eq!(projects["projects"][0]["item_count"], 2);

        let files_txt = rt.block_on(async {
            client
                .get(format!("{url}/_veyl/files?project=outuo"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
        });
        assert!(!files_txt.contains("TOP_SECRET_FILE_DATA"));
        let files_v: Value = serde_json::from_str(&files_txt).unwrap();
        assert_eq!(files_v["files"].as_array().unwrap().len(), 1);

        // External detection: another unlocked handle trying the same bind_addr sees mode: "external".
        let db2 = dir.path().join("veyl_ffi_other.db");
        let c_db2 = CString::new(db2.to_string_lossy().as_ref()).unwrap();
        let handle2 = veyl_open(c_db2.as_ptr());
        assert_eq!(
            call_ffi(
                handle2,
                json!({
                    "cmd": "init_account",
                    "args": { "email": "other@kuropass.com", "master_password": "OtherPass#2026!" }
                }),
            )["ok"],
            true
        );
        let ext_res = call_ffi(
            handle2,
            json!({
                "cmd": "embedded_daemon_start",
                "args": { "bind_addr": bind_addr, "ca_dir": ca_dir.to_string_lossy() }
            }),
        );
        assert_eq!(ext_res["ok"], true);
        assert_eq!(ext_res["data"]["mode"], "external");
        assert_eq!(ext_res["data"]["external_unlocked"], true);
        veyl_close(handle2);

        // Locking stops the embedded server and closes the port immediately.
        assert_eq!(call_ffi(handle, json!({ "cmd": "lock" }))["ok"], true);
        let st = call_ffi(handle, json!({ "cmd": "embedded_daemon_status" }));
        assert_eq!(st["data"]["running"], false);
        assert!(rt
            .block_on(async { client.get(format!("{url}/_veyl/health")).send().await })
            .is_err());

        veyl_close(handle);
    }

    #[cfg(feature = "local-ssh")]
    #[test]
    fn ffi_local_ssh_preview_and_idempotent_import() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("veyl_ffi_ssh.db");
        let ssh_dir = dir.path().join("dot_ssh");
        std::fs::create_dir_all(&ssh_dir).unwrap();

        let priv_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEAAACAAAAAEiIz\nRAAAAAtzc2gtZWQyNTUxOQAAACABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ\nAAAEABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB\nAQEBAQEBAQEBAQEBAQEBAQAAAAhtYWMtdGVzdAE=\n-----END OPENSSH PRIVATE KEY-----\n";
        std::fs::write(ssh_dir.join("id_ed25519"), priv_pem).unwrap();
        std::fs::write(
            ssh_dir.join("config"),
            format!(
                "Host prod-box\n  HostName 203.0.113.10\n  User root\n  Port 22\n  IdentityFile {}\n",
                ssh_dir.join("id_ed25519").display()
            ),
        )
        .unwrap();

        let c_db = CString::new(db.to_string_lossy().as_ref()).unwrap();
        let handle = veyl_open(c_db.as_ptr());
        assert!(!handle.is_null());

        let init = call_ffi(
            handle,
            json!({ "cmd": "init_account", "args": { "email": "ssh-ffi@kuropass.com", "master_password": "Correct-Horse#2026" } }),
        );
        assert_eq!(init["ok"], true);

        let ssh_dir_str = ssh_dir.to_string_lossy().to_string();
        let prev = call_ffi(
            handle,
            json!({ "cmd": "preview_local_ssh", "args": { "ssh_dir": ssh_dir_str } }),
        );
        assert_eq!(prev["ok"], true);
        assert_eq!(prev["data"]["total_keys"], 1);
        assert_eq!(prev["data"]["total_hosts"], 1);
        assert_eq!(prev["data"]["new_keys"], 1);
        assert_eq!(prev["data"]["new_hosts"], 1);

        let imp1 = call_ffi(
            handle,
            json!({ "cmd": "import_local_ssh", "args": { "ssh_dir": ssh_dir_str } }),
        );
        assert_eq!(imp1["ok"], true);
        assert_eq!(imp1["data"]["imported_keys"], 1);
        assert_eq!(imp1["data"]["imported_hosts"], 1);
        assert_eq!(imp1["data"]["skipped_keys"], 0);

        let imp2 = call_ffi(
            handle,
            json!({ "cmd": "import_local_ssh", "args": { "ssh_dir": ssh_dir_str } }),
        );
        assert_eq!(imp2["ok"], true);
        assert_eq!(imp2["data"]["imported_keys"], 0);
        assert_eq!(imp2["data"]["imported_hosts"], 0);
        assert_eq!(imp2["data"]["skipped_keys"], 1);
        assert_eq!(imp2["data"]["skipped_hosts"], 1);

        let ssh_filtered = call_ffi(
            handle,
            json!({ "cmd": "list_items", "args": { "kind": "ssh_key" } }),
        );
        assert_eq!(ssh_filtered["ok"], true);
        assert_eq!(ssh_filtered["data"]["items"].as_array().unwrap().len(), 2);

        let login_filtered = call_ffi(
            handle,
            json!({ "cmd": "list_items", "args": { "kind": "login" } }),
        );
        assert_eq!(login_filtered["ok"], true);
        assert_eq!(login_filtered["data"]["items"].as_array().unwrap().len(), 0);

        let ip_filtered = call_ffi(
            handle,
            json!({ "cmd": "list_items", "args": { "query": "203.0.113.10" } }),
        );
        assert_eq!(ip_filtered["ok"], true);
        assert_eq!(ip_filtered["data"]["items"].as_array().unwrap().len(), 2);

        veyl_close(handle);
    }

    #[test]
    fn ffi_protected_item_share_with_key_and_snapshot_isolation() {
        let dir = TempDir::new().unwrap();
        let db_sender = dir.path().join("sender.db");
        let db_recv = dir.path().join("recv.db");
        let h_sender = veyl_open(CString::new(db_sender.to_string_lossy().as_ref()).unwrap().as_ptr());
        let h_recv = veyl_open(CString::new(db_recv.to_string_lossy().as_ref()).unwrap().as_ptr());
        assert!(!h_sender.is_null() && !h_recv.is_null());

        assert_eq!(
            call_ffi(
                h_sender,
                json!({ "cmd": "init_account", "args": { "email": "sender@kuropass.com", "master_password": "SenderFfiPass#2026!" } })
            )["ok"],
            true
        );
        assert_eq!(
            call_ffi(
                h_recv,
                json!({ "cmd": "init_account", "args": { "email": "recv@kuropass.com", "master_password": "RecvFfiPass#2026!" } })
            )["ok"],
            true
        );

        let key_res = call_ffi(h_sender, json!({ "cmd": "generate_share_key" }));
        assert_eq!(key_res["ok"], true);
        assert!(key_res["data"]["share_key"].as_str().unwrap().starts_with("KP-"));

        let put = call_ffi(
            h_sender,
            json!({
                "cmd": "put_item",
                "args": {
                    "payload": {
                        "kind": "login",
                        "title": "AWS Root",
                        "tags": [],
                        "username": "aws@kuropass.com",
                        "password": "InitialAwsPassword#1",
                        "uris": [{ "uri": "https://console.aws.amazon.com", "match_mode": "domain" }]
                    }
                }
            }),
        );
        assert_eq!(put["ok"], true);
        let item_id = put["data"]["item_id"].as_str().unwrap().to_string();

        // Export single item with require_share_key=true (auto-generates KP-XXXX-XXXX)
        let exported = call_ffi(
            h_sender,
            json!({
                "cmd": "export_share_inline",
                "args": { "item_id": item_id, "require_share_key": true }
            }),
        );
        assert_eq!(exported["ok"], true);
        assert_eq!(exported["data"]["requires_share_key"], true);
        assert_eq!(exported["data"]["share_scope"], "item");
        let share_key = exported["data"]["share_key"].as_str().unwrap().to_string();

        // Update sender's original item immediately
        let updated = call_ffi(
            h_sender,
            json!({
                "cmd": "put_item",
                "args": {
                    "item_id": item_id,
                    "payload": {
                        "kind": "login",
                        "title": "AWS Root",
                        "tags": [],
                        "username": "aws@kuropass.com",
                        "password": "UpdatedAwsPassword#2",
                        "uris": []
                    }
                }
            }),
        );
        assert_eq!(updated["ok"], true);

        // Recipient previews without key -> locked
        let locked_prev = call_ffi(
            h_recv,
            json!({
                "cmd": "preview_share_inline",
                "args": {
                    "sealed_b64": exported["data"]["sealed_b64"],
                    "fragment_key": exported["data"]["fragment_key"]
                }
            }),
        );
        assert_eq!(locked_prev["ok"], true);
        assert_eq!(locked_prev["data"]["requires_share_key"], true);
        assert_eq!(locked_prev["data"]["unlocked"], false);

        // Wrong key fails
        let bad_prev = call_ffi(
            h_recv,
            json!({
                "cmd": "preview_share_inline",
                "args": {
                    "sealed_b64": exported["data"]["sealed_b64"],
                    "fragment_key": exported["data"]["fragment_key"],
                    "share_key": "KP-AAAA-BBBB"
                }
            }),
        );
        assert_eq!(bad_prev["ok"], false);

        // Correct key unlocks preview and imports into SharedIn with original snapshot password
        let ok_prev = call_ffi(
            h_recv,
            json!({
                "cmd": "preview_share_inline",
                "args": {
                    "sealed_b64": exported["data"]["sealed_b64"],
                    "fragment_key": exported["data"]["fragment_key"],
                    "share_key": share_key
                }
            }),
        );
        assert_eq!(ok_prev["ok"], true);
        assert_eq!(ok_prev["data"]["unlocked"], true);
        assert_eq!(ok_prev["data"]["items"][0]["title"], "AWS Root");

        let accepted = call_ffi(
            h_recv,
            json!({
                "cmd": "accept_share_inline",
                "args": {
                    "sealed_b64": exported["data"]["sealed_b64"],
                    "fragment_key": exported["data"]["fragment_key"],
                    "share_key": share_key
                }
            }),
        );
        assert_eq!(accepted["ok"], true);
        let new_id = accepted["data"]["imported_item_ids"][0].as_str().unwrap();
        let got = call_ffi(h_recv, json!({ "cmd": "get_item", "args": { "item_id": new_id } }));
        assert_eq!(got["ok"], true);
        assert_eq!(got["data"]["payload"]["password"], "InitialAwsPassword#1");

        // Direct share v2 with share_key lock/unlock
        let recv_pub = call_ffi(h_recv, json!({ "cmd": "account_share_pubkey" }));
        let d_sealed = call_ffi(
            h_sender,
            json!({
                "cmd": "seal_direct_share",
                "args": {
                    "item_id": item_id,
                    "require_share_key": true,
                    "share_key": "CustomDirect#77",
                    "recipient_pubkey": recv_pub["data"]["pubkey"]
                }
            }),
        );
        assert_eq!(d_sealed["ok"], true);
        assert_eq!(d_sealed["data"]["requires_share_key"], true);
        assert_eq!(d_sealed["data"]["share_key"], "CustomDirect#77");

        let mut d_relay_entry = d_sealed["data"].clone();
        d_relay_entry.as_object_mut().unwrap().remove("share_key");

        let d_locked = call_ffi(
            h_recv,
            json!({ "cmd": "preview_direct_share", "args": d_relay_entry }),
        );
        assert_eq!(d_locked["ok"], true);
        assert_eq!(d_locked["data"]["requires_share_key"], true);
        assert_eq!(d_locked["data"]["unlocked"], false);

        let mut d_wrong_args = d_relay_entry.clone();
        d_wrong_args["share_key"] = json!("WrongDirectKey");
        let d_wrong = call_ffi(
            h_recv,
            json!({ "cmd": "preview_direct_share", "args": d_wrong_args }),
        );
        assert_eq!(d_wrong["ok"], false);

        let mut d_unlock_args = d_relay_entry;
        d_unlock_args["share_key"] = json!("CustomDirect#77");
        let d_acc = call_ffi(
            h_recv,
            json!({ "cmd": "accept_direct_share", "args": d_unlock_args }),
        );
        assert_eq!(d_acc["ok"], true);
        assert_eq!(d_acc["data"]["imported_count"], 1);

        veyl_close(h_sender);
        veyl_close(h_recv);
    }
}
