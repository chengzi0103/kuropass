use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::Result;
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use clap::Parser;
use tokio::net::TcpListener;
use veyl_relay::{sync_router, RelayMailer, RelayState, RelayStore};

#[derive(Parser)]
#[command(
    name = "kuropass-relay",
    version,
    about = "KuroPass open-source zero-knowledge multi-device sync relay"
)]
struct Args {
    #[arg(long, env = "KUROPASS_RELAY_DB")]
    db: Option<PathBuf>,

    #[arg(long, default_value = "0.0.0.0:8787")]
    bind: String,

    #[arg(long, env = "KUROPASS_WEB_DIR")]
    web_dir: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let db_path = args.db.unwrap_or_else(default_relay_db);
    let store = RelayStore::open(&db_path).map_err(|e| anyhow::anyhow!(e))?;
    let mailer = RelayMailer::from_env();
    println!(
        "kuropass-relay email notifications: {}",
        mailer.status_summary()
    );
    let state = RelayState::with_mailer(store, mailer);
    println!("kuropass-relay DB: {}", db_path.display());
    println!("kuropass-relay listening on http://{}", args.bind);

    let mut app = sync_router(state);
    if let Some(web_dir) = args.web_dir {
        println!("kuropass-relay static web dir: {}", web_dir.display());
        let root = Arc::new(web_dir);
        app = app.fallback(move |uri: Uri| serve_static_file(root.clone(), uri));
    }

    let listener = TcpListener::bind(&args.bind).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn serve_static_file(root: Arc<PathBuf>, uri: Uri) -> Response {
    let raw = uri.path().trim_start_matches('/');
    let rel = if raw.is_empty() { "index.html" } else { raw };

    let mut clean_rel = PathBuf::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(part) => clean_rel.push(part),
            _ => return (StatusCode::FORBIDDEN, "Forbidden").into_response(),
        }
    }

    let mut target = root.join(&clean_rel);
    if tokio::fs::metadata(&target)
        .await
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        target = target.join("index.html");
    }

    match tokio::fs::read(&target).await {
        Ok(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, content_type_for(&target))],
            bytes,
        )
            .into_response(),
        Err(_) => {
            let not_found_page = root.join("404.html");
            if let Ok(html) = tokio::fs::read(&not_found_page).await {
                (
                    StatusCode::NOT_FOUND,
                    [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    html,
                )
                    .into_response()
            } else {
                (StatusCode::NOT_FOUND, "Not Found").into_response()
            }
        }
    }
}

fn content_type_for(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("png") => "image/png",
        Some("svg") => "image/svg+xml",
        Some("txt") => "text/plain; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("woff2") => "font/woff2",
        Some("xml") => "application/xml; charset=utf-8",
        Some("ico") => "image/x-icon",
        Some("webp") => "image/webp",
        Some("jpg" | "jpeg") => "image/jpeg",
        _ => "application/octet-stream",
    }
}

fn default_relay_db() -> PathBuf {
    #[cfg(target_os = "macos")]
    if let Some(home) = dirs::home_dir() {
        return home.join(".kuropass").join("relay.db");
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("kuropass")
        .join("relay.db")
}
