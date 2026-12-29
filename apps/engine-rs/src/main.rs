use std::net::SocketAddr;
use std::sync::Arc;

use planefs_engine::auth::{AuthConfig, JwksVerifier};
use planefs_engine::routes::{build_router, AppState};
use planefs_engine::telegram::{
    EngineMode, TelegramEngine, DEFAULT_LOCAL_MEDIA_CACHE_MAX_AGE_SECS,
    DEFAULT_LOCAL_MEDIA_CACHE_MAX_BYTES,
};
use std::time::Duration;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("planefs_engine=info,tower_http=info")),
        )
        .init();

    let host = std::env::var("PLANEFS_ENGINE_HOST")
        .or_else(|_| std::env::var("HOST"))
        .unwrap_or_else(|_| "0.0.0.0".to_string());
    let port: u16 = std::env::var("PLANEFS_ENGINE_PORT")
        .or_else(|_| std::env::var("PORT"))
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8080);

    let mode = EngineMode::from_env();
    let telegram_api_base = std::env::var("TELEGRAM_API_BASE")
        .unwrap_or_else(|_| "https://api.telegram.org".to_string());
    let max_body_bytes: usize = std::env::var("PLANEFS_MAX_BODY_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(512 * 1024 * 1024);

    let auth_config = AuthConfig::from_env();
    let verifier = Arc::new(JwksVerifier::new(auth_config));
    let telegram = Arc::new(TelegramEngine::new(mode, telegram_api_base.clone()));
    let requested_chunk = std::env::var("PLANEFS_MAX_CHUNK_BYTES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok());
    let effective_chunk_bytes = telegram.effective_max_chunk_bytes(max_body_bytes, requested_chunk);
    let state = AppState::new(verifier, telegram.clone(), max_body_bytes);

    // Background disk-hygiene pruner for `telegram-bot-api --local` so heavy streaming or 100 GB+
    // re-chunking jobs never exhaust small (e.g. 20–30 GB) VPS root filesystems!
    if telegram.is_local_bot_api() {
        let local_cache_max_bytes: u64 = std::env::var("TELEGRAM_LOCAL_CACHE_MAX_BYTES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_LOCAL_MEDIA_CACHE_MAX_BYTES);
        let local_cache_max_age_secs: u64 = std::env::var("TELEGRAM_LOCAL_CACHE_MAX_AGE_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_LOCAL_MEDIA_CACHE_MAX_AGE_SECS);
        let tg_bg = telegram.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(120));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let report = tg_bg
                    .prune_local_media_cache(local_cache_max_bytes, local_cache_max_age_secs, 30)
                    .await;
                if report.deleted_files > 0 {
                    info!(
                        deleted_files = report.deleted_files,
                        freed_bytes = report.freed_bytes,
                        remaining_bytes = report.remaining_bytes,
                        "pruned local telegram-bot-api media cache"
                    );
                }
            }
        });
    }

    let app = build_router(state);
    let addr: SocketAddr = format!("{host}:{port}")
        .parse()
        .expect("valid PLANEFS_ENGINE_HOST:PORT");

    info!(
        %addr,
        ?mode,
        telegram_api_base = %telegram_api_base,
        is_local_bot_api = telegram.is_local_bot_api(),
        max_chunk_bytes = effective_chunk_bytes,
        max_body_bytes,
        version = env!("CARGO_PKG_VERSION"),
        "planefs-engine listening"
    );

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("server exited with error");
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("shutdown signal received, draining planefs-engine");
}
