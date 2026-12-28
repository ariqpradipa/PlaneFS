use std::net::SocketAddr;
use std::sync::Arc;

use planefs_engine::auth::{AuthConfig, JwksVerifier};
use planefs_engine::routes::{build_router, AppState};
use planefs_engine::telegram::{EngineMode, TelegramEngine};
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
