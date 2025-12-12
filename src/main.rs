mod auth;
mod config;
mod security;

use actix_web::{middleware, web, App, HttpServer};
use std::sync::Arc;
use tracing::{info, Level};
use tracing_appender::rolling;
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

use auth::handlers::AppState;
use config::Config;
use security::SecurityLogger;

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let config = Config::load();

    setup_logging(&config);

    info!("Starting Server...");
    info!("Configuration loaded successfully...");

    let security_logger = Arc::new(
        SecurityLogger::new(&config.logging.security_log_path)
            .expect("Failed to initialize security logger"),
    );

    let app_state = web::Data::new(AppState::new(config.clone(), security_logger));

    info!(
        "Server listening on {}:{}",
        config.server.host, config.server.port
    );
    info!("Security log path: {}", config.logging.security_log_path);
    info!("Brute force protection enabled:");
    info!("\tMax failed attempts: {}", config.security.max_failed_attempts);
    info!("\tLockout duration: {} seconds", config.security.lockout_duration_secs);
    info!("\tRate limit: {} requests/minute", config.security.rate_limit_per_minute);

    HttpServer::new(move || {
        App::new()
            .app_data(app_state.clone())
            
            .wrap(middleware::Logger::new(
                "%a \"%r\" %s %b \"%{User-Agent}i\" %T",
            ))
            
            .wrap(middleware::DefaultHeaders::new()
                .add(("X-Content-Type-Options", "nosniff"))
                .add(("X-Frame-Options", "DENY"))
                .add(("X-XSS-Protection", "1; mode=block")))
            
            .service(
                web::scope("/api")
                    .service(
                        web::scope("/auth")
                            .route("/login", web::post().to(auth::handlers::login))
                            .route("/status", web::get().to(auth::handlers::get_status))
                    )
                    .route("/report", web::get().to(auth::handlers::get_security_report))
            )
            
            .route("/health", web::get().to(auth::handlers::health_check))
    })
    .bind((config.server.host.as_str(), config.server.port))?
    .run()
    .await
}

fn setup_logging(config: &Config) {
    std::fs::create_dir_all("logs").ok();

    let file_appender = rolling::daily("logs", "server.log");
    let (non_blocking, _guard) = tracing_appender::non_blocking(file_appender);

    let log_level = match config.logging.log_level.to_lowercase().as_str() {
        "trace" => Level::TRACE,
        "debug" => Level::DEBUG,
        "info" => Level::INFO,
        "warn" | "warning" => Level::WARN,
        "error" => Level::ERROR,
        _ => Level::INFO,
    };

    let env_filter = EnvFilter::from_default_env()
        .add_directive(log_level.into());

    tracing_subscriber::registry()
        .with(env_filter)
        .with(fmt::layer().with_target(true))
        .with(fmt::layer().with_writer(non_blocking).json())
        .init();
}
