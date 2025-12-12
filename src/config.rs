use serde::Deserialize;
use std::time::Duration;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    pub auth: AuthConfig,
    pub security: SecurityConfig,
    pub logging: LoggingConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthConfig {
    pub jwt_secret: String,
    pub jwt_expiration_hours: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SecurityConfig {
    pub max_failed_attempts: u32,
    pub lockout_duration_secs: u64,
    pub attempt_window_secs: u64,
    pub rate_limit_per_minute: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoggingConfig {
    pub security_log_path: String,
    pub log_level: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerConfig {
                host: "127.0.0.1".to_string(),
                port: 8080,
            },
            auth: AuthConfig {
                jwt_secret: "CHANGE_THIS_SECRET_IN_PRODUCTION_use_at_least_32_chars".to_string(),
                jwt_expiration_hours: 24,
            },
            security: SecurityConfig {
                max_failed_attempts: 5,
                lockout_duration_secs: 900, // 15 mins
                attempt_window_secs: 300,   // 5 mins
                rate_limit_per_minute: 30,
            },
            logging: LoggingConfig {
                security_log_path: "logs/security.log".to_string(),
                log_level: "info".to_string(),
            },
        }
    }
}

impl Config {
    pub fn load() -> Self {
        let config = config::Config::builder()
            .add_source(config::File::with_name("config").required(false))
            .add_source(config::Environment::with_prefix("AUTH"))
            .build();

        match config {
            Ok(cfg) => cfg.try_deserialize().unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    pub fn lockout_duration(&self) -> Duration {
        Duration::from_secs(self.security.lockout_duration_secs)
    }

    pub fn attempt_window(&self) -> Duration {
        Duration::from_secs(self.security.attempt_window_secs)
    }
}
