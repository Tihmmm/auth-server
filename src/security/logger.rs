use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use tracing::{error, info, warn};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SecurityEventType {
    LoginSuccess,
    LoginFailed,
    AccountLocked,
    AccountUnlocked,
    RateLimitExceeded,
    BruteForceDetected,
    SuspiciousActivity,
}

impl SecurityEventType {
    pub fn severity(&self) -> &'static str {
        match self {
            Self::LoginSuccess => "INFO",
            Self::LoginFailed => "WARNING",
            Self::AccountLocked => "HIGH",
            Self::AccountUnlocked => "INFO",
            Self::RateLimitExceeded => "WARNING",
            Self::BruteForceDetected => "CRITICAL",
            Self::SuspiciousActivity => "HIGH",
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub timestamp: DateTime<Utc>,
    pub event_type: SecurityEventType,
    pub severity: String,
    pub source_ip: String,
    pub username: Option<String>,
    pub user_agent: Option<String>,
    pub details: String,
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_attempts: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lockout_until: Option<DateTime<Utc>>,
}

impl SecurityEvent {
    pub fn new(
        event_type: SecurityEventType,
        source_ip: impl Into<String>,
        request_id: impl Into<String>,
    ) -> Self {
        Self {
            timestamp: Utc::now(),
            event_type,
            severity: event_type.severity().to_string(),
            source_ip: source_ip.into(),
            username: None,
            user_agent: None,
            details: String::new(),
            request_id: request_id.into(),
            failed_attempts: None,
            lockout_until: None,
        }
    }

    pub fn with_username(mut self, username: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self
    }

    pub fn with_user_agent(mut self, user_agent: Option<String>) -> Self {
        self.user_agent = user_agent;
        self
    }

    pub fn with_details(mut self, details: impl Into<String>) -> Self {
        self.details = details.into();
        self
    }

    pub fn with_failed_attempts(mut self, count: u32) -> Self {
        self.failed_attempts = Some(count);
        self
    }

    pub fn with_lockout_until(mut self, until: DateTime<Utc>) -> Self {
        self.lockout_until = Some(until);
        self
    }
}

pub struct SecurityLogger {
    file: Mutex<File>,
    log_path: String,
}

impl SecurityLogger {
    pub fn new(log_path: &str) -> std::io::Result<Self> {
        if let Some(parent) = Path::new(log_path).parent() {
            std::fs::create_dir_all(parent)?;
        }

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)?;

        info!("Security logger initialized. Writing to: {}", log_path);

        Ok(Self {
            file: Mutex::new(file),
            log_path: log_path.to_string(),
        })
    }

    pub fn log_event(&self, event: &SecurityEvent) {
        match event.event_type {
            SecurityEventType::BruteForceDetected => {
                error!(
                    event_type = ?event.event_type,
                    source_ip = %event.source_ip,
                    username = ?event.username,
                    "CRITICAL: Brute force attack detected!"
                );
            }
            SecurityEventType::AccountLocked => {
                warn!(
                    event_type = ?event.event_type,
                    source_ip = %event.source_ip,
                    username = ?event.username,
                    failed_attempts = ?event.failed_attempts,
                    "Account locked due to failed attempts"
                );
            }
            SecurityEventType::LoginFailed => {
                warn!(
                    event_type = ?event.event_type,
                    source_ip = %event.source_ip,
                    username = ?event.username,
                    "Failed login attempt"
                );
            }
            SecurityEventType::RateLimitExceeded => {
                warn!(
                    event_type = ?event.event_type,
                    source_ip = %event.source_ip,
                    "Rate limit exceeded"
                );
            }
            SecurityEventType::LoginSuccess => {
                info!(
                    event_type = ?event.event_type,
                    source_ip = %event.source_ip,
                    username = ?event.username,
                    "Successful login"
                );
            }
            _ => {
                info!(
                    event_type = ?event.event_type,
                    source_ip = %event.source_ip,
                    "Security event"
                );
            }
        }

        if let Err(e) = self.write_to_file(event) {
            error!("Failed to write security event to file: {}", e);
        }
    }

    fn write_to_file(&self, event: &SecurityEvent) -> std::io::Result<()> {
        let json = serde_json::to_string(event)?;
        
        let mut file = self.file.lock().unwrap();
        writeln!(file, "{}", json)?;
        file.flush()?;
        
        Ok(())
    }

    pub fn generate_report(&self) -> std::io::Result<String> {
        let content = std::fs::read_to_string(&self.log_path)?;
        let mut report = String::new();
        
        report.push_str("SECURITY INCIDENT REPORT\n");
        report.push_str(&format!("Generated: {}\n", Utc::now().format("%Y-%m-%d %H:%M:%S UTC")));
        report.push_str(&format!("Log File: {}\n\n", self.log_path));

        let mut total_events = 0;
        let mut failed_logins = 0;
        let mut brute_force_events = 0;
        let mut account_locks = 0;
        let mut rate_limits = 0;

        for line in content.lines() {
            if let Ok(event) = serde_json::from_str::<SecurityEvent>(line) {
                total_events += 1;
                match event.event_type {
                    SecurityEventType::LoginFailed => failed_logins += 1,
                    SecurityEventType::BruteForceDetected => brute_force_events += 1,
                    SecurityEventType::AccountLocked => account_locks += 1,
                    SecurityEventType::RateLimitExceeded => rate_limits += 1,
                    _ => {}
                }
            }
        }

        report.push_str("SUMMARY\n");
        report.push_str(&format!("Total Security Events:\t{}\n", total_events));
        report.push_str(&format!("Failed Login Attempts:\t{}\n", failed_logins));
        report.push_str(&format!("Brute Force Detections:\t{}\n", brute_force_events));
        report.push_str(&format!("Account Lockouts:\t\t{}\n", account_locks));
        report.push_str(&format!("Rate Limit Violations:\t{}\n", rate_limits));
        report.push_str("\n");

        if brute_force_events > 0 {
            report.push_str("WARNING: Brute force detected\n");
        }

        for line in content.lines() {
            if let Ok(event) = serde_json::from_str::<SecurityEvent>(line) {
                report.push_str(&format!(
                    "[{}] {} - {}\n",
                    event.timestamp.format("%Y-%m-%d %H:%M:%S"),
                    event.severity,
                    format!("{:?}", event.event_type)
                ));
                report.push_str(&format!("\tSource IP: {}\n", event.source_ip));
                if let Some(ref username) = event.username {
                    report.push_str(&format!("\tUsername: {}\n", username));
                }
                if !event.details.is_empty() {
                    report.push_str(&format!("\tDetails: {}\n", event.details));
                }
                if let Some(attempts) = event.failed_attempts {
                    report.push_str(&format!("\tFailed Attempts: {}\n", attempts));
                }
                report.push_str("\n");
            }
        }

        Ok(report)
    }
}
