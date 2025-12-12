use chrono::{DateTime, Duration, Utc};
use dashmap::DashMap;
use std::sync::Arc;

use crate::config::Config;
use crate::security::logger::{SecurityEvent, SecurityEventType, SecurityLogger};

#[derive(Debug, Clone)]
pub struct AttemptRecord {
    pub attempts: Vec<DateTime<Utc>>,
    pub locked_until: Option<DateTime<Utc>>,
    pub total_lockouts: u32,
}

impl Default for AttemptRecord {
    fn default() -> Self {
        Self {
            attempts: Vec::new(),
            locked_until: None,
            total_lockouts: 0,
        }
    }
}

#[derive(Debug)]
pub enum AttemptResult {
    Allowed,
    Locked { remaining_secs: u64 },
    RateLimited { retry_after_secs: u64 },
}

pub struct BruteForceProtection {
    ip_attempts: DashMap<String, AttemptRecord>,
    username_attempts: DashMap<String, AttemptRecord>,
    request_counts: DashMap<String, Vec<DateTime<Utc>>>,
    config: Config,
    logger: Arc<SecurityLogger>,
}

impl BruteForceProtection {
    pub fn new(config: Config, logger: Arc<SecurityLogger>) -> Self {
        Self {
            ip_attempts: DashMap::new(),
            username_attempts: DashMap::new(),
            request_counts: DashMap::new(),
            config,
            logger,
        }
    }

    pub fn check_attempt(&self, ip: &str, username: &str, request_id: &str) -> AttemptResult {
        let now = Utc::now();
        
        // rate limit check
        if let Some(retry_after) = self.check_rate_limit(ip, request_id) {
            return AttemptResult::RateLimited {
                retry_after_secs: retry_after,
            };
        }

        // ip lockout check
        if let Some(mut record) = self.ip_attempts.get_mut(ip) {
            if let Some(locked_until) = record.locked_until {
                if now < locked_until {
                    let remaining = (locked_until - now).num_seconds() as u64;
                    return AttemptResult::Locked {
                        remaining_secs: remaining,
                    };
                } else {
                    record.locked_until = None;
                    let event = SecurityEvent::new(SecurityEventType::AccountUnlocked, ip, request_id)
                        .with_details("IP lockout expired");
                    self.logger.log_event(&event);
                }
            }
        }

        // username lockout check
        if let Some(mut record) = self.username_attempts.get_mut(username) {
            if let Some(locked_until) = record.locked_until {
                if now < locked_until {
                    let remaining = (locked_until - now).num_seconds() as u64;
                    return AttemptResult::Locked {
                        remaining_secs: remaining,
                    };
                } else {
                    record.locked_until = None;
                    let event = SecurityEvent::new(SecurityEventType::AccountUnlocked, ip, request_id)
                        .with_username(username)
                        .with_details("Username lockout expired");
                    self.logger.log_event(&event);
                }
            }
        }

        AttemptResult::Allowed
    }

    fn check_rate_limit(&self, ip: &str, request_id: &str) -> Option<u64> {
        let now = Utc::now();
        let window_start = now - Duration::minutes(1);
        
        let mut entry = self.request_counts.entry(ip.to_string()).or_default();
        
        entry.retain(|&t| t > window_start);
        entry.push(now);
        
        let count = entry.len() as u32;
        
        if count > self.config.security.rate_limit_per_minute {
            let event = SecurityEvent::new(SecurityEventType::RateLimitExceeded, ip, request_id)
                .with_details(format!(
                    "Rate limit exceeded: {} requests in the last minute (limit: {})",
                    count,
                    self.config.security.rate_limit_per_minute
                ));
            self.logger.log_event(&event);
            
            Some(60)
        } else {
            None
        }
    }

    pub fn record_failed_attempt(
        &self,
        ip: &str,
        username: &str,
        user_agent: Option<String>,
        request_id: &str,
    ) {
        let now = Utc::now();
        let window_start = now - self.config.attempt_window();

        let ip_count = {
            let mut entry = self.ip_attempts.entry(ip.to_string()).or_default();
            entry.attempts.retain(|&t| t > window_start);
            entry.attempts.push(now);
            entry.attempts.len() as u32
        };

        let username_count = {
            let mut entry = self.username_attempts.entry(username.to_string()).or_default();
            entry.attempts.retain(|&t| t > window_start);
            entry.attempts.push(now);
            entry.attempts.len() as u32
        };

        let event = SecurityEvent::new(SecurityEventType::LoginFailed, ip, request_id)
            .with_username(username)
            .with_user_agent(user_agent.clone())
            .with_failed_attempts(ip_count)
            .with_details(format!(
                "Failed login attempt #{} from this IP, #{} for this username",
                ip_count, username_count
            ));
        self.logger.log_event(&event);

        let max_attempts = self.config.security.max_failed_attempts;

        if ip_count >= max_attempts {
            self.lock_ip(ip, username, user_agent.clone(), request_id);
        }

        if username_count >= max_attempts {
            self.lock_username(ip, username, user_agent, request_id);
        }

        if ip_count >= max_attempts * 2 {
            self.detect_brute_force(ip, username, request_id);
        }
    }

    fn lock_ip(&self, ip: &str, username: &str, user_agent: Option<String>, request_id: &str) {
        let now = Utc::now();
        let lockout_until = now + self.config.lockout_duration();

        let mut entry = self.ip_attempts.entry(ip.to_string()).or_default();
        entry.locked_until = Some(lockout_until);
        entry.total_lockouts += 1;

        let event = SecurityEvent::new(SecurityEventType::AccountLocked, ip, request_id)
            .with_username(username)
            .with_user_agent(user_agent)
            .with_failed_attempts(entry.attempts.len() as u32)
            .with_lockout_until(lockout_until)
            .with_details(format!(
                "IP locked for {} seconds (lockout #{} for this IP)",
                self.config.security.lockout_duration_secs,
                entry.total_lockouts
            ));
        self.logger.log_event(&event);
    }

    fn lock_username(
        &self,
        ip: &str,
        username: &str,
        user_agent: Option<String>,
        request_id: &str,
    ) {
        let now = Utc::now();
        let lockout_until = now + self.config.lockout_duration();

        let mut entry = self.username_attempts.entry(username.to_string()).or_default();
        entry.locked_until = Some(lockout_until);
        entry.total_lockouts += 1;

        let event = SecurityEvent::new(SecurityEventType::AccountLocked, ip, request_id)
            .with_username(username)
            .with_user_agent(user_agent)
            .with_failed_attempts(entry.attempts.len() as u32)
            .with_lockout_until(lockout_until)
            .with_details(format!(
                "Username '{}' locked for {} seconds (lockout #{} for this username)",
                username,
                self.config.security.lockout_duration_secs,
                entry.total_lockouts
            ));
        self.logger.log_event(&event);
    }

    fn detect_brute_force(&self, ip: &str, username: &str, request_id: &str) {
        let event = SecurityEvent::new(SecurityEventType::BruteForceDetected, ip, request_id)
            .with_username(username)
            .with_details(format!(
                "ALERT: Potential brute force attack detected from IP {}. \
                 Multiple lockouts have been triggered. \
                 Consider blocking this IP at the firewall level.",
                ip
            ));
        self.logger.log_event(&event);
    }

    pub fn record_successful_login(
        &self,
        ip: &str,
        username: &str,
        user_agent: Option<String>,
        request_id: &str,
    ) {
        self.ip_attempts.remove(ip);
        self.username_attempts.remove(username);

        let event = SecurityEvent::new(SecurityEventType::LoginSuccess, ip, request_id)
            .with_username(username)
            .with_user_agent(user_agent)
            .with_details("Login successful, failed attempt counters cleared");
        self.logger.log_event(&event);
    }

    pub fn get_stats(&self) -> BruteForceStats {
        let now = Utc::now();
        
        let locked_ips = self.ip_attempts
            .iter()
            .filter(|r| r.locked_until.map(|t| t > now).unwrap_or(false))
            .count();
        
        let locked_usernames = self.username_attempts
            .iter()
            .filter(|r| r.locked_until.map(|t| t > now).unwrap_or(false))
            .count();
        
        BruteForceStats {
            tracked_ips: self.ip_attempts.len(),
            tracked_usernames: self.username_attempts.len(),
            locked_ips,
            locked_usernames,
        }
    }
}

#[derive(Debug)]
pub struct BruteForceStats {
    pub tracked_ips: usize,
    pub tracked_usernames: usize,
    pub locked_ips: usize,
    pub locked_usernames: usize,
}
