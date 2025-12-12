use actix_web::{web, HttpRequest, HttpResponse};
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use chrono::{Duration, Utc};
use jsonwebtoken::{encode, EncodingKey, Header};
use std::sync::Arc;
use uuid::Uuid;
use validator::Validate;

use crate::auth::models::*;
use crate::config::Config;
use crate::security::{AttemptResult, BruteForceProtection, SecurityLogger};

pub struct AppState {
    pub config: Config,
    pub brute_force: Arc<BruteForceProtection>,
    pub security_logger: Arc<SecurityLogger>,
    pub users: Vec<User>,
}

impl AppState {
    pub fn new(config: Config, security_logger: Arc<SecurityLogger>) -> Self {
        let brute_force = Arc::new(BruteForceProtection::new(
            config.clone(),
            security_logger.clone(),
        ));

        let users = create_demo_users();

        Self {
            config,
            brute_force,
            security_logger,
            users,
        }
    }
}

// doing it this way for dempo purposes
fn create_demo_users() -> Vec<User> {
    use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
    use rand_core::OsRng;

    let argon2 = Argon2::default();
    
    let demo_passwords = [
        ("admin", "admin_secure_password_123!", "admin-001"),
        ("user1", "user1_password_456!", "user-001"),
        ("analyst", "analyst_pass_789!", "analyst-001"),
    ];

    demo_passwords
        .iter()
        .map(|(username, password, id)| {
            let salt = SaltString::generate(&mut OsRng);
            let password_hash = argon2
                .hash_password(password.as_bytes(), &salt)
                .expect("Failed to hash password")
                .to_string();

            User {
                id: id.to_string(),
                username: username.to_string(),
                password_hash,
                is_active: true,
            }
        })
        .collect()
}

fn get_client_ip(req: &HttpRequest) -> String {
    if let Some(forwarded) = req.headers().get("X-Forwarded-For") {
        if let Ok(forwarded_str) = forwarded.to_str() {
            if let Some(ip) = forwarded_str.split(',').next() {
                return ip.trim().to_string();
            }
        }
    }
    
    if let Some(real_ip) = req.headers().get("X-Real-IP") {
        if let Ok(ip) = real_ip.to_str() {
            return ip.to_string();
        }
    }
    
    req.connection_info()
        .realip_remote_addr()
        .unwrap_or("unknown")
        .to_string()
}

fn get_user_agent(req: &HttpRequest) -> Option<String> {
    req.headers()
        .get("User-Agent")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

pub async fn login(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<LoginRequest>,
) -> HttpResponse {
    let request_id = Uuid::new_v4().to_string();
    let client_ip = get_client_ip(&req);
    let user_agent = get_user_agent(&req);

    if let Err(errors) = body.validate() {
        return HttpResponse::BadRequest().json(ErrorResponse::new(
            format!("Validation error: {:?}", errors),
            "VALIDATION_ERROR",
        ));
    }

    match state.brute_force.check_attempt(&client_ip, &body.username, &request_id) {
        AttemptResult::Locked { remaining_secs } => {
            return HttpResponse::TooManyRequests()
                .insert_header(("Retry-After", remaining_secs.to_string()))
                .json(
                    ErrorResponse::new(
                        "Account temporarily locked due to too many failed attempts",
                        "ACCOUNT_LOCKED",
                    )
                    .with_retry(remaining_secs),
                );
        }
        AttemptResult::RateLimited { retry_after_secs } => {
            return HttpResponse::TooManyRequests()
                .insert_header(("Retry-After", retry_after_secs.to_string()))
                .json(
                    ErrorResponse::new("Too many requests, please slow down", "RATE_LIMITED")
                        .with_retry(retry_after_secs),
                );
        }
        AttemptResult::Allowed => {}
    }

    let user = state.users.iter().find(|u| u.username == body.username);

    match user {
        Some(user) if user.is_active => {
            let parsed_hash = match PasswordHash::new(&user.password_hash) {
                Ok(hash) => hash,
                Err(_) => {
                    return HttpResponse::InternalServerError().json(ErrorResponse::new(
                        "Internal authentication error",
                        "INTERNAL_ERROR",
                    ));
                }
            };

            if Argon2::default()
                .verify_password(body.password.as_bytes(), &parsed_hash)
                .is_ok() {
                state.brute_force.record_successful_login(
                    &client_ip,
                    &body.username,
                    user_agent,
                    &request_id,
                );

                match generate_jwt_token(&state.config, user) {
                    Ok((token, expires_in)) => {
                        HttpResponse::Ok().json(LoginResponse {
                            token,
                            token_type: "Bearer".to_string(),
                            expires_in,
                            user_id: user.id.clone(),
                        })
                    }
                    Err(_) => HttpResponse::InternalServerError().json(ErrorResponse::new(
                        "Failed to generate authentication token",
                        "TOKEN_ERROR",
                    )),
                }
            } else {
                state.brute_force.record_failed_attempt(
                    &client_ip,
                    &body.username,
                    user_agent,
                    &request_id,
                );

                HttpResponse::Unauthorized().json(ErrorResponse::new(
                    "Invalid username or password",
                    "INVALID_CREDENTIALS",
                ))
            }
        }
        Some(_) => {
            state.brute_force.record_failed_attempt(
                &client_ip,
                &body.username,
                user_agent,
                &request_id,
            );

            HttpResponse::Unauthorized().json(ErrorResponse::new(
                "Account is disabled",
                "ACCOUNT_DISABLED",
            ))
        }
        None => {
            state.brute_force.record_failed_attempt(
                &client_ip,
                &body.username,
                user_agent,
                &request_id,
            );

            HttpResponse::Unauthorized().json(ErrorResponse::new(
                "Invalid username or password",
                "INVALID_CREDENTIALS",
            ))
        }
    }
}

fn generate_jwt_token(config: &Config, user: &User) -> Result<(String, u64), jsonwebtoken::errors::Error> {
    let now = Utc::now();
    let expires_in = config.auth.jwt_expiration_hours * 3600;
    let exp = now + Duration::hours(config.auth.jwt_expiration_hours as i64);

    let claims = Claims {
        sub: user.id.clone(),
        username: user.username.clone(),
        exp: exp.timestamp() as usize,
        iat: now.timestamp() as usize,
        jti: Uuid::new_v4().to_string(),
    };

    let token = encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(config.auth.jwt_secret.as_bytes()),
    )?;

    Ok((token, expires_in))
}

pub async fn get_status(state: web::Data<AppState>) -> HttpResponse {
    let stats = state.brute_force.get_stats();
    
    HttpResponse::Ok().json(serde_json::json!({
        "status": "operational",
        "brute_force_protection": {
            "tracked_ips": stats.tracked_ips,
            "tracked_usernames": stats.tracked_usernames,
            "locked_ips": stats.locked_ips,
            "locked_usernames": stats.locked_usernames,
        }
    }))
}

pub async fn get_security_report(state: web::Data<AppState>) -> HttpResponse {
    match state.security_logger.generate_report() {
        Ok(report) => HttpResponse::Ok()
            .content_type("text/plain; charset=utf-8")
            .body(report),
        Err(e) => HttpResponse::InternalServerError().json(ErrorResponse::new(
            format!("Failed to generate report: {}", e),
            "REPORT_ERROR",
        )),
    }
}

pub async fn health_check() -> HttpResponse {
    HttpResponse::Ok().json(serde_json::json!({
        "status": "healthy",
        "timestamp": Utc::now().to_rfc3339()
    }))
}
