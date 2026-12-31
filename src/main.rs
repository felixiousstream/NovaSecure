use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use axum::{
    Json, Router,
    http::header,
    response::{Html, IntoResponse, Redirect},
    routing::get,
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::Instant;
use uuid::Uuid;

mod integrations;

#[derive(Clone)]
struct AppState {
    database: Option<PgPool>,
    started_at: Instant,
}

#[derive(Clone, Copy, Serialize)]
struct HealthStatus {
    status: &'static str,
    version: &'static str,
    database: &'static str,
}

fn app(database: Option<PgPool>) -> Router {
    Router::new()
        .route("/", get(root))
        .route("/dashboard", get(dashboard))
        .route(
            "/assets/dashboard-background.png",
            get(dashboard_background),
        )
        .route("/api/v1/health", get(health))
        .route("/api/v1/setup", get(setup_status).post(complete_setup))
        .route(
            "/api/v1/security/mode",
            get(get_security_mode).put(set_security_mode),
        )
        .route(
            "/api/v1/security/events/doorbell",
            axum::routing::post(doorbell_event),
        )
        .route(
            "/api/v1/security/events/alarm",
            axum::routing::post(alarm_event),
        )
        .route(
            "/api/v1/security/events/active",
            get(active_security_events),
        )
        .route(
            "/api/v1/security/events/{id}/acknowledge",
            axum::routing::post(acknowledge_security_event),
        )
        .route(
            "/api/v1/auth/bootstrap",
            axum::routing::post(bootstrap_owner),
        )
        .route("/api/v1/auth/login", axum::routing::post(login))
        .route("/api/v1/auth/logout", axum::routing::post(logout))
        .route("/api/v1/auth/csrf", get(get_csrf_token))
        .route(
            "/api/v1/auth/session-settings",
            get(get_session_settings).put(update_session_settings),
        )
        .route("/api/v1/monitoring/status", get(monitoring_status))
        .route("/api/v1/monitors", get(list_monitors).post(create_monitor))
        .route(
            "/api/v1/monitors/{id}/unlock",
            axum::routing::post(unlock_monitor),
        )
        .route(
            "/api/v1/monitors/{monitor_id}/controls",
            get(list_controls).post(create_control),
        )
        .route(
            "/api/v1/monitors/{monitor_id}/controls/{control_id}/state",
            axum::routing::put(set_control_state),
        )
        .route(
            "/api/v1/integrations/tapo/accounts",
            axum::routing::post(configure_tapo_account),
        )
        .route(
            "/api/v1/integrations/tapo/sync",
            axum::routing::post(sync_tapo_devices),
        )
        .route(
            "/api/v1/integrations/tapo/devices/{id}/power",
            get(get_tapo_power).put(set_tapo_power),
        )
        .route("/api/v1/devices", get(list_devices).post(create_device))
        .route("/api/v1/devices/{id}", get(get_device))
        .with_state(AppState {
            database,
            started_at: Instant::now(),
        })
}

async fn root() -> Redirect {
    Redirect::temporary("/dashboard")
}

async fn dashboard() -> Html<&'static str> {
    Html(include_str!("../web/dashboard.html"))
}

async fn dashboard_background() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        include_bytes!("../assets/Luxuriöses Marmor-Logo mit roten Akzenten.png").as_slice(),
    )
}

async fn health(axum::extract::State(state): axum::extract::State<AppState>) -> Json<HealthStatus> {
    let database = match state.database {
        None => "not_configured",
        Some(pool) => {
            if sqlx::query("SELECT 1").execute(&pool).await.is_ok() {
                "ok"
            } else {
                "unavailable"
            }
        }
    };

    Json(HealthStatus {
        status: if database == "ok" { "ok" } else { "degraded" },
        version: env!("CARGO_PKG_VERSION"),
        database,
    })
}

#[derive(Deserialize)]
struct BootstrapOwner {
    email: String,
    password: String,
    display_name: String,
}

#[derive(Deserialize)]
struct LoginInput {
    email: String,
    password: String,
}

#[derive(Serialize)]
struct AuthResponse {
    csrf_token: Uuid,
    expires_at: chrono::DateTime<Utc>,
}

fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
}

fn dummy_password_hash() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| hash_password("not-a-real-user-password").expect("dummy password hash"))
}

fn verify_password(password: &str, encoded: &str) -> bool {
    PasswordHash::new(encoded)
        .ok()
        .and_then(|hash| {
            Argon2::default()
                .verify_password(password.as_bytes(), &hash)
                .ok()
        })
        .is_some()
}

fn session_id(headers: &axum::http::HeaderMap) -> Option<Uuid> {
    if let Some(value) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    {
        return Uuid::parse_str(value).ok();
    }

    headers
        .get(axum::http::header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|cookie| {
            cookie
                .split(';')
                .map(str::trim)
                .find_map(|part| part.strip_prefix("novosecure_session="))
        })
        .and_then(|value| Uuid::parse_str(value).ok())
}

async fn require_session(
    pool: &PgPool,
    headers: &axum::http::HeaderMap,
) -> Result<Uuid, axum::http::StatusCode> {
    let session_id = session_id(headers).ok_or(axum::http::StatusCode::UNAUTHORIZED)?;
    sqlx::query_scalar::<_, Uuid>(
        "SELECT user_id
         FROM sessions
         WHERE id = $1 AND revoked_at IS NULL AND expires_at > NOW()",
    )
    .bind(session_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?
    .ok_or(axum::http::StatusCode::UNAUTHORIZED)
}

async fn require_csrf(
    pool: &PgPool,
    headers: &axum::http::HeaderMap,
) -> Result<(), axum::http::StatusCode> {
    let bearer_session = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .and_then(|value| Uuid::parse_str(value).ok());
    if bearer_session.is_some() {
        return Ok(());
    }
    let session_id = session_id(headers).ok_or(axum::http::StatusCode::UNAUTHORIZED)?;
    let token = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or(axum::http::StatusCode::FORBIDDEN)?;
    let expected = sqlx::query_scalar::<_, Uuid>(
        "SELECT csrf_token FROM sessions
         WHERE id = $1 AND revoked_at IS NULL AND expires_at > NOW()",
    )
    .bind(session_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?
    .ok_or(axum::http::StatusCode::UNAUTHORIZED)?;
    if token != expected {
        return Err(axum::http::StatusCode::FORBIDDEN);
    }
    Ok(())
}

#[derive(Serialize)]
struct CsrfResponse {
    csrf_token: Uuid,
}

async fn get_csrf_token(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<CsrfResponse>, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    let user_id = require_session(&pool, &headers).await?;
    let session_id = session_id(&headers).ok_or(axum::http::StatusCode::UNAUTHORIZED)?;
    let csrf_token = sqlx::query_scalar::<_, Uuid>(
        "SELECT csrf_token FROM sessions WHERE id = $1 AND user_id = $2",
    )
    .bind(session_id)
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(CsrfResponse { csrf_token }))
}

async fn bootstrap_owner(
    axum::extract::State(state): axum::extract::State<AppState>,
    Json(input): Json<BootstrapOwner>,
) -> Result<axum::http::StatusCode, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    if input.email.trim().is_empty()
        || input.password.chars().count() < 8
        || input.display_name.trim().is_empty()
    {
        return Err(axum::http::StatusCode::BAD_REQUEST);
    }

    let password_hash = hash_password(&input.password)
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    sqlx::query("SELECT pg_advisory_xact_lock(784513920)")
        .execute(&mut *transaction)
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    let user_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    if user_count != 0 {
        return Err(axum::http::StatusCode::CONFLICT);
    }

    let user_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO users (email, password_hash, display_name)
         VALUES ($1, $2, $3)
         RETURNING id",
    )
    .bind(input.email.trim().to_lowercase())
    .bind(password_hash)
    .bind(input.display_name.trim())
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| axum::http::StatusCode::CONFLICT)?;

    sqlx::query(
        "INSERT INTO user_roles (user_id, role_id)
         SELECT $1, id FROM roles WHERE name = 'owner'",
    )
    .bind(user_id)
    .execute(&mut *transaction)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    transaction
        .commit()
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(axum::http::StatusCode::CREATED)
}

async fn login(
    axum::extract::State(state): axum::extract::State<AppState>,
    Json(input): Json<LoginInput>,
) -> Result<(axum::http::HeaderMap, Json<AuthResponse>), axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    let email = input.email.trim().to_lowercase();
    if email.is_empty() || input.password.is_empty() {
        return Err(axum::http::StatusCode::UNAUTHORIZED);
    }
    let email_digest = digest_value(&email);
    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    sqlx::query(
        "INSERT INTO auth_login_attempts (email_digest)
         VALUES ($1) ON CONFLICT (email_digest) DO NOTHING",
    )
    .bind(&email_digest)
    .execute(&mut *transaction)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    let locked_until = sqlx::query_scalar::<_, Option<chrono::DateTime<Utc>>>(
        "SELECT locked_until
         FROM auth_login_attempts
         WHERE email_digest = $1
         FOR UPDATE",
    )
    .bind(&email_digest)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    if locked_until.is_some_and(|until| until > Utc::now()) {
        return Err(axum::http::StatusCode::TOO_MANY_REQUESTS);
    }

    let user = sqlx::query_as::<_, (Uuid, Option<String>)>(
        "SELECT id, password_hash
         FROM users
         WHERE email = $1 AND active = TRUE",
    )
    .bind(&email)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    let password_hash = match user.as_ref() {
        Some((_, Some(password_hash))) => password_hash.as_str(),
        _ => dummy_password_hash(),
    };
    let verified = verify_password(&input.password, password_hash);
    if user.is_none() || !verified {
        sqlx::query(
            "UPDATE auth_login_attempts
             SET failed_attempts = failed_attempts + 1,
                 locked_until = CASE
                     WHEN failed_attempts + 1 >= 5 THEN NOW() + INTERVAL '15 minutes'
                     ELSE NULL
                 END,
                 updated_at = NOW()
             WHERE email_digest = $1",
        )
        .bind(&email_digest)
        .execute(&mut *transaction)
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
        transaction
            .commit()
            .await
            .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
        return Err(axum::http::StatusCode::UNAUTHORIZED);
    }
    let (user_id, _) = user.ok_or(axum::http::StatusCode::UNAUTHORIZED)?;
    sqlx::query(
        "UPDATE auth_login_attempts
         SET failed_attempts = 0, locked_until = NULL, updated_at = NOW()
         WHERE email_digest = $1",
    )
    .bind(&email_digest)
    .execute(&mut *transaction)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    let session_ttl_hours = get_session_ttl_hours(&pool).await?;
    let expires_at = Utc::now() + Duration::hours(session_ttl_hours);
    let (session_id, csrf_token) = sqlx::query_as::<_, (Uuid, Uuid)>(
        "INSERT INTO sessions (user_id, expires_at)
         VALUES ($1, $2)
         RETURNING id, csrf_token",
    )
    .bind(user_id)
    .bind(expires_at)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    transaction
        .commit()
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::SET_COOKIE,
        format!(
            "novosecure_session={session_id}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={}",
            session_ttl_hours * 3600
        )
        .parse()
        .unwrap(),
    );
    Ok((
        headers,
        Json(AuthResponse {
            csrf_token,
            expires_at,
        }),
    ))
}

fn digest_value(value: &str) -> String {
    Sha256::digest(value.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

async fn logout(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<axum::http::HeaderMap, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_session(&pool, &headers).await?;
    require_csrf(&pool, &headers).await?;
    let session_id = session_id(&headers).ok_or(axum::http::StatusCode::UNAUTHORIZED)?;
    sqlx::query("UPDATE sessions SET revoked_at = NOW() WHERE id = $1")
        .bind(session_id)
        .execute(&pool)
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    let mut response_headers = axum::http::HeaderMap::new();
    response_headers.insert(
        axum::http::header::SET_COOKIE,
        "novosecure_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
            .parse()
            .unwrap(),
    );
    Ok(response_headers)
}

async fn require_owner(
    pool: &PgPool,
    headers: &axum::http::HeaderMap,
) -> Result<Uuid, axum::http::StatusCode> {
    let user_id = require_session(pool, headers).await?;
    let is_owner = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
             SELECT 1
             FROM user_roles
             JOIN roles ON roles.id = user_roles.role_id
             WHERE user_roles.user_id = $1 AND roles.name = 'owner'
         )",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    if is_owner {
        Ok(user_id)
    } else {
        Err(axum::http::StatusCode::FORBIDDEN)
    }
}

#[derive(Serialize)]
struct SessionSettings {
    session_ttl_hours: i64,
}

#[derive(Deserialize)]
struct UpdateSessionSettings {
    session_ttl_hours: i64,
}

async fn get_session_settings(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<SessionSettings>, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_owner(&pool, &headers).await?;
    let value = get_session_ttl_hours(&pool).await?;
    Ok(Json(SessionSettings {
        session_ttl_hours: value,
    }))
}

async fn update_session_settings(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
    Json(input): Json<UpdateSessionSettings>,
) -> Result<Json<SessionSettings>, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_csrf(&pool, &headers).await?;
    require_owner(&pool, &headers).await?;
    if !(1..=720).contains(&input.session_ttl_hours) {
        return Err(axum::http::StatusCode::BAD_REQUEST);
    }

    sqlx::query(
        "INSERT INTO system_settings (key, value)
         VALUES ('session_ttl_hours', $1)
         ON CONFLICT (key) DO UPDATE
         SET value = EXCLUDED.value, updated_at = NOW()",
    )
    .bind(input.session_ttl_hours.to_string())
    .execute(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(SessionSettings {
        session_ttl_hours: input.session_ttl_hours,
    }))
}

async fn get_session_ttl_hours(pool: &PgPool) -> Result<i64, axum::http::StatusCode> {
    let value = sqlx::query_scalar::<_, String>(
        "SELECT value FROM system_settings WHERE key = 'session_ttl_hours'",
    )
    .fetch_optional(pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?
    .unwrap_or_else(|| "8".to_string());
    value
        .parse::<i64>()
        .ok()
        .filter(|hours| (1..=720).contains(hours))
        .ok_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR)
}

#[derive(Serialize)]
struct MonitoringStatus {
    status: &'static str,
    uptime_seconds: u64,
    database: &'static str,
    users: i64,
    devices: i64,
    active_sessions: i64,
}

async fn monitoring_status(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<MonitoringStatus>, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_session(&pool, &headers).await?;
    let (users, devices, active_sessions) = sqlx::query_as::<_, (i64, i64, i64)>(
        "SELECT
             (SELECT COUNT(*) FROM users),
             (SELECT COUNT(*) FROM devices),
             (SELECT COUNT(*) FROM sessions
              WHERE revoked_at IS NULL AND expires_at > NOW())",
    )
    .fetch_one(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(MonitoringStatus {
        status: "ok",
        uptime_seconds: state.started_at.elapsed().as_secs(),
        database: "ok",
        users,
        devices,
        active_sessions,
    }))
}

#[derive(Serialize)]
struct SetupStatus {
    complete: bool,
    owner_exists: bool,
    monitors_configured: i64,
}

async fn setup_status(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> Result<Json<SetupStatus>, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    let owner_exists = sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM users)")
        .fetch_one(&pool)
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    let complete = sqlx::query_scalar::<_, String>(
        "SELECT value FROM system_settings WHERE key = 'setup_complete'",
    )
    .fetch_optional(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?
    .is_some_and(|value| value == "true");
    let monitors_configured =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM monitors WHERE active = TRUE")
            .fetch_one(&pool)
            .await
            .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(SetupStatus {
        complete,
        owner_exists,
        monitors_configured,
    }))
}

async fn complete_setup(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<axum::http::StatusCode, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_csrf(&pool, &headers).await?;
    require_owner(&pool, &headers).await?;
    let monitors_configured =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM monitors WHERE active = TRUE")
            .fetch_one(&pool)
            .await
            .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    if monitors_configured == 0 {
        return Err(axum::http::StatusCode::BAD_REQUEST);
    }
    sqlx::query(
        "UPDATE system_settings SET value = 'true', updated_at = NOW()
         WHERE key = 'setup_complete'",
    )
    .execute(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum SecurityMode {
    HomeDisarmed,
    HomeArmed,
    AwayArmed,
}

impl SecurityMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::HomeDisarmed => "home_disarmed",
            Self::HomeArmed => "home_armed",
            Self::AwayArmed => "away_armed",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "home_disarmed" => Some(Self::HomeDisarmed),
            "home_armed" => Some(Self::HomeArmed),
            "away_armed" => Some(Self::AwayArmed),
            _ => None,
        }
    }
}

#[derive(Serialize)]
struct SecurityModeResponse {
    mode: SecurityMode,
}

#[derive(Deserialize)]
struct ChangeSecurityMode {
    mode: SecurityMode,
    monitor_id: Uuid,
    pin: String,
}

async fn get_security_mode(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<SecurityModeResponse>, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_session(&pool, &headers).await?;
    let mode = sqlx::query_scalar::<_, String>(
        "SELECT value FROM system_settings WHERE key = 'security_mode'",
    )
    .fetch_one(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(SecurityModeResponse {
        mode: SecurityMode::parse(&mode).ok_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR)?,
    }))
}

async fn set_security_mode(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
    Json(input): Json<ChangeSecurityMode>,
) -> Result<Json<SecurityModeResponse>, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_session(&pool, &headers).await?;
    require_csrf(&pool, &headers).await?;
    verify_monitor_pin(&pool, input.monitor_id, &input.pin).await?;
    sqlx::query(
        "INSERT INTO system_settings (key, value)
         VALUES ('security_mode', $1)
         ON CONFLICT (key) DO UPDATE
         SET value = EXCLUDED.value, updated_at = NOW()",
    )
    .bind(input.mode.as_str())
    .execute(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(SecurityModeResponse { mode: input.mode }))
}

#[derive(Serialize, sqlx::FromRow)]
struct SecurityEvent {
    id: Uuid,
    kind: String,
    source_device_id: Option<Uuid>,
    title: String,
    status: String,
    created_at: chrono::DateTime<Utc>,
    expires_at: Option<chrono::DateTime<Utc>>,
}

#[derive(Deserialize)]
struct DoorbellEventInput {
    device_id: Uuid,
}

#[derive(Deserialize)]
struct AlarmEventInput {
    device_id: Option<Uuid>,
    title: Option<String>,
}

#[derive(Serialize)]
struct AlarmEventResponse {
    triggered: bool,
    event: Option<SecurityEvent>,
}

async fn doorbell_event(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
    Json(input): Json<DoorbellEventInput>,
) -> Result<(axum::http::StatusCode, Json<SecurityEvent>), axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_session(&pool, &headers).await?;
    require_csrf(&pool, &headers).await?;
    let valid_device = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM devices WHERE id = $1 AND active = TRUE)",
    )
    .bind(input.device_id)
    .fetch_one(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    if !valid_device {
        return Err(axum::http::StatusCode::NOT_FOUND);
    }
    let event = sqlx::query_as::<_, SecurityEvent>(
        "INSERT INTO security_events (
             kind, source_device_id, title, expires_at
         )
         VALUES ('doorbell', $1, 'Es hat geklingelt', NOW() + INTERVAL '30 seconds')
         RETURNING id, kind, source_device_id, title, status, created_at, expires_at",
    )
    .bind(input.device_id)
    .fetch_one(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok((axum::http::StatusCode::CREATED, Json(event)))
}

async fn alarm_event(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
    Json(input): Json<AlarmEventInput>,
) -> Result<Json<AlarmEventResponse>, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_session(&pool, &headers).await?;
    require_csrf(&pool, &headers).await?;
    if let Some(device_id) = input.device_id {
        let valid_device = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM devices WHERE id = $1 AND active = TRUE)",
        )
        .bind(device_id)
        .fetch_one(&pool)
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
        if !valid_device {
            return Err(axum::http::StatusCode::NOT_FOUND);
        }
    }
    let mode = sqlx::query_scalar::<_, String>(
        "SELECT value FROM system_settings WHERE key = 'security_mode'",
    )
    .fetch_one(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    if SecurityMode::parse(&mode) == Some(SecurityMode::HomeDisarmed) {
        let event = sqlx::query_as::<_, SecurityEvent>(
            "INSERT INTO security_events (kind, source_device_id, title, status)
             VALUES ('alarm', $1, $2, 'ignored')
             RETURNING id, kind, source_device_id, title, status, created_at, expires_at",
        )
        .bind(input.device_id)
        .bind(
            input
                .title
                .unwrap_or_else(|| "Alarm im unscharfen Modus".to_string()),
        )
        .fetch_one(&pool)
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
        return Ok(Json(AlarmEventResponse {
            triggered: false,
            event: Some(event),
        }));
    }

    let event = sqlx::query_as::<_, SecurityEvent>(
        "INSERT INTO security_events (
             kind, source_device_id, title, expires_at
         )
         VALUES ('alarm', $1, $2, NOW() + INTERVAL '60 seconds')
         RETURNING id, kind, source_device_id, title, status, created_at, expires_at",
    )
    .bind(input.device_id)
    .bind(
        input
            .title
            .unwrap_or_else(|| "Sicherheitsalarm".to_string()),
    )
    .fetch_one(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(AlarmEventResponse {
        triggered: true,
        event: Some(event),
    }))
}

async fn active_security_events(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<SecurityEvent>>, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_session(&pool, &headers).await?;
    sqlx::query(
        "UPDATE security_events
         SET status = 'expired'
         WHERE status = 'active' AND expires_at <= NOW()",
    )
    .execute(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    let events = sqlx::query_as::<_, SecurityEvent>(
        "SELECT id, kind, source_device_id, title, status, created_at, expires_at
         FROM security_events
         WHERE status = 'active' AND (expires_at IS NULL OR expires_at > NOW())
         ORDER BY created_at DESC",
    )
    .fetch_all(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(events))
}

async fn acknowledge_security_event(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    headers: axum::http::HeaderMap,
) -> Result<axum::http::StatusCode, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_session(&pool, &headers).await?;
    require_csrf(&pool, &headers).await?;
    let affected = sqlx::query(
        "UPDATE security_events
         SET status = 'acknowledged', acknowledged_at = NOW()
         WHERE id = $1 AND kind = 'alarm' AND status = 'active'
           AND (expires_at IS NULL OR expires_at > NOW())",
    )
    .bind(id)
    .execute(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?
    .rows_affected();
    if affected == 0 {
        return Err(axum::http::StatusCode::NOT_FOUND);
    }
    Ok(axum::http::StatusCode::NO_CONTENT)
}

#[derive(Serialize, sqlx::FromRow)]
struct Monitor {
    id: Uuid,
    name: String,
    location: Option<String>,
    active: bool,
    created_at: chrono::DateTime<Utc>,
    updated_at: chrono::DateTime<Utc>,
}

#[derive(Deserialize)]
struct CreateMonitor {
    name: String,
    location: Option<String>,
    pin: String,
}

#[derive(Serialize, sqlx::FromRow)]
struct MonitorControl {
    id: Uuid,
    monitor_id: Uuid,
    name: String,
    kind: String,
    enabled: bool,
    active: bool,
}

#[derive(Deserialize)]
struct CreateControl {
    name: String,
    kind: String,
    enabled: Option<bool>,
}

#[derive(Deserialize)]
struct PinInput {
    pin: String,
}

#[derive(Deserialize)]
struct SetControlState {
    pin: String,
    enabled: bool,
}

fn validate_pin(pin: &str) -> bool {
    (4..=8).contains(&pin.len()) && pin.chars().all(|character| character.is_ascii_digit())
}

async fn verify_monitor_pin(
    pool: &PgPool,
    monitor_id: Uuid,
    pin: &str,
) -> Result<(), axum::http::StatusCode> {
    let pin_hash = sqlx::query_scalar::<_, String>(
        "SELECT pin_hash FROM monitors WHERE id = $1 AND active = TRUE",
    )
    .bind(monitor_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?
    .ok_or(axum::http::StatusCode::NOT_FOUND)?;

    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    sqlx::query(
        "INSERT INTO monitor_pin_attempts (monitor_id)
         VALUES ($1) ON CONFLICT (monitor_id) DO NOTHING",
    )
    .bind(monitor_id)
    .execute(&mut *transaction)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    let locked_until = sqlx::query_scalar::<_, Option<chrono::DateTime<Utc>>>(
        "SELECT locked_until
             FROM monitor_pin_attempts
             WHERE monitor_id = $1
             FOR UPDATE",
    )
    .bind(monitor_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    if locked_until.is_some_and(|until| until > Utc::now()) {
        return Err(axum::http::StatusCode::TOO_MANY_REQUESTS);
    }

    if verify_password(pin, &pin_hash) {
        sqlx::query(
            "UPDATE monitor_pin_attempts
             SET failed_attempts = 0, locked_until = NULL, updated_at = NOW()
             WHERE monitor_id = $1",
        )
        .bind(monitor_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
        transaction
            .commit()
            .await
            .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
        return Ok(());
    }

    sqlx::query(
        "UPDATE monitor_pin_attempts
         SET failed_attempts = failed_attempts + 1,
             locked_until = CASE
                 WHEN failed_attempts + 1 >= 5 THEN NOW() + INTERVAL '5 minutes'
                 ELSE NULL
             END,
             updated_at = NOW()
         WHERE monitor_id = $1",
    )
    .bind(monitor_id)
    .execute(&mut *transaction)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    transaction
        .commit()
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    Err(axum::http::StatusCode::UNAUTHORIZED)
}

async fn create_monitor(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
    Json(input): Json<CreateMonitor>,
) -> Result<(axum::http::StatusCode, Json<Monitor>), axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_csrf(&pool, &headers).await?;
    require_owner(&pool, &headers).await?;
    if input.name.trim().is_empty() || !validate_pin(&input.pin) {
        return Err(axum::http::StatusCode::BAD_REQUEST);
    }
    let pin_hash =
        hash_password(&input.pin).map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    let monitor = sqlx::query_as::<_, Monitor>(
        "INSERT INTO monitors (name, location, pin_hash)
         VALUES ($1, $2, $3)
         RETURNING id, name, location, active, created_at, updated_at",
    )
    .bind(input.name.trim())
    .bind(
        input
            .location
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty()),
    )
    .bind(pin_hash)
    .fetch_one(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok((axum::http::StatusCode::CREATED, Json(monitor)))
}

async fn list_monitors(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<Monitor>>, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_session(&pool, &headers).await?;
    let monitors = sqlx::query_as::<_, Monitor>(
        "SELECT id, name, location, active, created_at, updated_at
         FROM monitors
         ORDER BY created_at DESC",
    )
    .fetch_all(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(monitors))
}

async fn unlock_monitor(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    headers: axum::http::HeaderMap,
    Json(input): Json<PinInput>,
) -> Result<axum::http::StatusCode, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_session(&pool, &headers).await?;
    require_csrf(&pool, &headers).await?;
    verify_monitor_pin(&pool, id, &input.pin).await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

async fn create_control(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::extract::Path(monitor_id): axum::extract::Path<Uuid>,
    headers: axum::http::HeaderMap,
    Json(input): Json<CreateControl>,
) -> Result<(axum::http::StatusCode, Json<MonitorControl>), axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_csrf(&pool, &headers).await?;
    require_owner(&pool, &headers).await?;
    if input.name.trim().is_empty() || input.kind.trim().is_empty() {
        return Err(axum::http::StatusCode::BAD_REQUEST);
    }
    let control = sqlx::query_as::<_, MonitorControl>(
        "INSERT INTO monitor_controls (monitor_id, name, kind, enabled)
         SELECT id, $2, $3, $4
         FROM monitors
         WHERE id = $1
         RETURNING id, monitor_id, name, kind, enabled, active",
    )
    .bind(monitor_id)
    .bind(input.name.trim())
    .bind(input.kind.trim())
    .bind(input.enabled.unwrap_or(false))
    .fetch_optional(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?
    .ok_or(axum::http::StatusCode::NOT_FOUND)?;
    Ok((axum::http::StatusCode::CREATED, Json(control)))
}

async fn list_controls(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::extract::Path(monitor_id): axum::extract::Path<Uuid>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<MonitorControl>>, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_session(&pool, &headers).await?;
    let controls = sqlx::query_as::<_, MonitorControl>(
        "SELECT id, monitor_id, name, kind, enabled, active
         FROM monitor_controls
         WHERE monitor_id = $1
         ORDER BY name",
    )
    .bind(monitor_id)
    .fetch_all(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(controls))
}

async fn set_control_state(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::extract::Path((monitor_id, control_id)): axum::extract::Path<(Uuid, Uuid)>,
    headers: axum::http::HeaderMap,
    Json(input): Json<SetControlState>,
) -> Result<Json<MonitorControl>, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_session(&pool, &headers).await?;
    require_csrf(&pool, &headers).await?;
    verify_monitor_pin(&pool, monitor_id, &input.pin).await?;

    let control = sqlx::query_as::<_, MonitorControl>(
        "UPDATE monitor_controls
         SET enabled = $3, updated_at = NOW()
         WHERE id = $1 AND monitor_id = $2
         RETURNING id, monitor_id, name, kind, enabled, active",
    )
    .bind(control_id)
    .bind(monitor_id)
    .bind(input.enabled)
    .fetch_optional(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?
    .ok_or(axum::http::StatusCode::NOT_FOUND)?;
    Ok(Json(control))
}

#[derive(Serialize, sqlx::FromRow)]
struct TapoAccount {
    id: Uuid,
    email: String,
    status: String,
    last_synced_at: Option<chrono::DateTime<Utc>>,
}

#[derive(Deserialize)]
struct ConfigureTapoAccount {
    email: String,
    password: String,
}

#[derive(Deserialize)]
struct SyncTapoDevices {
    email: String,
    target: String,
    timeout_seconds: Option<u64>,
}

async fn configure_tapo_account(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
    Json(input): Json<ConfigureTapoAccount>,
) -> Result<(axum::http::StatusCode, Json<TapoAccount>), axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_csrf(&pool, &headers).await?;
    require_owner(&pool, &headers).await?;
    if input.email.trim().is_empty() || input.password.is_empty() {
        return Err(axum::http::StatusCode::BAD_REQUEST);
    }
    let email = input.email.trim().to_lowercase();
    let secret_box = integrations::secrets::SecretBox::from_env()
        .map_err(|_| axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    let associated_data = format!("tapo-account:{email}");
    let credentials_ciphertext = secret_box
        .encrypt(associated_data.as_bytes(), input.password.as_bytes())
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    let account = sqlx::query_as::<_, TapoAccount>(
        "INSERT INTO tapo_accounts (email, credentials_ciphertext)
         VALUES ($1, $2)
         ON CONFLICT (email) DO UPDATE
         SET credentials_ciphertext = EXCLUDED.credentials_ciphertext,
             status = 'configured',
             updated_at = NOW()
         RETURNING id, email, status, last_synced_at",
    )
    .bind(email)
    .bind(credentials_ciphertext)
    .fetch_one(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok((axum::http::StatusCode::CREATED, Json(account)))
}

#[derive(Serialize)]
struct TapoSyncResult {
    discovered: usize,
}

#[derive(sqlx::FromRow)]
struct TapoSyncCredentials {
    id: Uuid,
    credentials_ciphertext: Option<Vec<u8>>,
}

async fn mark_tapo_sync_failed(pool: &PgPool, email: &str) -> Result<(), axum::http::StatusCode> {
    sqlx::query(
        "UPDATE tapo_accounts
         SET status = 'sync_failed', updated_at = NOW()
         WHERE email = $1",
    )
    .bind(email)
    .execute(pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(())
}

async fn sync_tapo_devices(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
    Json(input): Json<SyncTapoDevices>,
) -> Result<Json<TapoSyncResult>, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_csrf(&pool, &headers).await?;
    require_owner(&pool, &headers).await?;
    if input.email.trim().is_empty() || input.target.trim().is_empty() {
        return Err(axum::http::StatusCode::BAD_REQUEST);
    }
    let target_ip = input
        .target
        .trim()
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| axum::http::StatusCode::BAD_REQUEST)?;
    if !(target_ip.is_private() || target_ip.is_loopback() || target_ip.is_link_local()) {
        return Err(axum::http::StatusCode::BAD_REQUEST);
    }
    let timeout_seconds = input.timeout_seconds.unwrap_or(10);
    if !(1..=60).contains(&timeout_seconds) {
        return Err(axum::http::StatusCode::BAD_REQUEST);
    }

    let email = input.email.trim().to_lowercase();
    let account = sqlx::query_as::<_, TapoSyncCredentials>(
        "SELECT id, credentials_ciphertext FROM tapo_accounts WHERE email = $1",
    )
    .bind(&email)
    .fetch_optional(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    let account = account.ok_or(axum::http::StatusCode::NOT_FOUND)?;
    let credentials_ciphertext = account
        .credentials_ciphertext
        .ok_or(axum::http::StatusCode::CONFLICT)?;
    let secret_box = integrations::secrets::SecretBox::from_env()
        .map_err(|_| axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    let associated_data = format!("tapo-account:{email}");
    let password = secret_box
        .decrypt(associated_data.as_bytes(), &credentials_ciphertext)
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    let password =
        String::from_utf8(password).map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    sqlx::query("UPDATE tapo_accounts SET status = 'syncing', updated_at = NOW() WHERE id = $1")
        .bind(account.id)
        .execute(&pool)
        .await
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    let discovery =
        integrations::tapo::discover(email.clone(), password, target_ip, timeout_seconds).await;
    let discovery = match discovery {
        Ok(discovery) => discovery,
        Err(_) => {
            mark_tapo_sync_failed(&pool, &email).await?;
            return Err(axum::http::StatusCode::BAD_GATEWAY);
        }
    };

    let mut discovered = 0usize;
    for device in discovery {
        let insertion = sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO devices (
                 name, manufacturer, model, firmware, connection_status,
                 integration, integration_device_id, ip_address, port,
                 integration_account_id
             )
             VALUES ($1, 'TP-Link Tapo', $2, NULL, 'connected', 'tapo', $3, $4, $5, $6)
             ON CONFLICT (integration, integration_device_id)
             WHERE integration_device_id IS NOT NULL
             DO UPDATE SET
                 name = EXCLUDED.name,
                 model = EXCLUDED.model,
                 ip_address = EXCLUDED.ip_address,
                 port = EXCLUDED.port,
                 integration_account_id = EXCLUDED.integration_account_id,
                 connection_status = 'connected',
                 updated_at = NOW()",
        )
        .bind(&device.name)
        .bind(&device.model)
        .bind(&device.id)
        .bind(device.address.to_string())
        .bind(i32::from(device.port))
        .bind(account.id)
        .fetch_one(&pool)
        .await;
        let device_id = match insertion {
            Ok(device_id) => device_id,
            Err(_) => {
                mark_tapo_sync_failed(&pool, &email).await?;
                return Err(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
            }
        };
        if integrations::tapo::supports_power_control(&device.model) {
            sqlx::query(
                "INSERT INTO device_capabilities (device_id, capability)
                 VALUES ($1, 'switch.power')
                 ON CONFLICT DO NOTHING",
            )
            .bind(device_id)
            .execute(&pool)
            .await
            .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
        } else {
            sqlx::query(
                "DELETE FROM device_capabilities
                 WHERE device_id = $1 AND capability = 'switch.power'",
            )
            .bind(device_id)
            .execute(&pool)
            .await
            .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
        }
        discovered += 1;
    }

    sqlx::query(
        "UPDATE tapo_accounts
         SET status = 'synced', last_synced_at = NOW(), updated_at = NOW()
         WHERE email = $1",
    )
    .bind(&email)
    .execute(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(TapoSyncResult { discovered }))
}

#[derive(sqlx::FromRow)]
struct TapoPowerTarget {
    email: String,
    model: String,
    ip_address: Option<String>,
    port: Option<i32>,
    integration_account_id: Option<Uuid>,
}

#[derive(Serialize)]
struct TapoPowerState {
    device_id: Uuid,
    enabled: bool,
    confirmed: bool,
}

#[derive(Deserialize)]
struct SetTapoPower {
    enabled: bool,
}

async fn load_tapo_power_target(
    pool: &PgPool,
    device_id: Uuid,
) -> Result<TapoPowerTarget, axum::http::StatusCode> {
    sqlx::query_as::<_, TapoPowerTarget>(
        "SELECT a.email, d.model, d.ip_address, d.port, d.integration_account_id
         FROM devices d
         JOIN tapo_accounts a ON a.id = d.integration_account_id
         WHERE d.id = $1 AND d.integration = 'tapo' AND d.active = TRUE
           AND EXISTS (
               SELECT 1 FROM device_capabilities c
               WHERE c.device_id = d.id AND c.capability = 'switch.power'
           )",
    )
    .bind(device_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?
    .ok_or(axum::http::StatusCode::NOT_FOUND)
}

async fn load_tapo_password(
    pool: &PgPool,
    target: &TapoPowerTarget,
) -> Result<String, axum::http::StatusCode> {
    let account_id = target
        .integration_account_id
        .ok_or(axum::http::StatusCode::CONFLICT)?;
    let ciphertext = sqlx::query_scalar::<_, Option<Vec<u8>>>(
        "SELECT credentials_ciphertext FROM tapo_accounts WHERE id = $1",
    )
    .bind(account_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?
    .flatten()
    .ok_or(axum::http::StatusCode::CONFLICT)?;
    let secret_box = integrations::secrets::SecretBox::from_env()
        .map_err(|_| axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    let associated_data = format!("tapo-account:{}", target.email);
    let password = secret_box
        .decrypt(associated_data.as_bytes(), &ciphertext)
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    String::from_utf8(password).map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)
}

fn tapo_target_address(
    target: &TapoPowerTarget,
) -> Result<(std::net::Ipv4Addr, u16), axum::http::StatusCode> {
    let address = target
        .ip_address
        .as_deref()
        .ok_or(axum::http::StatusCode::CONFLICT)?
        .parse()
        .map_err(|_| axum::http::StatusCode::CONFLICT)?;
    let port = target
        .port
        .and_then(|port| u16::try_from(port).ok())
        .ok_or(axum::http::StatusCode::CONFLICT)?;
    Ok((address, port))
}

async fn persist_tapo_power_state(
    pool: &PgPool,
    device_id: Uuid,
    enabled: bool,
) -> Result<(), axum::http::StatusCode> {
    sqlx::query(
        "INSERT INTO device_properties (device_id, property, value, source)
         VALUES ($1, 'switch.power', to_jsonb($2::boolean), 'tapo_local')
         ON CONFLICT (device_id, property)
         DO UPDATE SET value = EXCLUDED.value, source = EXCLUDED.source, updated_at = NOW()",
    )
    .bind(device_id)
    .bind(enabled)
    .execute(pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    sqlx::query(
        "UPDATE devices SET connection_status = 'connected', updated_at = NOW()
         WHERE id = $1",
    )
    .bind(device_id)
    .execute(pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(())
}

async fn mark_tapo_device_degraded(
    pool: &PgPool,
    device_id: Uuid,
) -> Result<(), axum::http::StatusCode> {
    sqlx::query(
        "UPDATE devices SET connection_status = 'degraded', updated_at = NOW()
         WHERE id = $1",
    )
    .bind(device_id)
    .execute(pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(())
}

async fn get_tapo_power(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::extract::Path(device_id): axum::extract::Path<Uuid>,
    headers: axum::http::HeaderMap,
) -> Result<Json<TapoPowerState>, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_owner(&pool, &headers).await?;
    let target = load_tapo_power_target(&pool, device_id).await?;
    let (address, port) = tapo_target_address(&target)?;
    let password = load_tapo_password(&pool, &target).await?;
    let enabled = match integrations::tapo::read_plug_power(
        &target.email,
        &password,
        &target.model,
        address,
        port,
    )
    .await
    {
        Ok(enabled) => enabled,
        Err(_) => {
            mark_tapo_device_degraded(&pool, device_id).await?;
            return Err(axum::http::StatusCode::BAD_GATEWAY);
        }
    };
    persist_tapo_power_state(&pool, device_id, enabled).await?;
    Ok(Json(TapoPowerState {
        device_id,
        enabled,
        confirmed: true,
    }))
}

async fn set_tapo_power(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::extract::Path(device_id): axum::extract::Path<Uuid>,
    headers: axum::http::HeaderMap,
    Json(input): Json<SetTapoPower>,
) -> Result<(axum::http::StatusCode, Json<TapoPowerState>), axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_csrf(&pool, &headers).await?;
    require_owner(&pool, &headers).await?;
    let target = load_tapo_power_target(&pool, device_id).await?;
    let (address, port) = tapo_target_address(&target)?;
    let password = load_tapo_password(&pool, &target).await?;
    let enabled = match integrations::tapo::set_plug_power(
        &target.email,
        &password,
        &target.model,
        address,
        port,
        input.enabled,
    )
    .await
    {
        Ok(enabled) => enabled,
        Err(_) => {
            mark_tapo_device_degraded(&pool, device_id).await?;
            return Err(axum::http::StatusCode::BAD_GATEWAY);
        }
    };
    persist_tapo_power_state(&pool, device_id, enabled).await?;
    let confirmed = enabled == input.enabled;
    Ok((
        if confirmed {
            axum::http::StatusCode::OK
        } else {
            axum::http::StatusCode::BAD_GATEWAY
        },
        Json(TapoPowerState {
            device_id,
            enabled,
            confirmed,
        }),
    ))
}

#[derive(Serialize, sqlx::FromRow)]
struct Device {
    id: Uuid,
    name: String,
    manufacturer: String,
    model: String,
    firmware: Option<String>,
    connection_status: String,
    active: bool,
    capabilities: Vec<String>,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Deserialize)]
struct CreateDevice {
    name: String,
    manufacturer: String,
    model: String,
    firmware: Option<String>,
}

async fn list_devices(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<Device>>, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_session(&pool, &headers).await?;
    let devices = sqlx::query_as::<_, Device>(
        "SELECT d.id, d.name, d.manufacturer, d.model, d.firmware, d.connection_status,
                d.active, COALESCE(array_agg(c.capability) FILTER (WHERE c.capability IS NOT NULL),
                                  ARRAY[]::TEXT[]) AS capabilities,
                d.created_at, d.updated_at
         FROM devices d
         LEFT JOIN device_capabilities c ON c.device_id = d.id
         GROUP BY d.id
         ORDER BY d.created_at DESC",
    )
    .fetch_all(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(devices))
}

async fn get_device(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Device>, axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_session(&pool, &headers).await?;
    let device = sqlx::query_as::<_, Device>(
        "SELECT d.id, d.name, d.manufacturer, d.model, d.firmware, d.connection_status,
                d.active, COALESCE(array_agg(c.capability) FILTER (WHERE c.capability IS NOT NULL),
                                  ARRAY[]::TEXT[]) AS capabilities,
                d.created_at, d.updated_at
         FROM devices d
         LEFT JOIN device_capabilities c ON c.device_id = d.id
         WHERE d.id = $1
         GROUP BY d.id",
    )
    .bind(id)
    .fetch_optional(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?
    .ok_or(axum::http::StatusCode::NOT_FOUND)?;

    Ok(Json(device))
}

async fn create_device(
    axum::extract::State(state): axum::extract::State<AppState>,
    headers: axum::http::HeaderMap,
    Json(input): Json<CreateDevice>,
) -> Result<(axum::http::StatusCode, Json<Device>), axum::http::StatusCode> {
    let pool = state
        .database
        .ok_or(axum::http::StatusCode::SERVICE_UNAVAILABLE)?;
    require_session(&pool, &headers).await?;
    require_csrf(&pool, &headers).await?;
    if input.name.trim().is_empty()
        || input.manufacturer.trim().is_empty()
        || input.model.trim().is_empty()
    {
        return Err(axum::http::StatusCode::BAD_REQUEST);
    }

    let device = sqlx::query_as::<_, Device>(
        "INSERT INTO devices (name, manufacturer, model, firmware)
         VALUES ($1, $2, $3, $4)
         RETURNING id, name, manufacturer, model, firmware, connection_status, active,
                   ARRAY[]::TEXT[] AS capabilities, created_at, updated_at",
    )
    .bind(input.name.trim())
    .bind(input.manufacturer.trim())
    .bind(input.model.trim())
    .bind(
        input
            .firmware
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty()),
    )
    .fetch_one(&pool)
    .await
    .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok((axum::http::StatusCode::CREATED, Json(device)))
}

#[tokio::main]
async fn main() {
    let bind = std::env::var("NOVOSECURE_BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let address: SocketAddr = bind.parse().unwrap_or_else(|error| {
        panic!("NOVOSECURE_BIND must be a valid socket address ({bind:?}: {error})");
    });
    let database = match std::env::var("DATABASE_URL") {
        Ok(database_url) => {
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(10)
                .connect(&database_url)
                .await
                .unwrap_or_else(|error| panic!("failed to connect to PostgreSQL: {error}"));
            sqlx::migrate!("./migrations")
                .run(&pool)
                .await
                .unwrap_or_else(|error| panic!("failed to run database migrations: {error}"));
            println!("PostgreSQL migrations completed");
            Some(pool)
        }
        Err(_) => None,
    };

    let listener = tokio::net::TcpListener::bind(address)
        .await
        .unwrap_or_else(|error| panic!("failed to bind {address}: {error}"));

    println!("NovoSecure listening on http://{address}");
    axum::serve(listener, app(database))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("server failed");
}

async fn shutdown_signal() {
    tokio::signal::ctrl_c()
        .await
        .expect("failed to install Ctrl+C handler");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    #[tokio::test]
    async fn root_redirects_to_dashboard() {
        let response = app(None)
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::LOCATION)
                .unwrap(),
            "/dashboard"
        );
    }

    #[tokio::test]
    async fn dashboard_background_is_served_as_png() {
        let response = app(None)
            .oneshot(
                Request::builder()
                    .uri("/assets/dashboard-background.png")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .unwrap(),
            "image/png"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..8], b"\x89PNG\r\n\x1a\n");
    }

    #[tokio::test]
    async fn health_reports_ok() {
        let response = app(None)
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains("\"status\":\"degraded\""));
        assert!(body.contains("\"database\":\"not_configured\""));
    }

    #[tokio::test]
    async fn device_list_requires_database() {
        let response = app(None)
            .oneshot(
                Request::builder()
                    .uri("/api/v1/devices")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn security_modes_accept_only_supported_values() {
        assert_eq!(
            SecurityMode::parse("home_disarmed"),
            Some(SecurityMode::HomeDisarmed)
        );
        assert_eq!(
            SecurityMode::parse("home_armed"),
            Some(SecurityMode::HomeArmed)
        );
        assert_eq!(
            SecurityMode::parse("away_armed"),
            Some(SecurityMode::AwayArmed)
        );
        assert_eq!(SecurityMode::parse("armed"), None);
    }

    #[test]
    fn monitor_pin_requires_four_to_eight_digits() {
        assert!(validate_pin("1234"));
        assert!(validate_pin("12345678"));
        assert!(!validate_pin("123"));
        assert!(!validate_pin("123456789"));
        assert!(!validate_pin("12a4"));
    }

    #[test]
    fn login_rate_limit_key_does_not_store_email() {
        let email = "owner@example.com";
        assert_ne!(digest_value(email), email);
        assert_eq!(digest_value(email), digest_value(email));
        assert_ne!(digest_value(email), digest_value("other@example.com"));
    }
}
