use actix_web::body::{BoxBody, MessageBody};
use actix_web::dev::{ServiceFactory, ServiceRequest, ServiceResponse};
use actix_web::middleware::Next;
use actix_web::web::Redirect;
use actix_web::{
    HttpMessage, HttpRequest, HttpResponse, Responder, ResponseError, delete, get, patch, post,
    put, web,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use diesel::result::DatabaseErrorKind;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::sync::LazyLock;
use std::time::Duration;
use utoipa_actix_web::scope;
use uuid::Uuid;

use crate::auth::{
    TOKEN_TTL, generate_jwt, hash_accountname, hash_password, verify_jwt, verify_password,
};
use crate::database::account::{
    delete_existing_account, find_account_by_id, find_account_by_name_hash, insert_new_account,
};
use crate::database::account_session;
use crate::database::encrypted_sync;
use crate::dto::{
    AccountSessionResponse, AccountSessionsResponse, ChangePassword, JwtClaims, LoginResponse,
    UpdateAccountSession,
};
use crate::handlers::session::{DEVICE_ID_BYTES, now_ms, validate_device_id};
use crate::handlers::{HandlerError, HandlerResult, ScopedHandler};
use crate::models::{Account, AccountSession};
use crate::oidc::check_oidc_auth_request;
use crate::rate_limit::RateLimiter;
use crate::{CONFIG, WebData, dto, get_db_conn, models, oidc};

const AUTH_HEADER_KEY: &str = "Authorization";
const MIN_PASSWORD_LENGTH: usize = 8;
const OIDC_ACCOUNT_PREFIX: &str = "OIDC-ACCOUNT-";
const MAX_ENCRYPTED_DEVICE_INFO_BYTES: usize = 1024;
const MAX_OIDC_CLIENT_STATE_LENGTH: usize = 128;

/// Marker registered on scopes that remain reachable after an account has
/// switched to encrypted sync.
///
/// Everything else is refused for such accounts, so that an older client cannot
/// repopulate readable plaintext data. Add this only to scopes that either store
/// no plaintext sync data or are needed to manage the account itself.
pub struct PlaintextSyncExempt;

#[derive(Clone)]
pub struct AuthenticatedSession {
    pub account: Account,
    pub session: AccountSession,
}

pub struct UserHandler {}
impl ScopedHandler for UserHandler {
    fn get_service() -> scope::Scope<
        impl ServiceFactory<
            ServiceRequest,
            Response = ServiceResponse<impl MessageBody>,
            Config = (),
            InitError = (),
            Error = actix_web::Error,
        >,
    > {
        // register and login are reachable without credentials, so the whole
        // scope is rate limited to blunt password guessing and registration spam.
        // Note this must wrap the outer scope: an extra nested `scope("")` would
        // match the prefix of, and therefore swallow, its sibling's routes.
        // The limiter itself is registered once on the App, not here: this
        // function runs per worker, so building it here would give every worker
        // its own counters and multiply the effective limit by the worker count.
        let mut account_scope = scope::scope("/account")
            .service(register_account)
            .service(login_account);

        if CONFIG.oidc.is_some() {
            account_scope = account_scope
                .service(authenticate_oidc_account)
                .service(authenticate_oidc_account_callback)
                .service(delete_oidc_account_callback)
        };

        // services that require auth start here
        account_scope
            .wrap(actix_web::middleware::from_fn(rate_limit_middleware))
            .service(
                scope::scope("")
                    .app_data(web::Data::new(PlaintextSyncExempt))
                    .wrap(actix_web::middleware::from_fn(auth_middleware))
                    .service(delete_account)
                    .configure(|config| {
                        if CONFIG.oidc.is_some() {
                            config.service(delete_oidc_account);
                        }
                    })
                    .service(list_account_sessions)
                    .service(update_account_session)
                    .service(revoke_account_session)
                    .service(change_password),
            )
    }
}

fn supplied_or_random_device_id(value: Option<&str>) -> HandlerResult<String> {
    if let Some(value) = value {
        validate_device_id(value)?;
        return Ok(value.to_owned());
    }
    Ok(URL_SAFE_NO_PAD.encode(Uuid::now_v7().as_bytes()))
}

pub(crate) fn validate_encrypted_device_info(value: &str) -> HandlerResult<()> {
    if value.is_empty() || value.len() > MAX_ENCRYPTED_DEVICE_INFO_BYTES {
        return Err(HandlerError::invalid("invalid encrypted device info"));
    }
    Ok(())
}

/// A session for a device whose ID the caller has validated.
pub(crate) fn new_account_session(
    account: &Account,
    session_id: String,
    device_id: String,
) -> AccountSession {
    let created_at = now_ms();
    AccountSession {
        id: session_id,
        account_id: account.id.clone(),
        device_id,
        encrypted_device_info: None,
        created_at,
        last_active_at: created_at,
        expires_at: created_at + TOKEN_TTL.as_millis() as i64,
        revoked_at: None,
        generation: account.session_generation,
        pending_pairing: false,
    }
}

pub(crate) fn session_token(account: &Account, session: &AccountSession) -> HandlerResult<String> {
    let expires_at = u64::try_from(session.expires_at / 1000)
        .map_err(|_| HandlerError::InternalDatabaseError)?;
    generate_jwt(account, &session.id, expires_at, CONFIG.secret.as_bytes()).map_err(|error| {
        log::error!("could not sign a session token: {error}");
        HandlerError::InternalDatabaseError
    })
}

fn legacy_session(account: &Account, token: &str, claims: &JwtClaims, now: i64) -> AccountSession {
    let digest = Sha256::digest(token.as_bytes());
    let expires_at = claims.exp as i64 * 1000;
    AccountSession {
        id: format!("legacy:{}", URL_SAFE_NO_PAD.encode(digest)),
        account_id: account.id.clone(),
        device_id: URL_SAFE_NO_PAD.encode(&digest[..DEVICE_ID_BYTES]),
        encrypted_device_info: None,
        created_at: expires_at - TOKEN_TTL.as_millis() as i64,
        last_active_at: now,
        expires_at,
        revoked_at: None,
        generation: account.session_generation,
        pending_pairing: false,
    }
}

async fn resolve_account_session(
    conn: &mut crate::DbConnection,
    account: &Account,
    token: &str,
    claims: &JwtClaims,
    now: i64,
) -> HandlerResult<AccountSession> {
    if let Some(session_id) = &claims.jti {
        return account_session::find_active(
            conn,
            &account.id,
            session_id,
            account.session_generation,
            now,
        )
        .await?
        .ok_or(HandlerError::InvalidToken);
    }

    if !account.legacy_tokens_enabled {
        return Err(HandlerError::InvalidToken);
    }

    let candidate = legacy_session(account, token, claims, now);
    account_session::get_or_create(conn, &candidate)
        .await
        .map_err(|error| match error {
            diesel::result::Error::NotFound => HandlerError::InvalidToken,
            error => HandlerError::database(error),
        })
}

async fn issue_account_session(
    conn: &mut crate::DbConnection,
    account: &Account,
    device_id: String,
) -> HandlerResult<String> {
    let session = new_account_session(account, Uuid::now_v7().to_string(), device_id);
    let session = account_session::create(conn, &session).await?;
    session_token(account, &session)
}

const PWNED_PASSWORDS_RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";

/// Keeps a slow breach lookup from holding up registration and password changes.
const PWNED_PASSWORDS_TIMEOUT: Duration = Duration::from_secs(5);

static PWNED_PASSWORDS_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .timeout(PWNED_PASSWORDS_TIMEOUT)
        .build()
        .expect("could not build the Pwned Passwords HTTP client")
});

/// Whether the password appears in a known data breach.
///
/// Uses the Pwned Passwords k-anonymity range API, so only the first five hex
/// digits of the password's SHA-1 hash leave the server. Padding hides the
/// size of the response from observers.
///
/// Returns `None` when the lookup fails. Callers then accept the password, so
/// that an outage of the third-party service does not block sign-ups.
async fn has_password_leaked(password: &str) -> Option<bool> {
    let hash: String = sha1::Sha1::digest(password.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    let (prefix, suffix) = hash.split_at(5);

    let body = PWNED_PASSWORDS_CLIENT
        .get(format!("{PWNED_PASSWORDS_RANGE_URL}{prefix}"))
        .header("Add-Padding", "true")
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .inspect_err(|error| log::warn!("could not check password against breaches: {error}"))
        .ok()?
        .text()
        .await
        .inspect_err(|error| log::warn!("could not read password breach response: {error}"))
        .ok()?;

    Some(range_contains_suffix(&body, suffix))
}

/// Whether a range API response lists `suffix` with a non-zero breach count.
/// Padding entries carry a count of zero and are ignored.
fn range_contains_suffix(body: &str, suffix: &str) -> bool {
    body.lines()
        .filter_map(|line| line.trim().split_once(':'))
        .any(|(hash, count)| {
            hash.eq_ignore_ascii_case(suffix) && count.parse::<u64>().is_ok_and(|count| count > 0)
        })
}

async fn validate_password_strength(password: &str) -> HandlerResult<()> {
    if password.len() < MIN_PASSWORD_LENGTH {
        return Err(HandlerError::PasswordTooShort);
    }

    if has_password_leaked(password).await == Some(true) {
        return Err(HandlerError::PasswordBreached);
    }

    Ok(())
}

#[utoipa::path(responses((status = OK, body = LoginResponse)))]
#[post("/register")]
async fn register_account(
    pool: WebData,
    form: web::Json<dto::RegisterUser>,
) -> HandlerResult<impl Responder> {
    if !CONFIG.allow_registration {
        return Err(HandlerError::RegistrationDisabled);
    }

    // usernames starting with OIDC_ACCOUNT_PREFIX are preserved for oidc users
    if form.name.starts_with(OIDC_ACCOUNT_PREFIX) {
        return Err(HandlerError::InvalidCredentials);
    }

    let device_id = supplied_or_random_device_id(form.device_id.as_deref())?;
    validate_password_strength(&form.password).await?;

    let account = models::Account {
        id: Uuid::now_v7().to_string(),
        name_hash: hash_accountname(&form.name, CONFIG.username_secret().as_bytes()),
        password_hash: Some(hash_password(&form.password)),
        oidc_sub: None,
        legacy_tokens_enabled: false,
        session_generation: 0,
    };

    let mut conn = get_db_conn!(pool);
    let account = insert_new_account(&mut conn, &account)
        .await
        .map_err(|err| match err {
            diesel::result::Error::DatabaseError(DatabaseErrorKind::UniqueViolation, _) => {
                HandlerError::AccountNameTaken
            }
            _ => HandlerError::from(err),
        })?;

    let jwt = match issue_account_session(&mut conn, &account, device_id).await {
        Ok(jwt) => jwt,
        Err(error) => {
            if let Err(cleanup_error) = delete_existing_account(&mut conn, &account.id).await {
                log::error!(
                    "could not roll back account after session creation failed: {cleanup_error}"
                );
            }
            return Err(error);
        }
    };
    Ok(HttpResponse::Created().json(LoginResponse { jwt }))
}

#[utoipa::path(responses((status = CREATED, body = LoginResponse)))]
#[post("/login")]
async fn login_account(
    pool: WebData,
    form: web::Json<dto::LoginUser>,
) -> HandlerResult<impl Responder> {
    let device_id = supplied_or_random_device_id(form.device_id.as_deref())?;
    let mut conn = get_db_conn!(pool);

    let name = hash_accountname(&form.name, CONFIG.username_secret().as_bytes());
    let Some(account) = find_account_by_name_hash(&mut conn, &name).await? else {
        return Err(HandlerError::InvalidCredentials);
    };

    let Some(password_hash) = &account.password_hash else {
        return Err(HandlerError::PasswordLoginDisabledForAccount);
    };

    if !verify_password(&form.password, password_hash) {
        return Err(HandlerError::InvalidCredentials);
    }

    let jwt = issue_account_session(&mut conn, &account, device_id).await?;
    Ok(HttpResponse::Ok().json(LoginResponse { jwt }))
}

#[utoipa::path(responses((status = OK)), security(("api_jwt_token" = [])))]
#[delete("/delete")]
async fn delete_account(
    account: Account,
    pool: WebData,
    form: web::Json<dto::DeleteUser>,
) -> HandlerResult<impl Responder> {
    let mut conn = get_db_conn!(pool);

    let Some(password_hash) = &account.password_hash else {
        return Err(HandlerError::PasswordLoginDisabledForAccount);
    };

    if !verify_password(&form.password, password_hash) {
        return Err(HandlerError::InvalidCredentials);
    }

    delete_existing_account(&mut conn, &account.id).await?;
    Ok(HttpResponse::Ok())
}

fn account_session_response(
    session: AccountSession,
    current_session_id: &str,
) -> AccountSessionResponse {
    AccountSessionResponse {
        current: session.id == current_session_id,
        id: session.id,
        device_id: session.device_id,
        encrypted_device_info: session.encrypted_device_info,
        created_at: session.created_at,
        last_active_at: session.last_active_at,
        expires_at: session.expires_at,
    }
}

#[utoipa::path(responses((status = OK, body = AccountSessionsResponse)), security(("api_jwt_token" = [])))]
#[get("/sessions")]
async fn list_account_sessions(
    account: Account,
    current_session: AccountSession,
    pool: WebData,
) -> HandlerResult<impl Responder> {
    let mut conn = get_db_conn!(pool);
    let sessions =
        account_session::list_active(&mut conn, &account.id, account.session_generation, now_ms())
            .await?
            .into_iter()
            .map(|session| account_session_response(session, &current_session.id))
            .collect();
    Ok(web::Json(AccountSessionsResponse {
        sessions,
        password_login: account.password_hash.is_some(),
    }))
}

#[utoipa::path(request_body = UpdateAccountSession, responses((status = NO_CONTENT)), security(("api_jwt_token" = [])))]
#[patch("/sessions/{id}")]
async fn update_account_session(
    account: Account,
    current_session: AccountSession,
    pool: WebData,
    id: web::Path<String>,
    form: web::Json<UpdateAccountSession>,
) -> HandlerResult<impl Responder> {
    validate_encrypted_device_info(&form.encrypted_device_info)?;
    let session_id = if id.as_str() == "current" {
        &current_session.id
    } else {
        id.as_str()
    };
    let mut conn = get_db_conn!(pool);
    if !account_session::update_encrypted_info(
        &mut conn,
        &account.id,
        session_id,
        account.session_generation,
        &form.encrypted_device_info,
        now_ms(),
    )
    .await?
    {
        return Err(HandlerError::AccountSessionNotFound);
    }
    Ok(HttpResponse::NoContent())
}

#[utoipa::path(responses((status = NO_CONTENT)), security(("api_jwt_token" = [])))]
#[delete("/sessions/{id}")]
async fn revoke_account_session(
    account: Account,
    pool: WebData,
    id: web::Path<String>,
) -> HandlerResult<impl Responder> {
    let mut conn = get_db_conn!(pool);
    if !account_session::revoke(
        &mut conn,
        &account.id,
        &id,
        account.session_generation,
        now_ms(),
    )
    .await?
    {
        return Err(HandlerError::AccountSessionNotFound);
    }
    Ok(HttpResponse::NoContent())
}

#[utoipa::path(request_body = ChangePassword, responses((status = OK, body = LoginResponse)), security(("api_jwt_token" = [])))]
#[put("/password")]
async fn change_password(
    account: Account,
    current_session: AccountSession,
    pool: WebData,
    form: web::Json<ChangePassword>,
) -> HandlerResult<impl Responder> {
    let Some(password_hash) = &account.password_hash else {
        return Err(HandlerError::PasswordLoginDisabledForAccount);
    };
    if !verify_password(&form.current_password, password_hash) {
        return Err(HandlerError::InvalidCredentials);
    }
    validate_password_strength(&form.new_password).await?;

    let new_password_hash = hash_password(&form.new_password);
    let replacement = AccountSession {
        encrypted_device_info: current_session.encrypted_device_info,
        generation: account.session_generation + 1,
        ..new_account_session(
            &account,
            Uuid::now_v7().to_string(),
            current_session.device_id,
        )
    };
    let mut conn = get_db_conn!(pool);
    let jwt = session_token(&account, &replacement)?;
    if !account_session::change_password_and_revoke_others(
        &mut conn,
        &account.id,
        &replacement,
        password_hash,
        &new_password_hash,
        now_ms(),
    )
    .await?
    {
        return Err(HandlerError::InvalidCredentials);
    }
    Ok(web::Json(LoginResponse { jwt }))
}

/// Middleware that rate limits unauthenticated endpoints per client address.
///
/// Defaults to the peer address, since forwarded headers are client-controlled
/// when the server is directly reachable. Behind a reverse proxy the peer is the
/// proxy itself, which would put every client in one bucket, so
/// `trust_forwarded_for` switches to the forwarded address instead.
pub async fn rate_limit_middleware(
    req: ServiceRequest,
    next: Next<impl MessageBody + 'static>,
) -> Result<ServiceResponse<BoxBody>, actix_web::Error> {
    // Listing, renaming, and revoking sessions already require a valid token.
    // Counting those ordinary management requests against the credential-attempt
    // budget can lock a signed-in user out midway through reviewing devices.
    if req.path().ends_with("/account/sessions") || req.path().contains("/account/sessions/") {
        return next
            .call(req)
            .await
            .map(ServiceResponse::map_into_boxed_body);
    }

    let limiter: Option<&web::Data<RateLimiter>> = req.app_data();

    if let Some(limiter) = limiter
        && !request_within_rate_limit(req.request(), limiter)
    {
        // Return the HTTP response through outer middleware so CORS headers
        // also cover rate-limit errors.
        return Ok(req.into_response(HandlerError::TooManyRequests.error_response()));
    }

    next.call(req)
        .await
        .map(ServiceResponse::map_into_boxed_body)
}

/// Client address shared by rate limiting and access logging.
pub(crate) fn request_client_ip(
    req: &HttpRequest,
    trust_forwarded_for: bool,
    trusted_proxy_hops: usize,
) -> Option<IpAddr> {
    let peer = req.peer_addr().map(|addr| addr.ip());

    if !trust_forwarded_for {
        return peer;
    }

    req.headers()
        .get("X-Forwarded-For")
        .and_then(|value| value.to_str().ok())
        .and_then(|header| forwarded_client(header, trusted_proxy_hops))
        .or(peer)
}

/// Client address from an `X-Forwarded-For` value.
///
/// Counts back `trusted_proxy_hops` entries from the end, because each proxy
/// appends the address it observed. With one proxy that is the last entry; with
/// two it is the second to last, since the last is then the inner proxy's own
/// address. Entries further left are whatever the client sent, so counting from
/// the front would let a client pick its own bucket and bypass the limit.
fn forwarded_client(header: &str, trusted_proxy_hops: usize) -> Option<IpAddr> {
    header
        .rsplit(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .nth(trusted_proxy_hops.saturating_sub(1))
        .and_then(|entry| {
            entry
                .parse::<IpAddr>()
                .ok()
                // tolerate `host:port` forms
                .or_else(|| entry.parse::<SocketAddr>().ok().map(|addr| addr.ip()))
        })
}

pub(crate) fn request_within_rate_limit(req: &HttpRequest, limiter: &RateLimiter) -> bool {
    let client = request_client_ip(req, limiter.trust_forwarded_for, limiter.trusted_proxy_hops);
    client.is_none_or(|address| limiter.check(address))
}

pub(crate) async fn authenticate_session(
    req: &HttpRequest,
    pool: &WebData,
) -> HandlerResult<AuthenticatedSession> {
    let auth_header = req
        .headers()
        .get(AUTH_HEADER_KEY)
        .and_then(|header| header.to_str().ok())
        .map(str::to_owned);
    let auth_cookie = req
        .cookie(AUTH_HEADER_KEY)
        .map(|cookie| cookie.value().to_owned());

    let jwt = auth_cookie
        .or(auth_header)
        .ok_or(HandlerError::InvalidToken)?;
    let claims =
        verify_jwt(&jwt, CONFIG.secret.as_bytes()).map_err(|_| HandlerError::InvalidToken)?;
    let mut conn = get_db_conn!(pool);
    let now = now_ms();
    let account = find_account_by_id(&mut conn, &claims.sub)
        .await?
        .ok_or(HandlerError::AccountNotExists)?;
    let mut session = resolve_account_session(&mut conn, &account, &jwt, &claims, now).await?;
    if account_session::touch(
        &mut conn,
        &session.id,
        account.session_generation,
        session.last_active_at,
        now,
    )
    .await?
    {
        session.last_active_at = now;
    }
    Ok(AuthenticatedSession { account, session })
}

pub(crate) async fn authenticate_account(
    req: &HttpRequest,
    pool: &WebData,
) -> HandlerResult<Account> {
    Ok(authenticate_session(req, pool).await?.account)
}

/// Middleware that ensures that the account is authenticated.
pub async fn auth_middleware(
    req: ServiceRequest,
    next: Next<impl MessageBody + 'static>,
) -> Result<ServiceResponse<BoxBody>, actix_web::Error> {
    // Render authentication errors before returning through outer middleware
    // so browsers receive the same CORS headers as successful API responses.
    if let Err(error) = authorize_request(&req).await {
        return Ok(req.into_response(error.error_response()));
    }
    next.call(req)
        .await
        .map(ServiceResponse::map_into_boxed_body)
}

async fn authorize_request(req: &ServiceRequest) -> HandlerResult<()> {
    let pool: WebData = req.app_data().cloned().unwrap();
    let authenticated = authenticate_session(req.request(), &pool).await?;
    let account = authenticated.account;
    let session = authenticated.session;

    // Scopes opt out explicitly. Matching on the request path instead would let
    // a route parameter such as `/playlists/encrypted_sync/videos` slip past.
    let exempt = req.app_data::<web::Data<PlaintextSyncExempt>>().is_some();
    if !exempt {
        let mut conn = get_db_conn!(pool);
        let encrypted_sync_enabled = encrypted_sync::exists(&mut conn, &account.id).await?;
        if encrypted_sync_enabled {
            let migration_complete =
                !encrypted_sync::has_legacy_data(&mut conn, &account.id).await?;
            if migration_complete {
                return Err(HandlerError::EncryptedSyncRequired);
            }
        }
    }

    // append account to request extensions so that it can be accessed with
    // `req.extensions().get::<User>()` by handlers
    req.extensions_mut().insert(account);
    req.extensions_mut().insert(session);

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use actix_web::{App, HttpResponse, Responder, get, http::StatusCode, test, web};

    use super::rate_limit_middleware;
    use crate::rate_limit::RateLimiter;

    #[actix_rt::test]
    async fn breach_range_matches_any_positive_count() {
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n\
                    00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\n\
                    011053FD0102E94D6AE2F8B83D76FAF94F6:13";
        assert!(super::range_contains_suffix(
            body,
            "0018A45C4D1DEF81644B54AB7F969B88D65"
        ));
        assert!(super::range_contains_suffix(
            body,
            "011053fd0102e94d6ae2f8b83d76faf94f6"
        ));
        // Padding entries have a count of zero.
        assert!(!super::range_contains_suffix(
            body,
            "00D4F6E8FA6EECAD2A3AA415EEC418D38EC"
        ));
        assert!(!super::range_contains_suffix(
            body,
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
        ));
    }

    #[actix_rt::test]
    async fn legacy_tokens_create_one_revocable_session() {
        use diesel_async::SimpleAsyncConnection;

        use super::resolve_account_session;
        use crate::auth::unix_now;
        use crate::database::account::find_account_by_id;
        use crate::database::account_session;
        use crate::dto::JwtClaims;

        let mut conn = crate::test_support::connection("").await;
        let account = find_account_by_id(&mut conn, "owner")
            .await
            .unwrap()
            .unwrap();
        let now = crate::handlers::session::now_ms();
        let claims = JwtClaims {
            sub: account.id.clone(),
            jti: None,
            exp: usize::try_from(unix_now() + 60).unwrap(),
        };

        let first = resolve_account_session(&mut conn, &account, "legacy-token", &claims, now)
            .await
            .unwrap();
        let second = resolve_account_session(&mut conn, &account, "legacy-token", &claims, now)
            .await
            .unwrap();
        assert_eq!(first.id, second.id);
        assert_eq!(
            account_session::list_active(&mut conn, &account.id, account.session_generation, now)
                .await
                .unwrap()
                .len(),
            1
        );

        assert!(
            account_session::revoke(
                &mut conn,
                &account.id,
                &first.id,
                account.session_generation,
                now,
            )
            .await
            .unwrap()
        );
        assert!(matches!(
            resolve_account_session(&mut conn, &account, "legacy-token", &claims, now).await,
            Err(crate::handlers::HandlerError::InvalidToken)
        ));

        conn.batch_execute("UPDATE account SET legacy_tokens_enabled = FALSE;")
            .await
            .unwrap();
        let account = find_account_by_id(&mut conn, "owner")
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            resolve_account_session(&mut conn, &account, "unseen-legacy-token", &claims, now).await,
            Err(crate::handlers::HandlerError::InvalidToken)
        ));
    }

    mod redirect {
        use crate::handlers::user::{client_redirect_url, validate_oidc_client_state};

        #[test]
        fn client_redirect_keeps_existing_query_and_fragment() {
            assert_eq!(
                client_redirect_url("myapp://oidc?client=1#done", &[("token", Some("jwt"))])
                    .unwrap(),
                "myapp://oidc?client=1&token=jwt#done"
            );
            assert_eq!(
                client_redirect_url(
                    "https://client.example/cb",
                    &[("token", Some("jwt")), ("state", Some("a-b_C1"))]
                )
                .unwrap(),
                "https://client.example/cb?token=jwt&state=a-b_C1"
            );
        }

        #[test]
        fn client_redirect_leaves_the_url_alone_without_parameters() {
            assert_eq!(
                client_redirect_url("myapp://oidc", &[("state", None)]).unwrap(),
                "myapp://oidc"
            );
            assert_eq!(
                client_redirect_url("myapp://oidc", &[("token", Some("jwt")), ("state", None)])
                    .unwrap(),
                "myapp://oidc?token=jwt"
            );
        }

        #[test]
        fn client_state_is_bounded_and_url_safe() {
            let longest = "a".repeat(128);
            for state in [None, Some("a-b_C1"), Some(longest.as_str())] {
                assert!(validate_oidc_client_state(state).is_ok(), "{state:?}");
            }
            let too_long = "a".repeat(129);
            for state in ["", "a b", "a&token=x", "a=b", "a.b", "ä", too_long.as_str()] {
                assert!(validate_oidc_client_state(Some(state)).is_err(), "{state}");
            }
        }
    }

    // Nested so that `actix_web::test` imported above does not shadow the
    // built-in `#[test]` attribute for these synchronous tests.
    mod forwarded {
        use crate::handlers::user::forwarded_client;

        fn resolved(header: &str) -> Option<String> {
            resolved_hops(header, 1)
        }

        fn resolved_hops(header: &str, hops: usize) -> Option<String> {
            forwarded_client(header, hops).map(|ip| ip.to_string())
        }

        /// With two proxies the last entry is the inner proxy, not the client.
        #[test]
        fn forwarded_client_honours_the_hop_count() {
            let header = "203.0.113.5, 10.0.0.7";
            assert_eq!(resolved_hops(header, 1).as_deref(), Some("10.0.0.7"));
            assert_eq!(resolved_hops(header, 2).as_deref(), Some("203.0.113.5"));
            // more hops than entries yields nothing, so the caller falls back
            assert_eq!(resolved_hops(header, 3), None);
            // zero is treated as one rather than panicking
            assert_eq!(resolved_hops(header, 0).as_deref(), Some("10.0.0.7"));
        }

        /// The last entry is the one a proxy appended; earlier entries are
        /// whatever the client sent and must not be trusted.
        #[test]
        fn forwarded_client_uses_the_last_entry() {
            assert_eq!(resolved("203.0.113.5").as_deref(), Some("203.0.113.5"));
            // a client-supplied spoof followed by the address the proxy saw
            assert_eq!(
                resolved("1.1.1.1, 203.0.113.5").as_deref(),
                Some("203.0.113.5")
            );
            assert_eq!(
                resolved("1.1.1.1, 203.0.113.5:44321").as_deref(),
                Some("203.0.113.5")
            );
        }

        #[test]
        fn forwarded_client_ignores_unusable_values() {
            assert_eq!(resolved(""), None);
            assert_eq!(resolved("not-an-address"), None);
            assert_eq!(resolved("1.1.1.1, "), Some("1.1.1.1".to_owned()));
        }
    }

    #[get("/ping")]
    async fn ping() -> impl Responder {
        HttpResponse::Ok()
    }

    /// Behind a proxy every request shares one peer address, so distinct
    /// forwarded clients must get their own budgets once the header is trusted.
    #[actix_rt::test]
    async fn forwarded_clients_are_bucketed_separately() {
        let mut limiter = RateLimiter::new(1, Duration::from_secs(3600));
        limiter.trust_forwarded_for = true;
        let app = test::init_service(
            App::new().service(
                web::scope("/t")
                    .app_data(web::Data::new(limiter))
                    .wrap(actix_web::middleware::from_fn(rate_limit_middleware))
                    .service(ping),
            ),
        )
        .await;

        // same proxy peer for every request, different real clients
        let proxy: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let expected = [
            ("203.0.113.1", StatusCode::OK),
            // a different client is not punished for the first one's request
            ("203.0.113.2", StatusCode::OK),
            // but the first client's own budget is spent
            ("203.0.113.1", StatusCode::TOO_MANY_REQUESTS),
        ];

        for (client, want) in expected {
            let req = test::TestRequest::get()
                .uri("/t/ping")
                .peer_addr(proxy)
                .insert_header(("X-Forwarded-For", client))
                .to_request();
            let got = test::call_service(&app, req).await.status();
            assert_eq!(got, want, "client {client}");
        }
    }
}

#[derive(Deserialize, utoipa::IntoParams)]
struct OidcAuthenticationRequest {
    /// Url to redirect to once authentication succeeded. Must be listed in the server's
    /// `oidc.allowed_redirect_urls`.
    /// Passes a `token` query parameter to the URL, which is a valid JWT for the authenticated account.
    redirect_url: String,
    device_id: Option<String>,
    /// Up to 128 URL-safe characters (`A-Z`, `a-z`, `0-9`, `-`, `_`) that the server passes
    /// back as a `state` query parameter, so the client can tie the redirect to the login it
    /// started.
    state: Option<String>,
}

#[derive(Deserialize, utoipa::ToSchema)]
struct OidcDeleteRequest {
    /// Url to redirect to once the account was deleted. Must be listed in the server's
    /// `oidc.allowed_redirect_urls`.
    redirect_url: String,
    /// Up to 128 URL-safe characters (`A-Z`, `a-z`, `0-9`, `-`, `_`) that the server passes
    /// back as a `state` query parameter, so the client can tie the redirect to the deletion
    /// it started.
    state: Option<String>,
}

#[derive(Serialize, utoipa::ToSchema)]
struct OidcDeleteResponse {
    /// Open this URL in a browser to confirm the deletion with the OIDC provider.
    authorization_url: String,
}

/// State for the OIDC provider's callback, kept on the server until it arrives.
///
/// Both flows share one challenge store, so each callback must only accept its own kind.
#[derive(Serialize, Deserialize)]
enum OidcCallbackContext {
    Authenticate {
        redirect_url: String,
        device_id: String,
        client_state: Option<String>,
    },
    Delete {
        redirect_url: String,
        account_id: String,
        client_state: Option<String>,
    },
}

/// The client's own `state` only travels back to the client, but its length and characters
/// are bounded so that it cannot bloat the challenge store or alter the redirect URL.
fn validate_oidc_client_state(state: Option<&str>) -> HandlerResult<()> {
    let valid = state.is_none_or(|state| {
        (1..=MAX_OIDC_CLIENT_STATE_LENGTH).contains(&state.len())
            && state
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    });
    if !valid {
        return Err(HandlerError::invalid("invalid state"));
    }

    Ok(())
}

/// Only redirect to client URLs the operator allowed. The login flow passes the session
/// token to this URL, so an arbitrary one would hand the account to whoever chose it.
fn validate_oidc_redirect_url(redirect_url: &str) -> HandlerResult<()> {
    let allowed = CONFIG.oidc.as_ref().is_some_and(|oidc| {
        oidc.allowed_redirect_urls
            .iter()
            .any(|allowed| allowed == redirect_url)
    });
    if !allowed {
        return Err(HandlerError::invalid("redirect_url is not allowed"));
    }

    Ok(())
}

/// Returns the provider URL that starts the flow.
async fn start_oidc_flow(
    req: &HttpRequest,
    callback_route_name: &str,
    context: &OidcCallbackContext,
) -> HandlerResult<String> {
    let callback_route = req
        .url_for::<&[_; 0], &String>(callback_route_name, &[])
        .unwrap();
    let context =
        serde_json::to_string(context).map_err(|_| HandlerError::InternalDatabaseError)?;

    oidc::authenticate_oidc_user_request(
        &CONFIG.oidc.clone().unwrap(),
        callback_route.path(),
        context,
    )
    .await
    .map_err(HandlerError::OidcError)
}

/// Returns the authenticated subject and the context the flow was started with.
async fn finish_oidc_flow(
    query: &OidcCallbackData,
) -> HandlerResult<(String, OidcCallbackContext)> {
    let (user_claims, context) = check_oidc_auth_request(&query.state, query.code.clone())
        .await
        .map_err(HandlerError::OidcError)?;
    let context = serde_json::from_str(&context).map_err(|_| HandlerError::ValidationError)?;

    Ok((user_claims.subject().to_string(), context))
}

#[utoipa::path(params(OidcAuthenticationRequest))]
#[get("/oidc/authenticate")]
async fn authenticate_oidc_account(
    req: HttpRequest,
    query: web::Query<OidcAuthenticationRequest>,
) -> HandlerResult<impl Responder> {
    validate_oidc_redirect_url(&query.redirect_url)?;
    validate_oidc_client_state(query.state.as_deref())?;
    let device_id = supplied_or_random_device_id(query.device_id.as_deref())?;
    let query = query.into_inner();

    let redirect_url = start_oidc_flow(
        &req,
        "authenticate_oidc_account_callback",
        &OidcCallbackContext::Authenticate {
            redirect_url: query.redirect_url,
            device_id,
            client_state: query.state,
        },
    )
    .await?;

    Ok(Redirect::to(redirect_url))
}

fn oidc_username_hash(oidc_sub: &str) -> String {
    // the name is getting hashed anyways, so its actual value isn't important because the user
    // never sees it
    // it only is important that the username never changes and doesn't conflict with the normally created ones
    let username = format!("{OIDC_ACCOUNT_PREFIX}{oidc_sub}");
    hash_accountname(&username, CONFIG.username_secret().as_bytes())
}

#[derive(Deserialize, utoipa::IntoParams)]
struct OidcCallbackData {
    code: String,
    state: String,
}

#[utoipa::path(params(OidcCallbackData))]
#[get("/oidc/authenticate/callback")]
async fn authenticate_oidc_account_callback(
    pool: WebData,
    query: web::Query<OidcCallbackData>,
) -> HandlerResult<impl Responder> {
    // Do not hold a pooled connection while waiting for the provider.
    let (oidc_sub, context) = finish_oidc_flow(&query).await?;
    let mut conn = get_db_conn!(pool);
    let OidcCallbackContext::Authenticate {
        redirect_url,
        device_id,
        client_state,
    } = context
    else {
        return Err(HandlerError::ValidationError);
    };

    let name_hash = oidc_username_hash(&oidc_sub);
    let existing_account = find_account_by_name_hash(&mut conn, &name_hash).await?;
    let account = if let Some(existing_account) = existing_account {
        existing_account
    } else {
        // signing in for the first time registers an account
        if !CONFIG.allow_registration {
            return Err(HandlerError::RegistrationDisabled);
        }

        let account = Account {
            id: Uuid::now_v7().to_string(),
            name_hash,
            // the password_hash field should be nullable instead of using an empty string here,
            // but unfortunately SQLite doesn't have a statement to alter table columns...
            password_hash: None,
            oidc_sub: Some(oidc_sub),
            legacy_tokens_enabled: false,
            session_generation: 0,
        };
        insert_new_account(&mut conn, &account).await?;

        account
    };

    let jwt = issue_account_session(&mut conn, &account, device_id).await?;
    Ok(Redirect::to(client_redirect_url(
        &redirect_url,
        &[("token", Some(&jwt)), ("state", client_state.as_deref())],
    )?))
}

/// Appends the present parameters so that allowed URLs may already carry a query or fragment.
fn client_redirect_url(
    redirect_url: &str,
    params: &[(&str, Option<&str>)],
) -> HandlerResult<String> {
    let mut params = params
        .iter()
        .filter_map(|(name, value)| Some((*name, (*value)?)))
        .peekable();
    if params.peek().is_none() {
        return Ok(redirect_url.to_owned());
    }
    let mut url = url::Url::parse(redirect_url).map_err(|_| HandlerError::ValidationError)?;
    url.query_pairs_mut().extend_pairs(params);
    Ok(url.into())
}

/// Start deleting an OIDC account. The deletion happens once the account's owner confirms
/// their identity with the OIDC provider at the returned URL.
#[utoipa::path(
    request_body = OidcDeleteRequest,
    responses((status = OK, body = OidcDeleteResponse)),
    security(("api_jwt_token" = []))
)]
#[post("/oidc/delete")]
async fn delete_oidc_account(
    req: HttpRequest,
    account: Account,
    body: web::Json<OidcDeleteRequest>,
) -> HandlerResult<impl Responder> {
    if account.oidc_sub.is_none() {
        return Err(HandlerError::OidcLoginDisabledForAccount);
    }
    validate_oidc_redirect_url(&body.redirect_url)?;
    validate_oidc_client_state(body.state.as_deref())?;
    let body = body.into_inner();

    // Binding the flow to the authenticated account keeps a navigation that merely
    // passes through the provider from deleting whichever account signs in. The JSON
    // body keeps cross-site forms from starting it with an `Authorization` cookie.
    let authorization_url = start_oidc_flow(
        &req,
        "delete_oidc_account_callback",
        &OidcCallbackContext::Delete {
            redirect_url: body.redirect_url,
            account_id: account.id,
            client_state: body.state,
        },
    )
    .await?;

    Ok(HttpResponse::Ok().json(OidcDeleteResponse { authorization_url }))
}

#[utoipa::path(params(OidcCallbackData))]
#[get("/oidc/delete/callback")]
async fn delete_oidc_account_callback(
    pool: WebData,
    query: web::Query<OidcCallbackData>,
) -> HandlerResult<impl Responder> {
    // Do not hold a pooled connection while waiting for the provider.
    let (oidc_sub, context) = finish_oidc_flow(&query).await?;
    let mut conn = get_db_conn!(pool);
    let OidcCallbackContext::Delete {
        redirect_url,
        account_id,
        client_state,
    } = context
    else {
        return Err(HandlerError::ValidationError);
    };
    // built before deleting so that the deletion cannot end without its redirect
    let redirect_url = client_redirect_url(&redirect_url, &[("state", client_state.as_deref())])?;

    let account = find_account_by_id(&mut conn, &account_id)
        .await?
        .ok_or(HandlerError::AccountNotExists)?;
    // the provider must confirm the owner of the account that asked for deletion
    if account.oidc_sub.as_deref() != Some(oidc_sub.as_str()) {
        return Err(HandlerError::InvalidCredentials);
    }

    if !delete_existing_account(&mut conn, &account.id).await? {
        return Err(HandlerError::AccountNotExists);
    }
    Ok(Redirect::to(redirect_url))
}
