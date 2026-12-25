use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::database::{account_session, pairing, sync_event};
use crate::handlers::{HandlerError, HandlerResult};

pub const DEVICE_ID_BYTES: usize = 16;

const MAX_DEVICE_NAME_CHARS: usize = 80;
const MAX_DEVICE_NAME_BYTES: usize = 240;

pub fn start_expired_session_cleanup(pool: crate::DbPool) {
    const HOUR: Duration = Duration::from_secs(60 * 60);
    spawn_cleanup(
        pool.clone(),
        HOUR,
        "account sessions",
        account_session::delete_expired,
    );
    spawn_cleanup(
        pool.clone(),
        Duration::from_secs(30),
        "pairing sessions",
        pairing::delete_expired,
    );
    spawn_cleanup(pool, HOUR, "sync events", sync_event::delete_expired);
}

fn spawn_cleanup(
    pool: crate::DbPool,
    interval: Duration,
    rows: &'static str,
    delete_expired: impl AsyncFn(&mut crate::DbConnection, i64) -> Result<usize, diesel::result::Error>
    + 'static,
) {
    actix_web::rt::spawn(async move {
        let mut interval = actix_web::rt::time::interval(interval);
        loop {
            interval.tick().await;
            let result = match pool.get().await {
                Ok(mut conn) => delete_expired(&mut conn, now_ms())
                    .await
                    .map_err(|error| error.to_string()),
                Err(error) => Err(error.to_string()),
            };
            if let Err(error) = result {
                log::error!("could not delete expired {rows}: {error}");
            }
        }
    });
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub fn is_base64url(value: &str, expected_length: usize) -> bool {
    URL_SAFE_NO_PAD
        .decode(value)
        .is_ok_and(|bytes| bytes.len() == expected_length && URL_SAFE_NO_PAD.encode(bytes) == value)
}

pub fn validate_device_id(value: &str) -> HandlerResult<()> {
    if !is_base64url(value, DEVICE_ID_BYTES) {
        return Err(HandlerError::invalid("invalid device id"));
    }
    Ok(())
}

pub fn validate_device_name(value: &str) -> HandlerResult<()> {
    if value.is_empty()
        || value.trim() != value
        || value.chars().count() > MAX_DEVICE_NAME_CHARS
        || value.len() > MAX_DEVICE_NAME_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(HandlerError::invalid("invalid device name"));
    }
    Ok(())
}
