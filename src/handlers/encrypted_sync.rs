use actix_web::body::MessageBody;
use actix_web::dev::{ServiceFactory, ServiceRequest, ServiceResponse};
use actix_web::{HttpRequest, HttpResponse, Responder, delete, get, post, put, web};
use utoipa_actix_web::scope;

use crate::database::encrypted_sync;
use crate::database::sync_event;
use crate::database::watch_history::MAX_PAGE_SIZE;
use crate::dto::{
    EncryptedSyncChange, EncryptedSyncCollectionResponse, EncryptedSyncCollectionRevision,
    EncryptedSyncManifest, EncryptedSyncWriteReceipt, PutEncryptedSync, SyncCapabilities,
};
use crate::handlers::session::now_ms;
use crate::handlers::user::authenticate_session;
use crate::handlers::user::{PlaintextSyncExempt, auth_middleware};
use crate::handlers::{HandlerError, HandlerResult, ScopedHandler};
use crate::models::{Account, AccountSession};
use crate::sync_notifications::{ChangeWaiter, notify};
use crate::{WebData, get_db_conn};
use diesel_async::AsyncConnection;

const MEBIBYTE: usize = 1024 * 1024;
const MAX_ENCRYPTED_SYNC_BYTES: usize = 64 * MEBIBYTE;
const MAX_ENCRYPTED_SYNC_ACCOUNT_BYTES: usize = 128 * MEBIBYTE;
/// Appended changes are meant to be small; larger edits upload the collection.
const MAX_ENCRYPTED_SYNC_CHANGE_BYTES: usize = 256 * 1024;
// Current clients can acknowledge saved playback speeds in settings. Older
// clients still require the deprecated collection to resume partial migrations.
const LEGACY_ENCRYPTED_COLLECTIONS: [&str; 5] = [
    "subscriptions",
    "playlists",
    "history",
    "profiles",
    "playlistBookmarks",
];

#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct EncryptedSyncManifestQuery {
    /// The requesting client has successfully synced playback speeds into settings.
    #[serde(default)]
    playback_speeds_in_settings: bool,
}

pub struct EncryptedSyncHandler {}

impl ScopedHandler for EncryptedSyncHandler {
    fn get_service() -> scope::Scope<
        impl ServiceFactory<
            ServiceRequest,
            Response = ServiceResponse<impl MessageBody>,
            Config = (),
            InitError = (),
            Error = actix_web::Error,
        >,
    > {
        scope::scope("/encrypted_sync")
            .app_data(
                web::JsonConfig::default()
                    .limit(MAX_ENCRYPTED_SYNC_BYTES + sync_event::MAX_EVENT_BYTES + 1024),
            )
            .app_data(web::Data::new(PlaintextSyncExempt))
            .wrap(actix_web::middleware::from_fn(auth_middleware))
            .service(get_encrypted_sync_manifest)
            .service(get_sync_changes)
            .service(get_sync_events)
            .service(send_device_request)
            .service(acknowledge_device_request)
            .service(get_legacy_encrypted_sync)
            .service(get_encrypted_sync_collection)
            .service(put_encrypted_sync_collection)
            .service(delete_encrypted_sync_collection)
            .service(append_encrypted_sync_change)
            .service(get_encrypted_sync_write)
    }
}

pub(crate) fn sync_capabilities() -> SyncCapabilities {
    SyncCapabilities {
        encrypted_sync: 1,
        bulk_sync: 1,
        history_page_size: MAX_PAGE_SIZE,
        key_pairing: 1,
        account_sessions: 1,
        seen_videos: 1,
        seen_posts: 1,
        watch_stats: 1,
        live_reminders: 1,
        external_media_positions: 1,
        seen_rss_items: 1,
        notification_dismissals: 1,
        search_history: 1,
        comment_pins: 1,
        sync_deletions: 1,
        live_sync: 1,
        collection_changes: 1,
        separate_profiles: 2,
        write_receipts: 1,
    }
}

/// Collections that a separate profile keeps for itself, as `<base>.<scope>`.
const SCOPED_COLLECTIONS: [&str; 9] = [
    "history",
    "playlists",
    "subscriptions",
    "watchStats",
    "playlistBookmarks",
    "seenVideos",
    "seenPosts",
    "searchHistory",
    "commentPins",
];
/// Clients hex-encode the profile ID, which has at most 64 bytes.
const MAX_SCOPE_LENGTH: usize = 128;

/// The base collection of a separate profile's collection, such as `history`
/// for `history.<scope>`. The scope is lowercase hex, so it never contains
/// another separator or a path segment.
fn scoped_collection_base(collection: &str) -> Option<&str> {
    let (base, scope) = collection.split_once('.')?;
    let valid_scope = !scope.is_empty()
        && scope.len() <= MAX_SCOPE_LENGTH
        && scope.len() % 2 == 0
        && scope
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    (valid_scope && SCOPED_COLLECTIONS.contains(&base)).then_some(base)
}

/// Clients name uploads with 16 to 64 characters from `A-Z`, `a-z`, `0-9`,
/// `-`, and `_`.
fn validate_write_id(write_id: Option<&str>) -> HandlerResult<()> {
    match write_id {
        Some(id)
            if !(16..=64).contains(&id.len())
                || !id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')) =>
        {
            Err(HandlerError::ValidationErrorWithContext(
                "invalid write_id".to_owned(),
            ))
        }
        _ => Ok(()),
    }
}

fn collection_limit(collection: &str) -> HandlerResult<usize> {
    // A separate profile's collection has the limits of its base collection.
    if let Some(base) = scoped_collection_base(collection) {
        return collection_limit(base);
    }
    match collection {
        "settings" => Ok(2 * MEBIBYTE),
        // Keys of the notifications read or removed on any device, capped by clients.
        "notificationDismissals" => Ok(2 * MEBIBYTE),
        // Searches and the removals and clears that devices share.
        "searchHistory" => Ok(8 * MEBIBYTE),
        // Comments pinned on each video or post, with copies of their text.
        "commentPins" => Ok(16 * MEBIBYTE),
        // `playbackSpeeds` remains readable for migration into `settings`.
        "sessions" | "sessionsV2" | "profiles" | "playbackSpeeds" => Ok(8 * MEBIBYTE),
        // Names and colors of the profiles that keep their data separate.
        "separateProfiles" => Ok(8 * MEBIBYTE),
        // Per-device watch time totals are merged by clients.
        "watchStats" | "liveReminders" => Ok(8 * MEBIBYTE),
        // Playback positions of media opened by URL instead of from YouTube.
        "externalMediaPositions" => Ok(16 * MEBIBYTE),
        // Deletions devices confirmed, so other devices apply them without asking.
        "syncDeletions" => Ok(16 * MEBIBYTE),
        "subscriptions" | "playlistBookmarks" | "seenVideos" | "seenPosts" | "seenRssItems" => {
            Ok(16 * MEBIBYTE)
        }
        "playlists" | "history" => Ok(MAX_ENCRYPTED_SYNC_BYTES),
        _ => Err(HandlerError::ValidationErrorWithContext(
            "unknown encrypted sync collection".to_owned(),
        )),
    }
}

#[utoipa::path(params(EncryptedSyncManifestQuery), responses((status = OK, body = EncryptedSyncManifest)), security(("api_jwt_token" = [])))]
#[get("")]
async fn get_encrypted_sync_manifest(
    account: Account,
    pool: WebData,
    query: web::Query<EncryptedSyncManifestQuery>,
) -> HandlerResult<impl Responder> {
    let mut conn = get_db_conn!(pool);
    let documents = encrypted_sync::revisions(&mut conn, &account.id)
        .await
        .map_err(HandlerError::database)?;
    let legacy_data = encrypted_sync::has_legacy_data(&mut conn, &account.id)
        .await
        .map_err(HandlerError::database)?;
    let has_all_migrated_collections = LEGACY_ENCRYPTED_COLLECTIONS
        .iter()
        .all(|collection| documents.iter().any(|(name, _)| name == collection));
    let has_migrated_playback_speeds = query.playback_speeds_in_settings
        || documents.iter().any(|(name, _)| name == "playbackSpeeds");
    let legacy_encrypted_data = !(has_all_migrated_collections && has_migrated_playback_speeds)
        && encrypted_sync::get_legacy_encrypted(&mut conn, &account.id)
            .await
            .map_err(HandlerError::database)?
            .is_some();

    Ok(web::Json(EncryptedSyncManifest {
        collections: documents
            .into_iter()
            .map(|(collection, revision)| EncryptedSyncCollectionRevision {
                collection,
                revision,
            })
            .collect(),
        legacy_data,
        legacy_encrypted_data,
    }))
}

#[utoipa::path(responses((status = OK, body = EncryptedSyncCollectionResponse)), security(("api_jwt_token" = [])))]
#[get("/legacy")]
async fn get_legacy_encrypted_sync(
    account: Account,
    pool: WebData,
) -> HandlerResult<impl Responder> {
    let mut conn = get_db_conn!(pool);
    let document = encrypted_sync::get_legacy_encrypted(&mut conn, &account.id)
        .await
        .map_err(HandlerError::database)?;

    Ok(web::Json(match document {
        Some(document) => EncryptedSyncCollectionResponse {
            collection: "legacy".to_owned(),
            revision: document.revision,
            payload: Some(document.payload),
            ..Default::default()
        },
        None => EncryptedSyncCollectionResponse {
            collection: "legacy".to_owned(),
            ..Default::default()
        },
    }))
}

#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct EncryptedSyncCollectionQuery {
    /// The revision the client already holds, or 0. The response then contains
    /// only later changes when possible, and the full payload otherwise.
    since: Option<i64>,
}

#[utoipa::path(params(EncryptedSyncCollectionQuery), responses((status = OK, body = EncryptedSyncCollectionResponse)), security(("api_jwt_token" = [])))]
#[get("/{collection}")]
async fn get_encrypted_sync_collection(
    account: Account,
    session: Option<AccountSession>,
    pool: WebData,
    collection: web::Path<String>,
    query: web::Query<EncryptedSyncCollectionQuery>,
) -> HandlerResult<impl Responder> {
    let collection = collection.into_inner();
    collection_limit(&collection)?;
    let mut conn = get_db_conn!(pool);
    let Some(since) = query.since else {
        // Clients without `since` cannot apply appended changes. A stale
        // payload would let them revert those changes with their next upload.
        let document = encrypted_sync::get_full(&mut conn, &account.id, &collection)
            .await
            .map_err(HandlerError::database)?;
        return Ok(web::Json(match document {
            Some((revision, base_revision, _)) if revision != base_revision => {
                return Err(HandlerError::EncryptedSyncChangesPending);
            }
            Some((revision, _, payload)) => EncryptedSyncCollectionResponse {
                collection,
                revision,
                payload: Some(payload),
                ..Default::default()
            },
            None => EncryptedSyncCollectionResponse {
                collection,
                ..Default::default()
            },
        }));
    };
    // Unmarked sessions only keep appends disabled.
    if let Some(session) = session {
        encrypted_sync::mark_session_reads_changes(&mut conn, &session.id)
            .await
            .map_err(HandlerError::database)?;
    }
    let read = encrypted_sync::read_since(&mut conn, &account.id, &collection, since)
        .await
        .map_err(HandlerError::database)?;
    Ok(web::Json(match read {
        Some(read) => EncryptedSyncCollectionResponse {
            collection,
            revision: read.revision,
            payload: read.payload,
            base_revision: Some(read.base_revision),
            changes: Some(
                read.changes
                    .into_iter()
                    .map(|(revision, payload)| EncryptedSyncChange { revision, payload })
                    .collect(),
            ),
        },
        None => EncryptedSyncCollectionResponse {
            collection,
            base_revision: Some(0),
            changes: Some(Vec::new()),
            ..Default::default()
        },
    }))
}

#[utoipa::path(request_body = PutEncryptedSync, responses((status = OK, body = EncryptedSyncCollectionResponse)), security(("api_jwt_token" = [])))]
#[put("/{collection}")]
async fn put_encrypted_sync_collection(
    account: Account,
    pool: WebData,
    collection: web::Path<String>,
    form: web::Json<PutEncryptedSync>,
) -> HandlerResult<impl Responder> {
    let collection = collection.into_inner();
    if collection == "playbackSpeeds" {
        return Ok(HttpResponse::MethodNotAllowed()
            .insert_header((actix_web::http::header::ALLOW, "GET"))
            .body("playbackSpeeds is read-only; save channel playback speeds in settings"));
    }
    if form.payload.len() > collection_limit(&collection)? {
        return Err(HandlerError::EncryptedSyncTooLarge);
    }

    let mut conn = get_db_conn!(pool);
    let next_revision = form
        .revision
        .checked_add(1)
        .filter(|_| form.revision >= 0)
        .ok_or(HandlerError::ValidationError)?;
    if form
        .activity
        .as_ref()
        .is_some_and(|payload| payload.len() > sync_event::MAX_EVENT_BYTES)
    {
        return Err(HandlerError::EncryptedSyncTooLarge);
    }
    if form
        .activity
        .as_ref()
        .is_some_and(|payload| payload.is_empty())
    {
        return Err(HandlerError::ValidationError);
    }
    validate_write_id(form.write_id.as_deref())?;
    let now = now_ms()?;
    match encrypted_sync::save(
        &mut conn,
        &account.id,
        &collection,
        form.revision,
        &form.payload,
        MAX_ENCRYPTED_SYNC_ACCOUNT_BYTES,
        form.activity.as_deref().map(|payload| (payload, now)),
        form.write_id.as_deref().map(|write_id| (write_id, now)),
    )
    .await
    .map_err(HandlerError::database)?
    {
        encrypted_sync::SaveResult::Saved => {}
        encrypted_sync::SaveResult::Conflict => {
            return Err(HandlerError::EncryptedSyncConflict);
        }
        encrypted_sync::SaveResult::QuotaExceeded => {
            return Err(HandlerError::EncryptedSyncQuotaExceeded);
        }
        encrypted_sync::SaveResult::FullUploadRequired => {
            return Err(HandlerError::InternalDatabaseError);
        }
    }

    notify(&account.id, None);
    Ok(HttpResponse::Ok().json(EncryptedSyncCollectionResponse {
        collection,
        revision: next_revision,
        ..Default::default()
    }))
}

/// Deletes a separate profile's collection with its changes, once the profile
/// is deleted. Other collections are shared by every profile and stay.
#[utoipa::path(responses((status = NO_CONTENT)), security(("api_jwt_token" = [])))]
#[delete("/{collection}")]
async fn delete_encrypted_sync_collection(
    account: Account,
    pool: WebData,
    collection: web::Path<String>,
) -> HandlerResult<impl Responder> {
    let collection = collection.into_inner();
    if scoped_collection_base(&collection).is_none() {
        return Err(HandlerError::ValidationErrorWithContext(
            "only separate profile collections can be deleted".to_owned(),
        ));
    }
    let mut conn = get_db_conn!(pool);
    let deleted = encrypted_sync::delete(&mut conn, &account.id, &collection)
        .await
        .map_err(HandlerError::database)?;
    if deleted {
        notify(&account.id, None);
    }
    Ok(HttpResponse::NoContent().finish())
}

#[utoipa::path(request_body = PutEncryptedSync, responses((status = OK, body = EncryptedSyncCollectionResponse)), security(("api_jwt_token" = [])))]
#[post("/{collection}/changes")]
async fn append_encrypted_sync_change(
    account: Account,
    session: AccountSession,
    pool: WebData,
    collection: web::Path<String>,
    form: web::Json<PutEncryptedSync>,
) -> HandlerResult<impl Responder> {
    let collection = collection.into_inner();
    if collection == "playbackSpeeds" {
        return Ok(HttpResponse::MethodNotAllowed()
            .insert_header((actix_web::http::header::ALLOW, "GET"))
            .body("playbackSpeeds is read-only; save channel playback speeds in settings"));
    }
    if form.payload.len() > collection_limit(&collection)?.min(MAX_ENCRYPTED_SYNC_CHANGE_BYTES)
        || form
            .activity
            .as_ref()
            .is_some_and(|payload| payload.len() > sync_event::MAX_EVENT_BYTES)
    {
        return Err(HandlerError::EncryptedSyncTooLarge);
    }
    if form.payload.is_empty()
        || form
            .activity
            .as_ref()
            .is_some_and(|payload| payload.is_empty())
    {
        return Err(HandlerError::ValidationError);
    }
    let next_revision = form
        .revision
        .checked_add(1)
        .filter(|_| form.revision >= 0)
        .ok_or(HandlerError::ValidationError)?;
    validate_write_id(form.write_id.as_deref())?;
    let now = now_ms()?;
    let mut conn = get_db_conn!(pool);
    // Only clients that read changes append them. A client whose cache is
    // current may not read the collection before its first append.
    encrypted_sync::mark_session_reads_changes(&mut conn, &session.id)
        .await
        .map_err(HandlerError::database)?;
    match encrypted_sync::append_change(
        &mut conn,
        &account.id,
        &collection,
        form.revision,
        &form.payload,
        MAX_ENCRYPTED_SYNC_ACCOUNT_BYTES,
        form.activity.as_deref().map(|payload| (payload, now)),
        now,
        form.write_id.as_deref(),
    )
    .await
    .map_err(HandlerError::database)?
    {
        encrypted_sync::SaveResult::Saved => {}
        encrypted_sync::SaveResult::Conflict => return Err(HandlerError::EncryptedSyncConflict),
        encrypted_sync::SaveResult::QuotaExceeded => {
            return Err(HandlerError::EncryptedSyncQuotaExceeded);
        }
        encrypted_sync::SaveResult::FullUploadRequired => {
            return Err(HandlerError::EncryptedSyncFullUploadRequired);
        }
    }

    notify(&account.id, None);
    Ok(HttpResponse::Ok().json(EncryptedSyncCollectionResponse {
        collection,
        revision: next_revision,
        ..Default::default()
    }))
}

/// The revision that a named upload created. An upload that is unknown here
/// was not saved, unless it is older than the receipts the server keeps.
#[utoipa::path(responses((status = OK, body = EncryptedSyncWriteReceipt), (status = NOT_FOUND)), security(("api_jwt_token" = [])))]
#[get("/{collection}/writes/{write_id}")]
async fn get_encrypted_sync_write(
    account: Account,
    pool: WebData,
    path: web::Path<(String, String)>,
) -> HandlerResult<impl Responder> {
    let (collection, write_id) = path.into_inner();
    collection_limit(&collection)?;
    validate_write_id(Some(&write_id))?;
    let mut conn = get_db_conn!(pool);
    let revision = encrypted_sync::find_write(&mut conn, &account.id, &collection, &write_id)
        .await
        .map_err(HandlerError::database)?
        .ok_or(HandlerError::EncryptedSyncWriteNotFound)?;
    Ok(web::Json(EncryptedSyncWriteReceipt { revision }))
}

#[derive(serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct ChangesQuery {
    /// Opaque cursor from the previous /changes response.
    #[serde(default)]
    since: String,
}

async fn change_cursor(pool: &WebData, owner: &str, device: &str) -> HandlerResult<String> {
    let mut conn = get_db_conn!(pool);
    let revisions = encrypted_sync::revisions(&mut conn, owner)
        .await
        .map_err(HandlerError::database)?;
    let events = sync_event::event_ids(&mut conn, owner, device, now_ms()?)
        .await
        .map_err(HandlerError::database)?;
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let bytes =
        serde_json::to_vec(&(revisions, events)).map_err(|_| HandlerError::ValidationError)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(bytes)))
}

#[utoipa::path(params(ChangesQuery), security(("api_jwt_token" = [])))]
#[get("/changes")]
async fn get_sync_changes(
    req: HttpRequest,
    account: Account,
    session: AccountSession,
    pool: WebData,
    query: web::Query<ChangesQuery>,
) -> HandlerResult<impl Responder> {
    // Register before reading the durable cursor so concurrent commits cannot be missed.
    let waiter = ChangeWaiter::new(&account.id, &session.device_id);
    let mut cursor = change_cursor(&pool, &account.id, &session.device_id).await?;
    if cursor == query.since {
        let _ = actix_web::rt::time::timeout(std::time::Duration::from_secs(25), waiter).await;
        // Recheck revocation/expiry after the wait and never hold a DB connection while idle.
        authenticate_session(&req, &pool).await?;
        cursor = change_cursor(&pool, &account.id, &session.device_id).await?;
    }
    Ok(HttpResponse::Ok()
        .insert_header(("Cache-Control", "no-store"))
        .json(serde_json::json!({ "cursor": cursor })))
}

#[derive(serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct EventsQuery {
    /// Last processed broadcast event ID, not the opaque /changes cursor.
    #[serde(default)]
    since: String,
}

#[utoipa::path(params(EventsQuery), security(("api_jwt_token" = [])))]
#[get("/events")]
async fn get_sync_events(
    account: Account,
    session: AccountSession,
    pool: WebData,
    query: web::Query<EventsQuery>,
) -> HandlerResult<impl Responder> {
    let mut conn = get_db_conn!(pool);
    let events = sync_event::list(
        &mut conn,
        &account.id,
        &session.device_id,
        &query.since,
        now_ms()?,
    )
    .await
    .map_err(HandlerError::database)?;
    Ok(HttpResponse::Ok()
        .insert_header(("Cache-Control", "no-store"))
        .json(events))
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct DeviceRequest {
    recipient: String,
    payload: String,
}

#[utoipa::path(request_body = DeviceRequest, security(("api_jwt_token" = [])))]
#[post("/events")]
async fn send_device_request(
    account: Account,
    session: AccountSession,
    pool: WebData,
    form: web::Json<DeviceRequest>,
) -> HandlerResult<impl Responder> {
    if form.payload.is_empty()
        || form.payload.len() > sync_event::MAX_EVENT_BYTES
        || form.recipient == session.device_id
    {
        return Err(HandlerError::ValidationError);
    }
    let now = now_ms()?;
    let mut conn = get_db_conn!(pool);
    conn.transaction::<_, diesel::result::Error, _>(async |conn| {
        // Serialize recipient validation and queue updates with session revocation.
        use diesel::prelude::*;
        use diesel_async::RunQueryDsl;
        let locked = diesel::update(
            crate::schema::account::table
                .find(&account.id)
                .filter(crate::schema::account::session_generation.eq(account.session_generation)),
        )
        .set(crate::schema::account::id.eq(&account.id))
        .execute(conn)
        .await?;
        if locked != 1 {
            return Err(diesel::result::Error::NotFound);
        }
        let sessions = crate::database::account_session::list_active(
            conn,
            &account.id,
            account.session_generation,
            now_ms().map_err(|_| diesel::result::Error::RollbackTransaction)?,
        )
        .await?;
        if !sessions
            .iter()
            .any(|target| target.device_id == form.recipient)
        {
            return Err(diesel::result::Error::NotFound);
        }
        sync_event::append(conn, &account.id, &form.recipient, &form.payload, now).await
    })
    .await
    .map_err(|error| match error {
        diesel::result::Error::NotFound => HandlerError::AccountSessionNotFound,
        diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::CheckViolation,
            _,
        ) => HandlerError::EncryptedSyncQuotaExceeded,
        error => HandlerError::database(error),
    })?;
    notify(&account.id, Some(&form.recipient));
    Ok(HttpResponse::NoContent().finish())
}

#[utoipa::path(security(("api_jwt_token" = [])))]
#[delete("/events/{id}")]
async fn acknowledge_device_request(
    account: Account,
    session: AccountSession,
    pool: WebData,
    event: web::Path<String>,
) -> HandlerResult<impl Responder> {
    let mut conn = get_db_conn!(pool);
    sync_event::acknowledge(&mut conn, &account.id, &session.device_id, &event)
        .await
        .map_err(HandlerError::database)?;
    notify(&account.id, Some(&session.device_id));
    Ok(HttpResponse::NoContent().finish())
}

#[cfg(test)]
mod tests {
    use super::{MEBIBYTE, collection_limit};

    #[test]
    fn seen_posts_are_a_separate_advertised_encrypted_collection() {
        assert_eq!(collection_limit("seenPosts").unwrap(), 16 * MEBIBYTE);
        let capabilities = serde_json::to_value(super::sync_capabilities()).unwrap();
        assert_eq!(capabilities["seen_posts"], 1);
    }

    #[test]
    fn encrypted_collection_limits_are_scoped_by_data_type() {
        assert_eq!(collection_limit("settings").unwrap(), 2 * MEBIBYTE);
        assert_eq!(collection_limit("profiles").unwrap(), 8 * MEBIBYTE);
        assert_eq!(collection_limit("playbackSpeeds").unwrap(), 8 * MEBIBYTE);
        assert_eq!(collection_limit("sessions").unwrap(), 8 * MEBIBYTE);
        assert_eq!(collection_limit("sessionsV2").unwrap(), 8 * MEBIBYTE);
        assert_eq!(collection_limit("subscriptions").unwrap(), 16 * MEBIBYTE);
        assert_eq!(collection_limit("history").unwrap(), 64 * MEBIBYTE);
        assert_eq!(collection_limit("seenVideos").unwrap(), 16 * MEBIBYTE);
        assert_eq!(collection_limit("watchStats").unwrap(), 8 * MEBIBYTE);
        assert_eq!(collection_limit("liveReminders").unwrap(), 8 * MEBIBYTE);
        assert_eq!(
            collection_limit("externalMediaPositions").unwrap(),
            16 * MEBIBYTE
        );
        assert_eq!(super::sync_capabilities().external_media_positions, 1);
        assert_eq!(collection_limit("seenRssItems").unwrap(), 16 * MEBIBYTE);
        assert_eq!(super::sync_capabilities().seen_rss_items, 1);
        assert_eq!(
            collection_limit("notificationDismissals").unwrap(),
            2 * MEBIBYTE
        );
        assert_eq!(super::sync_capabilities().notification_dismissals, 1);
        assert_eq!(collection_limit("searchHistory").unwrap(), 8 * MEBIBYTE);
        assert_eq!(super::sync_capabilities().search_history, 1);
        assert_eq!(collection_limit("commentPins").unwrap(), 16 * MEBIBYTE);
        assert_eq!(super::sync_capabilities().comment_pins, 1);
        assert_eq!(collection_limit("syncDeletions").unwrap(), 16 * MEBIBYTE);
        assert_eq!(super::sync_capabilities().sync_deletions, 1);
        assert_eq!(super::sync_capabilities().live_reminders, 1);
        assert_eq!(super::sync_capabilities().watch_stats, 1);
        assert_eq!(super::sync_capabilities().seen_videos, 1);
        assert!(collection_limit("unknown").is_err());
    }

    #[test]
    fn separate_profile_collections_have_their_base_limits() {
        assert_eq!(super::sync_capabilities().separate_profiles, 2);
        assert_eq!(collection_limit("separateProfiles").unwrap(), 8 * MEBIBYTE);
        assert_eq!(collection_limit("history.6162").unwrap(), 64 * MEBIBYTE);
        assert_eq!(collection_limit("playlists.6162").unwrap(), 64 * MEBIBYTE);
        assert_eq!(
            collection_limit("subscriptions.6162").unwrap(),
            16 * MEBIBYTE
        );
        assert_eq!(collection_limit("watchStats.6162").unwrap(), 8 * MEBIBYTE);
        assert_eq!(
            collection_limit("searchHistory.6162").unwrap(),
            8 * MEBIBYTE
        );
        assert_eq!(collection_limit("commentPins.6162").unwrap(), 16 * MEBIBYTE);
        for collection in ["playlistBookmarks", "seenVideos", "seenPosts"] {
            assert_eq!(
                collection_limit(&format!("{collection}.6162")).unwrap(),
                16 * MEBIBYTE
            );
        }
        let longest = format!("history.{}", "ab".repeat(64));
        assert!(collection_limit(&longest).is_ok());
        for invalid in [
            "history.",
            "history.616",
            "history.ABCD",
            "history.61.62",
            "history.61/62",
            "settings.6162",
            "profiles.6162",
            "separateProfiles.6162",
            "seenRssItems.6162",
        ] {
            assert!(collection_limit(invalid).is_err(), "{invalid}");
        }
        assert!(collection_limit(&format!("history.{}", "ab".repeat(65))).is_err());
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod migration_tests {
    use actix_web::{App, HttpMessage, test, web};
    use diesel::connection::SimpleConnection;
    use diesel_async::RunQueryDsl;
    use diesel_async::pooled_connection::{AsyncDieselConnectionManager, bb8::Pool};
    use diesel_migrations::MigrationHarness;

    use crate::{DbConnection, MIGRATIONS, models::Account};

    #[actix_rt::test]
    async fn deleting_a_separate_profile_collection_keeps_the_shared_ones() {
        let pool = Pool::builder()
            .max_size(1)
            .build(AsyncDieselConnectionManager::<DbConnection>::new(
                ":memory:",
            ))
            .await
            .unwrap();
        let account = Account {
            id: "owner".into(),
            name_hash: "owner-hash".into(),
            password_hash: None,
            oidc_sub: None,
            legacy_tokens_enabled: false,
            session_generation: 0,
        };
        {
            let mut conn = pool.get().await.unwrap();
            conn.spawn_blocking(|conn| {
                conn.run_pending_migrations(MIGRATIONS).unwrap();
                conn.batch_execute(
                    "INSERT INTO account (id, name_hash) VALUES ('owner', 'owner-hash');",
                )?;
                Ok(())
            })
            .await
            .unwrap();
        }
        let app = test::init_service(
            App::new().app_data(web::Data::new(pool.clone())).service(
                web::scope("/sync")
                    .service(super::get_encrypted_sync_manifest)
                    .service(super::get_encrypted_sync_collection)
                    .service(super::put_encrypted_sync_collection)
                    .service(super::delete_encrypted_sync_collection),
            ),
        )
        .await;
        for collection in ["history", "history.6162"] {
            let request = test::TestRequest::put()
                .uri(&format!("/sync/{collection}"))
                .set_json(serde_json::json!({ "revision": 0, "payload": "ciphertext" }))
                .to_request();
            request.extensions_mut().insert(account.clone());
            assert_eq!(
                test::call_service(&app, request).await.status().as_u16(),
                200
            );
        }

        // Shared collections belong to every profile, so they cannot be deleted.
        for collection in ["history", "settings", "history.6162"] {
            let request = test::TestRequest::delete()
                .uri(&format!("/sync/{collection}"))
                .to_request();
            request.extensions_mut().insert(account.clone());
            let status = test::call_service(&app, request).await.status().as_u16();
            assert_eq!(
                status,
                if collection == "history.6162" {
                    204
                } else {
                    400
                }
            );
        }
        // Deleting it again succeeds, as a retry after a lost reply would.
        let request = test::TestRequest::delete()
            .uri("/sync/history.6162")
            .to_request();
        request.extensions_mut().insert(account.clone());
        assert_eq!(
            test::call_service(&app, request).await.status().as_u16(),
            204
        );

        let request = test::TestRequest::get().uri("/sync").to_request();
        request.extensions_mut().insert(account.clone());
        let manifest: serde_json::Value = test::call_and_read_body_json(&app, request).await;
        assert_eq!(
            manifest["collections"],
            serde_json::json!([{ "collection": "history", "revision": 1 }])
        );
    }

    #[actix_rt::test]
    async fn named_uploads_leave_receipts_until_their_collection_is_deleted() {
        let pool = Pool::builder()
            .max_size(1)
            .build(AsyncDieselConnectionManager::<DbConnection>::new(
                ":memory:",
            ))
            .await
            .unwrap();
        let account = Account {
            id: "owner".into(),
            name_hash: "owner-hash".into(),
            password_hash: None,
            oidc_sub: None,
            legacy_tokens_enabled: false,
            session_generation: 0,
        };
        {
            let mut conn = pool.get().await.unwrap();
            conn.spawn_blocking(|conn| {
                conn.run_pending_migrations(MIGRATIONS).unwrap();
                conn.batch_execute(
                    "INSERT INTO account (id, name_hash) VALUES ('owner', 'owner-hash');",
                )?;
                Ok(())
            })
            .await
            .unwrap();
        }
        let app = test::init_service(
            App::new().app_data(web::Data::new(pool.clone())).service(
                web::scope("/sync")
                    .service(super::put_encrypted_sync_collection)
                    .service(super::delete_encrypted_sync_collection)
                    .service(super::get_encrypted_sync_write),
            ),
        )
        .await;
        let put = |collection: &str, revision: i64, write_id: &str| {
            let request = test::TestRequest::put()
                .uri(&format!("/sync/{collection}"))
                .set_json(serde_json::json!({
                    "revision": revision, "payload": "ciphertext", "write_id": write_id,
                }))
                .to_request();
            request.extensions_mut().insert(account.clone());
            request
        };
        let receipt = |collection: &str, write_id: &str| {
            let request = test::TestRequest::get()
                .uri(&format!("/sync/{collection}/writes/{write_id}"))
                .to_request();
            request.extensions_mut().insert(account.clone());
            request
        };

        let first = "first-upload-0001";
        let lost = "conflicting-upload";
        let profile = "profile-upload-01";
        assert_eq!(
            test::call_service(&app, put("history", 0, first))
                .await
                .status()
                .as_u16(),
            200
        );
        // A rejected upload leaves no receipt.
        assert_eq!(
            test::call_service(&app, put("history", 0, lost))
                .await
                .status()
                .as_u16(),
            409
        );
        assert_eq!(
            test::call_service(&app, put("history.6162", 0, profile))
                .await
                .status()
                .as_u16(),
            200
        );
        assert_eq!(
            test::call_service(&app, put("history", 1, "short"))
                .await
                .status()
                .as_u16(),
            400
        );

        let saved: serde_json::Value =
            test::call_and_read_body_json(&app, receipt("history", first)).await;
        assert_eq!(saved, serde_json::json!({ "revision": 1 }));
        for (collection, write_id) in [("history", lost), ("settings", first)] {
            assert_eq!(
                test::call_service(&app, receipt(collection, write_id))
                    .await
                    .status()
                    .as_u16(),
                404
            );
        }

        let request = test::TestRequest::delete()
            .uri("/sync/history.6162")
            .to_request();
        request.extensions_mut().insert(account.clone());
        assert_eq!(
            test::call_service(&app, request).await.status().as_u16(),
            204
        );
        assert_eq!(
            test::call_service(&app, receipt("history.6162", profile))
                .await
                .status()
                .as_u16(),
            404
        );
    }

    #[actix_rt::test]
    async fn old_and_new_clients_can_alternate_collection_writes_without_losing_activity() {
        let pool = Pool::builder()
            .max_size(1)
            .build(AsyncDieselConnectionManager::<DbConnection>::new(
                ":memory:",
            ))
            .await
            .unwrap();
        let account = Account {
            id: "owner".into(),
            name_hash: "owner-hash".into(),
            password_hash: None,
            oidc_sub: None,
            legacy_tokens_enabled: false,
            session_generation: 0,
        };
        {
            let mut conn = pool.get().await.unwrap();
            conn.spawn_blocking(|conn| {
                conn.run_pending_migrations(MIGRATIONS).unwrap();
                conn.batch_execute(
                    "INSERT INTO account (id, name_hash) VALUES ('owner', 'owner-hash');",
                )?;
                Ok(())
            })
            .await
            .unwrap();
        }
        let app = test::init_service(
            App::new().app_data(web::Data::new(pool.clone())).service(
                web::scope("/sync")
                    .service(super::get_encrypted_sync_manifest)
                    .service(super::get_encrypted_sync_collection)
                    .service(super::put_encrypted_sync_collection),
            ),
        )
        .await;
        let request = test::TestRequest::put()
            .uri("/sync/settings")
            .set_json(serde_json::json!({"revision": 0, "payload": "ciphertext", "activity": ""}))
            .to_request();
        request.extensions_mut().insert(account.clone());
        assert_eq!(
            test::call_service(&app, request).await.status().as_u16(),
            400
        );
        for (revision, payload, activity) in [
            (0, "old-client-first", None),
            (1, "new-client", Some("encrypted-activity")),
            (2, "old-client-again", None),
        ] {
            let mut body = serde_json::json!({ "revision": revision, "payload": payload });
            if let Some(activity) = activity {
                body["activity"] = activity.into();
            }
            let request = test::TestRequest::put()
                .uri("/sync/settings")
                .set_json(body)
                .to_request();
            request.extensions_mut().insert(account.clone());
            let response: serde_json::Value = test::call_and_read_body_json(&app, request).await;
            assert_eq!(
                response,
                serde_json::json!({
                    "collection": "settings", "revision": revision + 1, "payload": null
                })
            );

            let request = test::TestRequest::get().uri("/sync/settings").to_request();
            request.extensions_mut().insert(account.clone());
            let response: serde_json::Value = test::call_and_read_body_json(&app, request).await;
            assert_eq!(
                response,
                serde_json::json!({
                    "collection": "settings", "revision": revision + 1, "payload": payload
                })
            );

            let request = test::TestRequest::get().uri("/sync").to_request();
            request.extensions_mut().insert(account.clone());
            let manifest: serde_json::Value = test::call_and_read_body_json(&app, request).await;
            assert_eq!(
                manifest["collections"],
                serde_json::json!([
                    { "collection": "settings", "revision": revision + 1 }
                ])
            );
            assert_eq!(manifest["legacy_data"], false);
            assert_eq!(manifest["legacy_encrypted_data"], false);
            let mut conn = pool.get().await.unwrap();
            let events = crate::database::sync_event::list(
                &mut conn,
                &account.id,
                "",
                "",
                super::now_ms().unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(events.len(), usize::from(revision > 0));
            if revision > 0 {
                assert_eq!(events[0].payload, "encrypted-activity");
            }
        }
    }

    #[actix_rt::test]
    async fn deleting_migrated_playback_speeds_does_not_restart_legacy_migration() {
        let pool = Pool::builder()
            .max_size(1)
            .build(AsyncDieselConnectionManager::<DbConnection>::new(
                ":memory:",
            ))
            .await
            .unwrap();
        let account = Account {
            id: "owner".into(),
            name_hash: "owner-hash".into(),
            password_hash: None,
            oidc_sub: None,
            legacy_tokens_enabled: false,
            session_generation: 0,
        };
        {
            let mut conn = pool.get().await.unwrap();
            conn.spawn_blocking(|conn| {
                conn.run_pending_migrations(MIGRATIONS).unwrap();
                conn.batch_execute(
                    "INSERT INTO account (id, name_hash) VALUES ('owner', 'owner-hash');
                     INSERT INTO encrypted_sync_single_document (account_id, revision, payload)
                       VALUES ('owner', 1, 'legacy-ciphertext');",
                )?;
                Ok(())
            })
            .await
            .unwrap();
        }
        let app = test::init_service(
            App::new().app_data(web::Data::new(pool.clone())).service(
                web::scope("/sync")
                    .service(super::get_encrypted_sync_manifest)
                    .service(super::get_legacy_encrypted_sync)
                    .service(super::get_encrypted_sync_collection)
                    .service(super::put_encrypted_sync_collection),
            ),
        )
        .await;
        // Incomplete migrations must still expose the original document.
        let request = test::TestRequest::get().uri("/sync").to_request();
        request.extensions_mut().insert(account.clone());
        let manifest: serde_json::Value = test::call_and_read_body_json(&app, request).await;
        assert_eq!(manifest["legacy_encrypted_data"], true);

        // Current collections can be uploaded, but settings alone cannot prove
        // that the user included playback speeds in the migration.
        for collection in [
            "subscriptions",
            "playlists",
            "history",
            "profiles",
            "playlistBookmarks",
            "settings",
        ] {
            let request = test::TestRequest::put()
                .uri(&format!("/sync/{collection}"))
                .set_json(serde_json::json!({ "revision": 0, "payload": "ciphertext" }))
                .to_request();
            request.extensions_mut().insert(account.clone());
            assert!(
                test::call_service(&app, request)
                    .await
                    .status()
                    .is_success()
            );
            // Even an existing settings ciphertext cannot prove that speeds
            // were migrated: the user may have excluded that setting.
            let request = test::TestRequest::get().uri("/sync").to_request();
            request.extensions_mut().insert(account.clone());
            let manifest: serde_json::Value = test::call_and_read_body_json(&app, request).await;
            assert_eq!(manifest["legacy_encrypted_data"], true);
        }
        // A collection saved before it became read-only is still readable.
        crate::database::encrypted_sync::create(
            &mut pool.get().await.unwrap(),
            &crate::models::EncryptedSync {
                account_id: account.id.clone(),
                collection: "playbackSpeeds".into(),
                revision: 1,
                payload: "legacy-speeds-ciphertext".into(),
            },
        )
        .await
        .unwrap();
        for deleted in [false, true] {
            if deleted {
                let mut conn = pool.get().await.unwrap();
                diesel::sql_query("DELETE FROM encrypted_sync WHERE account_id = 'owner' AND collection = 'playbackSpeeds'")
                    .execute(&mut conn).await.unwrap();
            }
            let request = test::TestRequest::get().uri("/sync").to_request();
            request.extensions_mut().insert(account.clone());
            let manifest: serde_json::Value = test::call_and_read_body_json(&app, request).await;
            assert_eq!(manifest["legacy_data"], false);
            assert_eq!(manifest["legacy_encrypted_data"], deleted);
            let request = test::TestRequest::get()
                .uri("/sync?playback_speeds_in_settings=true")
                .to_request();
            request.extensions_mut().insert(account.clone());
            let manifest: serde_json::Value = test::call_and_read_body_json(&app, request).await;
            assert_eq!(manifest["legacy_encrypted_data"], false);
            assert_eq!(
                manifest["collections"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| entry["collection"] == "playbackSpeeds"),
                !deleted
            );
        }
        let request = test::TestRequest::get()
            .uri("/sync/playbackSpeeds")
            .to_request();
        request.extensions_mut().insert(account.clone());
        let collection: serde_json::Value = test::call_and_read_body_json(&app, request).await;
        assert_eq!(collection["revision"], 0);
        assert!(collection["payload"].is_null());

        // The legacy document stays readable for older clients.
        let request = test::TestRequest::get().uri("/sync/legacy").to_request();
        request.extensions_mut().insert(account);
        let legacy: serde_json::Value = test::call_and_read_body_json(&app, request).await;
        assert_eq!(legacy["payload"], "legacy-ciphertext");
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod live_tests {
    use super::*;
    use crate::{DbConnection, MIGRATIONS};
    use actix_web::{App, HttpMessage, test};
    use diesel::connection::SimpleConnection;
    use diesel_async::pooled_connection::{AsyncDieselConnectionManager, bb8::Pool};
    use diesel_migrations::MigrationHarness;

    #[actix_rt::test]
    async fn device_endpoints_restrict_delivery_and_acknowledgment_to_the_target_account_and_device()
     {
        let pool = Pool::builder()
            .max_size(1)
            .build(AsyncDieselConnectionManager::<DbConnection>::new(
                ":memory:",
            ))
            .await
            .unwrap();
        let now = now_ms().unwrap();
        let account = Account {
            id: "owner".into(),
            name_hash: "owner".into(),
            password_hash: None,
            oidc_sub: None,
            legacy_tokens_enabled: false,
            session_generation: 0,
        };
        let sender = AccountSession {
            id: "sender-session".into(),
            account_id: account.id.clone(),
            device_id: "sender".into(),
            encrypted_device_info: None,
            created_at: now,
            last_active_at: now,
            expires_at: now + 86400000,
            revoked_at: None,
            legacy: false,
            generation: 0,
            pending_pairing: false,
        };
        let recipient = AccountSession {
            id: "recipient-session".into(),
            device_id: "recipient".into(),
            ..sender.clone()
        };
        {
            let mut conn = pool.get().await.unwrap();
            conn.spawn_blocking(|conn| {
                conn.run_pending_migrations(MIGRATIONS).unwrap();
                conn.batch_execute("INSERT INTO account (id, name_hash) VALUES ('owner', 'owner'), ('other', 'other');")?;
                Ok(())
            }).await.unwrap();
            crate::database::account_session::create(&mut conn, &sender)
                .await
                .unwrap();
            crate::database::account_session::create(&mut conn, &recipient)
                .await
                .unwrap();
        }
        let app = test::init_service(
            App::new().app_data(web::Data::new(pool.clone())).service(
                web::scope("/sync")
                    .service(get_sync_changes)
                    .service(get_sync_events)
                    .service(send_device_request)
                    .service(acknowledge_device_request),
            ),
        )
        .await;
        let request = |builder: test::TestRequest, owner: &Account, session: &AccountSession| {
            let request = builder.to_request();
            request.extensions_mut().insert(owner.clone());
            request.extensions_mut().insert(session.clone());
            request
        };
        let before: serde_json::Value = test::call_and_read_body_json(
            &app,
            request(
                test::TestRequest::get().uri("/sync/changes"),
                &account,
                &recipient,
            ),
        )
        .await;
        for (target, status) in [("missing", 404), ("sender", 400), ("recipient", 204)] {
            let response = test::call_service(
                &app,
                request(
                    test::TestRequest::post().uri("/sync/events").set_json(
                        serde_json::json!({"recipient": target, "payload": "encrypted-video"}),
                    ),
                    &account,
                    &sender,
                ),
            )
            .await;
            assert_eq!(response.status().as_u16(), status);
        }
        let after: serde_json::Value = test::call_and_read_body_json(
            &app,
            request(
                test::TestRequest::get().uri("/sync/changes"),
                &account,
                &recipient,
            ),
        )
        .await;
        assert_ne!(before["cursor"], after["cursor"]);
        let messages: serde_json::Value = test::call_and_read_body_json(
            &app,
            request(
                test::TestRequest::get().uri("/sync/events"),
                &account,
                &recipient,
            ),
        )
        .await;
        assert_eq!(messages.as_array().unwrap().len(), 1);
        assert_eq!(messages[0]["payload"], "encrypted-video");
        let event_id = messages[0]["id"].as_str().unwrap();
        let other_account = Account {
            id: "other".into(),
            name_hash: "other".into(),
            ..account.clone()
        };
        for (owner, device) in [(&account, &sender), (&other_account, &recipient)] {
            let messages: serde_json::Value = test::call_and_read_body_json(
                &app,
                request(test::TestRequest::get().uri("/sync/events"), owner, device),
            )
            .await;
            assert!(messages.as_array().unwrap().is_empty());
            let response = test::call_service(
                &app,
                request(
                    test::TestRequest::delete().uri(&format!("/sync/events/{event_id}")),
                    owner,
                    device,
                ),
            )
            .await;
            assert_eq!(response.status().as_u16(), 204);
        }
        let messages: serde_json::Value = test::call_and_read_body_json(
            &app,
            request(
                test::TestRequest::get().uri("/sync/events"),
                &account,
                &recipient,
            ),
        )
        .await;
        assert_eq!(messages.as_array().unwrap().len(), 1);
        let response = test::call_service(
            &app,
            request(
                test::TestRequest::delete().uri(&format!("/sync/events/{event_id}")),
                &account,
                &recipient,
            ),
        )
        .await;
        assert_eq!(response.status().as_u16(), 204);
        let messages: serde_json::Value = test::call_and_read_body_json(
            &app,
            request(
                test::TestRequest::get().uri("/sync/events"),
                &account,
                &recipient,
            ),
        )
        .await;
        assert!(messages.as_array().unwrap().is_empty());

        // Simulate a revocation becoming visible as the send acquires its account lock.
        // Validation before that lock incorrectly accepts the now-revoked recipient.
        pool.get()
            .await
            .unwrap()
            .spawn_blocking(|conn| {
                conn.batch_execute(
                    "CREATE TRIGGER revoke_recipient_on_lock BEFORE UPDATE ON account
                WHEN NEW.id = 'owner' BEGIN
                UPDATE account_session SET revoked_at = 1 WHERE id = 'recipient-session';
                END;",
                )?;
                Ok(())
            })
            .await
            .unwrap();
        let response = test::call_service(
            &app,
            request(
                test::TestRequest::post().uri("/sync/events").set_json(
                    serde_json::json!({"recipient": "recipient", "payload": "must not be queued"}),
                ),
                &account,
                &sender,
            ),
        )
        .await;
        assert_eq!(response.status().as_u16(), 404);
        let messages: serde_json::Value = test::call_and_read_body_json(
            &app,
            request(
                test::TestRequest::get().uri("/sync/events"),
                &account,
                &recipient,
            ),
        )
        .await;
        assert!(messages.as_array().unwrap().is_empty());
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod change_tests {
    use super::*;
    use crate::database::encrypted_sync::MAX_COLLECTION_CHANGES;
    use crate::{DbConnection, MIGRATIONS};
    use actix_web::{App, HttpMessage, test};
    use diesel::connection::SimpleConnection;
    use diesel_async::pooled_connection::{AsyncDieselConnectionManager, bb8::Pool};
    use diesel_migrations::MigrationHarness;
    use serde_json::{Value, json};

    fn session(id: &str, now: i64) -> AccountSession {
        AccountSession {
            id: id.into(),
            account_id: "owner".into(),
            device_id: id.into(),
            encrypted_device_info: None,
            created_at: now,
            last_active_at: now,
            expires_at: now + 86400000,
            revoked_at: None,
            legacy: false,
            generation: 0,
            pending_pairing: false,
        }
    }

    #[actix_rt::test]
    async fn appended_changes_are_read_incrementally_and_hidden_from_full_readers() {
        let pool = Pool::builder()
            .max_size(1)
            .build(AsyncDieselConnectionManager::<DbConnection>::new(
                ":memory:",
            ))
            .await
            .unwrap();
        let now = now_ms().unwrap();
        let account = Account {
            id: "owner".into(),
            name_hash: "owner".into(),
            password_hash: None,
            oidc_sub: None,
            legacy_tokens_enabled: false,
            session_generation: 0,
        };
        let current = session("current", now);
        let other = session("other", now);
        {
            let mut conn = pool.get().await.unwrap();
            conn.spawn_blocking(|conn| {
                conn.run_pending_migrations(MIGRATIONS).unwrap();
                conn.batch_execute(
                    "INSERT INTO account (id, name_hash) VALUES ('owner', 'owner');",
                )?;
                Ok(())
            })
            .await
            .unwrap();
            for session in [&current, &other] {
                crate::database::account_session::create(&mut conn, session)
                    .await
                    .unwrap();
            }
        }
        let app = test::init_service(
            App::new().app_data(web::Data::new(pool.clone())).service(
                web::scope("/sync")
                    .service(get_encrypted_sync_collection)
                    .service(put_encrypted_sync_collection)
                    .service(append_encrypted_sync_change),
            ),
        )
        .await;
        let call = async |builder: test::TestRequest, session: &AccountSession| {
            let request = builder.to_request();
            request.extensions_mut().insert(account.clone());
            request.extensions_mut().insert(session.clone());
            let response = test::call_service(&app, request).await;
            let status = response.status().as_u16();
            let body = test::read_body(response).await;
            (
                status,
                serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null),
            )
        };
        let append = |revision: i64, payload: &str| {
            test::TestRequest::post()
                .uri("/sync/history/changes")
                .set_json(json!({ "revision": revision, "payload": payload }))
        };

        // A collection must be uploaded in full before changes can follow it.
        assert_eq!(call(append(1, "change"), &current).await.0, 412);
        let put = test::TestRequest::put()
            .uri("/sync/history")
            .set_json(json!({ "revision": 0, "payload": "base" }));
        assert_eq!(call(put, &current).await.0, 200);

        // `other` has only read full collections, so it could miss a change.
        assert_eq!(call(append(1, "change-2"), &current).await.0, 412);
        let (status, read) = call(
            test::TestRequest::get().uri("/sync/history?since=0"),
            &other,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(
            read,
            json!({ "collection": "history", "revision": 1, "payload": "base", "base_revision": 1, "changes": [] })
        );

        assert_eq!(call(append(-1, "change-2"), &current).await.0, 400);
        assert_eq!(call(append(0, "change-2"), &current).await.0, 409);
        assert_eq!(call(append(2, "change-2"), &current).await.0, 409);
        let (status, saved) = call(append(1, "change-2"), &current).await;
        assert_eq!((status, saved["revision"].clone()), (200, json!(2)));
        assert_eq!(call(append(2, "change-3"), &current).await.0, 200);

        let (_, read) = call(
            test::TestRequest::get().uri("/sync/history?since=2"),
            &other,
        )
        .await;
        assert_eq!(
            read,
            json!({ "collection": "history", "revision": 3, "payload": null, "base_revision": 1,
                "changes": [{ "revision": 3, "payload": "change-3" }] })
        );
        let (_, read) = call(
            test::TestRequest::get().uri("/sync/history?since=0"),
            &other,
        )
        .await;
        assert_eq!(read["payload"], "base");
        assert_eq!(read["changes"].as_array().unwrap().len(), 2);
        // A revision the log does not cover returns the full collection.
        let (_, read) = call(
            test::TestRequest::get().uri("/sync/history?since=9"),
            &other,
        )
        .await;
        assert_eq!(read["payload"], "base");

        // Older clients would upload a payload without the appended changes.
        let (status, _) = call(test::TestRequest::get().uri("/sync/history"), &other).await;
        assert_eq!(status, 409);

        // A full upload replaces the log.
        let put = test::TestRequest::put()
            .uri("/sync/history")
            .set_json(json!({ "revision": 3, "payload": "compacted" }));
        assert_eq!(call(put, &current).await.0, 200);
        let (status, read) = call(test::TestRequest::get().uri("/sync/history"), &other).await;
        assert_eq!(
            (status, read),
            (
                200,
                json!({ "collection": "history", "revision": 4, "payload": "compacted" })
            )
        );
        let (_, read) = call(
            test::TestRequest::get().uri("/sync/history?since=3"),
            &other,
        )
        .await;
        assert_eq!(read["payload"], "compacted");
        assert_eq!(read["changes"], json!([]));

        // A long log requires another full upload.
        for revision in 4..4 + MAX_COLLECTION_CHANGES {
            assert_eq!(call(append(revision, "change"), &current).await.0, 200);
        }
        let revision = 4 + MAX_COLLECTION_CHANGES;
        assert_eq!(call(append(revision, "change"), &current).await.0, 412);

        // Rolling back would leave the base payload at the newer revision.
        let reverted = pool
            .get()
            .await
            .unwrap()
            .spawn_blocking(|conn| {
                use diesel::migration::MigrationSource;

                let migrations = MIGRATIONS.migrations().unwrap();
                let changes = migrations
                    .iter()
                    .find(|migration| {
                        migration
                            .name()
                            .to_string()
                            .ends_with("_encrypted_sync_changes")
                    })
                    .unwrap();
                Ok(conn
                    .revert_migration(&**changes)
                    .map_err(|error| error.to_string()))
            })
            .await
            .unwrap();
        assert!(
            reverted
                .unwrap_err()
                .contains("encrypted_sync_changes_must_be_uploaded_in_full")
        );

        // A new session from an older client, or from an unused legacy token
        // (enabled for this account), blocks further appends.
        let older = session("older", now);
        crate::database::account_session::create(&mut pool.get().await.unwrap(), &older)
            .await
            .unwrap();
        let put = test::TestRequest::put()
            .uri("/sync/history")
            .set_json(json!({ "revision": revision, "payload": "compacted-again" }));
        assert_eq!(call(put, &current).await.0, 200);
        assert_eq!(call(append(revision + 1, "change"), &current).await.0, 412);
        let (status, read) = call(test::TestRequest::get().uri("/sync/history"), &older).await;
        assert_eq!(
            (status, read["payload"].clone()),
            (200, json!("compacted-again"))
        );

        // Collections stored before the migration keep base revision 0.
        use diesel_async::RunQueryDsl;
        diesel::sql_query(
            "INSERT INTO encrypted_sync (account_id, collection, revision, payload) VALUES ('owner', 'settings', 5, 'old')",
        )
        .execute(&mut pool.get().await.unwrap())
        .await
        .unwrap();
        crate::database::account_session::revoke(
            &mut pool.get().await.unwrap(),
            "owner",
            "older",
            0,
            now,
        )
        .await
        .unwrap();
        let settings = |revision: i64| {
            test::TestRequest::post()
                .uri("/sync/settings/changes")
                .set_json(json!({ "revision": revision, "payload": "settings-change" }))
        };
        let (status, read) = call(test::TestRequest::get().uri("/sync/settings"), &other).await;
        assert_eq!((status, read["revision"].clone()), (200, json!(5)));
        let (_, read) = call(
            test::TestRequest::get().uri("/sync/settings?since=5"),
            &other,
        )
        .await;
        assert_eq!(
            read,
            json!({ "collection": "settings", "revision": 5, "payload": null, "base_revision": 5, "changes": [] })
        );
        assert_eq!(call(settings(5), &current).await.0, 200);
        let (_, read) = call(
            test::TestRequest::get().uri("/sync/settings?since=0"),
            &other,
        )
        .await;
        assert_eq!(
            read,
            json!({ "collection": "settings", "revision": 6, "payload": "old", "base_revision": 5,
                "changes": [{ "revision": 6, "payload": "settings-change" }] })
        );
        assert_eq!(
            call(test::TestRequest::get().uri("/sync/settings"), &other)
                .await
                .0,
            409
        );
    }
}
