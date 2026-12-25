use actix_web::body::MessageBody;
use actix_web::dev::{ServiceFactory, ServiceRequest, ServiceResponse};
use actix_web::{HttpRequest, HttpResponse, Responder, delete, get, post, put, web};
use utoipa_actix_web::scope;

use crate::database::encrypted_sync::{self, SaveResult};
use crate::database::quota::lock_account_generation;
use crate::database::sync_event;
use crate::database::watch_history::MAX_PAGE_SIZE;
use crate::dto::{
    EncryptedSyncCollectionResponse, EncryptedSyncManifest, EncryptedSyncWriteReceipt,
    PutEncryptedSync, SyncCapabilities,
};
use crate::handlers::session::now_ms;
use crate::handlers::user::authenticate_session;
use crate::handlers::user::{PlaintextSyncExempt, auth_middleware};
use crate::handlers::{HandlerError, HandlerResult, ScopedHandler};
use crate::models::{Account, AccountSession};
use crate::sync_notifications::{notify, wait_for_change};
use crate::{WebData, get_db_conn};
use diesel_async::AsyncConnection;

const MEBIBYTE: usize = 1024 * 1024;
const MAX_ENCRYPTED_SYNC_BYTES: usize = 64 * MEBIBYTE;
const MAX_ENCRYPTED_SYNC_ACCOUNT_BYTES: i64 = 128 * 1024 * 1024;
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
            Err(HandlerError::invalid("invalid write_id"))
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
        _ => Err(HandlerError::invalid("unknown encrypted sync collection")),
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
    let documents = encrypted_sync::revisions(&mut conn, &account.id).await?;
    let legacy_data = encrypted_sync::has_legacy_data(&mut conn, &account.id).await?;
    let has_all_migrated_collections = LEGACY_ENCRYPTED_COLLECTIONS.iter().all(|name| {
        documents
            .iter()
            .any(|document| document.collection == *name)
    });
    let has_migrated_playback_speeds = query.playback_speeds_in_settings
        || documents
            .iter()
            .any(|document| document.collection == "playbackSpeeds");
    let legacy_encrypted_data = !(has_all_migrated_collections && has_migrated_playback_speeds)
        && encrypted_sync::get_legacy_encrypted(&mut conn, &account.id)
            .await?
            .is_some();

    Ok(web::Json(EncryptedSyncManifest {
        collections: documents,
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
    let document = encrypted_sync::get_legacy_encrypted(&mut conn, &account.id).await?;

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
    session: AccountSession,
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
        let document = encrypted_sync::get_full(&mut conn, &account.id, &collection).await?;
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
    encrypted_sync::mark_session_reads_changes(&mut conn, &session.id).await?;
    let read = encrypted_sync::read_since(&mut conn, &account.id, &collection, since).await?;
    Ok(web::Json(match read {
        Some(read) => EncryptedSyncCollectionResponse {
            collection,
            revision: read.revision,
            payload: read.payload,
            base_revision: Some(read.base_revision),
            changes: Some(read.changes),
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
    let next_revision = validate_upload(&collection, &form, MAX_ENCRYPTED_SYNC_BYTES)?;
    let now = now_ms();
    let mut conn = get_db_conn!(pool);
    let result = encrypted_sync::save(
        &mut conn,
        &account.id,
        &collection,
        form.revision,
        &form.payload,
        MAX_ENCRYPTED_SYNC_ACCOUNT_BYTES,
        form.activity.as_deref().map(|payload| (payload, now)),
        form.write_id.as_deref().map(|write_id| (write_id, now)),
    )
    .await?;
    finish_upload(&account, collection, next_revision, result)
}

/// Check a full upload or an appended change. Returns the revision it creates.
fn validate_upload(
    collection: &str,
    form: &PutEncryptedSync,
    max_bytes: usize,
) -> HandlerResult<i64> {
    if collection == "playbackSpeeds" {
        return Err(HandlerError::EncryptedSyncReadOnly);
    }
    let activity = form.activity.as_deref();
    if form.payload.len() > collection_limit(collection)?.min(max_bytes)
        || activity.is_some_and(|payload| payload.len() > sync_event::MAX_EVENT_BYTES)
    {
        return Err(HandlerError::EncryptedSyncTooLarge);
    }
    if activity.is_some_and(str::is_empty) {
        return Err(HandlerError::ValidationError);
    }
    validate_write_id(form.write_id.as_deref())?;
    form.revision
        .checked_add(1)
        .filter(|_| form.revision >= 0)
        .ok_or(HandlerError::ValidationError)
}

fn finish_upload(
    account: &Account,
    collection: String,
    revision: i64,
    result: SaveResult,
) -> HandlerResult<web::Json<EncryptedSyncCollectionResponse>> {
    match result {
        SaveResult::Saved => {}
        SaveResult::Conflict => return Err(HandlerError::EncryptedSyncConflict),
        SaveResult::QuotaExceeded => return Err(HandlerError::EncryptedSyncQuotaExceeded),
        SaveResult::FullUploadRequired => {
            return Err(HandlerError::EncryptedSyncFullUploadRequired);
        }
    }

    notify(&account.id, None);
    Ok(web::Json(EncryptedSyncCollectionResponse {
        collection,
        revision,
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
        return Err(HandlerError::invalid(
            "only separate profile collections can be deleted",
        ));
    }
    let mut conn = get_db_conn!(pool);
    let deleted = encrypted_sync::delete(&mut conn, &account.id, &collection).await?;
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
    let next_revision = validate_upload(&collection, &form, MAX_ENCRYPTED_SYNC_CHANGE_BYTES)?;
    if form.payload.is_empty() {
        return Err(HandlerError::ValidationError);
    }
    let now = now_ms();
    let mut conn = get_db_conn!(pool);
    // Only clients that read changes append them. A client whose cache is
    // current may not read the collection before its first append.
    encrypted_sync::mark_session_reads_changes(&mut conn, &session.id).await?;
    let result = encrypted_sync::append_change(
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
    .await?;
    finish_upload(&account, collection, next_revision, result)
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
        .await?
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
    let revisions = encrypted_sync::revisions(&mut conn, owner).await?;
    let events = sync_event::event_ids(&mut conn, owner, device, now_ms()).await?;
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
    let mut waiter = wait_for_change(&account.id, &session.device_id);
    let mut cursor = change_cursor(&pool, &account.id, &session.device_id).await?;
    if cursor == query.since {
        let timeout = std::time::Duration::from_secs(25);
        let _ = actix_web::rt::time::timeout(timeout, &mut waiter.changed).await;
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
        now_ms(),
    )
    .await?;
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
    let now = now_ms();
    let mut conn = get_db_conn!(pool);
    conn.transaction::<_, diesel::result::Error, _>(async |conn| {
        // Serialize recipient validation and queue updates with session revocation.
        if !lock_account_generation(conn, &account.id, account.session_generation).await? {
            return Err(diesel::result::Error::NotFound);
        }
        let sessions = crate::database::account_session::list_active(
            conn,
            &account.id,
            account.session_generation,
            now_ms(),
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
    sync_event::acknowledge(&mut conn, &account.id, &session.device_id, &event).await?;
    notify(&account.id, Some(&session.device_id));
    Ok(HttpResponse::NoContent().finish())
}

#[cfg(test)]
mod tests {
    use actix_web::test::TestRequest;
    use diesel_async::SimpleAsyncConnection;
    use serde_json::{Value, json};

    use super::{SCOPED_COLLECTIONS, collection_limit, now_ms};
    use crate::database::{
        account_session,
        encrypted_sync::{self, MAX_COLLECTION_CHANGES},
        sync_event,
    };
    use crate::models::{AccountSession, EncryptedSync};
    use crate::test_support::{client, pool, session, sign_in};

    #[test]
    fn separate_profile_collections_have_their_base_limits() {
        for base in SCOPED_COLLECTIONS {
            assert_eq!(
                collection_limit(&format!("{base}.6162")).unwrap(),
                collection_limit(base).unwrap(),
                "{base}"
            );
        }
        let longest = format!("history.{}", "ab".repeat(64));
        assert!(collection_limit(&longest).is_ok());
        for invalid in [
            "unknown",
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

    fn get(path: &str) -> TestRequest {
        TestRequest::get().uri(&format!("/v1/encrypted_sync{path}"))
    }

    fn put(collection: &str, body: Value) -> TestRequest {
        TestRequest::put()
            .uri(&format!("/v1/encrypted_sync/{collection}"))
            .set_json(body)
    }

    fn post(path: &str, body: Value) -> TestRequest {
        TestRequest::post()
            .uri(&format!("/v1/encrypted_sync/{path}"))
            .set_json(body)
    }

    fn delete(path: &str) -> TestRequest {
        TestRequest::delete().uri(&format!("/v1/encrypted_sync/{path}"))
    }

    #[actix_web::test]
    async fn deleting_a_separate_profile_collection_keeps_the_shared_ones() {
        let pool = pool("").await;
        let token = &sign_in(&pool, &session("current", now_ms())).await;
        let call = client(pool).await;
        for collection in ["history", "history.6162"] {
            let upload = put(
                collection,
                json!({ "revision": 0, "payload": "ciphertext" }),
            );
            assert_eq!(call(upload, token).await.0, 200);
        }

        for (collection, status) in [
            // Shared collections belong to every profile, so they cannot be deleted.
            ("history", 400),
            ("settings", 400),
            ("history.6162", 204),
            // Deleting it again succeeds, as a retry after a lost reply would.
            ("history.6162", 204),
        ] {
            assert_eq!(call(delete(collection), token).await.0, status);
        }

        assert_eq!(
            call(get(""), token).await.1["collections"],
            json!([{ "collection": "history", "revision": 1 }])
        );
    }

    #[actix_web::test]
    async fn named_uploads_leave_receipts_until_their_collection_is_deleted() {
        let pool = pool("").await;
        let token = &sign_in(&pool, &session("current", now_ms())).await;
        let call = client(pool).await;
        let upload = |collection: &str, revision: i64, write_id: &str| {
            put(
                collection,
                json!({ "revision": revision, "payload": "ciphertext", "write_id": write_id }),
            )
        };
        let receipt =
            |collection: &str, write_id: &str| get(&format!("/{collection}/writes/{write_id}"));

        let first = "first-upload-0001";
        let lost = "conflicting-upload";
        let profile = "profile-upload-01";
        assert_eq!(call(upload("history", 0, first), token).await.0, 200);
        // A rejected upload leaves no receipt.
        assert_eq!(call(upload("history", 0, lost), token).await.0, 409);
        assert_eq!(call(upload("history.6162", 0, profile), token).await.0, 200);
        assert_eq!(call(upload("history", 1, "short"), token).await.0, 400);

        assert_eq!(
            call(receipt("history", first), token).await.1,
            json!({ "revision": 1 })
        );
        for (collection, write_id) in [("history", lost), ("settings", first)] {
            assert_eq!(call(receipt(collection, write_id), token).await.0, 404);
        }

        assert_eq!(call(delete("history.6162"), token).await.0, 204);
        assert_eq!(call(receipt("history.6162", profile), token).await.0, 404);
    }

    #[actix_web::test]
    async fn old_and_new_clients_can_alternate_collection_writes_without_losing_activity() {
        let pool = pool("").await;
        let token = &sign_in(&pool, &session("current", now_ms())).await;
        let call = client(pool.clone()).await;
        let empty_activity = json!({ "revision": 0, "payload": "ciphertext", "activity": "" });
        assert_eq!(call(put("settings", empty_activity), token).await.0, 400);
        for (revision, payload, activity) in [
            (0, "old-client-first", None),
            (1, "new-client", Some("encrypted-activity")),
            (2, "old-client-again", None),
        ] {
            let mut body = json!({ "revision": revision, "payload": payload });
            if let Some(activity) = activity {
                body["activity"] = activity.into();
            }
            assert_eq!(
                call(put("settings", body), token).await.1,
                json!({ "collection": "settings", "revision": revision + 1, "payload": null })
            );
            assert_eq!(
                call(get("/settings"), token).await.1,
                json!({ "collection": "settings", "revision": revision + 1, "payload": payload })
            );
            assert_eq!(
                call(get(""), token).await.1,
                json!({
                    "collections": [{ "collection": "settings", "revision": revision + 1 }],
                    "legacy_data": false,
                    "legacy_encrypted_data": false,
                })
            );
            let mut conn = pool.get().await.unwrap();
            let events = sync_event::list(&mut conn, "owner", "", "", now_ms())
                .await
                .unwrap();
            assert_eq!(events.len(), usize::from(revision > 0));
            if revision > 0 {
                assert_eq!(events[0].payload, "encrypted-activity");
            }
        }
    }

    #[actix_web::test]
    async fn deleting_migrated_playback_speeds_does_not_restart_legacy_migration() {
        let pool = pool(
            "INSERT INTO encrypted_sync_single_document (account_id, revision, payload)
               VALUES ('owner', 1, 'legacy-ciphertext');",
        )
        .await;
        let token = &sign_in(&pool, &session("current", now_ms())).await;
        let call = client(pool.clone()).await;
        // Incomplete migrations must still expose the original document.
        let (_, manifest) = call(get(""), token).await;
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
            let upload = put(
                collection,
                json!({ "revision": 0, "payload": "ciphertext" }),
            );
            assert_eq!(call(upload, token).await.0, 200);
            // Even an existing settings ciphertext cannot prove that speeds
            // were migrated: the user may have excluded that setting.
            let (_, manifest) = call(get(""), token).await;
            assert_eq!(manifest["legacy_encrypted_data"], true);
        }
        // A collection saved before it became read-only is still readable.
        encrypted_sync::create(
            &mut pool.get().await.unwrap(),
            &EncryptedSync {
                account_id: "owner".into(),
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
                conn.batch_execute(
                    "DELETE FROM encrypted_sync WHERE collection = 'playbackSpeeds';",
                )
                .await
                .unwrap();
            }
            let (_, manifest) = call(get(""), token).await;
            assert_eq!(manifest["legacy_data"], false);
            assert_eq!(manifest["legacy_encrypted_data"], deleted);
            let (_, manifest) = call(get("?playback_speeds_in_settings=true"), token).await;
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
        let (_, collection) = call(get("/playbackSpeeds"), token).await;
        assert_eq!(collection["revision"], 0);
        assert!(collection["payload"].is_null());

        // The legacy document stays readable for older clients.
        let (_, legacy) = call(get("/legacy"), token).await;
        assert_eq!(legacy["payload"], "legacy-ciphertext");
    }

    #[actix_web::test]
    async fn device_endpoints_restrict_delivery_and_acknowledgment_to_the_target_account_and_device()
     {
        let pool = pool("").await;
        let now = now_ms();
        let sender = &sign_in(&pool, &session("sender", now)).await;
        let recipient = &sign_in(&pool, &session("recipient", now)).await;
        let other_account = AccountSession {
            account_id: "other".into(),
            device_id: "recipient".into(),
            ..session("other-account", now)
        };
        let other_account = &sign_in(&pool, &other_account).await;
        let call = client(pool.clone()).await;
        let send = |target: &str, payload: &str| {
            post("events", json!({ "recipient": target, "payload": payload }))
        };

        let (_, before) = call(get("/changes"), recipient).await;
        for (target, status) in [("missing", 404), ("sender", 400), ("recipient", 204)] {
            assert_eq!(
                call(send(target, "encrypted-video"), sender).await.0,
                status
            );
        }
        let (_, after) = call(get("/changes"), recipient).await;
        assert_ne!(before["cursor"], after["cursor"]);
        let (_, messages) = call(get("/events"), recipient).await;
        assert_eq!(messages.as_array().unwrap().len(), 1);
        assert_eq!(messages[0]["payload"], "encrypted-video");

        let acknowledge = format!("events/{}", messages[0]["id"].as_str().unwrap());
        for token in [sender, other_account] {
            assert_eq!(call(get("/events"), token).await.1, json!([]));
            assert_eq!(call(delete(&acknowledge), token).await.0, 204);
        }
        assert_eq!(call(get("/events"), recipient).await.1, messages);
        assert_eq!(call(delete(&acknowledge), recipient).await.0, 204);
        assert_eq!(call(get("/events"), recipient).await.1, json!([]));

        // Simulate a revocation becoming visible as the send acquires its account lock.
        // Validation before that lock incorrectly accepts the now-revoked recipient.
        #[cfg(feature = "sqlite")]
        {
            pool.get()
                .await
                .unwrap()
                .batch_execute(
                    "CREATE TRIGGER revoke_recipient_on_lock BEFORE UPDATE ON account
                     WHEN NEW.id = 'owner' BEGIN
                     UPDATE account_session SET revoked_at = 1 WHERE id = 'recipient';
                     END;",
                )
                .await
                .unwrap();
            let request = send("recipient", "must not be queued");
            assert_eq!(call(request, sender).await.0, 404);
            assert_eq!(call(get("/events"), recipient).await.1, json!([]));
        }
    }

    #[actix_web::test]
    async fn appended_changes_are_read_incrementally_and_hidden_from_full_readers() {
        let pool = pool("").await;
        let now = now_ms();
        let current = &sign_in(&pool, &session("current", now)).await;
        let other = &sign_in(&pool, &session("other", now)).await;
        let call = client(pool.clone()).await;
        let append = |revision: i64, payload: &str| {
            post(
                "history/changes",
                json!({ "revision": revision, "payload": payload }),
            )
        };

        // A collection must be uploaded in full before changes can follow it.
        assert_eq!(call(append(1, "change"), current).await.0, 412);
        let upload = put("history", json!({ "revision": 0, "payload": "base" }));
        assert_eq!(call(upload, current).await.0, 200);

        // `other` has only read full collections, so it could miss a change.
        assert_eq!(call(append(1, "change-2"), current).await.0, 412);
        assert_eq!(
            call(get("/history?since=0"), other).await,
            (
                200,
                json!({ "collection": "history", "revision": 1, "payload": "base", "base_revision": 1, "changes": [] })
            )
        );

        assert_eq!(call(append(-1, "change-2"), current).await.0, 400);
        assert_eq!(call(append(0, "change-2"), current).await.0, 409);
        assert_eq!(call(append(2, "change-2"), current).await.0, 409);
        let (status, saved) = call(append(1, "change-2"), current).await;
        assert_eq!((status, saved["revision"].clone()), (200, json!(2)));
        assert_eq!(call(append(2, "change-3"), current).await.0, 200);

        assert_eq!(
            call(get("/history?since=2"), other).await.1,
            json!({ "collection": "history", "revision": 3, "payload": null, "base_revision": 1,
                "changes": [{ "revision": 3, "payload": "change-3" }] })
        );
        let (_, read) = call(get("/history?since=0"), other).await;
        assert_eq!(read["payload"], "base");
        assert_eq!(read["changes"].as_array().unwrap().len(), 2);
        // A revision the log does not cover returns the full collection.
        let (_, read) = call(get("/history?since=9"), other).await;
        assert_eq!(read["payload"], "base");

        // Older clients would upload a payload without the appended changes.
        assert_eq!(call(get("/history"), other).await.0, 409);

        // A full upload replaces the log.
        let upload = put("history", json!({ "revision": 3, "payload": "compacted" }));
        assert_eq!(call(upload, current).await.0, 200);
        assert_eq!(
            call(get("/history"), other).await,
            (
                200,
                json!({ "collection": "history", "revision": 4, "payload": "compacted" })
            )
        );
        let (_, read) = call(get("/history?since=3"), other).await;
        assert_eq!(read["payload"], "compacted");
        assert_eq!(read["changes"], json!([]));

        // A long log requires another full upload.
        for revision in 4..4 + MAX_COLLECTION_CHANGES {
            assert_eq!(call(append(revision, "change"), current).await.0, 200);
        }
        let revision = 4 + MAX_COLLECTION_CHANGES;
        assert_eq!(call(append(revision, "change"), current).await.0, 412);

        // Rolling back would leave the base payload at the newer revision.
        #[cfg(feature = "sqlite")]
        {
            let reverted = pool
                .get()
                .await
                .unwrap()
                .spawn_blocking(|conn| {
                    use diesel::migration::MigrationSource;
                    use diesel_migrations::MigrationHarness;

                    let migrations = crate::MIGRATIONS.migrations().unwrap();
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
        }

        // A new session from an older client, or from an unused legacy token
        // (enabled for this account), blocks further appends.
        let older = &sign_in(&pool, &session("older", now)).await;
        let upload = put(
            "history",
            json!({ "revision": revision, "payload": "compacted-again" }),
        );
        assert_eq!(call(upload, current).await.0, 200);
        assert_eq!(call(append(revision + 1, "change"), current).await.0, 412);
        let (status, read) = call(get("/history"), older).await;
        assert_eq!(
            (status, read["payload"].clone()),
            (200, json!("compacted-again"))
        );

        // Collections stored before the migration keep base revision 0.
        {
            let mut conn = pool.get().await.unwrap();
            conn.batch_execute(
                "INSERT INTO encrypted_sync (account_id, collection, revision, payload) VALUES ('owner', 'settings', 5, 'old');",
            )
            .await
            .unwrap();
            account_session::revoke(&mut conn, "owner", "older", 0, now)
                .await
                .unwrap();
        }
        let (status, read) = call(get("/settings"), other).await;
        assert_eq!((status, read["revision"].clone()), (200, json!(5)));
        assert_eq!(
            call(get("/settings?since=5"), other).await.1,
            json!({ "collection": "settings", "revision": 5, "payload": null, "base_revision": 5, "changes": [] })
        );
        let change = post(
            "settings/changes",
            json!({ "revision": 5, "payload": "settings-change" }),
        );
        assert_eq!(call(change, current).await.0, 200);
        assert_eq!(
            call(get("/settings?since=0"), other).await.1,
            json!({ "collection": "settings", "revision": 6, "payload": "old", "base_revision": 5,
                "changes": [{ "revision": 6, "payload": "settings-change" }] })
        );
        assert_eq!(call(get("/settings"), other).await.0, 409);
    }
}
