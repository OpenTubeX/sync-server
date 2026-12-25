use diesel::prelude::*;
use diesel_async::{AsyncConnection, RunQueryDsl};

use crate::DbConnection;
use crate::database::DbError;
use crate::database::quota::lock_account;
use crate::dto::{EncryptedSyncChange, EncryptedSyncCollectionRevision};
use crate::models::EncryptedSync;
use crate::schema::encrypted_sync::dsl::{
    account_id, base_revision, collection, encrypted_sync, payload as encrypted_payload,
    revision as encrypted_revision,
};
use crate::schema::{encrypted_sync_change, encrypted_sync_write};

/// Appends allowed before a client must upload the full collection again.
pub const MAX_COLLECTION_CHANGES: i64 = 64;
/// A change log may grow to the size of its collection, but small collections
/// may still collect this many bytes before a full upload is required.
const MIN_CHANGE_LOG_BYTES: i64 = 1024 * 1024;
/// Sessions idle this long no longer keep appends disabled. If such a device
/// returns, its activity blocks appends again, and its full reads fail until
/// another device uploads the full collection.
const APPEND_BLOCKER_IDLE_MS: i64 = 30 * 24 * 60 * 60 * 1000;
/// How long the server keeps the receipt of a named upload.
pub const WRITE_RECEIPT_RETENTION_MS: i64 = 90 * 24 * 60 * 60 * 1000;

#[derive(Debug, PartialEq, Eq)]
pub enum SaveResult {
    Saved,
    Conflict,
    QuotaExceeded,
    /// Changes cannot be appended; the client must upload the full collection.
    FullUploadRequired,
}

/// Collections stored before change logs existed keep `base_revision` 0,
/// because filling it in would rewrite each row. They have no changes yet.
fn base_or_revision(base: i64, revision: i64) -> i64 {
    if base == 0 { revision } else { base }
}

/// The revision of an `encrypted_sync` row's collection. Appends leave the
/// row alone, because SQLite reads, and often rewrites, a row's whole payload
/// to update any of its columns, so its own revision is that of its payload.
/// Select it with the row, so PostgreSQL reads both at the same snapshot.
macro_rules! latest_revision {
    () => {
        "COALESCE((SELECT MAX(change.revision) FROM encrypted_sync_change change \
         WHERE change.account_id = encrypted_sync.account_id AND change.collection = encrypted_sync.collection \
         AND change.revision > encrypted_sync.revision), encrypted_sync.revision)"
    };
}

#[derive(QueryableByName)]
struct CollectionHead {
    /// The revision of the stored payload.
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    stored_revision: i64,
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    base: i64,
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    revision: i64,
}

#[derive(QueryableByName)]
struct FullCollection {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    stored_revision: i64,
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    base: i64,
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    revision: i64,
    #[diesel(sql_type = diesel::sql_types::Text)]
    payload: String,
}

async fn get_head(
    conn: &mut DbConnection,
    owner_id: &str,
    collection_name: &str,
) -> Result<Option<CollectionHead>, DbError> {
    diesel::sql_query(concat!(
        "SELECT revision AS stored_revision, base_revision AS base, ",
        latest_revision!(),
        " AS revision FROM encrypted_sync WHERE account_id = $1 AND collection = $2",
    ))
    .bind::<diesel::sql_types::Text, _>(owner_id)
    .bind::<diesel::sql_types::Text, _>(collection_name)
    .get_result(conn)
    .await
    .optional()
}

/// A collection read for a client that may already hold an older revision.
#[derive(Debug, PartialEq, Eq)]
pub struct CollectionRead {
    pub revision: i64,
    pub base_revision: i64,
    /// Omitted when the caller's revision is covered by `changes`.
    pub payload: Option<String>,
    /// Changes after the returned payload or the caller's revision, in order.
    pub changes: Vec<EncryptedSyncChange>,
}

#[derive(QueryableByName)]
pub struct LegacyEncryptedSync {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    pub revision: i64,
    #[diesel(sql_type = diesel::sql_types::Text)]
    pub payload: String,
}

#[derive(QueryableByName)]
struct StoredCollection {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    revision: i64,
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    bytes: i64,
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    change_bytes: i64,
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    changes: i64,
}

#[derive(QueryableByName)]
struct StoredBytes {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    bytes: i64,
}

async fn get_stored_collection(
    conn: &mut DbConnection,
    owner_id: &str,
    collection_name: &str,
) -> Result<Option<StoredCollection>, DbError> {
    diesel::sql_query(concat!(
        "SELECT ",
        latest_revision!(),
        " AS revision, \
         CAST(OCTET_LENGTH(payload) AS BIGINT) AS bytes, \
         CAST((SELECT COALESCE(SUM(OCTET_LENGTH(change.payload)), 0) FROM encrypted_sync_change change \
           WHERE change.account_id = encrypted_sync.account_id AND change.collection = encrypted_sync.collection) AS BIGINT) AS change_bytes, \
         CAST((SELECT COUNT(*) FROM encrypted_sync_change change \
           WHERE change.account_id = encrypted_sync.account_id AND change.collection = encrypted_sync.collection) AS BIGINT) AS changes \
         FROM encrypted_sync WHERE account_id = $1 AND collection = $2",
    ))
    .bind::<diesel::sql_types::Text, _>(owner_id)
    .bind::<diesel::sql_types::Text, _>(collection_name)
    .get_result(conn)
    .await
    .optional()
}

async fn get_stored_bytes(conn: &mut DbConnection, owner_id: &str) -> Result<i64, DbError> {
    diesel::sql_query(
        "SELECT CAST(COALESCE((SELECT SUM(OCTET_LENGTH(payload)) FROM encrypted_sync WHERE account_id = $1), 0) \
         + COALESCE((SELECT SUM(OCTET_LENGTH(payload)) FROM encrypted_sync_change WHERE account_id = $1), 0) AS BIGINT) AS bytes",
    )
    .bind::<diesel::sql_types::Text, _>(owner_id)
    .get_result::<StoredBytes>(conn)
    .await
    .map(|result| result.bytes)
}

fn exceeds_storage_quota(
    stored_bytes: i64,
    previous_bytes: i64,
    new_bytes: usize,
    max_bytes: i64,
) -> bool {
    stored_bytes - previous_bytes + new_bytes as i64 > max_bytes
}

pub async fn exists(conn: &mut DbConnection, owner_id: &str) -> Result<bool, DbError> {
    use diesel::dsl::exists as query_exists;

    if diesel::select(query_exists(encrypted_sync.filter(account_id.eq(owner_id))))
        .get_result(conn)
        .await?
    {
        return Ok(true);
    }

    Ok(get_legacy_encrypted(conn, owner_id).await?.is_some())
}

pub async fn get_legacy_encrypted(
    conn: &mut DbConnection,
    owner_id: &str,
) -> Result<Option<LegacyEncryptedSync>, DbError> {
    diesel::sql_query(
        "SELECT revision, payload FROM encrypted_sync_single_document WHERE account_id = $1",
    )
    .bind::<diesel::sql_types::Text, _>(owner_id)
    .get_result(conn)
    .await
    .optional()
}

pub async fn create(conn: &mut DbConnection, document: &EncryptedSync) -> Result<(), DbError> {
    diesel::insert_into(encrypted_sync)
        .values((document, base_revision.eq(document.revision)))
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn revisions(
    conn: &mut DbConnection,
    owner: &str,
) -> Result<Vec<EncryptedSyncCollectionRevision>, DbError> {
    diesel::sql_query(concat!(
        "SELECT collection, ",
        latest_revision!(),
        " AS revision FROM encrypted_sync WHERE account_id = $1 ORDER BY collection",
    ))
    .bind::<diesel::sql_types::Text, _>(owner)
    .load(conn)
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn save(
    conn: &mut DbConnection,
    owner_id: &str,
    collection_name: &str,
    expected_revision: i64,
    new_payload: &str,
    max_account_bytes: i64,
    activity: Option<(&str, i64)>,
    write: Option<(&str, i64)>,
) -> Result<SaveResult, DbError> {
    conn.transaction(async |conn| {
        lock_account(conn, owner_id).await?;

        let existing = get_stored_collection(conn, owner_id, collection_name).await?;
        if existing
            .as_ref()
            .map_or(expected_revision != 0, |document| {
                document.revision != expected_revision
            })
        {
            return Ok(SaveResult::Conflict);
        }

        let stored_bytes = get_stored_bytes(conn, owner_id).await?;
        let previous_bytes = existing
            .as_ref()
            .map_or(0, |document| document.bytes + document.change_bytes);
        if exceeds_storage_quota(
            stored_bytes,
            previous_bytes,
            new_payload.len(),
            max_account_bytes,
        ) {
            return Ok(SaveResult::QuotaExceeded);
        }

        if existing.is_some() {
            diesel::update(
                encrypted_sync
                    .filter(account_id.eq(owner_id))
                    .filter(collection.eq(collection_name)),
            )
            .set((
                encrypted_revision.eq(expected_revision + 1),
                base_revision.eq(expected_revision + 1),
                encrypted_payload.eq(new_payload),
            ))
            .execute(conn)
            .await?;
            // The full payload includes every appended change.
            diesel::delete(
                encrypted_sync_change::table
                    .filter(encrypted_sync_change::account_id.eq(owner_id))
                    .filter(encrypted_sync_change::collection.eq(collection_name)),
            )
            .execute(conn)
            .await?;
        } else {
            create(
                conn,
                &EncryptedSync {
                    account_id: owner_id.to_owned(),
                    collection: collection_name.to_owned(),
                    revision: 1,
                    payload: new_payload.to_owned(),
                },
            )
            .await?;
            clear_legacy_collection(conn, owner_id, collection_name).await?;
        }

        if let Some((payload, now)) = activity {
            crate::database::sync_event::append(conn, owner_id, "", payload, now).await?;
        }
        if let Some((write_id, now)) = write {
            record_write(
                conn,
                owner_id,
                collection_name,
                write_id,
                expected_revision + 1,
                now,
            )
            .await?;
        }
        Ok(SaveResult::Saved)
    })
    .await
}

/// Record that the upload named `write_id` created `new_revision`, and drop
/// the account's expired receipts.
async fn record_write(
    conn: &mut DbConnection,
    owner_id: &str,
    collection_name: &str,
    write_id: &str,
    new_revision: i64,
    now: i64,
) -> Result<(), DbError> {
    diesel::delete(
        encrypted_sync_write::table
            .filter(encrypted_sync_write::account_id.eq(owner_id))
            .filter(encrypted_sync_write::created_at.lt(now - WRITE_RECEIPT_RETENTION_MS)),
    )
    .execute(conn)
    .await?;
    // A client that reuses a name keeps its first receipt.
    diesel::insert_into(encrypted_sync_write::table)
        .values((
            encrypted_sync_write::account_id.eq(owner_id),
            encrypted_sync_write::collection.eq(collection_name),
            encrypted_sync_write::id.eq(write_id),
            encrypted_sync_write::revision.eq(new_revision),
            encrypted_sync_write::created_at.eq(now),
        ))
        .on_conflict_do_nothing()
        .execute(conn)
        .await?;
    Ok(())
}

/// The revision that the upload named `write_id` created, if the server saved it.
pub async fn find_write(
    conn: &mut DbConnection,
    owner_id: &str,
    collection_name: &str,
    write_id: &str,
) -> Result<Option<i64>, DbError> {
    encrypted_sync_write::table
        .filter(encrypted_sync_write::account_id.eq(owner_id))
        .filter(encrypted_sync_write::collection.eq(collection_name))
        .filter(encrypted_sync_write::id.eq(write_id))
        .select(encrypted_sync_write::revision)
        .first(conn)
        .await
        .optional()
}

/// Delete a collection. Its appended changes and receipts go with it. Returns
/// whether it existed.
pub async fn delete(
    conn: &mut DbConnection,
    owner_id: &str,
    collection_name: &str,
) -> Result<bool, DbError> {
    let deleted = diesel::delete(
        encrypted_sync
            .filter(account_id.eq(owner_id))
            .filter(collection.eq(collection_name)),
    )
    .execute(conn)
    .await?;
    Ok(deleted > 0)
}

/// Read a collection for a client holding revision `since`. When the change log
/// covers that revision, only the later changes are returned. Otherwise the
/// full payload is returned with every change appended after it.
pub async fn read_since(
    conn: &mut DbConnection,
    owner_id: &str,
    collection_name: &str,
    since: i64,
) -> Result<Option<CollectionRead>, DbError> {
    // PostgreSQL reads each statement at its own snapshot, so a concurrent full
    // upload can clear the change log between them. Retry inconsistent reads.
    for _ in 0..3 {
        let read = conn
            .transaction(async |conn| {
                let Some(CollectionHead {
                    stored_revision,
                    base,
                    revision,
                }) = get_head(conn, owner_id, collection_name).await?
                else {
                    return Ok(Some(None));
                };
                let base = base_or_revision(base, stored_revision);
                let incremental = since >= base && since <= revision;
                let payload = if incremental {
                    None
                } else {
                    Some(
                        encrypted_sync
                            .filter(account_id.eq(owner_id).and(collection.eq(collection_name)))
                            .filter(encrypted_revision.eq(stored_revision))
                            .select(encrypted_payload)
                            .first::<String>(conn)
                            .await
                            .optional()?,
                    )
                };
                let first = if incremental { since } else { base };
                let changes: Vec<EncryptedSyncChange> = encrypted_sync_change::table
                    .filter(encrypted_sync_change::account_id.eq(owner_id))
                    .filter(encrypted_sync_change::collection.eq(collection_name))
                    .filter(encrypted_sync_change::revision.gt(first))
                    .filter(encrypted_sync_change::revision.le(revision))
                    .order(encrypted_sync_change::revision.asc())
                    .select((
                        encrypted_sync_change::revision,
                        encrypted_sync_change::payload,
                    ))
                    .load(conn)
                    .await?;
                let contiguous = changes
                    .iter()
                    .map(|change| change.revision)
                    .eq((first + 1)..=revision);
                Ok::<_, DbError>(match (payload, contiguous) {
                    (Some(None), _) | (_, false) => None,
                    (payload, true) => Some(Some(CollectionRead {
                        revision,
                        base_revision: base,
                        payload: payload.flatten(),
                        changes,
                    })),
                })
            })
            .await?;
        if let Some(read) = read {
            return Ok(read);
        }
    }
    Err(diesel::result::Error::RollbackTransaction)
}

/// The revision, base revision and full payload, read together so a concurrent
/// upload cannot pair an older payload with a newer revision.
pub async fn get_full(
    conn: &mut DbConnection,
    owner_id: &str,
    collection_name: &str,
) -> Result<Option<(i64, i64, String)>, DbError> {
    Ok(diesel::sql_query(concat!(
        "SELECT revision AS stored_revision, base_revision AS base, payload, ",
        latest_revision!(),
        " AS revision FROM encrypted_sync WHERE account_id = $1 AND collection = $2",
    ))
    .bind::<diesel::sql_types::Text, _>(owner_id)
    .bind::<diesel::sql_types::Text, _>(collection_name)
    .get_result::<FullCollection>(conn)
    .await
    .optional()?
    .map(|row| {
        (
            row.revision,
            base_or_revision(row.base, row.stored_revision),
            row.payload,
        )
    }))
}

/// Record that a session reads appended changes. Appends stay disabled while
/// any recently active session of the account has not.
pub async fn mark_session_reads_changes(
    conn: &mut DbConnection,
    session_id: &str,
) -> Result<(), DbError> {
    use crate::schema::account_session::dsl::{account_session, id, reads_collection_changes};

    let marked: Option<bool> = account_session
        .find(session_id)
        .select(reads_collection_changes)
        .first(conn)
        .await
        .optional()?;
    // Avoid a write, and with SQLite a write lock, on every read.
    if marked == Some(false) {
        diesel::update(account_session.filter(id.eq(session_id)))
            .set(reads_collection_changes.eq(true))
            .execute(conn)
            .await?;
    }
    Ok(())
}

/// Call while holding the account lock, so a concurrent password change cannot
/// replace the sessions between this check and the append.
async fn all_sessions_read_changes(
    conn: &mut DbConnection,
    owner_id: &str,
    now: i64,
) -> Result<bool, DbError> {
    use crate::schema::account;
    use crate::schema::account_session::dsl::{
        account_id as session_account_id, account_session, expires_at, generation, last_active_at,
        reads_collection_changes, revoked_at,
    };
    use diesel::dsl::exists;

    // An unused legacy token creates its session on first use, like a new
    // login. Until then, its reads without `since` fail instead of going stale.
    let session_generation: i64 = account::table
        .find(owner_id)
        .select(account::session_generation)
        .first(conn)
        .await?;
    // Provisional pairing sessions count too, as the paired device may be older.
    let blocked: bool = diesel::select(exists(
        account_session
            .filter(session_account_id.eq(owner_id))
            .filter(generation.eq(session_generation))
            .filter(expires_at.gt(now))
            .filter(revoked_at.is_null())
            .filter(last_active_at.gt(now.saturating_sub(APPEND_BLOCKER_IDLE_MS)))
            .filter(reads_collection_changes.eq(false)),
    ))
    .get_result(conn)
    .await?;
    Ok(!blocked)
}

/// Append one encrypted change to a collection at `expected_revision`.
#[allow(clippy::too_many_arguments)]
pub async fn append_change(
    conn: &mut DbConnection,
    owner_id: &str,
    collection_name: &str,
    expected_revision: i64,
    new_payload: &str,
    max_account_bytes: i64,
    activity: Option<(&str, i64)>,
    now: i64,
    write_id: Option<&str>,
) -> Result<SaveResult, DbError> {
    // Most accounts still have a session that cannot read changes. Answer those
    // without the account lock, which takes the SQLite write lock. Stale
    // revisions still get their conflict below, and the checks repeat under
    // the lock.
    let revision = get_head(conn, owner_id, collection_name)
        .await?
        .map(|head| head.revision);
    if revision == Some(expected_revision)
        && !all_sessions_read_changes(conn, owner_id, now).await?
    {
        return Ok(SaveResult::FullUploadRequired);
    }
    conn.transaction(async |conn| {
        lock_account(conn, owner_id).await?;

        let Some(existing) = get_stored_collection(conn, owner_id, collection_name).await? else {
            return Ok(SaveResult::FullUploadRequired);
        };
        if existing.revision != expected_revision {
            return Ok(SaveResult::Conflict);
        }
        if existing.changes >= MAX_COLLECTION_CHANGES
            || existing.change_bytes + new_payload.len() as i64
                > existing.bytes.max(MIN_CHANGE_LOG_BYTES)
            || !all_sessions_read_changes(conn, owner_id, now).await?
        {
            return Ok(SaveResult::FullUploadRequired);
        }
        let stored_bytes = get_stored_bytes(conn, owner_id).await?;
        if exceeds_storage_quota(stored_bytes, 0, new_payload.len(), max_account_bytes) {
            return Ok(SaveResult::QuotaExceeded);
        }

        diesel::insert_into(encrypted_sync_change::table)
            .values((
                encrypted_sync_change::account_id.eq(owner_id),
                encrypted_sync_change::collection.eq(collection_name),
                encrypted_sync_change::revision.eq(expected_revision + 1),
                encrypted_sync_change::payload.eq(new_payload),
            ))
            .execute(conn)
            .await?;
        // The collection row keeps the revision and base of its payload; see
        // `latest_revision`.

        if let Some((payload, now)) = activity {
            crate::database::sync_event::append(conn, owner_id, "", payload, now).await?;
        }
        if let Some(write_id) = write_id {
            record_write(
                conn,
                owner_id,
                collection_name,
                write_id,
                expected_revision + 1,
                now,
            )
            .await?;
        }
        Ok(SaveResult::Saved)
    })
    .await
}

/// Remove a collection's account-linked plaintext data only after the matching
/// ciphertext has been stored. Shared channel/video metadata may remain for
/// other users, but is no longer associated with this account.
pub async fn clear_legacy_collection(
    conn: &mut DbConnection,
    owner_id: &str,
    collection_name: &str,
) -> Result<(), DbError> {
    use crate::schema::{
        playlist, playlist_bookmark, playlist_video_member, subscription, subscription_group,
        watch_history,
    };

    match collection_name {
        "subscriptions" => {
            diesel::delete(subscription::table.filter(subscription::account_id.eq(owner_id)))
                .execute(conn)
                .await?;
        }
        "playlists" => {
            // Early SQLite servers did not enforce foreign keys, so members
            // can outlive their playlist.
            diesel::delete(
                playlist_video_member::table.filter(playlist_video_member::account_id.eq(owner_id)),
            )
            .execute(conn)
            .await?;
            diesel::delete(playlist::table.filter(playlist::account_id.eq(owner_id)))
                .execute(conn)
                .await?;
        }
        "history" => {
            diesel::delete(watch_history::table.filter(watch_history::account_id.eq(owner_id)))
                .execute(conn)
                .await?;
        }
        "profiles" => {
            diesel::delete(
                subscription_group::table.filter(subscription_group::account_id.eq(owner_id)),
            )
            .execute(conn)
            .await?;
        }
        "playlistBookmarks" => {
            diesel::delete(
                playlist_bookmark::table.filter(playlist_bookmark::account_id.eq(owner_id)),
            )
            .execute(conn)
            .await?;
        }
        _ => {}
    }
    Ok(())
}

pub async fn has_legacy_data(conn: &mut DbConnection, owner_id: &str) -> Result<bool, DbError> {
    use crate::schema::{
        playlist, playlist_bookmark, playlist_video_member, subscription, subscription_group,
        watch_history,
    };
    use diesel::dsl::exists;

    diesel::select(
        exists(subscription::table.filter(subscription::account_id.eq(owner_id)))
            .or(exists(
                playlist::table.filter(playlist::account_id.eq(owner_id)),
            ))
            .or(exists(
                playlist_video_member::table.filter(playlist_video_member::account_id.eq(owner_id)),
            ))
            .or(exists(
                playlist_bookmark::table.filter(playlist_bookmark::account_id.eq(owner_id)),
            ))
            .or(exists(
                watch_history::table.filter(watch_history::account_id.eq(owner_id)),
            ))
            .or(exists(
                subscription_group::table.filter(subscription_group::account_id.eq(owner_id)),
            )),
    )
    .get_result(conn)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::account_session;
    use crate::models::AccountSession;
    use crate::test_support::{connection, session};

    async fn store_history(conn: &mut DbConnection, payload: &str) {
        let document = EncryptedSync {
            account_id: "owner".to_owned(),
            collection: "history".to_owned(),
            revision: 1,
            payload: payload.to_owned(),
        };
        create(conn, &document).await.unwrap();
    }

    async fn append(
        conn: &mut DbConnection,
        expected_revision: i64,
        now: i64,
        write_id: Option<&str>,
    ) -> SaveResult {
        append_change(
            conn,
            "owner",
            "history",
            expected_revision,
            "change",
            i64::MAX,
            None,
            now,
            write_id,
        )
        .await
        .unwrap()
    }

    #[actix_rt::test]
    async fn legacy_encrypted_lookup_returns_missing_and_stored_documents() {
        let mut conn = connection(
            "INSERT INTO encrypted_sync_single_document (account_id, revision, payload)
               VALUES ('owner', 7, 'legacy-payload');",
        )
        .await;
        let missing = get_legacy_encrypted(&mut conn, "other").await.unwrap();
        assert!(missing.is_none());
        let document = get_legacy_encrypted(&mut conn, "owner")
            .await
            .unwrap()
            .expect("the legacy document should be found");
        assert_eq!(document.revision, 7);
        assert_eq!(document.payload, "legacy-payload");
    }

    #[cfg(feature = "sqlite")]
    #[actix_rt::test]
    async fn blocked_appends_do_not_wait_for_the_write_lock() {
        use diesel_async::SimpleAsyncConnection;

        let (database, mut writer) = crate::database::TestFileDatabase::new().await;
        store_history(&mut writer, "full").await;
        // A session of an older client that has never read appended changes.
        account_session::create(&mut writer, &session("old-client", 100))
            .await
            .unwrap();
        let mut reader = database.connect_without_waiting().await;
        // Stale revisions keep the conflict response older clients expect.
        assert_eq!(
            append(&mut reader, 0, 1_000, None).await,
            SaveResult::Conflict
        );

        writer.batch_execute("BEGIN IMMEDIATE;").await.unwrap();
        assert_eq!(
            append(&mut reader, 1, 1_000, None).await,
            SaveResult::FullUploadRequired
        );
    }

    #[actix_rt::test]
    async fn idle_sessions_do_not_block_appends() {
        let mut conn = connection("").await;
        store_history(&mut conn, "full").await;
        let now = 100 * 24 * 60 * 60 * 1000;
        let idle_since = now - APPEND_BLOCKER_IDLE_MS;
        // An older client that has never read appended changes, last used
        // exactly at the cutoff.
        let old_client = AccountSession {
            expires_at: now * 2,
            ..session("old-client", idle_since)
        };
        account_session::create(&mut conn, &old_client)
            .await
            .unwrap();
        assert_eq!(append(&mut conn, 1, now, None).await, SaveResult::Saved);

        // Once the device is used again, it could miss the next change.
        assert!(
            account_session::touch(&mut conn, "old-client", 0, idle_since, now)
                .await
                .unwrap()
        );
        assert_eq!(
            append(&mut conn, 2, now, None).await,
            SaveResult::FullUploadRequired
        );
    }

    #[actix_rt::test]
    async fn appended_changes_leave_receipts_until_they_expire() {
        let mut conn = connection("").await;
        store_history(&mut conn, "payload").await;
        let appended = "appended-change-1";
        assert_eq!(
            append(&mut conn, 1, 1, Some(appended)).await,
            SaveResult::Saved
        );
        assert_eq!(
            find_write(&mut conn, "owner", "history", appended)
                .await
                .unwrap(),
            Some(2)
        );

        // A later upload drops the receipts that have expired.
        let later = 2 + WRITE_RECEIPT_RETENTION_MS;
        let result = save(
            &mut conn,
            "owner",
            "history",
            2,
            "payload",
            i64::MAX,
            None,
            Some(("full-upload-00001", later)),
        )
        .await
        .unwrap();
        assert_eq!(result, SaveResult::Saved);
        for (write_id, revision) in [(appended, None), ("full-upload-00001", Some(3))] {
            assert_eq!(
                find_write(&mut conn, "owner", "history", write_id)
                    .await
                    .unwrap(),
                revision
            );
        }
    }

    #[cfg(feature = "sqlite")]
    #[actix_rt::test]
    async fn appends_do_not_rewrite_the_stored_collection() {
        use diesel_async::SimpleAsyncConnection;

        let (database, mut conn) = crate::database::TestFileDatabase::new().await;
        let payload = "x".repeat(1024 * 1024);
        store_history(&mut conn, &payload).await;
        conn.batch_execute("PRAGMA wal_checkpoint(TRUNCATE);")
            .await
            .unwrap();

        // SQLite stores revision 1 in zero bytes, so writing revision 2 into
        // the collection row would rewrite its whole payload.
        assert_eq!(append(&mut conn, 1, 1, None).await, SaveResult::Saved);
        let written = std::fs::metadata(format!("{}-wal", database.url))
            .unwrap()
            .len();
        assert!(
            written < 64 * 1024,
            "appending a change wrote {written} bytes"
        );

        let stored = revisions(&mut conn, "owner").await.unwrap();
        assert_eq!(
            (stored[0].collection.as_str(), stored[0].revision),
            ("history", 2)
        );
        for (since, full_payload) in [(1, None), (0, Some(payload.clone()))] {
            assert_eq!(
                read_since(&mut conn, "owner", "history", since)
                    .await
                    .unwrap(),
                Some(CollectionRead {
                    revision: 2,
                    base_revision: 1,
                    payload: full_payload,
                    changes: vec![EncryptedSyncChange {
                        revision: 2,
                        payload: "change".to_owned(),
                    }],
                })
            );
        }
        assert_eq!(
            get_full(&mut conn, "owner", "history").await.unwrap(),
            Some((2, 1, payload))
        );
        assert_eq!(append(&mut conn, 1, 1, None).await, SaveResult::Conflict);
    }

    #[test]
    fn storage_quota_accounts_for_replaced_payload() {
        assert!(!exceeds_storage_quota(120, 20, 28, 128));
        assert!(exceeds_storage_quota(120, 20, 29, 128));
    }
}
