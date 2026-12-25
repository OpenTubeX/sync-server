//! Per-account row quotas for the legacy plaintext tables.
//!
//! The encrypted sync path is bounded by `MAX_ENCRYPTED_SYNC_ACCOUNT_BYTES`, but
//! the plaintext tables had no limit at all, so a single account could grow the
//! database without bound (and sidestep the encrypted quota by using the legacy
//! endpoints instead).

use diesel::prelude::*;
use diesel_async::RunQueryDsl;

use crate::DbConnection;
use crate::database::DbError;

/// Maximum rows one account may hold in any single plaintext table.
///
/// Chosen to sit far above realistic library sizes while still bounding abuse.
pub const MAX_ROWS_PER_ACCOUNT: i64 = 50_000;

pub async fn count_subscriptions(conn: &mut DbConnection, owner_id: &str) -> Result<i64, DbError> {
    use crate::schema::subscription::dsl::*;

    subscription
        .filter(account_id.eq(owner_id))
        .count()
        .get_result(conn)
        .await
}

pub async fn count_watch_history(conn: &mut DbConnection, owner_id: &str) -> Result<i64, DbError> {
    use crate::schema::watch_history::dsl::*;

    watch_history
        .filter(account_id.eq(owner_id))
        .count()
        .get_result(conn)
        .await
}

pub async fn count_playlist_videos(
    conn: &mut DbConnection,
    owner_id: &str,
) -> Result<i64, DbError> {
    use crate::schema::playlist_video_member::dsl::*;

    playlist_video_member
        .filter(account_id.eq(owner_id))
        .count()
        .get_result(conn)
        .await
}

/// Serialize writes of one account until the transaction ends.
///
/// Call this first inside the transaction. Under PostgreSQL's default
/// isolation, concurrent transactions don't see each other's uncommitted rows,
/// so each would pass a quota check on its own and together exceed the quota.
/// Updating the account row takes a row lock that the others wait for. SQLite
/// already serializes writers; there it takes the write lock up front, because
/// a transaction that reads first fails at once when another one is writing.
pub async fn lock_account(conn: &mut DbConnection, owner_id: &str) -> Result<(), DbError> {
    use crate::schema::account::dsl::*;

    diesel::update(account.filter(id.eq(owner_id)))
        .set(session_generation.eq(session_generation))
        .execute(conn)
        .await?;

    Ok(())
}

/// Like [`lock_account`], but returns `false` once a password change has
/// replaced the account's sessions of `generation`.
pub async fn lock_account_generation(
    conn: &mut DbConnection,
    owner_id: &str,
    generation: i64,
) -> Result<bool, DbError> {
    use crate::schema::account::dsl::*;

    let locked = diesel::update(
        account
            .filter(id.eq(owner_id))
            .filter(session_generation.eq(generation)),
    )
    .set(session_generation.eq(session_generation))
    .execute(conn)
    .await?;

    Ok(locked == 1)
}
