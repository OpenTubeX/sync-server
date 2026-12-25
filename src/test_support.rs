//! Databases, accounts, sessions, and requests for tests.

use actix_web::{
    App, Error,
    body::MessageBody,
    dev::{ServiceFactory, ServiceRequest, ServiceResponse},
    test::{self, TestRequest},
    web,
};
use diesel_async::{
    SimpleAsyncConnection,
    pooled_connection::{
        AsyncDieselConnectionManager,
        bb8::{Pool, PooledConnection},
    },
};
use serde_json::Value;
use utoipa::openapi::OpenApi;
use utoipa_actix_web::AppExt;

use crate::{
    DbConnection, DbPool, configure_api_routes,
    database::account_session,
    handlers::user::session_token,
    models::{Account, AccountSession},
    rate_limit::RateLimiter,
    run_migrations,
};

/// Every test database starts with these accounts, which have no password.
pub const ACCOUNTS: &str = "INSERT INTO account (id, name_hash) \
     VALUES ('owner', 'owner-hash'), ('other', 'other-hash');";

/// A migrated in-memory database, or a new one on the PostgreSQL server at
/// `TEST_DATABASE_URL`, with [`ACCOUNTS`] and the rows `seed` inserts.
pub async fn pool(seed: &str) -> DbPool {
    #[cfg(feature = "sqlite")]
    let url = ":memory:";
    #[cfg(feature = "postgres")]
    let url = {
        use diesel_async::AsyncConnection;

        let server = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
        let name = format!("test_{}", uuid::Uuid::now_v7().simple());
        let mut conn = DbConnection::establish(&server).await.unwrap();
        conn.batch_execute(&format!("CREATE DATABASE {name};"))
            .await
            .unwrap();
        let mut url = url::Url::parse(&server).unwrap();
        url.set_path(&name);
        url
    };

    let pool = Pool::builder()
        // Every connection to `:memory:` opens its own database.
        .max_size(1)
        .build(AsyncDieselConnectionManager::<DbConnection>::new(url))
        .await
        .unwrap();
    run_migrations(&pool, None).await;
    let mut conn = pool.get().await.unwrap();
    #[cfg(feature = "sqlite")]
    conn.batch_execute("PRAGMA foreign_keys = ON;")
        .await
        .unwrap();
    conn.batch_execute(ACCOUNTS).await.unwrap();
    conn.batch_execute(seed).await.unwrap();
    drop(conn);
    pool
}

/// The only connection to a database from [`pool`].
pub async fn connection(seed: &str) -> PooledConnection<'static, DbConnection> {
    pool(seed).await.get_owned().await.unwrap()
}

pub fn owner() -> Account {
    Account {
        id: "owner".into(),
        name_hash: "owner-hash".into(),
        password_hash: None,
        oidc_sub: None,
        legacy_tokens_enabled: false,
        session_generation: 0,
    }
}

/// A session of `owner` on a device with the same ID, valid for one day.
pub fn session(id: &str, now: i64) -> AccountSession {
    AccountSession {
        id: id.into(),
        account_id: "owner".into(),
        device_id: id.into(),
        encrypted_device_info: None,
        created_at: now,
        last_active_at: now,
        expires_at: now + 24 * 60 * 60 * 1000,
        revoked_at: None,
        generation: 0,
        pending_pairing: false,
    }
}

/// Store a session and return its token.
pub async fn sign_in(pool: &DbPool, session: &AccountSession) -> String {
    account_session::create(&mut pool.get().await.unwrap(), session)
        .await
        .unwrap();
    let account = Account {
        id: session.account_id.clone(),
        ..owner()
    };
    session_token(&account, session).unwrap()
}

/// All API routes as the server registers them, and their OpenAPI document.
pub fn api(
    pool: DbPool,
    rate_limiter: RateLimiter,
) -> (
    App<
        impl ServiceFactory<
            ServiceRequest,
            Config = (),
            Response = ServiceResponse<impl MessageBody>,
            Error = Error,
            InitError = (),
        >,
    >,
    OpenApi,
) {
    App::new()
        .into_utoipa_app()
        .app_data(web::Data::new(pool))
        .app_data(web::Data::new(rate_limiter))
        .configure(configure_api_routes)
        .split_for_parts()
}

/// Sends signed-in requests to the API, and returns their status and JSON body.
pub async fn client(pool: DbPool) -> impl AsyncFn(TestRequest, &str) -> (u16, Value) {
    let app = test::init_service(api(pool, RateLimiter::default()).0).await;
    async move |request: TestRequest, token: &str| {
        let request = request.insert_header(("Authorization", token)).to_request();
        let response = test::call_service(&app, request).await;
        let status = response.status().as_u16();
        let body = test::read_body(response).await;
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }
}
