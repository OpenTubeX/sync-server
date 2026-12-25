use actix_web::{
    body::{MessageBody, to_bytes},
    dev::ServiceResponse,
    http::{Method, StatusCode},
    test, web,
};
use diesel_async::SimpleAsyncConnection;
use serde_json::{Value, json};
use utoipa_scalar::{Scalar, Servable};

use crate::{
    CONFIG, DbPool,
    auth::hash_password,
    database::{account, account_session},
    handlers::{ScopedHandler, health::HealthHandler, session::now_ms},
    rate_limit::RateLimiter,
    test_support::{api, client, pool, session, sign_in},
};

/// Sign in as `owner`, whose password is `test-password`. Returns the token.
async fn sign_in_with_password(pool: &DbPool) -> String {
    static PASSWORD_HASH: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| hash_password("test-password"));
    pool.get()
        .await
        .unwrap()
        .batch_execute(&format!(
            "UPDATE account SET password_hash = '{}' WHERE id = 'owner';",
            *PASSWORD_HASH
        ))
        .await
        .unwrap();
    sign_in(pool, &session("session", now_ms())).await
}

async fn response_snapshot(
    response: ServiceResponse<impl MessageBody + 'static>,
) -> (StatusCode, Vec<(String, Vec<u8>)>, web::Bytes) {
    let response = response.into_parts().1.map_into_boxed_body();
    let status = response.status();
    let mut headers = response
        .headers()
        .iter()
        .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
        .collect::<Vec<_>>();
    headers.sort();
    let body = to_bytes(response.into_body()).await.unwrap();
    (status, headers, body)
}

#[actix_web::test]
async fn cors_preflights_are_answered_without_authentication() {
    let app = test::init_service(
        api(pool("").await, RateLimiter::default())
            .0
            .service(HealthHandler::get_service())
            .wrap(actix_web::middleware::from_fn(crate::cors::cors_middleware)),
    )
    .await;

    for (uri, method, headers) in [
        (
            "/v1/encrypted_sync/settings",
            "PUT",
            "authorization,content-type,opentubex-client-version",
        ),
        ("/v1/pairing/test", "GET", "x-pairing-token"),
    ] {
        let request = test::TestRequest::default()
            .method(Method::OPTIONS)
            .uri(uri)
            .insert_header(("Origin", "https://client.example"))
            .insert_header(("Access-Control-Request-Method", method))
            .insert_header(("Access-Control-Request-Headers", headers))
            .to_request();
        let response = test::call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT, "OPTIONS {uri}");
        let allowed = |name: &str| {
            let value = response.headers().get(name).unwrap();
            value.to_str().unwrap().to_ascii_lowercase()
        };
        assert_eq!(allowed("Access-Control-Allow-Origin"), "*");
        assert!(allowed("Access-Control-Allow-Methods").contains(&method.to_ascii_lowercase()));
        for header in headers.split(',') {
            assert!(
                allowed("Access-Control-Allow-Headers").contains(header),
                "{header}"
            );
        }
        assert!(
            !response
                .headers()
                .contains_key("Access-Control-Allow-Credentials")
        );
    }

    let request = test::TestRequest::default()
        .method(Method::OPTIONS)
        .uri("/health")
        .to_request();
    assert_eq!(
        test::call_service(&app, request).await.status(),
        StatusCode::NOT_FOUND,
        "OPTIONS requests without an origin still reach the router"
    );
}

#[actix_web::test]
async fn cors_headers_cover_successes_and_api_errors_without_bypassing_auth() {
    let pool = pool("").await;
    let token = sign_in_with_password(&pool).await;
    let limiter = RateLimiter::default();
    let peer: std::net::SocketAddr = "192.0.2.1:1234".parse().unwrap();
    for _ in 0..crate::rate_limit::MAX_REQUESTS_PER_WINDOW {
        assert!(limiter.check(peer.ip()));
    }
    let app = test::init_service(
        api(pool, limiter)
            .0
            .service(HealthHandler::get_service())
            .wrap(actix_web::middleware::from_fn(crate::cors::cors_middleware)),
    )
    .await;
    for (uri, authorization, expected) in [
        ("/health", None, StatusCode::OK),
        (
            "/v1/encrypted_sync/settings",
            None,
            StatusCode::UNAUTHORIZED,
        ),
        (
            "/encrypted_sync/settings",
            Some("invalid-token"),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "/v1/encrypted_sync/settings",
            Some(token.as_str()),
            StatusCode::OK,
        ),
        (
            "/encrypted_sync/settings",
            Some(token.as_str()),
            StatusCode::OK,
        ),
        ("/not-an-endpoint", None, StatusCode::NOT_FOUND),
    ] {
        let mut request = test::TestRequest::get()
            .uri(uri)
            .insert_header(("Origin", "https://client.example"))
            .insert_header(("OpenTubeX-Client-Version", "0.36.0"));
        if let Some(authorization) = authorization {
            request = request.insert_header(("Authorization", authorization));
        }
        let response = test::call_service(&app, request.to_request()).await;
        assert_eq!(response.status(), expected, "{uri}");
        assert_eq!(
            response
                .headers()
                .get("Access-Control-Allow-Origin")
                .unwrap(),
            "*"
        );
        assert!(
            !response
                .headers()
                .contains_key("Access-Control-Allow-Credentials")
        );
    }
    let request = test::TestRequest::post()
        .uri("/account/login")
        .peer_addr(peer)
        .insert_header(("Origin", "https://client.example"))
        .set_json(json!({ "name": "test", "password": "wrong-password" }))
        .to_request();
    let response = test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        response
            .headers()
            .get("Access-Control-Allow-Origin")
            .unwrap(),
        "*"
    );
    assert_eq!(
        response
            .headers()
            .get("Access-Control-Expose-Headers")
            .unwrap(),
        "Allow, Retry-After"
    );
}

#[actix_web::test]
async fn playback_speeds_are_read_only_while_settings_remain_writable() {
    for prefix in ["/v1", ""] {
        for existing in [false, true] {
            let pool = pool("").await;
            let token = sign_in_with_password(&pool).await;
            if existing {
                crate::database::encrypted_sync::create(
                    &mut pool.get().await.unwrap(),
                    &crate::models::EncryptedSync {
                        account_id: "owner".into(),
                        collection: "playbackSpeeds".into(),
                        revision: 1,
                        payload: "original-speeds-ciphertext".into(),
                    },
                )
                .await
                .unwrap();
            }
            let app = test::init_service(api(pool, RateLimiter::default()).0).await;
            let revision = i64::from(existing);
            let uri = format!("{prefix}/encrypted_sync/playbackSpeeds");
            let request = test::TestRequest::put()
                .uri(&uri)
                .insert_header(("Authorization", token.clone()))
                .set_json(json!({ "revision": revision, "payload": "new-speeds-ciphertext" }))
                .to_request();
            let response = test::call_service(&app, request).await;
            assert_eq!(
                response.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{uri}, existing={existing}"
            );
            assert_eq!(response.headers().get("Allow").unwrap(), "GET");
            let request = test::TestRequest::get()
                .uri(&uri)
                .insert_header(("Authorization", token.clone()))
                .to_request();
            let result: Value = test::call_and_read_body_json(&app, request).await;
            assert_eq!(result["revision"], revision);
            assert_eq!(
                result["payload"],
                if existing {
                    json!("original-speeds-ciphertext")
                } else {
                    Value::Null
                }
            );
            let request = test::TestRequest::put()
                .uri(&format!("{prefix}/encrypted_sync/settings"))
                .insert_header(("Authorization", token))
                .set_json(json!({ "revision": 0, "payload": "settings-ciphertext" }))
                .to_request();
            assert_eq!(
                test::call_service(&app, request).await.status(),
                StatusCode::OK
            );
        }
    }
}

/// Regression test: a playlist named `encrypted_sync` made the check for
/// leftover plaintext data exempt its routes.
#[actix_web::test]
async fn plaintext_routes_are_refused_after_the_first_encrypted_upload() {
    let pool = pool("").await;
    let token = &sign_in(&pool, &session("session", now_ms())).await;
    let call = client(pool).await;
    let playlist = || test::TestRequest::get().uri("/v1/playlists/encrypted_sync");
    assert_eq!(call(playlist(), token).await.0, 404);

    let upload = test::TestRequest::put()
        .uri("/v1/encrypted_sync/settings")
        .set_json(json!({ "revision": 0, "payload": "ciphertext" }));
    assert_eq!(call(upload, token).await.0, 200);

    assert_eq!(call(playlist(), token).await.0, 409);
    let manifest = test::TestRequest::get().uri("/v1/encrypted_sync");
    assert_eq!(call(manifest, token).await.0, 200);
}

#[actix_web::test]
async fn all_v1_routes_have_matching_aliases() {
    let (app, api) = api(pool("").await, RateLimiter::default());
    let app = test::init_service(app).await;
    let api = serde_json::to_value(api).unwrap();
    let paths = api["paths"].as_object().unwrap();
    assert!(paths.contains_key("/v1/account/delete"));
    assert!(paths.contains_key("/v1/account/sessions"));
    for (path, operations) in paths {
        let Some(alias) = path.strip_prefix("/v1") else {
            panic!("OpenAPI should document canonical routes only: {path}");
        };
        let alias = alias
            .split('/')
            .map(|segment| {
                if segment.starts_with('{') {
                    "test-id"
                } else {
                    segment
                }
            })
            .collect::<Vec<_>>()
            .join("/");
        for method in ["get", "post", "put", "patch", "delete"] {
            if operations.get(method).is_none() {
                continue;
            }
            for token in [None, Some("invalid-token")] {
                let mut responses = Vec::new();
                for uri in [format!("/v1{alias}"), alias.clone()] {
                    let mut request = test::TestRequest::default()
                        .method(Method::from_bytes(method.to_uppercase().as_bytes()).unwrap())
                        .uri(&uri)
                        .set_json(json!({}));
                    if let Some(token) = token {
                        request = request.insert_header(("Authorization", token));
                    }
                    responses.push(
                        response_snapshot(test::call_service(&app, request.to_request()).await)
                            .await,
                    );
                }
                assert_ne!(responses[0].0, StatusCode::NOT_FOUND, "{method} {path}");
                if path == "/v1/account/delete" || path == "/v1/account/sessions" {
                    assert_eq!(responses[0].0, StatusCode::UNAUTHORIZED);
                }
                assert!(!responses[0].0.is_server_error(), "{method} {path}");
                assert_eq!(
                    responses[0], responses[1],
                    "{method} {alias}, token={token:?}"
                );
            }
        }
    }
}

#[actix_web::test]
async fn account_sessions_alias_matches_success_and_revoked_authentication() {
    let pool = pool("").await;
    let token = sign_in_with_password(&pool).await;
    let app = test::init_service(api(pool.clone(), RateLimiter::default()).0).await;
    let mut responses = Vec::new();
    for uri in ["/v1/account/sessions", "/account/sessions"] {
        let request = test::TestRequest::get()
            .uri(uri)
            .insert_header(("Authorization", token.clone()))
            .to_request();
        let response = response_snapshot(test::call_service(&app, request).await).await;
        assert_eq!(response.0, StatusCode::OK);
        let body: Value = serde_json::from_slice(&response.2).unwrap();
        assert_eq!(body["password_login"], true);
        assert_eq!(body["sessions"].as_array().unwrap().len(), 1);
        assert_eq!(body["sessions"][0]["id"], "session");
        assert_eq!(body["sessions"][0]["current"], true);
        responses.push(response);
    }
    assert_eq!(responses[0], responses[1]);

    account_session::revoke(
        &mut pool.get().await.unwrap(),
        "owner",
        "session",
        0,
        now_ms(),
    )
    .await
    .unwrap();
    for (method, path) in [(Method::GET, "sessions"), (Method::DELETE, "delete")] {
        let mut failures = Vec::new();
        for prefix in ["/v1", ""] {
            let request = test::TestRequest::default()
                .method(method.clone())
                .uri(&format!("{prefix}/account/{path}"))
                .insert_header(("Authorization", token.clone()))
                .set_json(json!({"password": "test-password"}))
                .to_request();
            let response = response_snapshot(test::call_service(&app, request).await).await;
            assert_eq!(response.0, StatusCode::UNAUTHORIZED);
            failures.push(response);
        }
        assert_eq!(failures[0], failures[1], "{method} /account/{path}");
    }
}

#[actix_web::test]
async fn delete_account_alias_matches_validation_and_deletes_account() {
    let mut responses = Vec::new();
    for uri in ["/v1/account/delete", "/account/delete"] {
        let pool = pool("").await;
        let token = sign_in_with_password(&pool).await;
        let app = test::init_service(api(pool.clone(), RateLimiter::default()).0).await;
        let mut route_responses = Vec::new();
        for (payload, status) in [
            ("{}", StatusCode::BAD_REQUEST),
            ("{", StatusCode::BAD_REQUEST),
            (r#"{"password":"wrong"}"#, StatusCode::FORBIDDEN),
            (r#"{"password":"test-password"}"#, StatusCode::OK),
        ] {
            let request = test::TestRequest::delete()
                .uri(uri)
                .insert_header(("Authorization", token.clone()))
                .insert_header(("Content-Type", "application/json"))
                .set_payload(payload)
                .to_request();
            let response = response_snapshot(test::call_service(&app, request).await).await;
            assert_eq!(response.0, status, "{uri}: {payload}");
            assert_eq!(
                account::find_account_by_id(&mut pool.get().await.unwrap(), "owner")
                    .await
                    .unwrap()
                    .is_none(),
                status == StatusCode::OK
            );
            route_responses.push(response);
        }
        responses.push(route_responses);
    }
    assert_eq!(responses[0], responses[1]);
}

#[actix_web::test]
async fn aliases_share_rate_limits_and_preserve_other_routes() {
    let pool = pool("").await;
    let token = sign_in_with_password(&pool).await;
    let limiter = RateLimiter::new(1, std::time::Duration::from_secs(3600));
    let (app, api) = api(pool, limiter);
    let app = test::init_service(
        app.service(Scalar::with_url("/docs", api))
            .service(HealthHandler::get_service()),
    )
    .await;
    // Listing sessions neither spends the shared attempt budget nor needs it.
    for (method, uri, status) in [
        (Method::GET, "/v1/account/sessions", StatusCode::OK),
        (Method::GET, "/account/sessions", StatusCode::OK),
        (Method::DELETE, "/v1/account/delete", StatusCode::FORBIDDEN),
        (
            Method::DELETE,
            "/account/delete",
            StatusCode::TOO_MANY_REQUESTS,
        ),
        (Method::GET, "/v1/account/sessions", StatusCode::OK),
        (Method::GET, "/account/sessions", StatusCode::OK),
    ] {
        let request = test::TestRequest::default()
            .method(method)
            .uri(uri)
            .peer_addr("203.0.113.9:5000".parse().unwrap())
            .insert_header(("Authorization", token.clone()))
            .set_json(json!({"password": "wrong"}))
            .to_request();
        assert_eq!(
            test::call_service(&app, request).await.status(),
            status,
            "{uri}"
        );
    }
    for uri in ["/", "/health", "/healthz", "/docs", "/meta"] {
        let response =
            test::call_service(&app, test::TestRequest::get().uri(uri).to_request()).await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        assert_eq!(
            response
                .request()
                .url_for_static("delete_account")
                .unwrap()
                .path(),
            "/v1/account/delete"
        );
    }
    for uri in [
        "/unknown",
        "/v2/account/sessions",
        "/v1/unknown",
        // Clients take only a 404 from this removed route as "no data".
        "/v1/channel_playback_speeds/",
    ] {
        assert_eq!(
            test::call_service(&app, test::TestRequest::get().uri(uri).to_request())
                .await
                .status(),
            StatusCode::NOT_FOUND,
            "{uri}"
        );
    }
}

#[actix_web::test]
async fn metadata_is_public_and_reports_version_and_oidc_configuration() {
    let (app, _) = api(pool("").await, RateLimiter::default());
    let app = test::init_service(app.service(HealthHandler::get_service())).await;
    let request = test::TestRequest::get().uri("/meta").to_request();
    let response = test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = test::read_body_json(response).await;
    let mut expected = json!({
        "api": { "libretube-sync": env!("CARGO_PKG_VERSION") },
        "version": env!("CARGO_PKG_VERSION"),
        "oidc": CONFIG.oidc.is_some(),
        "oidc_state": true,
    });
    if let Some(name) = crate::handlers::health::oidc_display_name(CONFIG.oidc.as_ref()) {
        expected["oidc_display_name"] = json!(name);
    }
    assert_eq!(body, expected);
}

#[actix_web::test]
async fn history_pagination_defaults_page_and_preserves_fork_limits() {
    let pool = pool(
            "INSERT INTO channel (id, name, verified) VALUES ('channel', 'Channel', FALSE);
             WITH RECURSIVE numbers(n) AS (VALUES(1) UNION ALL SELECT n + 1 FROM numbers WHERE n < 1001)
             INSERT INTO video (id, title, upload_date, thumbnail_url, duration, uploader_id)
               SELECT 'video-' || n, 'Video', n, 'https://example.test/thumbnail', 60, 'channel' FROM numbers;
             INSERT INTO watch_history (video_id, account_id, added_date, watched_state)
               SELECT id, 'owner', upload_date, 'watching' FROM video;",
    )
    .await;
    let token = sign_in_with_password(&pool).await;
    let app = test::init_service(api(pool, RateLimiter::default()).0).await;
    for prefix in ["/v1", ""] {
        for (query, count, first) in [
            ("", 50, Some("video-1001")),
            ("?page_size=100", 100, Some("video-1001")),
            ("?page=2&page_size=100", 100, Some("video-901")),
            ("?page=0&page_size=0", 1, Some("video-1001")),
            ("?page_size=4294967295", 1000, Some("video-1001")),
            ("?page=2&page_size=1000", 1, Some("video-1")),
            ("?page=4294967295&page_size=1000", 0, None),
        ] {
            let uri = format!("{prefix}/watch_history/{query}");
            let request = test::TestRequest::get()
                .uri(&uri)
                .insert_header(("Authorization", token.clone()))
                .to_request();
            let response = test::call_service(&app, request).await;
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
            let body: Vec<Value> = test::read_body_json(response).await;
            assert_eq!(body.len(), count, "{uri}");
            assert_eq!(
                body.first().and_then(|item| item["video"]["id"].as_str()),
                first,
                "{uri}"
            );
        }
    }
}

/// The channel the metadata tests submit, and the canonical name its feed reports.
const FEED_CHANNEL_ID: &str = crate::validation::test::FEED_CHANNEL.0;
const CANONICAL_FEED_CHANNEL_NAME: &str = crate::validation::test::FEED_CHANNEL.1;

/// Regression test: PATCH inserted missing entries without charging the quota.
#[actix_web::test]
async fn history_patch_respects_the_row_quota() {
    let pool = pool(
            "INSERT INTO channel (id, name, verified) VALUES ('channel', 'Channel', FALSE);
             WITH RECURSIVE numbers(n) AS (VALUES(1) UNION ALL SELECT n + 1 FROM numbers WHERE n < 50001)
             INSERT INTO video (id, title, upload_date, thumbnail_url, duration, uploader_id)
               SELECT 'video-' || n, 'Video', n, 'https://example.test/thumbnail', 60, 'channel' FROM numbers;
             INSERT INTO watch_history (video_id, account_id, added_date, watched_state)
               SELECT id, 'owner', upload_date, 'watching' FROM video WHERE id != 'video-50001';",
    )
    .await;
    let token = sign_in_with_password(&pool).await;
    let app = test::init_service(api(pool, RateLimiter::default()).0).await;

    for (video_id, status) in [
        ("video-1", StatusCode::OK),
        ("video-50001", StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        let request = test::TestRequest::patch()
            .uri(&format!("/v1/watch_history/{video_id}"))
            .insert_header(("Authorization", token.clone()))
            .set_json(json!({ "added_date": 1, "watched_state": "completed" }))
            .to_request();
        assert_eq!(
            test::call_service(&app, request).await.status(),
            status,
            "{video_id}"
        );
    }
}

/// Regression test: metadata the feed couldn't confirm replaced the shared copy,
/// and the uploader kept its submitted name instead of the canonical one.
#[actix_web::test]
async fn history_keeps_stored_metadata_it_cannot_verify() {
    let channel_id = FEED_CHANNEL_ID;
    let pool = pool(&format!(
        "INSERT INTO channel (id, name, verified) VALUES ('{channel_id}', 'Stored', FALSE);
                 INSERT INTO video (id, title, upload_date, thumbnail_url, duration, uploader_id)
                   VALUES ('notInFeed01', 'Original Title', 0,
                     'https://i.ytimg.com/vi/notInFeed01/hqdefault.jpg', 60, '{channel_id}');"
    ))
    .await;
    let token = sign_in_with_password(&pool).await;
    let app = test::init_service(api(pool, RateLimiter::default()).0).await;

    let request = test::TestRequest::put()
        .uri("/v1/watch_history/")
        .insert_header(("Authorization", token))
        .set_json(json!({
            "video": {
                "id": "notInFeed01",
                "title": "Forged Title",
                "upload_date": 1,
                "thumbnail_url": "https://i.ytimg.com/vi/forged/hqdefault.jpg",
                "duration": 1,
                "uploader": { "id": channel_id, "name": "Feed Channel", "verified": true }
            },
            "metadata": { "added_date": 1, "watched_state": "completed" }
        }))
        .to_request();
    let stored: Value = test::call_and_read_body_json(&app, request).await;

    assert_eq!(stored["video"]["title"], "Original Title");
    assert_eq!(stored["video"]["duration"], 60);
    assert_eq!(
        stored["video"]["uploader"]["name"],
        CANONICAL_FEED_CHANNEL_NAME
    );
}

/// Regression test: only the first of two equal channels was normalized, and
/// the second one then stored its submitted name.
#[actix_web::test]
async fn bulk_subscriptions_store_canonical_names_for_duplicates() {
    let pool = pool("").await;
    let token = sign_in_with_password(&pool).await;
    let app = test::init_service(api(pool, RateLimiter::default()).0).await;

    let channel = json!({ "id": FEED_CHANNEL_ID, "name": "Feed Channel", "verified": true });
    let request = test::TestRequest::put()
        .uri("/v1/subscriptions/bulk")
        .insert_header(("Authorization", token.clone()))
        .set_json(json!([channel, channel]))
        .to_request();
    assert_eq!(
        test::call_service(&app, request).await.status(),
        StatusCode::OK
    );

    let request = test::TestRequest::get()
        .uri("/v1/subscriptions/")
        .insert_header(("Authorization", token))
        .to_request();
    let subscriptions: Value = test::call_and_read_body_json(&app, request).await;
    assert_eq!(subscriptions[0]["name"], CANONICAL_FEED_CHANNEL_NAME);
}

/// Regression test: videos that equal their stored copy still loaded the feeds
/// of their channels, so saving them again was slow and failed with YouTube.
#[actix_web::test]
async fn unchanged_videos_are_saved_without_their_feed() {
    let pool = pool(
            "INSERT INTO channel (id, name, verified) VALUES ('UC_no_feed', 'Stored', FALSE);
             INSERT INTO video (id, title, upload_date, thumbnail_url, duration, uploader_id)
               VALUES ('video', 'Video', 0, 'https://i.ytimg.com/vi/video/default.jpg', 60, 'UC_no_feed');
             INSERT INTO playlist (id, account_id, title, description)
               VALUES ('playlist', 'owner', 'Playlist', '');",
    )
    .await;
    let token = sign_in_with_password(&pool).await;
    let app = test::init_service(api(pool, RateLimiter::default()).0).await;

    for (title, channel_name, saved) in [
        ("Video", "Stored", true),
        ("Changed", "Stored", false),
        ("Video", "Changed", false),
    ] {
        let video = json!({
            "id": "video",
            "title": title,
            "upload_date": 0,
            "thumbnail_url": "https://i.ytimg.com/vi/video/default.jpg",
            "duration": 60,
            "uploader": { "id": "UC_no_feed", "name": channel_name, "verified": false }
        });
        let history = json!([{
            "video": video,
            "metadata": { "added_date": 1, "watched_state": "completed" }
        }]);
        for request in [
            test::TestRequest::put()
                .uri("/v1/watch_history/bulk")
                .set_json(history),
            test::TestRequest::post()
                .uri("/v1/playlists/playlist/videos")
                .set_json(json!([video])),
        ] {
            let request = request
                .insert_header(("Authorization", token.clone()))
                .to_request();
            let uri = request.uri().clone();
            assert_eq!(
                test::call_service(&app, request)
                    .await
                    .status()
                    .is_success(),
                saved,
                "{uri}: {title} by {channel_name}"
            );
        }
    }
}

/// Regression test: a failed account lookup looked like wrong credentials, a
/// failed count became a number, and other failed queries sent their SQL error
/// to the client.
#[actix_web::test]
async fn failed_queries_answer_without_details() {
    for (broken_table, request) in [
        (
            "account",
            test::TestRequest::post()
                .uri("/v1/account/login")
                .set_json(json!({ "name": "test", "password": "test-password" })),
        ),
        (
            "subscription_group",
            test::TestRequest::post()
                .uri("/v1/subscriptions/groups/")
                .set_json(json!({ "id": "", "title": "Group" })),
        ),
        ("channel", test::TestRequest::get().uri("/v1/playlists/")),
    ] {
        let pool = pool("").await;
        let token = sign_in_with_password(&pool).await;
        pool.get()
            .await
            .unwrap()
            .batch_execute(&format!(
                "INSERT INTO playlist (id, account_id, title, description, thumbnail_url)
                   VALUES ('playlist', 'owner', 'Playlist', '', 'https://example.test/thumbnail');
                 ALTER TABLE {broken_table} RENAME TO missing;"
            ))
            .await
            .unwrap();
        let app = test::init_service(api(pool, RateLimiter::default()).0).await;
        let request = request.insert_header(("Authorization", token)).to_request();
        let response = test::call_service(&app, request).await;

        assert_eq!(
            response.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "{broken_table}"
        );
        assert_eq!(
            test::read_body(response).await,
            "internal database error",
            "{broken_table}"
        );
    }
}
