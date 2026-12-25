# Project instructions

Sync server for OpenTubeX, forked from `libre-tube/sync-server`, whose `main` is merged regularly. Keep changes to upstream's code small.

## Compatibility

Released OpenTubeX versions and LibreTube-compatible clients use this server. Never change request or response formats, capability names, or status codes that clients act on. In the app, `src/renderer/helpers/sync-server*.js` shows what they read.

## Tests

- Add a test only when its failure would mean lost or corrupted data, a security or privacy problem, a broken sync, sign-in, or pairing flow, or wrong parsing of external formats. Do not restate constants, capability lists, or generated OpenAPI output. Prefer extending an existing test.
- Test the real routes with `client` or `api` from `src/test_support.rs`. Do not mount stub handlers, single handlers, or copies of a check.
- Create databases, accounts, and sessions only with `src/test_support.rs`, or with `TestFileDatabase` when a test needs two SQLite connections.
- Run the tests and Clippy for both databases. PostgreSQL tests create their own databases on a disposable server:

```sh
export SECRET_KEY=$(openssl rand -hex 32) DATABASE_URL=:memory:
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings

export TEST_DATABASE_URL=postgres://postgres:test@localhost:5432/postgres
cargo test --workspace --locked --no-default-features --features postgres
cargo clippy --workspace --all-targets --locked --no-default-features --features postgres -- -D warnings
```

## Database

- Lock the account (`lock_account` in `src/database/quota.rs`) as the first statement of a transaction that reads before it writes. Otherwise SQLite fails at once when another write is running.
- Do not hold a pooled connection during network requests.
- Every new migration makes self-hosters approve an upgrade, so add one only when a change needs it.
