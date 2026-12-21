-- Clients name their uploads, so one whose response was lost can ask whether
-- it was saved. Each receipt records the revision the upload created.
CREATE TABLE encrypted_sync_write(
    account_id VARCHAR NOT NULL,
    collection VARCHAR NOT NULL,
    id VARCHAR NOT NULL,
    revision BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY(account_id, collection, id),
    CONSTRAINT FK__encrypted_sync_write__encrypted_sync FOREIGN KEY(account_id, collection)
        REFERENCES encrypted_sync(account_id, collection) ON DELETE CASCADE
);

-- Expired receipts are removed by account.
CREATE INDEX encrypted_sync_write_account_created ON encrypted_sync_write(account_id, created_at);
