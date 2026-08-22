-- SecureChat database schema
-- The server stores ONLY ciphertext + wrapped (RSA-encrypted) AES keys.
-- It never stores plaintext messages or any private key material.

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,          -- werkzeug PBKDF2 hash (auth only)
    public_key    TEXT    NOT NULL,          -- RSA-OAEP public key, SPKI base64
    created_at    TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS messages (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_id           INTEGER NOT NULL,
    recipient_id        INTEGER NOT NULL,
    ciphertext          TEXT    NOT NULL,    -- AES-GCM encrypted message (base64)
    iv                  TEXT    NOT NULL,    -- AES-GCM IV (base64)
    wrapped_key         TEXT    NOT NULL,    -- RSA-OAEP wrapped AES key for the RECIPIENT (base64)
    sender_wrapped_key  TEXT    NOT NULL,    -- RSA-OAEP wrapped AES key for the SENDER (base64)
    is_read             INTEGER NOT NULL DEFAULT 0,  -- 1 once the recipient has viewed the thread
    created_at          TEXT    NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (sender_id)    REFERENCES users(id),
    FOREIGN KEY (recipient_id) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_messages_parties
    ON messages (sender_id, recipient_id, created_at);

CREATE INDEX IF NOT EXISTS idx_messages_unread
    ON messages (recipient_id, is_read);
