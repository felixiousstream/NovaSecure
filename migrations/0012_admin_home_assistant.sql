INSERT INTO system_settings (key, value)
VALUES ('doorbell_display_seconds', '30')
ON CONFLICT (key) DO NOTHING;

CREATE TABLE home_assistant_connection (
    id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    base_url TEXT NOT NULL,
    access_token_ciphertext BYTEA NOT NULL,
    status TEXT NOT NULL DEFAULT 'connected'
        CHECK (status IN ('connected', 'syncing', 'sync_failed')),
    last_synced_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE home_assistant_entities (
    device_id UUID PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    entity_id TEXT NOT NULL UNIQUE,
    domain TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
