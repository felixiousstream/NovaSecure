ALTER TABLE tapo_accounts
    ADD COLUMN credentials_ciphertext BYTEA;

ALTER TABLE devices
    ADD COLUMN integration_account_id UUID REFERENCES tapo_accounts(id) ON DELETE SET NULL;

CREATE TABLE device_properties (
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    property TEXT NOT NULL,
    value JSONB NOT NULL,
    source TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (device_id, property)
);
