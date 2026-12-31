CREATE TABLE kiosk_devices (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    location TEXT,
    token_hash TEXT UNIQUE,
    pairing_code_hash TEXT UNIQUE,
    pairing_expires_at TIMESTAMPTZ,
    widgets TEXT[] NOT NULL DEFAULT ARRAY['security', 'devices'],
    device_ids UUID[] NOT NULL DEFAULT ARRAY[]::UUID[],
    controls_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    last_seen_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (cardinality(widgets) > 0),
    CHECK (widgets <@ ARRAY['security', 'devices', 'events']::TEXT[]),
    CHECK ((pairing_code_hash IS NULL) = (pairing_expires_at IS NULL)),
    CHECK (token_hash IS NULL OR pairing_code_hash IS NULL)
);

CREATE INDEX kiosk_devices_active_last_seen_idx
    ON kiosk_devices(active, last_seen_at);
