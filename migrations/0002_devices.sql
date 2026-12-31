CREATE TABLE devices (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    manufacturer TEXT NOT NULL,
    model TEXT NOT NULL,
    firmware TEXT,
    connection_status TEXT NOT NULL DEFAULT 'unknown'
        CHECK (connection_status IN ('unknown', 'connected', 'disconnected', 'degraded')),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE device_capabilities (
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    capability TEXT NOT NULL,
    PRIMARY KEY (device_id, capability)
);

CREATE INDEX device_capabilities_capability_idx
    ON device_capabilities(capability);
