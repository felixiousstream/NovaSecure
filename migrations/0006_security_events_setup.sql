CREATE TABLE security_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kind TEXT NOT NULL CHECK (kind IN ('doorbell', 'alarm')),
    source_device_id UUID REFERENCES devices(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'acknowledged', 'expired', 'ignored')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    acknowledged_at TIMESTAMPTZ
);

CREATE INDEX security_events_active_idx
    ON security_events(status, created_at DESC);

INSERT INTO system_settings (key, value)
VALUES
    ('security_mode', 'home_disarmed'),
    ('setup_complete', 'false')
ON CONFLICT (key) DO NOTHING;
