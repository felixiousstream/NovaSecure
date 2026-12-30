ALTER TABLE sessions
    ADD COLUMN csrf_token UUID NOT NULL DEFAULT gen_random_uuid();
