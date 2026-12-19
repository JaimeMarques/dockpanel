-- Reusable hosting packages and per-user resource quota overrides.

CREATE TABLE IF NOT EXISTS hosting_packages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    max_sites INT,
    max_databases INT,
    max_mailboxes INT,
    max_disk_mb BIGINT,
    default_cpu_percent INT,
    default_memory_mb INT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS package_id UUID REFERENCES hosting_packages(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS quota_max_sites INT,
    ADD COLUMN IF NOT EXISTS quota_max_databases INT,
    ADD COLUMN IF NOT EXISTS quota_max_mailboxes INT,
    ADD COLUMN IF NOT EXISTS quota_max_disk_mb BIGINT,
    ADD COLUMN IF NOT EXISTS quota_default_cpu_percent INT,
    ADD COLUMN IF NOT EXISTS quota_default_memory_mb INT;
