-- Per-account SSH keys, synced across the account's SFTP-enabled sites, and
-- an opt-in restricted SSH shell per site.

CREATE TABLE IF NOT EXISTS user_ssh_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    key_type TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_user_ssh_keys_user_id ON user_ssh_keys (user_id);

ALTER TABLE sites
    ADD COLUMN IF NOT EXISTS ssh_shell_enabled BOOLEAN NOT NULL DEFAULT FALSE;
