-- Audited admin impersonation: one row per minted impersonation session.

CREATE TABLE IF NOT EXISTS impersonation_sessions (
    jti TEXT PRIMARY KEY,
    admin_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    admin_jti TEXT,
    target_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_impersonation_sessions_expires ON impersonation_sessions(expires_at);
