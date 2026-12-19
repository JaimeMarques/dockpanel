-- One-time account invites: a token the invited user redeems to choose a password.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS invite_token TEXT,
    ADD COLUMN IF NOT EXISTS invite_expires TIMESTAMPTZ;
