-- Per-site/worker systemd CPU & memory history, sampled by the metrics
-- collector and visible to account owners on the Resource Usage page.

CREATE TABLE IF NOT EXISTS site_resource_metrics (
    id BIGSERIAL PRIMARY KEY,
    site_id UUID NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    server_id UUID NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    unit_name TEXT NOT NULL,
    unit_kind TEXT NOT NULL DEFAULT 'app',
    cpu_pct REAL NOT NULL DEFAULT 0,
    mem_bytes BIGINT NOT NULL DEFAULT 0,
    tasks INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_site_resource_metrics_site_time
    ON site_resource_metrics (site_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_site_resource_metrics_created_at
    ON site_resource_metrics (created_at);
