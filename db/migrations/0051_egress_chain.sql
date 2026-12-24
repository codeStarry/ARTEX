-- Egress chains: ordered SOCKS5/HTTP/Tor hops for target traffic, with the
-- exit-IP self-check and kill-switch configuration. hops is stored sealed
-- (JSON envelope) because it carries hop credentials; the columns are
-- additive and old binaries ignore them.
CREATE TABLE IF NOT EXISTS egress_chains (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    hops JSONB NOT NULL DEFAULT '[]',
    resolve_mode TEXT NOT NULL DEFAULT 'remote'
        CHECK (resolve_mode IN ('local','remote')),
    check_urls JSONB NOT NULL DEFAULT '["https://api.ipify.org"]',
    expected_exit_ips JSONB NOT NULL DEFAULT '[]',
    check_interval_seconds INT NOT NULL DEFAULT 300
        CHECK (check_interval_seconds >= 30),
    require_healthy BOOLEAN NOT NULL DEFAULT true,
    kill_switch BOOLEAN NOT NULL DEFAULT true,
    enabled BOOLEAN NOT NULL DEFAULT true,
    last_check_at TIMESTAMPTZ,
    last_check_ok BOOLEAN,
    last_exit_ip TEXT,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS egress_chain_id BIGINT
    REFERENCES egress_chains(id) ON DELETE SET NULL;
