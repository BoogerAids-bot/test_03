CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    rule_type TEXT NOT NULL,
    rule_value TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE events (
    id UUID PRIMARY KEY,
    app_name TEXT NOT NULL,
    action TEXT NOT NULL,
    domain TEXT NOT NULL,
    port INT NOT NULL,
    request_count INT NOT NULL,
    failed_logins INT NOT NULL,
    is_known_bad_ip BOOLEAN NOT NULL,
    untrusted_file BOOLEAN NOT NULL,
    privilege_request BOOLEAN NOT NULL,
    child_process_spawn BOOLEAN NOT NULL,
    sensitive_file_access BOOLEAN NOT NULL,
    decision TEXT NOT NULL,
    total_score INT NOT NULL,
    explanation TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

INSERT INTO policies (name, rule_type, rule_value, enabled)
VALUES
('Block malicious domain', 'block_domain', 'malicious-site.com', TRUE),
('Block port 8080', 'block_port', '8080', TRUE),
('Restrict downloaded file execution', 'restricted_action', 'run_downloaded_file', TRUE);