-- Agent-10 evidence runs (hash + RFC 3161 status) and ATT&CK mappings.
-- The files under reports/evidence/ are the source of truth, these rows are an index for the panel.
CREATE TABLE IF NOT EXISTS evidence_runs (
    run_id          VARCHAR(40)  NOT NULL PRIMARY KEY,
    manifest_sha256 CHAR(64)     NOT NULL,
    tsa_status      VARCHAR(20)  NOT NULL DEFAULT 'none',
    tsa_gen_time    VARCHAR(32),
    report_file     VARCHAR(255),
    created_at      DATETIME     NOT NULL,
    INDEX idx_report (report_file)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS attack_mappings (
    id           BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
    run_id       VARCHAR(40)  NOT NULL,
    subject      VARCHAR(255) NOT NULL,
    technique_id VARCHAR(16)  NOT NULL,
    tactic       VARCHAR(255),
    source       VARCHAR(20)  NOT NULL,
    confidence   VARCHAR(10)  NOT NULL,
    actor_id     VARCHAR(10),
    created_at   DATETIME     NOT NULL,
    INDEX idx_subject (subject(100)),
    INDEX idx_technique (technique_id),
    INDEX idx_run (run_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
