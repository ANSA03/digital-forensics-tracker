-- =============================================================================
-- Migration 002: TracePoint RBAC Enhancements
-- Purpose: Add simulation isolation, case assignments, user permissions,
--          tool validation lifecycle, and corrected fn_verify_evidence_integrity
-- Safe to run multiple times (idempotent where possible)
-- =============================================================================

-- 1. Add is_simulation flag to integrity_checks
ALTER TABLE integrity_checks
    ADD COLUMN IF NOT EXISTS is_simulation BOOLEAN NOT NULL DEFAULT FALSE;

-- 2. Add duty_status and last_login to users
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS duty_status VARCHAR(30) NOT NULL DEFAULT 'Available',
    ADD COLUMN IF NOT EXISTS last_login TIMESTAMPTZ;

-- 3. Add validation lifecycle columns to forensic_tools
ALTER TABLE forensic_tools
    ADD COLUMN IF NOT EXISTS validation_status VARCHAR(30) NOT NULL DEFAULT 'Pending Validation',
    ADD COLUMN IF NOT EXISTS validation_reference VARCHAR(200),
    ADD COLUMN IF NOT EXISTS validated_by INTEGER REFERENCES users(user_id);

-- 4. Case assignments table (record-level access control)
CREATE TABLE IF NOT EXISTS case_assignments (
    assignment_id    SERIAL PRIMARY KEY,
    investigation_id INTEGER NOT NULL REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    user_id          INTEGER NOT NULL REFERENCES users(user_id),
    assigned_by      INTEGER NOT NULL REFERENCES users(user_id),
    assigned_at      TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    is_active        BOOLEAN NOT NULL DEFAULT TRUE,
    UNIQUE (investigation_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_case_assignments_user        ON case_assignments(user_id);
CREATE INDEX IF NOT EXISTS idx_case_assignments_investigation ON case_assignments(investigation_id);

-- 5. Per-user permission overrides table
CREATE TABLE IF NOT EXISTS user_permissions (
    permission_id  SERIAL PRIMARY KEY,
    user_id        INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    permission_key VARCHAR(100) NOT NULL,
    is_granted     BOOLEAN NOT NULL,
    granted_by     INTEGER NOT NULL REFERENCES users(user_id),
    granted_at     TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    notes          TEXT,
    UNIQUE (user_id, permission_key)
);

CREATE INDEX IF NOT EXISTS idx_user_permissions_user ON user_permissions(user_id);

-- 6. Mark existing simulation integrity checks (before is_simulation existed)
UPDATE integrity_checks
SET is_simulation = TRUE
WHERE notes LIKE 'FORENSIC TAMPER DETECTION TEST%'
   OR notes LIKE '%Simulated altered byte payload%';

-- 7. Remove duplicate forensic tool (tool_id=7 confirmed zero FK references)
DELETE FROM forensic_tools WHERE tool_id = 7;

-- 8. Set validation_status for existing tools
UPDATE forensic_tools SET validation_status = 'Validated'           WHERE is_validated = TRUE;
UPDATE forensic_tools SET is_validated = FALSE,
                          validation_status = 'Pending Validation'  WHERE name = 'Demo Log Analyzer';

-- 9. Add UNIQUE constraint on (name, version) to prevent future duplicates
DO $$ BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'uq_forensic_tool_name_version'
    ) THEN
        ALTER TABLE forensic_tools
            ADD CONSTRAINT uq_forensic_tool_name_version UNIQUE (name, version);
    END IF;
END $$;

-- 10. Correct simulation-induced Compromised statuses.
--     Only clears evidence that has NO genuine (non-simulation) TAMPERED check.
--     Evidence with real tampering events keeps its Compromised status.
UPDATE evidence
SET status = 'Verified'
WHERE status = 'Compromised'
  AND evidence_id NOT IN (
      SELECT DISTINCT evidence_id
      FROM integrity_checks
      WHERE result = 'TAMPERED'
        AND is_simulation = FALSE
  );

-- 11. Replace fn_verify_evidence_integrity with simulation-aware version.
--     Key change: p_is_simulation=TRUE skips any evidence.status update.
--     Genuine TAMPERED sets Compromised (sticky — requires Admin clear).
--     Genuine VERIFIED only clears Verified/In Analysis/Under Examination states,
--     never auto-clears Compromised (Admin explicit action required).
CREATE OR REPLACE FUNCTION fn_verify_evidence_integrity(
    p_evidence_id    INTEGER,
    p_checked_by     INTEGER,
    p_calculated_hash VARCHAR(64),
    p_notes          TEXT    DEFAULT NULL,
    p_is_simulation  BOOLEAN DEFAULT FALSE
)
RETURNS JSONB AS $$
DECLARE
    v_original_hash  VARCHAR(64);
    v_result         VARCHAR(20);
    v_check_id       INTEGER;
    v_is_match       BOOLEAN;
BEGIN
    SELECT sha256_hash INTO v_original_hash
    FROM evidence
    WHERE evidence_id = p_evidence_id;

    IF NOT FOUND THEN
        RETURN jsonb_build_object(
            'success', false,
            'message', 'Evidence record not found'
        );
    END IF;

    v_is_match := (
        LOWER(TRIM(COALESCE(v_original_hash, ''))) =
        LOWER(TRIM(p_calculated_hash))
    );
    v_result := CASE WHEN v_is_match THEN 'VERIFIED' ELSE 'TAMPERED' END;

    -- Only update operational status for genuine (non-simulation) checks
    IF NOT p_is_simulation THEN
        IF v_is_match THEN
            -- Restore to Verified only from non-terminal states.
            -- Compromised is sticky — requires explicit Admin clearance.
            UPDATE evidence
            SET status = 'Verified'
            WHERE evidence_id = p_evidence_id
              AND status NOT IN ('Compromised', 'Disposed', 'Archived');
        ELSE
            -- Genuine tamper detected — mark Compromised unconditionally
            UPDATE evidence
            SET status = 'Compromised'
            WHERE evidence_id = p_evidence_id;
        END IF;
    END IF;

    INSERT INTO integrity_checks (
        evidence_id, checked_by, original_hash, calculated_hash,
        result, notes, checked_at, is_simulation
    )
    VALUES (
        p_evidence_id, p_checked_by, v_original_hash, p_calculated_hash,
        v_result, p_notes, CURRENT_TIMESTAMP, p_is_simulation
    )
    RETURNING check_id INTO v_check_id;

    RETURN jsonb_build_object(
        'success',          true,
        'check_id',         v_check_id,
        'result',           v_result,
        'is_match',         v_is_match,
        'is_simulation',    p_is_simulation,
        'original_hash',    v_original_hash,
        'calculated_hash',  p_calculated_hash
    );
END;
$$ LANGUAGE plpgsql;

-- 12. Seed case_assignments from existing investigator_id FK relationships
INSERT INTO case_assignments (investigation_id, user_id, assigned_by, is_active)
SELECT investigation_id, investigator_id, 1, TRUE
FROM investigations
WHERE investigator_id IS NOT NULL
ON CONFLICT (investigation_id, user_id) DO NOTHING;

-- Also assign analyst (user_id=3, Elena Rostova) to cases 1,2,3
INSERT INTO case_assignments (investigation_id, user_id, assigned_by, is_active)
VALUES (1, 3, 1, TRUE), (2, 3, 1, TRUE), (3, 3, 1, TRUE)
ON CONFLICT (investigation_id, user_id) DO NOTHING;

-- Verify results
DO $$
DECLARE
    v_sim_count      INTEGER;
    v_comp_count     INTEGER;
    v_assign_count   INTEGER;
BEGIN
    SELECT COUNT(*) INTO v_sim_count   FROM integrity_checks  WHERE is_simulation = TRUE;
    SELECT COUNT(*) INTO v_comp_count  FROM evidence          WHERE status = 'Compromised';
    SELECT COUNT(*) INTO v_assign_count FROM case_assignments;
    RAISE NOTICE 'Migration 002 complete. Simulation checks: %, Compromised evidence: %, Case assignments: %',
        v_sim_count, v_comp_count, v_assign_count;
END $$;
