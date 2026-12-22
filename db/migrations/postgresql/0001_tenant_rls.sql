-- AXIS v2.5: initial tenant-owned data tables with fail-closed RLS.
-- Apply using a schema-owner/migration role, never the application runtime role.
-- Runtime connections must use a non-superuser, NO-BYPASSRLS role.
-- This migration does not retrofit RLS onto future tables automatically.

CREATE SCHEMA IF NOT EXISTS axis;

CREATE TABLE IF NOT EXISTS axis.battery_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    battery_id TEXT NOT NULL,
    manufacturer TEXT NOT NULL,
    model TEXT,
    chemistry TEXT NOT NULL,
    nominal_voltage_v DOUBLE PRECISION,
    capacity_ah DOUBLE PRECISION,
    application TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_battery_records_tenant_battery UNIQUE (tenant_id, battery_id),
    CONSTRAINT uq_battery_records_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT ck_battery_records_nominal_voltage
        CHECK (nominal_voltage_v IS NULL OR nominal_voltage_v > 0),
    CONSTRAINT ck_battery_records_capacity
        CHECK (capacity_ah IS NULL OR capacity_ah > 0)
);

ALTER TABLE axis.battery_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE axis.battery_records FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS battery_records_tenant_isolation ON axis.battery_records;
CREATE POLICY battery_records_tenant_isolation
    ON axis.battery_records
    USING (
        tenant_id = NULLIF(current_setting('axis.tenant_id', true), '')::UUID
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('axis.tenant_id', true), '')::UUID
    );

CREATE TABLE IF NOT EXISTS axis.telemetry_analysis_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL,
    battery_record_id UUID,
    source_sha256 CHAR(64) NOT NULL,
    report JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_telemetry_battery_same_tenant
        FOREIGN KEY (tenant_id, battery_record_id)
        REFERENCES axis.battery_records (tenant_id, id),
    CONSTRAINT ck_telemetry_source_sha256
        CHECK (source_sha256 ~ '^[0-9a-fA-F]{64}$')
);

ALTER TABLE axis.telemetry_analysis_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE axis.telemetry_analysis_records FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS telemetry_analysis_tenant_isolation
    ON axis.telemetry_analysis_records;
CREATE POLICY telemetry_analysis_tenant_isolation
    ON axis.telemetry_analysis_records
    USING (
        tenant_id = NULLIF(current_setting('axis.tenant_id', true), '')::UUID
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('axis.tenant_id', true), '')::UUID
    );

COMMENT ON TABLE axis.battery_records IS
    'Tenant-owned battery metadata; all access is subject to FORCE ROW LEVEL SECURITY.';
COMMENT ON TABLE axis.telemetry_analysis_records IS
    'Tenant-owned telemetry analysis evidence; all access is subject to FORCE ROW LEVEL SECURITY.';
