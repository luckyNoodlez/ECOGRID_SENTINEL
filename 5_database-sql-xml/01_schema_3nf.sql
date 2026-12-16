-- =====================================================================================================
-- EcoGrid Sentinel v2.0 - Course 5: relational schema in Third Normal Form (PostgreSQL 16)
--
-- Run order: 01_schema_3nf.sql -> 02_procs_triggers.sql -> 03_seed_topology.sql (generated from the
-- XML SSOT by tools/sync_topology.py) -> optional 04_acid_selftest.sql. Every script is idempotent.
--
-- Normalisation notes
--   * zones(zone_id) -> vlan, subnets, SL level           : every non-key attribute depends on the zone key only
--   * nodes(node_id) -> code, zone, sector, address, size  : zone attributes are NOT repeated per node (2NF/3NF)
--   * safety_limits(node_id) 1:1 with nodes                : limits change on a different life cycle (MOC)
--                                                            than identity data, and are audited separately
--   * telemetry_readings natural key (node_id, boot_epoch, seq_nonce) is UNIQUE: this is the idempotency
--     key of the gateway's WAL replay (duplicate frames become ON CONFLICT DO NOTHING no-ops)
--   * power_kw is the one deliberate, documented denormalisation: it is derived at ingest from V, A and the
--     sector's electrical model (single-line V*I for DC PV strings and battery buses, sqrt(3)*V*I for the
--     three-phase filtration drives). Storing it makes every NOC aggregate a cheap SUM; ingest_telemetry_batch()
--     is the only writer, so it cannot drift from V and A
--   * microgrid_metadata is a single-row table (boolean PK + CHECK) instead of repeating plant-wide
--     constants in every node row
--
-- T-SQL (SQL Server 2022) equivalents are given in "-- T-SQL:" comments for the Database Systems course.
-- =====================================================================================================
SET client_min_messages = warning;

-- -----------------------------------------------------------------------------------------------------
-- Plant-wide constants (singleton)
-- T-SQL: singleton BIT NOT NULL PRIMARY KEY DEFAULT 1 CHECK (singleton = 1)
-- -----------------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS microgrid_metadata (
    singleton            BOOLEAN       PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    system_name          VARCHAR(120)  NOT NULL,
    protocol_version     VARCHAR(8)    NOT NULL,
    codec_version        VARCHAR(16)   NOT NULL,
    total_solar_kwp      NUMERIC(8,2)  NOT NULL CHECK (total_solar_kwp > 0),
    total_battery_kwh    NUMERIC(8,2)  NOT NULL CHECK (total_battery_kwh > 0),
    max_battery_dod_pct  NUMERIC(5,2)  NOT NULL CHECK (max_battery_dod_pct BETWEEN 0 AND 100),
    min_battery_soc_pct  NUMERIC(5,2)  NOT NULL CHECK (min_battery_soc_pct BETWEEN 0 AND 100),
    ambient_max_temp_c   NUMERIC(5,2)  NOT NULL,
    CONSTRAINT ck_meta_dod_soc_complement CHECK (max_battery_dod_pct + min_battery_soc_pct = 100)
);

-- -----------------------------------------------------------------------------------------------------
-- IEC 62443 security zones. cidr/inet are native PostgreSQL network types (validated on input).
-- T-SQL: VARCHAR(43) + CHECK (... LIKE ...) because SQL Server has no network types.
-- -----------------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS zones (
    zone_id         VARCHAR(16)  PRIMARY KEY CHECK (zone_id IN ('ZONE_OT', 'ZONE_DMZ', 'ZONE_IT')),
    role_name       VARCHAR(32)  NOT NULL,
    vlan_id         SMALLINT     NOT NULL UNIQUE CHECK (vlan_id BETWEEN 1 AND 4094),
    ipv4_cidr       CIDR         NOT NULL UNIQUE CHECK (family(ipv4_cidr) = 4),
    ipv6_cidr       CIDR         NOT NULL UNIQUE CHECK (family(ipv6_cidr) = 6),
    iec62443_level  VARCHAR(4)   NOT NULL CHECK (iec62443_level ~ '^SL-[1-4]$')
);

-- -----------------------------------------------------------------------------------------------------
-- Field nodes (RTUs). node_id is the 1-byte wire identifier (0..11) carried in RtuFrame48 offset 0x03.
-- -----------------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS nodes (
    node_id            SMALLINT     PRIMARY KEY CHECK (node_id BETWEEN 0 AND 11),
    node_code          VARCHAR(4)   NOT NULL UNIQUE CHECK (node_code ~ '^[SBF][1-4]$'),
    zone_id            VARCHAR(16)  NOT NULL REFERENCES zones (zone_id) ON UPDATE CASCADE,
    sector             VARCHAR(16)  NOT NULL CHECK (sector IN ('SOLAR_BANK', 'BATTERY_VAULT', 'FILTRATION_BAY')),
    display_name       VARCHAR(80)  NOT NULL,
    operational_state  VARCHAR(12)  NOT NULL DEFAULT 'ACTIVE'
                       CHECK (operational_state IN ('ACTIVE', 'STANDBY', 'MAINTENANCE', 'FAULT')),
    ipv4_address       INET         NOT NULL UNIQUE CHECK (family(ipv4_address) = 4),
    ipv6_address       INET         UNIQUE CHECK (ipv6_address IS NULL OR family(ipv6_address) = 6),
    capacity_value     NUMERIC(8,2) NOT NULL CHECK (capacity_value > 0),
    capacity_unit      VARCHAR(8)   NOT NULL CHECK (capacity_unit IN ('kWp', 'kWh', 'kW_load')),
    updated_at         TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT ck_nodes_sector_unit CHECK (
        (sector = 'SOLAR_BANK'     AND capacity_unit = 'kWp'     AND node_code LIKE 'S%') OR
        (sector = 'BATTERY_VAULT'  AND capacity_unit = 'kWh'     AND node_code LIKE 'B%') OR
        (sector = 'FILTRATION_BAY' AND capacity_unit = 'kW_load' AND node_code LIKE 'F%'))
);
CREATE INDEX IF NOT EXISTS ix_nodes_zone ON nodes (zone_id);

-- -----------------------------------------------------------------------------------------------------
-- Safety limits (1:1). The battery SoC floor and DoD ceiling must be complementary (20 % + 80 %).
-- -----------------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS safety_limits (
    node_id                SMALLINT      PRIMARY KEY REFERENCES nodes (node_id) ON DELETE CASCADE,
    max_temp_c             NUMERIC(5,2)  NOT NULL CHECK (max_temp_c > 0 AND max_temp_c < 120),
    min_soc_pct            NUMERIC(5,2)  CHECK (min_soc_pct BETWEEN 0 AND 100),
    max_dod_pct            NUMERIC(5,2)  CHECK (max_dod_pct BETWEEN 0 AND 100),
    max_pm25_ugm3          NUMERIC(6,2)  CHECK (max_pm25_ugm3 > 0),
    max_tds_ppm            NUMERIC(7,2)  CHECK (max_tds_ppm > 0),
    edge_interlock_locked  BOOLEAN       NOT NULL DEFAULT FALSE,
    CONSTRAINT ck_limits_soc_dod CHECK (
        (min_soc_pct IS NULL AND max_dod_pct IS NULL) OR (min_soc_pct + max_dod_pct = 100))
);

-- -----------------------------------------------------------------------------------------------------
-- Telemetry. One row per authenticated uplink frame. Sector-specific measurements are nullable columns
-- of the same reading (they are attributes of the reading, not of another entity).
-- T-SQL: reading_id BIGINT IDENTITY(1,1);
--        UNIQUE (node_id, boot_epoch, seq_nonce) WITH (IGNORE_DUP_KEY = ON) gives the same idempotency.
--        Battery current is signed: + charging, - discharging.
--
-- v2.1: PARTITION BY RANGE (rtu_ts), one partition per UTC day (~4 M rows/day at 48 frames/s), plus a
-- DEFAULT partition that catches frames from a skewed RTU clock. Day partitions are created ahead by
-- ensure_telemetry_partitions() and retired by prune_telemetry_partitions(), which first rolls each day up
-- into telemetry_hourly - so retention is DROP TABLE (instant, no VACUUM debt) instead of a giant DELETE.
-- A unique constraint on a partitioned table must contain the partition key, so the idempotency key becomes
-- (node_id, boot_epoch, seq_nonce, rtu_ts). That is the same key: rtu_ts is the frame's authenticated
-- unix_ts, so a replayed frame always carries the same rtu_ts and still lands as ON CONFLICT DO NOTHING.
-- A second frame with the same (node, epoch, seq) but another timestamp cannot exist without the RTU's key
-- (unix_ts is in the GCM AAD and IV) and is stopped by the gateway's anti-replay window before the database.
-- T-SQL: PARTITION FUNCTION pf_day (DATETIMEOFFSET) AS RANGE RIGHT FOR VALUES (...) + PARTITION SCHEME;
--        retention with ALTER TABLE ... SWITCH PARTITION n TO staging, then TRUNCATE staging.
-- -----------------------------------------------------------------------------------------------------
DO $$
BEGIN
    -- migrate a v2.0 (unpartitioned) table in place: rename, recreate below, copy rows back, drop
    IF EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE n.nspname = 'public' AND c.relname = 'telemetry_readings' AND c.relkind = 'r') THEN
        ALTER TABLE telemetry_readings RENAME TO telemetry_readings_v20;
        ALTER TABLE telemetry_readings_v20 RENAME CONSTRAINT uq_telemetry_frame TO uq_telemetry_frame_v20;
        ALTER INDEX IF EXISTS ix_telemetry_node_time RENAME TO ix_telemetry_node_time_v20;
        ALTER INDEX IF EXISTS ix_telemetry_critical RENAME TO ix_telemetry_critical_v20;
    END IF;
END $$;

CREATE SEQUENCE IF NOT EXISTS telemetry_reading_seq;
CREATE TABLE IF NOT EXISTS telemetry_readings (
    reading_id      BIGINT        NOT NULL DEFAULT nextval('telemetry_reading_seq'),
    node_id         SMALLINT      NOT NULL REFERENCES nodes (node_id),
    boot_epoch      INTEGER       NOT NULL CHECK (boot_epoch BETWEEN 0 AND 65535),
    seq_nonce       BIGINT        NOT NULL CHECK (seq_nonce BETWEEN 0 AND 4294967295),
    rtu_ts          TIMESTAMPTZ   NOT NULL,
    received_at     TIMESTAMPTZ   NOT NULL DEFAULT now(),
    voltage_v       NUMERIC(7,1)  NOT NULL,
    current_a       NUMERIC(7,1)  NOT NULL,
    temp_c          NUMERIC(5,1)  NOT NULL,
    irradiance_wm2  INTEGER,
    soc_pct         NUMERIC(5,1)  CHECK (soc_pct IS NULL OR soc_pct BETWEEN 0 AND 100),
    pm25_ugm3       NUMERIC(6,1),
    tds_ppm         INTEGER,
    power_kw        NUMERIC(10,3) NOT NULL,
    frame_flags     SMALLINT      NOT NULL DEFAULT 1 CHECK (frame_flags BETWEEN 0 AND 255),
    is_critical     BOOLEAN       NOT NULL DEFAULT FALSE,
    compressed      BOOLEAN       NOT NULL DEFAULT FALSE,
    fec_repairs     SMALLINT      NOT NULL DEFAULT 0 CHECK (fec_repairs BETWEEN 0 AND 96),
    entropy_h_mm    NUMERIC(6,4),
    ingest_source   VARCHAR(10)   NOT NULL DEFAULT 'LIVE' CHECK (ingest_source IN ('LIVE', 'WAL_REPLAY')),
    CONSTRAINT pk_telemetry PRIMARY KEY (reading_id, rtu_ts),
    CONSTRAINT uq_telemetry_frame UNIQUE (node_id, boot_epoch, seq_nonce, rtu_ts)
) PARTITION BY RANGE (rtu_ts);
ALTER SEQUENCE telemetry_reading_seq OWNED BY telemetry_readings.reading_id;
CREATE TABLE IF NOT EXISTS telemetry_readings_default PARTITION OF telemetry_readings DEFAULT;
CREATE INDEX IF NOT EXISTS ix_telemetry_node_time ON telemetry_readings (node_id, rtu_ts DESC);
CREATE INDEX IF NOT EXISTS ix_telemetry_critical ON telemetry_readings (rtu_ts DESC) WHERE is_critical;

DO $$
BEGIN
    IF to_regclass('public.telemetry_readings_v20') IS NOT NULL THEN
        INSERT INTO telemetry_readings (reading_id, node_id, boot_epoch, seq_nonce, rtu_ts, received_at, voltage_v,
                                        current_a, temp_c, irradiance_wm2, soc_pct, pm25_ugm3, tds_ppm, power_kw,
                                        frame_flags, is_critical, compressed, fec_repairs, entropy_h_mm, ingest_source)
        SELECT reading_id, node_id, boot_epoch, seq_nonce, rtu_ts, received_at, voltage_v, current_a, temp_c,
               irradiance_wm2, soc_pct, pm25_ugm3, tds_ppm, power_kw, frame_flags, is_critical, compressed,
               fec_repairs, entropy_h_mm, ingest_source
        FROM telemetry_readings_v20
        ON CONFLICT DO NOTHING;
        PERFORM setval('telemetry_reading_seq', GREATEST((SELECT max(reading_id) FROM telemetry_readings), 1));
        DROP TABLE telemetry_readings_v20 CASCADE;   -- the NOC views on it are recreated by 02_procs_triggers.sql
    END IF;
END $$;

-- Long-term history kept after a day partition is retired: one row per node per hour (3NF: every column
-- depends on (node_id, hour_start)). energy_kwh integrates power over the frames actually received.
CREATE TABLE IF NOT EXISTS telemetry_hourly (
    node_id        SMALLINT      NOT NULL REFERENCES nodes (node_id),
    hour_start     TIMESTAMPTZ   NOT NULL,
    frames         INTEGER       NOT NULL CHECK (frames > 0),
    critical_frames INTEGER      NOT NULL DEFAULT 0,
    avg_power_kw   NUMERIC(10,3) NOT NULL,
    max_power_kw   NUMERIC(10,3) NOT NULL,
    min_temp_c     NUMERIC(5,1)  NOT NULL,
    max_temp_c     NUMERIC(5,1)  NOT NULL,
    avg_soc_pct    NUMERIC(5,1),
    max_pm25_ugm3  NUMERIC(6,1),
    energy_kwh     NUMERIC(12,3) NOT NULL,
    rolled_up_at   TIMESTAMPTZ   NOT NULL DEFAULT now(),
    PRIMARY KEY (node_id, hour_start)
);

-- -----------------------------------------------------------------------------------------------------
-- Reservations made from the NOC reservation form (reserve.html). requester_id / e-mail formats are the
-- same regular expressions the browser validates, so a bypassed client cannot store malformed rows.
-- -----------------------------------------------------------------------------------------------------
CREATE SEQUENCE IF NOT EXISTS allocation_receipt_seq START 1001;

CREATE TABLE IF NOT EXISTS allocations (
    allocation_id     BIGINT        GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    receipt_code      VARCHAR(24)   NOT NULL UNIQUE,
    node_id           SMALLINT      NOT NULL REFERENCES nodes (node_id),
    requester_id      VARCHAR(16)   NOT NULL
                      CHECK (requester_id ~ '^(UOB-[0-9]{4}-[0-9]{5}|LAB-[A-Z]{2,4}-[0-9]{2})$'),
    requester_email   VARCHAR(120)  NOT NULL
                      CHECK (requester_email ~* '^[a-z0-9._%+-]+@uobabylon\.edu\.iq$'),
    slot              TSTZRANGE     NOT NULL CHECK (NOT isempty(slot)),
    duration_hours    SMALLINT      NOT NULL CHECK (duration_hours BETWEEN 1 AND 4),
    threshold_pct     NUMERIC(5,2)  NOT NULL CHECK (threshold_pct BETWEEN 10 AND 95),
    reserved_quantity NUMERIC(8,2)  NOT NULL CHECK (reserved_quantity > 0),  -- in nodes.capacity_unit
    priority          VARCHAR(8)    NOT NULL CHECK (priority IN ('low', 'normal', 'critical')),
    channels          VARCHAR(10)[] NOT NULL DEFAULT ARRAY['dashboard']::VARCHAR(10)[]
                      CHECK (channels <@ ARRAY['dashboard', 'email', 'sms']::VARCHAR(10)[]),
    notes             VARCHAR(500),
    status            VARCHAR(10)   NOT NULL DEFAULT 'RESERVED'
                      CHECK (status IN ('RESERVED', 'ACTIVE', 'RELEASED', 'EXPIRED')),
    created_at        TIMESTAMPTZ   NOT NULL DEFAULT now(),
    released_at       TIMESTAMPTZ,
    CONSTRAINT ck_alloc_critical_needs_sms CHECK (priority <> 'critical' OR 'sms' = ANY (channels))
);
CREATE INDEX IF NOT EXISTS ix_alloc_slot ON allocations USING gist (slot);
CREATE INDEX IF NOT EXISTS ix_alloc_node_status ON allocations (node_id, status);

-- -----------------------------------------------------------------------------------------------------
-- Security anomalies raised by the four gateway stages (and by the Edge SIS via signed ACKs).
-- -----------------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS security_anomalies (
    anomaly_id       BIGINT       GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    detected_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    node_id          SMALLINT     REFERENCES nodes (node_id),
    boot_epoch       INTEGER      CHECK (boot_epoch BETWEEN 0 AND 65535),
    seq_nonce        BIGINT       CHECK (seq_nonce BETWEEN 0 AND 4294967295),
    stage            VARCHAR(12)  NOT NULL
                     CHECK (stage IN ('PRE_AUTH', 'FEC_CRYPTO', 'SEMANTIC', 'RESILIENCE', 'EDGE_SIS', 'DATABASE')),
    anomaly_type     VARCHAR(32)  NOT NULL,
    severity         VARCHAR(8)   NOT NULL CHECK (severity IN ('INFO', 'WARNING', 'CRITICAL')),
    source_endpoint  VARCHAR(64),
    entropy_h_mm     NUMERIC(6,4),
    occurrences      INTEGER      NOT NULL DEFAULT 1 CHECK (occurrences > 0),
    details          JSONB        NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS ix_anomaly_time ON security_anomalies (detected_at DESC);
CREATE INDEX IF NOT EXISTS ix_anomaly_type ON security_anomalies (anomaly_type, detected_at DESC);

-- -----------------------------------------------------------------------------------------------------
-- Append-only audit trail (written by trg_audit_* in 02_procs_triggers.sql).
-- T-SQL: old_data / new_data NVARCHAR(MAX) CHECK (ISJSON(old_data) = 1), filled with FOR JSON PATH.
-- -----------------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_logs (
    audit_id     BIGINT       GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    changed_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    table_name   VARCHAR(64)  NOT NULL,
    operation    VARCHAR(8)   NOT NULL CHECK (operation IN ('INSERT', 'UPDATE', 'DELETE')),
    row_key      JSONB        NOT NULL,
    old_data     JSONB,
    new_data     JSONB,
    changed_cols TEXT[],
    db_user      VARCHAR(64)  NOT NULL DEFAULT current_user,
    app_actor    VARCHAR(64),
    txid         BIGINT       NOT NULL DEFAULT txid_current()
);
CREATE INDEX IF NOT EXISTS ix_audit_table_time ON audit_logs (table_name, changed_at DESC);
CREATE INDEX IF NOT EXISTS ix_audit_new_data ON audit_logs USING gin (new_data jsonb_path_ops);
