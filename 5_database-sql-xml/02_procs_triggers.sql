-- =====================================================================================================
-- EcoGrid Sentinel v2.0 - Course 5: PL/pgSQL functions, ACID reservation lock, JSONB audit triggers
-- PostgreSQL 16. Idempotent (CREATE OR REPLACE / DROP TRIGGER IF EXISTS).
--
-- Custom SQLSTATEs (class "EG") are mapped to HTTP 409/404/422 by the Java gateway (PostgresRepository):
--   EG001 node is under LOTO / maintenance / fault          EG002 battery reservation exceeds max DoD
--   EG003 reservation exceeds the sector ceiling            EG004 critical priority without SMS channel
--   EG005 cumulative capacity exhausted in that time slot   EG404 unknown node code
--   EG403 attempt to modify the append-only audit log       EG422 malformed request
-- T-SQL equivalent of RAISE EXCEPTION ... USING ERRCODE: THROW 50001, N'...', 1;
-- =====================================================================================================
SET client_min_messages = warning;

-- -----------------------------------------------------------------------------------------------------
-- 1. Idempotent batch ingest used by the gateway's DB flusher (live frames and WAL replay alike).
--
-- p_batch is a JSON array of decoded frames:
--   {"node_id":0,"boot_epoch":7,"seq_nonce":1024,"unix_ts":1797380224,"v_x10":7800,"a_x10":1400,
--    "t_x10":412,"aux1":930,"aux2":0,"flags":1,"compressed":false,"fec_repairs":2,
--    "entropy_h_mm":2.71,"source":"LIVE"}
-- Duplicates (same node_id, boot_epoch, seq_nonce) are silently skipped, which makes WAL replay after a
-- crash or a DB blackout exactly-once at the table level.
-- T-SQL: INSERT ... SELECT FROM OPENJSON(@batch) WITH (...) r WHERE NOT EXISTS (...)  -- or MERGE
-- -----------------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ingest_telemetry_batch(p_batch JSONB)
RETURNS TABLE (inserted INTEGER, duplicates INTEGER, rejected INTEGER, loto_violations INTEGER)
LANGUAGE plpgsql AS $$
DECLARE
    v_total    INTEGER;
    v_valid    INTEGER;
    v_inserted INTEGER;
    v_loto     INTEGER;
BEGIN
    IF p_batch IS NULL OR jsonb_typeof(p_batch) <> 'array' THEN
        RAISE EXCEPTION 'ingest_telemetry_batch expects a JSON array' USING ERRCODE = 'EG422';
    END IF;
    v_total := jsonb_array_length(p_batch);

    IF to_regclass('pg_temp.tmp_ingest') IS NULL THEN
    CREATE TEMP TABLE tmp_ingest (
        node_id SMALLINT, boot_epoch INTEGER, seq_nonce BIGINT, rtu_ts TIMESTAMPTZ,
        voltage_v NUMERIC(7,1), current_a NUMERIC(7,1), temp_c NUMERIC(5,1), power_kw NUMERIC(10,3),
        irradiance_wm2 INTEGER, soc_pct NUMERIC(5,1), pm25_ugm3 NUMERIC(6,1), tds_ppm INTEGER,
        frame_flags SMALLINT, is_critical BOOLEAN, compressed BOOLEAN, fec_repairs SMALLINT,
        entropy_h_mm NUMERIC(6,4), ingest_source VARCHAR(10), sector VARCHAR(16), locked BOOLEAN,
        aux1 INTEGER, aux2 INTEGER
    ) ON COMMIT DROP;
    END IF;
    TRUNCATE tmp_ingest;

    INSERT INTO tmp_ingest
    SELECT r.node_id, r.boot_epoch, r.seq_nonce, to_timestamp(r.unix_ts),
           r.v_x10 / 10.0, r.a_x10 / 10.0, r.t_x10 / 10.0,
           round((r.v_x10 / 10.0) * (r.a_x10 / 10.0) / 1000.0
                 * CASE WHEN n.sector = 'FILTRATION_BAY' THEN sqrt(3.0) ELSE 1 END, 3),
           CASE WHEN n.sector = 'SOLAR_BANK' THEN r.aux1 END,
           CASE WHEN n.sector = 'BATTERY_VAULT' AND r.aux1 BETWEEN 0 AND 1000 THEN r.aux1 / 10.0 END,
           CASE WHEN n.sector = 'FILTRATION_BAY' THEN r.aux1 / 10.0 END,
           CASE WHEN n.sector = 'FILTRATION_BAY' THEN r.aux2 END,
           COALESCE(r.flags, 1), (COALESCE(r.flags, 1) & 32) <> 0, COALESCE(r.compressed, FALSE),
           LEAST(GREATEST(COALESCE(r.fec_repairs, 0), 0), 96),
           CASE WHEN r.entropy_h_mm BETWEEN 0 AND 99 THEN r.entropy_h_mm END,
           CASE WHEN r.source = 'WAL_REPLAY' THEN 'WAL_REPLAY' ELSE 'LIVE' END,
           n.sector, s.edge_interlock_locked OR n.operational_state = 'MAINTENANCE', r.aux1, r.aux2
    FROM jsonb_to_recordset(p_batch) AS r(node_id SMALLINT, boot_epoch INTEGER, seq_nonce BIGINT, unix_ts BIGINT,
                                          v_x10 INTEGER, a_x10 INTEGER, t_x10 INTEGER, aux1 INTEGER, aux2 INTEGER,
                                          flags SMALLINT, compressed BOOLEAN, fec_repairs SMALLINT,
                                          entropy_h_mm NUMERIC, source TEXT)
    JOIN nodes n ON n.node_id = r.node_id
    JOIN safety_limits s ON s.node_id = r.node_id
    WHERE r.boot_epoch BETWEEN 0 AND 65535 AND r.seq_nonce BETWEEN 0 AND 4294967295
      AND r.unix_ts IS NOT NULL AND r.v_x10 IS NOT NULL AND r.a_x10 IS NOT NULL AND r.t_x10 IS NOT NULL;
    GET DIAGNOSTICS v_valid = ROW_COUNT;

    INSERT INTO telemetry_readings (node_id, boot_epoch, seq_nonce, rtu_ts, voltage_v, current_a, temp_c, power_kw,
                                    irradiance_wm2, soc_pct, pm25_ugm3, tds_ppm, frame_flags, is_critical,
                                    compressed, fec_repairs, entropy_h_mm, ingest_source)
    SELECT node_id, boot_epoch, seq_nonce, rtu_ts, voltage_v, current_a, temp_c, power_kw, irradiance_wm2, soc_pct,
           pm25_ugm3, tds_ppm, frame_flags, is_critical, compressed, fec_repairs, entropy_h_mm, ingest_source
    FROM tmp_ingest
    ORDER BY node_id, boot_epoch, seq_nonce
    ON CONFLICT ON CONSTRAINT uq_telemetry_frame DO NOTHING;
    GET DIAGNOSTICS v_inserted = ROW_COUNT;

    -- Physical-consistency cross-check: a node under LOTO must not draw current. If it does, the field
    -- isolation was bypassed (or the RTU is spoofed): raise a CRITICAL anomaly for the NOC.
    INSERT INTO security_anomalies (node_id, boot_epoch, seq_nonce, stage, anomaly_type, severity, details)
    SELECT node_id, boot_epoch, seq_nonce, 'DATABASE', 'LOTO_CURRENT_VIOLATION', 'CRITICAL',
           jsonb_build_object('current_a', current_a, 'voltage_v', voltage_v)
    FROM tmp_ingest WHERE locked AND abs(current_a) > 0.5;
    GET DIAGNOSTICS v_loto = ROW_COUNT;

    -- Out-of-range battery SoC (decoded but physically impossible) is kept as NULL and flagged.
    INSERT INTO security_anomalies (node_id, boot_epoch, seq_nonce, stage, anomaly_type, severity, details)
    SELECT node_id, boot_epoch, seq_nonce, 'DATABASE', 'SOC_OUT_OF_RANGE', 'WARNING',
           jsonb_build_object('aux1', aux1)
    FROM tmp_ingest WHERE sector = 'BATTERY_VAULT' AND soc_pct IS NULL;

    RETURN QUERY SELECT v_inserted, v_valid - v_inserted, v_total - v_valid, v_loto;
END;
$$;

-- -----------------------------------------------------------------------------------------------------
-- 2. Batch anomaly logging (gateway stages 1-4). Consecutive identical events are pre-aggregated by the
--    gateway into one row with an occurrences count so a 10,000 msg/s flood cannot flood the table.
--    {"node_id":2,"boot_epoch":7,"seq_nonce":99,"stage":"PRE_AUTH","type":"RATE_LIMIT","severity":"WARNING",
--     "endpoint":"10.0.1.13:40001","entropy_h_mm":null,"occurrences":4120,"details":{...},"unix_ts":1797380224}
-- -----------------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ingest_anomaly_batch(p_batch JSONB)
RETURNS INTEGER
LANGUAGE plpgsql AS $$
DECLARE v_n INTEGER;
BEGIN
    IF p_batch IS NULL OR jsonb_typeof(p_batch) <> 'array' THEN
        RAISE EXCEPTION 'ingest_anomaly_batch expects a JSON array' USING ERRCODE = 'EG422';
    END IF;
    INSERT INTO security_anomalies (detected_at, node_id, boot_epoch, seq_nonce, stage, anomaly_type, severity,
                                    source_endpoint, entropy_h_mm, occurrences, details)
    SELECT COALESCE(to_timestamp(r.unix_ts), now()),
           CASE WHEN r.node_id BETWEEN 0 AND 11 THEN r.node_id END,
           CASE WHEN r.boot_epoch BETWEEN 0 AND 65535 THEN r.boot_epoch END,
           CASE WHEN r.seq_nonce BETWEEN 0 AND 4294967295 THEN r.seq_nonce END,
           r.stage, left(r.type, 32), r.severity, left(r.endpoint, 64),
           CASE WHEN r.entropy_h_mm BETWEEN 0 AND 99 THEN r.entropy_h_mm END,
           GREATEST(COALESCE(r.occurrences, 1), 1), COALESCE(r.details, '{}'::jsonb)
    FROM jsonb_to_recordset(p_batch) AS r(node_id INTEGER, boot_epoch INTEGER, seq_nonce BIGINT, stage TEXT,
                                          type TEXT, severity TEXT, endpoint TEXT, entropy_h_mm NUMERIC,
                                          occurrences INTEGER, details JSONB, unix_ts BIGINT);
    GET DIAGNOSTICS v_n = ROW_COUNT;
    RETURN v_n;
END;
$$;

-- -----------------------------------------------------------------------------------------------------
-- 3. ACID reservation with a pessimistic row lock.
--
-- SELECT ... FOR UPDATE on the node and its safety_limits row serialises concurrent reservations for the
-- same node: a second NOC operator's transaction blocks until the first commits, then re-reads the
-- committed LOTO flag, DoD limit and booked capacity. This closes the check-then-act race in which two
-- requests that are each individually valid together exceed the battery's 80 % DoD ceiling.
-- The same LOTO and DoD rules are enforced at the edge (C++ Edge SIS) - defence in depth.
--
-- Sector ceilings (cumulative threshold of overlapping reservations):
--   SOLAR_BANK 95 %, BATTERY_VAULT = safety_limits.max_dod_pct (80 %), FILTRATION_BAY 90 %.
-- T-SQL: SELECT ... FROM nodes WITH (UPDLOCK, HOLDLOCK, ROWLOCK) WHERE node_code = @code; inside
--        BEGIN TRAN ... COMMIT under SET XACT_ABORT ON.
-- -----------------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION reserve_resource(
    p_node_code     TEXT,
    p_requester_id  TEXT,
    p_email         TEXT,
    p_start_date    DATE,
    p_hours         INTEGER,
    p_threshold     NUMERIC,
    p_priority      TEXT,
    p_channels      TEXT[] DEFAULT ARRAY['dashboard'],
    p_notes         TEXT DEFAULT NULL,
    p_actor         TEXT DEFAULT 'noc-web')
RETURNS allocations
LANGUAGE plpgsql AS $$
DECLARE
    v_node     nodes%ROWTYPE;
    v_lim      safety_limits%ROWTYPE;
    v_slot     TSTZRANGE;
    v_ceiling  NUMERIC;
    v_booked   NUMERIC;
    v_row      allocations%ROWTYPE;
BEGIN
    PERFORM set_config('ecogrid.actor', coalesce(p_actor, 'unknown'), TRUE);

    IF p_hours IS NULL OR p_hours NOT BETWEEN 1 AND 4 OR p_threshold IS NULL OR p_threshold NOT BETWEEN 10 AND 95
       OR p_start_date IS NULL THEN
        RAISE EXCEPTION 'duration must be 1-4 h and threshold 10-95 %%' USING ERRCODE = 'EG422';
    END IF;

    SELECT n.* INTO v_node FROM nodes n WHERE n.node_code = upper(p_node_code) FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unknown node %', p_node_code USING ERRCODE = 'EG404';
    END IF;
    SELECT s.* INTO v_lim FROM safety_limits s WHERE s.node_id = v_node.node_id FOR UPDATE;

    IF v_lim.edge_interlock_locked OR v_node.operational_state IN ('MAINTENANCE', 'FAULT') THEN
        RAISE EXCEPTION 'node % is % with edge interlock %: reservations are blocked (LOTO)',
              v_node.node_code, v_node.operational_state,
              CASE WHEN v_lim.edge_interlock_locked THEN 'LOCKED' ELSE 'unlocked' END
              USING ERRCODE = 'EG001', HINT = 'Release the lock-out/tag-out through the maintenance procedure first.';
    END IF;

    IF v_node.sector = 'BATTERY_VAULT' AND p_threshold > v_lim.max_dod_pct THEN
        RAISE EXCEPTION 'battery % reservation of % %% depth of discharge exceeds the % %% DoD limit (SoC floor % %%)',
              v_node.node_code, p_threshold, v_lim.max_dod_pct, v_lim.min_soc_pct USING ERRCODE = 'EG002';
    END IF;

    v_ceiling := CASE v_node.sector WHEN 'SOLAR_BANK' THEN 95 WHEN 'BATTERY_VAULT' THEN v_lim.max_dod_pct ELSE 90 END;
    IF p_threshold > v_ceiling THEN
        RAISE EXCEPTION '% threshold % %% exceeds the sector ceiling % %%', v_node.sector, p_threshold, v_ceiling
              USING ERRCODE = 'EG003';
    END IF;

    IF lower(p_priority) = 'critical' AND NOT ('sms' = ANY (p_channels)) THEN
        RAISE EXCEPTION 'critical reservations must include the SMS channel' USING ERRCODE = 'EG004';
    END IF;

    v_slot := tstzrange(((p_start_date + TIME '08:00') AT TIME ZONE 'Asia/Baghdad'),
                        ((p_start_date + TIME '08:00') AT TIME ZONE 'Asia/Baghdad') + make_interval(hours => p_hours),
                        '[)');

    SELECT coalesce(sum(a.threshold_pct), 0) INTO v_booked
    FROM allocations a
    WHERE a.node_id = v_node.node_id AND a.status IN ('RESERVED', 'ACTIVE') AND a.slot && v_slot;

    IF v_booked + p_threshold > v_ceiling THEN
        RAISE EXCEPTION 'node % already has % %% booked in that slot; % %% more would exceed % %%',
              v_node.node_code, v_booked, p_threshold, v_ceiling USING ERRCODE = 'EG005';
    END IF;

    INSERT INTO allocations (receipt_code, node_id, requester_id, requester_email, slot, duration_hours,
                             threshold_pct, reserved_quantity, priority, channels, notes)
    VALUES ('EG-' || to_char(p_start_date, 'YYMMDD') || '-' || v_node.node_code || '-' ||
                lpad(nextval('allocation_receipt_seq')::TEXT, 5, '0'),
            v_node.node_id, p_requester_id, lower(p_email), v_slot, p_hours, p_threshold,
            round(v_node.capacity_value * p_threshold / 100.0, 2), lower(p_priority),
            p_channels::VARCHAR(10)[], nullif(btrim(p_notes), ''))
    RETURNING * INTO v_row;
    RETURN v_row;
END;
$$;

CREATE OR REPLACE FUNCTION release_allocation(p_receipt TEXT, p_actor TEXT DEFAULT 'noc-web')
RETURNS allocations
LANGUAGE plpgsql AS $$
DECLARE v_row allocations%ROWTYPE;
BEGIN
    PERFORM set_config('ecogrid.actor', coalesce(p_actor, 'unknown'), TRUE);
    UPDATE allocations SET status = 'RELEASED', released_at = now()
    WHERE receipt_code = p_receipt AND status IN ('RESERVED', 'ACTIVE')
    RETURNING * INTO v_row;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no open allocation with receipt %', p_receipt USING ERRCODE = 'EG404';
    END IF;
    RETURN v_row;
END;
$$;

CREATE OR REPLACE FUNCTION expire_allocations()
RETURNS INTEGER
LANGUAGE sql AS $$
    WITH x AS (UPDATE allocations SET status = 'EXPIRED', released_at = upper(slot)
               WHERE status IN ('RESERVED', 'ACTIVE') AND upper(slot) < now() RETURNING 1)
    SELECT count(*)::INTEGER FROM x;
$$;

-- -----------------------------------------------------------------------------------------------------
-- 4. Operational state changes. A locked node can only leave MAINTENANCE through release_loto(), which
--    requires a named authoriser and is audited (IEC 62443-3-3 SR 2.1 / OSHA 1910.147 style LOTO).
-- -----------------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION set_node_state(p_node_code TEXT, p_state TEXT, p_actor TEXT DEFAULT 'noc-web')
RETURNS nodes
LANGUAGE plpgsql AS $$
DECLARE v_node nodes%ROWTYPE; v_locked BOOLEAN;
BEGIN
    PERFORM set_config('ecogrid.actor', coalesce(p_actor, 'unknown'), TRUE);
    SELECT n.* INTO v_node FROM nodes n WHERE n.node_code = upper(p_node_code) FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'unknown node %', p_node_code USING ERRCODE = 'EG404'; END IF;
    SELECT edge_interlock_locked INTO v_locked FROM safety_limits WHERE node_id = v_node.node_id FOR UPDATE;
    IF v_locked AND upper(p_state) <> 'MAINTENANCE' THEN
        RAISE EXCEPTION 'node % is locked out (LOTO); use release_loto() first', v_node.node_code USING ERRCODE = 'EG001';
    END IF;
    UPDATE nodes SET operational_state = upper(p_state), updated_at = now()
    WHERE node_id = v_node.node_id RETURNING * INTO v_node;
    RETURN v_node;
END;
$$;

CREATE OR REPLACE FUNCTION release_loto(p_node_code TEXT, p_authorised_by TEXT)
RETURNS nodes
LANGUAGE plpgsql AS $$
DECLARE v_node nodes%ROWTYPE;
BEGIN
    IF coalesce(btrim(p_authorised_by), '') = '' THEN
        RAISE EXCEPTION 'LOTO release needs a named authoriser' USING ERRCODE = 'EG422';
    END IF;
    PERFORM set_config('ecogrid.actor', p_authorised_by, TRUE);
    SELECT n.* INTO v_node FROM nodes n WHERE n.node_code = upper(p_node_code) FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'unknown node %', p_node_code USING ERRCODE = 'EG404'; END IF;
    UPDATE safety_limits SET edge_interlock_locked = FALSE WHERE node_id = v_node.node_id;
    UPDATE nodes SET operational_state = 'STANDBY', updated_at = now()
    WHERE node_id = v_node.node_id RETURNING * INTO v_node;
    RETURN v_node;
END;
$$;

-- -----------------------------------------------------------------------------------------------------
-- 5. Integrity trigger: a node's addresses must lie inside its zone's IPv4 / IPv6 subnets.
--    (A CHECK constraint cannot reference another table; a trigger can.)
-- -----------------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION trg_nodes_ip_in_zone()
RETURNS TRIGGER
LANGUAGE plpgsql AS $$
DECLARE z zones%ROWTYPE;
BEGIN
    SELECT * INTO z FROM zones WHERE zone_id = NEW.zone_id;
    IF NOT (NEW.ipv4_address << z.ipv4_cidr) THEN
        RAISE EXCEPTION 'node % IPv4 % is outside % (%)', NEW.node_code, NEW.ipv4_address, z.zone_id, z.ipv4_cidr
              USING ERRCODE = 'EG422';
    END IF;
    IF NEW.ipv6_address IS NOT NULL AND NOT (NEW.ipv6_address << z.ipv6_cidr) THEN
        RAISE EXCEPTION 'node % IPv6 % is outside % (%)', NEW.node_code, NEW.ipv6_address, z.zone_id, z.ipv6_cidr
              USING ERRCODE = 'EG422';
    END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS nodes_ip_in_zone ON nodes;
CREATE TRIGGER nodes_ip_in_zone BEFORE INSERT OR UPDATE OF ipv4_address, ipv6_address, zone_id ON nodes
    FOR EACH ROW EXECUTE FUNCTION trg_nodes_ip_in_zone();

-- -----------------------------------------------------------------------------------------------------
-- 6. Generic JSONB audit trigger. TG_ARGV lists the primary-key columns; changed_cols holds only the
--    columns whose value actually changed, so UPDATEs that change nothing are not logged.
-- T-SQL: AFTER INSERT, UPDATE, DELETE trigger reading inserted/deleted with FOR JSON PATH.
-- -----------------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION trg_audit_row()
RETURNS TRIGGER
LANGUAGE plpgsql AS $$
DECLARE
    v_old JSONB := CASE WHEN TG_OP IN ('UPDATE', 'DELETE') THEN to_jsonb(OLD) END;
    v_new JSONB := CASE WHEN TG_OP IN ('INSERT', 'UPDATE') THEN to_jsonb(NEW) END;
    v_key JSONB := '{}'::jsonb;
    v_changed TEXT[];
    i INTEGER;
BEGIN
    FOR i IN 0 .. TG_NARGS - 1 LOOP
        v_key := v_key || jsonb_build_object(TG_ARGV[i], coalesce(v_new, v_old) -> TG_ARGV[i]);
    END LOOP;
    IF TG_OP = 'UPDATE' THEN
        SELECT array_agg(n.key ORDER BY n.key) INTO v_changed
        FROM jsonb_each(v_new) n
        WHERE n.value IS DISTINCT FROM v_old -> n.key AND n.key <> 'updated_at';
        IF v_changed IS NULL THEN
            RETURN NULL;
        END IF;
    END IF;
    INSERT INTO audit_logs (table_name, operation, row_key, old_data, new_data, changed_cols, app_actor)
    VALUES (TG_TABLE_NAME, TG_OP, v_key, v_old, v_new, v_changed,
            nullif(current_setting('ecogrid.actor', TRUE), ''));
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS audit_zones ON zones;
CREATE TRIGGER audit_zones AFTER INSERT OR UPDATE OR DELETE ON zones
    FOR EACH ROW EXECUTE FUNCTION trg_audit_row('zone_id');
DROP TRIGGER IF EXISTS audit_nodes ON nodes;
CREATE TRIGGER audit_nodes AFTER INSERT OR UPDATE OR DELETE ON nodes
    FOR EACH ROW EXECUTE FUNCTION trg_audit_row('node_id', 'node_code');
DROP TRIGGER IF EXISTS audit_safety_limits ON safety_limits;
CREATE TRIGGER audit_safety_limits AFTER INSERT OR UPDATE OR DELETE ON safety_limits
    FOR EACH ROW EXECUTE FUNCTION trg_audit_row('node_id');
DROP TRIGGER IF EXISTS audit_allocations ON allocations;
CREATE TRIGGER audit_allocations AFTER INSERT OR UPDATE OR DELETE ON allocations
    FOR EACH ROW EXECUTE FUNCTION trg_audit_row('allocation_id', 'receipt_code');

-- Audit log is append-only: block UPDATE, DELETE and TRUNCATE for everyone, owner included.
CREATE OR REPLACE FUNCTION trg_audit_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only (% refused)', TG_OP USING ERRCODE = 'EG403';
END;
$$;
DROP TRIGGER IF EXISTS audit_logs_immutable ON audit_logs;
CREATE TRIGGER audit_logs_immutable BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION trg_audit_immutable();
DROP TRIGGER IF EXISTS audit_logs_no_truncate ON audit_logs;
CREATE TRIGGER audit_logs_no_truncate BEFORE TRUNCATE ON audit_logs
    FOR EACH STATEMENT EXECUTE FUNCTION trg_audit_immutable();

-- -----------------------------------------------------------------------------------------------------
-- 6b. v2.1 partition maintenance and retention for telemetry_readings (PARTITION BY RANGE (rtu_ts)).
--     ensure_telemetry_partitions(): idempotent; creates one partition per UTC day from p_from for
--       p_days_ahead days. Rows already sitting in the DEFAULT partition for a new day are moved into it
--       (PostgreSQL refuses to create a partition whose range the DEFAULT partition already holds rows for).
--     prune_telemetry_partitions(): rolls every day older than p_retain_days up into telemetry_hourly,
--       then DETACHes and DROPs it - O(1) retention with no table bloat - and writes one audit_logs row per
--       partition retired. p_dry_run reports without changing anything.
--     Schedule: the gateway calls ensure_telemetry_partitions() on connect and every 6 hours; retention is
--     a DBA job (cron / Task Scheduler / pg_cron): SELECT * FROM prune_telemetry_partitions(90);
-- -----------------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION telemetry_partition_name(p_day DATE)
RETURNS TEXT LANGUAGE sql IMMUTABLE AS $$ SELECT 'telemetry_readings_' || to_char(p_day, 'YYYYMMDD') $$;

CREATE OR REPLACE FUNCTION ensure_telemetry_partitions(p_from DATE DEFAULT (now() AT TIME ZONE 'UTC')::date - 1,
                                                       p_days_ahead INTEGER DEFAULT 7)
RETURNS INTEGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    v_day     DATE;
    v_name    TEXT;
    v_lo      TIMESTAMPTZ;
    v_hi      TIMESTAMPTZ;
    v_created INTEGER := 0;
    v_moved   BIGINT;
BEGIN
    IF p_days_ahead < 0 OR p_days_ahead > 366 THEN
        RAISE EXCEPTION 'p_days_ahead must be 0..366' USING ERRCODE = 'EG422';
    END IF;
    FOR v_day IN SELECT generate_series(p_from, p_from + p_days_ahead, INTERVAL '1 day')::date LOOP
        v_name := telemetry_partition_name(v_day);
        CONTINUE WHEN to_regclass('public.' || v_name) IS NOT NULL;
        v_lo := v_day::timestamp AT TIME ZONE 'UTC';
        v_hi := (v_day + 1)::timestamp AT TIME ZONE 'UTC';
        CREATE TEMP TABLE IF NOT EXISTS tmp_partition_move (LIKE telemetry_readings) ON COMMIT DROP;
        TRUNCATE tmp_partition_move;
        WITH moved AS (DELETE FROM telemetry_readings_default WHERE rtu_ts >= v_lo AND rtu_ts < v_hi RETURNING *)
        INSERT INTO tmp_partition_move SELECT * FROM moved;
        GET DIAGNOSTICS v_moved = ROW_COUNT;
        EXECUTE format('CREATE TABLE %I PARTITION OF telemetry_readings FOR VALUES FROM (%L) TO (%L)', v_name, v_lo, v_hi);
        IF v_moved > 0 THEN
            INSERT INTO telemetry_readings SELECT * FROM tmp_partition_move;
            RAISE NOTICE 'ensure_telemetry_partitions: moved % rows from the DEFAULT partition into %', v_moved, v_name;
        END IF;
        v_created := v_created + 1;
    END LOOP;
    RETURN v_created;
END;
$$;

-- Hourly roll-up of one partition (optionally only rows before p_before). energy_kwh = mean power x covered span:
-- n frames span n-1 intervals, so the span is scaled by n/(n-1) and capped at the hour.
CREATE OR REPLACE FUNCTION telemetry_rollup_hourly(p_part REGCLASS, p_before TIMESTAMPTZ)
RETURNS INTEGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE v_n INTEGER;
BEGIN
    EXECUTE format($q$
        INSERT INTO telemetry_hourly (node_id, hour_start, frames, critical_frames, avg_power_kw, max_power_kw,
                                      min_temp_c, max_temp_c, avg_soc_pct, max_pm25_ugm3, energy_kwh)
        SELECT node_id, date_trunc('hour', rtu_ts), count(*), count(*) FILTER (WHERE is_critical),
               round(avg(power_kw), 3), max(power_kw), min(temp_c), max(temp_c), round(avg(soc_pct), 1),
               max(pm25_ugm3),
               round(avg(power_kw) * LEAST(1.0, EXTRACT(EPOCH FROM max(rtu_ts) - min(rtu_ts)) / 3600.0
                     * count(*) / GREATEST(count(*) - 1, 1)), 3)
        FROM %s WHERE $1 IS NULL OR rtu_ts < $1
        GROUP BY node_id, date_trunc('hour', rtu_ts)
        ON CONFLICT (node_id, hour_start) DO NOTHING$q$, p_part) USING p_before;
    GET DIAGNOSTICS v_n = ROW_COUNT;
    RETURN v_n;
END;
$$;

CREATE OR REPLACE FUNCTION prune_telemetry_partitions(p_retain_days INTEGER DEFAULT 90, p_dry_run BOOLEAN DEFAULT FALSE)
RETURNS TABLE (partition_name TEXT, day DATE, row_count BIGINT, hours_rolled_up INTEGER, action TEXT)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    v_cutoff DATE := (now() AT TIME ZONE 'UTC')::date - p_retain_days;
    r        RECORD;
    v_rows   BIGINT;
    v_hours  INTEGER;
BEGIN
    IF p_retain_days < 1 THEN
        RAISE EXCEPTION 'retention must keep at least 1 day' USING ERRCODE = 'EG422';
    END IF;
    FOR r IN
        SELECT c.relname,
               to_date(substring(c.relname FROM 'telemetry_readings_([0-9]{8})$'), 'YYYYMMDD') AS pday
        FROM pg_inherits i
        JOIN pg_class c ON c.oid = i.inhrelid
        WHERE i.inhparent = 'telemetry_readings'::regclass AND c.relname ~ '^telemetry_readings_[0-9]{8}$'
        ORDER BY 2
    LOOP
        CONTINUE WHEN r.pday >= v_cutoff;
        EXECUTE format('SELECT count(*) FROM %I', r.relname) INTO v_rows;
        IF p_dry_run THEN
            partition_name := r.relname; day := r.pday; row_count := v_rows; hours_rolled_up := 0; action := 'WOULD_DROP';
            RETURN NEXT;
            CONTINUE;
        END IF;
        EXECUTE format('SELECT telemetry_rollup_hourly(%L::regclass, NULL)', r.relname) INTO v_hours;
        EXECUTE format('ALTER TABLE telemetry_readings DETACH PARTITION %I', r.relname);
        EXECUTE format('DROP TABLE %I', r.relname);
        INSERT INTO audit_logs (table_name, operation, row_key, old_data, new_data, app_actor)
        VALUES ('telemetry_readings', 'DELETE', jsonb_build_object('partition', r.relname),
                jsonb_build_object('day', r.pday, 'rows', v_rows),
                jsonb_build_object('hourly_rows', v_hours, 'retain_days', p_retain_days), 'retention');
        partition_name := r.relname; day := r.pday; row_count := v_rows; hours_rolled_up := v_hours; action := 'ROLLED_UP_AND_DROPPED';
        RETURN NEXT;
    END LOOP;
    -- frames from a skewed RTU clock that sit in the DEFAULT partition age out the same way (row DELETE here)
    SELECT count(*) INTO v_rows FROM telemetry_readings_default WHERE rtu_ts < v_cutoff::timestamp AT TIME ZONE 'UTC';
    IF v_rows > 0 THEN
        v_hours := 0;
        IF NOT p_dry_run THEN
            v_hours := telemetry_rollup_hourly('telemetry_readings_default'::regclass, v_cutoff::timestamp AT TIME ZONE 'UTC');
            DELETE FROM telemetry_readings_default WHERE rtu_ts < v_cutoff::timestamp AT TIME ZONE 'UTC';
        END IF;
        partition_name := 'telemetry_readings_default'; day := NULL; row_count := v_rows; hours_rolled_up := v_hours;
        action := CASE WHEN p_dry_run THEN 'WOULD_PURGE' ELSE 'ROLLED_UP_AND_PURGED' END;
        RETURN NEXT;
    END IF;
END;
$$;

SELECT ensure_telemetry_partitions();

-- -----------------------------------------------------------------------------------------------------
-- 7. Read models for the NOC
-- -----------------------------------------------------------------------------------------------------
CREATE OR REPLACE VIEW v_node_status AS
SELECT n.node_id, n.node_code, n.sector, n.display_name, n.operational_state, n.zone_id,
       host(n.ipv4_address) AS ipv4, host(n.ipv6_address) AS ipv6, n.capacity_value, n.capacity_unit,
       s.max_temp_c, s.min_soc_pct, s.max_dod_pct, s.max_pm25_ugm3, s.max_tds_ppm, s.edge_interlock_locked,
       t.rtu_ts AS last_seen, t.voltage_v, t.current_a, t.power_kw, t.temp_c, t.irradiance_wm2, t.soc_pct,
       t.pm25_ugm3, t.tds_ppm, t.is_critical,
       (t.temp_c >= s.max_temp_c) AS over_temperature,
       (n.sector = 'BATTERY_VAULT' AND t.soc_pct < s.min_soc_pct) AS below_soc_floor,
       coalesce(a.booked_pct, 0) AS booked_pct_now
FROM nodes n
JOIN safety_limits s USING (node_id)
LEFT JOIN LATERAL (SELECT * FROM telemetry_readings r WHERE r.node_id = n.node_id
                   ORDER BY r.rtu_ts DESC LIMIT 1) t ON TRUE
LEFT JOIN LATERAL (SELECT sum(threshold_pct) AS booked_pct FROM allocations x
                   WHERE x.node_id = n.node_id AND x.status IN ('RESERVED', 'ACTIVE') AND x.slot @> now()) a ON TRUE;

CREATE OR REPLACE VIEW v_security_summary_24h AS
SELECT stage, anomaly_type, severity, count(*) AS events, sum(occurrences) AS occurrences,
       max(detected_at) AS last_seen
FROM security_anomalies
WHERE detected_at > now() - INTERVAL '24 hours'
GROUP BY stage, anomaly_type, severity;

CREATE OR REPLACE VIEW v_ingest_quality AS
SELECT node_id, ingest_source, count(*) AS frames, sum(fec_repairs) AS fec_bit_repairs,
       round(avg(CASE WHEN compressed THEN 1 ELSE 0 END) * 100, 1) AS compressed_pct,
       round(avg(entropy_h_mm), 3) AS mean_entropy_h_mm, max(rtu_ts) AS last_seen
FROM telemetry_readings
GROUP BY node_id, ingest_source;

-- -----------------------------------------------------------------------------------------------------
-- 8. Least-privilege roles (NOLOGIN group roles; the docker login user is granted membership)
-- -----------------------------------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ecogrid_gateway') THEN
        CREATE ROLE ecogrid_gateway NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ecogrid_noc_readonly') THEN
        CREATE ROLE ecogrid_noc_readonly NOLOGIN;
    END IF;
END;
$$;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM ecogrid_gateway, ecogrid_noc_readonly;
GRANT USAGE ON SCHEMA public TO ecogrid_gateway, ecogrid_noc_readonly;
GRANT SELECT ON zones, nodes, safety_limits, v_node_status, v_security_summary_24h, v_ingest_quality
    TO ecogrid_gateway, ecogrid_noc_readonly;
GRANT SELECT, INSERT ON telemetry_readings, security_anomalies TO ecogrid_gateway;
GRANT SELECT ON telemetry_hourly TO ecogrid_gateway, ecogrid_noc_readonly;
GRANT SELECT, INSERT, UPDATE ON allocations, nodes, safety_limits TO ecogrid_gateway;
GRANT INSERT ON audit_logs TO ecogrid_gateway;
GRANT USAGE ON SEQUENCE allocation_receipt_seq TO ecogrid_gateway;
GRANT EXECUTE ON FUNCTION ingest_telemetry_batch(JSONB), ingest_anomaly_batch(JSONB),
    reserve_resource(TEXT, TEXT, TEXT, DATE, INTEGER, NUMERIC, TEXT, TEXT[], TEXT, TEXT),
    release_allocation(TEXT, TEXT), expire_allocations(), set_node_state(TEXT, TEXT, TEXT),
    ensure_telemetry_partitions(DATE, INTEGER)
    TO ecogrid_gateway;
-- retention destroys raw history: a DBA job, never the network-facing gateway
REVOKE EXECUTE ON FUNCTION prune_telemetry_partitions(INTEGER, BOOLEAN) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION telemetry_rollup_hourly(REGCLASS, TIMESTAMPTZ) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION ensure_telemetry_partitions(DATE, INTEGER) FROM PUBLIC;
-- release_loto() is deliberately NOT granted to the gateway: lifting a LOTO is a human, on-site action.
REVOKE EXECUTE ON FUNCTION release_loto(TEXT, TEXT) FROM PUBLIC;
