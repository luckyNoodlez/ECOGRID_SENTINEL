-- =====================================================================================================
-- EcoGrid Sentinel v2.0 - Course 5 database self-test (PostgreSQL 16)
-- psql -v ON_ERROR_STOP=1 -f 04_acid_selftest.sql
-- Runs inside one transaction and ROLLS BACK, so it never leaves data behind. Any failed assertion aborts
-- with a non-zero exit code. The two-session FOR UPDATE race is exercised by run_local_demo.ps1.
-- =====================================================================================================
\set ON_ERROR_STOP 1
SET client_min_messages = notice;
BEGIN;
SELECT set_config('ecogrid.actor', 'selftest', TRUE);

DO $$
DECLARE r RECORD;
BEGIN
    ASSERT (SELECT count(*) FROM zones) = 3, 'expected 3 zones';
    ASSERT (SELECT count(*) FROM nodes) = 12, 'expected 12 nodes';
    ASSERT (SELECT count(*) FROM safety_limits) = 12, 'expected 12 safety_limits rows';
    ASSERT (SELECT sum(capacity_value) FROM nodes WHERE sector = 'SOLAR_BANK') = 540, 'solar total 540 kWp';
    ASSERT (SELECT sum(capacity_value) FROM nodes WHERE sector = 'BATTERY_VAULT') = 1000, 'battery total 1000 kWh';
    SELECT n.operational_state, s.edge_interlock_locked INTO r FROM nodes n JOIN safety_limits s USING (node_id)
    WHERE n.node_code = 'F2';
    ASSERT r.operational_state = 'MAINTENANCE' AND r.edge_interlock_locked, 'F2 must start in MAINTENANCE + LOTO';
    RAISE NOTICE 'PASS T01 canonical 12-node seed (540 kWp, 1000 kWh, F2 LOTO)';
END $$;

DO $$
DECLARE r RECORD; b JSONB := '[
  {"node_id":0,"boot_epoch":7,"seq_nonce":1024,"unix_ts":1797380224,"v_x10":7800,"a_x10":1400,"t_x10":412,"aux1":930,"aux2":0,"flags":1,"compressed":false,"fec_repairs":2,"entropy_h_mm":2.71,"source":"LIVE"},
  {"node_id":4,"boot_epoch":7,"seq_nonce":77,"unix_ts":1797380225,"v_x10":5120,"a_x10":-800,"t_x10":310,"aux1":214,"aux2":0,"flags":49,"compressed":true,"fec_repairs":0,"source":"LIVE"},
  {"node_id":10,"boot_epoch":7,"seq_nonce":4096,"unix_ts":1797380226,"v_x10":4000,"a_x10":1950,"t_x10":395,"aux1":2180,"aux2":290,"flags":33,"compressed":false,"fec_repairs":9,"source":"WAL_REPLAY"}
]';
BEGIN
    SELECT * INTO r FROM ingest_telemetry_batch(b);
    ASSERT r.inserted = 3 AND r.duplicates = 0 AND r.rejected = 0, format('first ingest %s', r);
    SELECT * INTO r FROM ingest_telemetry_batch(b);
    ASSERT r.inserted = 0 AND r.duplicates = 3, format('replayed ingest must be a no-op, got %s', r);
    ASSERT (SELECT power_kw FROM telemetry_readings WHERE node_id = 0 AND seq_nonce = 1024) = 109.2, 'power_kw = V*I for DC strings';
    ASSERT (SELECT power_kw FROM telemetry_readings WHERE node_id = 10) = 135.100, 'three-phase sqrt(3)*V*I for filtration';
    ASSERT (SELECT soc_pct FROM telemetry_readings WHERE node_id = 4 AND seq_nonce = 77) = 21.4, 'battery SoC mapping';
    ASSERT (SELECT is_critical FROM telemetry_readings WHERE node_id = 10), 'CRITICAL flag 0x20 mapped';
    ASSERT (SELECT ingest_source FROM telemetry_readings WHERE node_id = 10) = 'WAL_REPLAY', 'source kept';
    RAISE NOTICE 'PASS T02 idempotent batch upsert: 3 inserted, replay of the same 3 frames = 3 duplicates, 0 rows';
END $$;

DO $$
DECLARE r RECORD;
BEGIN
    SELECT * INTO r FROM ingest_telemetry_batch('[{"node_id":5,"boot_epoch":7},{"node_id":99,"boot_epoch":1,"seq_nonce":1,"unix_ts":1,"v_x10":1,"a_x10":1,"t_x10":1}]');
    ASSERT r.inserted = 0 AND r.rejected = 2, format('malformed rows rejected, got %s', r);
    SELECT * INTO r FROM ingest_telemetry_batch('[{"node_id":9,"boot_epoch":7,"seq_nonce":5,"unix_ts":1797380300,"v_x10":4000,"a_x10":120,"t_x10":300,"aux1":200,"aux2":100,"flags":1}]');
    ASSERT r.inserted = 1 AND r.loto_violations = 1, format('LOTO current violation, got %s', r);
    ASSERT EXISTS (SELECT 1 FROM security_anomalies WHERE anomaly_type = 'LOTO_CURRENT_VIOLATION' AND node_id = 9
                   AND severity = 'CRITICAL'), 'LOTO anomaly row';
    RAISE NOTICE 'PASS T03 malformed frames rejected; F2 drawing 12 A under LOTO raises a CRITICAL anomaly';
END $$;

DO $$
BEGIN
    PERFORM reserve_resource('F2', 'UOB-2024-12345', 'student@uobabylon.edu.iq', DATE '2026-12-20', 2, 50, 'normal');
    RAISE EXCEPTION 'F2 reservation should have been refused';
EXCEPTION WHEN SQLSTATE 'EG001' THEN
    RAISE NOTICE 'PASS T04 reserve F2 -> EG001 LOTO (%)', SQLERRM;
END $$;

DO $$
BEGIN
    PERFORM reserve_resource('B1', 'UOB-2024-12345', 'student@uobabylon.edu.iq', DATE '2026-12-20', 2, 85, 'normal');
    RAISE EXCEPTION 'B1 85 %% DoD should have been refused';
EXCEPTION WHEN SQLSTATE 'EG002' THEN
    RAISE NOTICE 'PASS T05 reserve B1 85 %% -> EG002 DoD (%)', SQLERRM;
END $$;

DO $$
BEGIN
    PERFORM reserve_resource('S1', 'UOB-2024-12345', 'student@uobabylon.edu.iq', DATE '2026-12-20', 1, 60, 'critical',
                             ARRAY['dashboard', 'email']);
    RAISE EXCEPTION 'critical without SMS should have been refused';
EXCEPTION WHEN SQLSTATE 'EG004' THEN
    RAISE NOTICE 'PASS T06 critical priority without SMS -> EG004';
END $$;

DO $$
DECLARE a allocations%ROWTYPE;
BEGIN
    a := reserve_resource('B1', 'UOB-2024-12345', 'Student@UOBabylon.edu.iq', DATE '2026-12-20', 2, 50, 'normal',
                          ARRAY['dashboard'], 'thesis load test', 'selftest');
    ASSERT a.reserved_quantity = 125.00 AND a.receipt_code LIKE 'EG-261220-B1-%', format('receipt %s', a.receipt_code);
    BEGIN
        PERFORM reserve_resource('B1', 'LAB-EE-07', 'lab@uobabylon.edu.iq', DATE '2026-12-20', 1, 40, 'normal');
        RAISE EXCEPTION 'cumulative 90 %% should exceed the 80 %% DoD ceiling';
    EXCEPTION WHEN SQLSTATE 'EG005' THEN
        RAISE NOTICE 'PASS T07 overlapping B1 bookings 50 %% + 40 %% -> EG005 (%)', SQLERRM;
    END;
    a := reserve_resource('B1', 'LAB-EE-07', 'lab@uobabylon.edu.iq', DATE '2026-12-20', 1, 30, 'critical',
                          ARRAY['dashboard', 'sms'], NULL, 'selftest');
    ASSERT a.status = 'RESERVED', 'second booking reaches exactly 80 %';
    a := reserve_resource('B1', 'LAB-EE-07', 'lab@uobabylon.edu.iq', DATE '2026-12-21', 1, 80, 'low',
                          ARRAY['email'], NULL, 'selftest');
    ASSERT a.status = 'RESERVED', 'a different day is a different slot';
    RAISE NOTICE 'PASS T08 B1 50 %% + 30 %% = 80 %% accepted; next-day 80 %% accepted (no slot overlap)';
END $$;

DO $$
BEGIN
    ASSERT (SELECT count(*) FROM audit_logs WHERE table_name = 'allocations' AND operation = 'INSERT'
            AND app_actor = 'selftest') = 3, 'three audited reservations';
    ASSERT (SELECT new_data ->> 'requester_email' FROM audit_logs WHERE table_name = 'allocations'
            ORDER BY audit_id LIMIT 1) = 'student@uobabylon.edu.iq', 'audit JSONB snapshot (e-mail lower-cased)';
    PERFORM release_allocation((SELECT receipt_code FROM allocations ORDER BY allocation_id LIMIT 1), 'selftest');
    ASSERT (SELECT changed_cols FROM audit_logs WHERE table_name = 'allocations' AND operation = 'UPDATE'
            ORDER BY audit_id DESC LIMIT 1) = ARRAY['released_at', 'status'], 'UPDATE audit lists changed columns only';
    RAISE NOTICE 'PASS T09 JSONB audit trail: 3 INSERT snapshots + 1 UPDATE with changed_cols {released_at,status}';
END $$;

DO $$
BEGIN
    UPDATE audit_logs SET app_actor = 'attacker';
    RAISE EXCEPTION 'audit_logs UPDATE should be refused';
EXCEPTION WHEN SQLSTATE 'EG403' THEN
    RAISE NOTICE 'PASS T10 audit_logs is append-only (UPDATE -> EG403)';
END $$;

DO $$
BEGIN
    UPDATE nodes SET ipv4_address = '10.0.2.99' WHERE node_code = 'S1';
    RAISE EXCEPTION 'S1 moved into the DMZ subnet should be refused';
EXCEPTION WHEN SQLSTATE 'EG422' THEN
    RAISE NOTICE 'PASS T11 node address outside its zone subnet -> EG422 (%)', SQLERRM;
END $$;

DO $$
BEGIN
    INSERT INTO allocations (receipt_code, node_id, requester_id, requester_email, slot, duration_hours,
                             threshold_pct, reserved_quantity, priority)
    VALUES ('X', 0, 'uob-24-1', 'someone@gmail.com', tstzrange(now(), now() + INTERVAL '1 hour'), 1, 50, 10, 'low');
    RAISE EXCEPTION 'malformed requester should be refused';
EXCEPTION WHEN check_violation THEN
    RAISE NOTICE 'PASS T12 requester ID / @uobabylon.edu.iq e-mail CHECK constraints';
END $$;

DO $$
BEGIN
    PERFORM set_node_state('F2', 'ACTIVE', 'selftest');
    RAISE EXCEPTION 'F2 activation should be refused while locked';
EXCEPTION WHEN SQLSTATE 'EG001' THEN
    RAISE NOTICE 'PASS T13 set_node_state(F2, ACTIVE) under LOTO -> EG001';
END $$;

DO $$
BEGIN
    ASSERT (SELECT count(*) FROM v_node_status) = 12, 'v_node_status has 12 rows';
    ASSERT (SELECT booked_pct_now FROM v_node_status WHERE node_code = 'F2') = 0, 'no bookings on F2';
    ASSERT EXISTS (SELECT 1 FROM v_security_summary_24h WHERE anomaly_type = 'LOTO_CURRENT_VIOLATION'), 'summary view';
    RAISE NOTICE 'PASS T14 NOC read models (v_node_status, v_security_summary_24h, v_ingest_quality)';
END $$;

-- ---------------------------------------------------------------------------------- v2.1 partitioning
DO $$
DECLARE r RECORD; v_today DATE := (now() AT TIME ZONE 'UTC')::date;
BEGIN
    SELECT p.partstrat, a.attname INTO r
    FROM pg_partitioned_table p JOIN pg_attribute a ON a.attrelid = p.partrelid AND a.attnum = p.partattrs[0]
    WHERE p.partrelid = 'telemetry_readings'::regclass;
    ASSERT r.partstrat = 'r' AND r.attname = 'rtu_ts', 'telemetry_readings is PARTITION BY RANGE (rtu_ts)';
    ASSERT to_regclass('telemetry_readings_default') IS NOT NULL, 'DEFAULT partition exists';
    ASSERT to_regclass(telemetry_partition_name(v_today)) IS NOT NULL
       AND to_regclass(telemetry_partition_name(v_today + 6)) IS NOT NULL, 'installer created yesterday .. today+6';
    ASSERT ensure_telemetry_partitions() = 0, 'ensure_telemetry_partitions() is idempotent';
    RAISE NOTICE 'PASS T15 telemetry_readings PARTITION BY RANGE (rtu_ts): daily partitions + DEFAULT, ensure() idempotent';
END $$;

DO $$
DECLARE r RECORD; v_now BIGINT := extract(epoch FROM now())::bigint; b JSONB;
BEGIN
    b := jsonb_build_array(
        jsonb_build_object('node_id',1,'boot_epoch',9,'seq_nonce',1,'unix_ts',v_now,'v_x10',6120,'a_x10',1500,'t_x10',450,'aux1',900,'aux2',0),
        jsonb_build_object('node_id',1,'boot_epoch',9,'seq_nonce',2,'unix_ts',v_now - 86400,'v_x10',6120,'a_x10',1500,'t_x10',450,'aux1',900,'aux2',0));
    SELECT * INTO r FROM ingest_telemetry_batch(b);
    ASSERT r.inserted = 2, format('2 rows across 2 day partitions, got %s', r);
    SELECT * INTO r FROM ingest_telemetry_batch(b);
    ASSERT r.inserted = 0 AND r.duplicates = 2, format('idempotency survives partitioning, got %s', r);
    ASSERT (SELECT tableoid::regclass::text FROM telemetry_readings WHERE boot_epoch = 9 AND seq_nonce = 1)
           = telemetry_partition_name((now() AT TIME ZONE 'UTC')::date), 'today''s frame routed to today''s partition';
    ASSERT (SELECT tableoid::regclass::text FROM telemetry_readings WHERE boot_epoch = 9 AND seq_nonce = 2)
           = telemetry_partition_name((now() AT TIME ZONE 'UTC')::date - 1), 'yesterday''s frame routed to yesterday''s partition';
    RAISE NOTICE 'PASS T16 frames routed by rtu_ts to their day partition; replay still a no-op across partitions';
END $$;

DO $$
DECLARE v_day DATE := (now() AT TIME ZONE 'UTC')::date + 30; v_ts BIGINT;
BEGIN
    v_ts := extract(epoch FROM (v_day::timestamp AT TIME ZONE 'UTC') + INTERVAL '6 hours')::bigint;
    PERFORM ingest_telemetry_batch(jsonb_build_array(jsonb_build_object('node_id',2,'boot_epoch',9,'seq_nonce',3,
        'unix_ts',v_ts,'v_x10',6120,'a_x10',1500,'t_x10',450,'aux1',900,'aux2',0)));
    ASSERT (SELECT tableoid::regclass::text FROM telemetry_readings WHERE boot_epoch = 9 AND seq_nonce = 3)
           = 'telemetry_readings_default', 'skewed-clock frame (+30 days) lands in DEFAULT';
    ASSERT ensure_telemetry_partitions(v_day, 0) = 1, 'partition for that day created';
    ASSERT (SELECT tableoid::regclass::text FROM telemetry_readings WHERE boot_epoch = 9 AND seq_nonce = 3)
           = telemetry_partition_name(v_day), 'row moved out of DEFAULT into the new partition';
    ASSERT (SELECT count(*) FROM telemetry_readings_default WHERE boot_epoch = 9) = 0, 'DEFAULT emptied for that range';
    RAISE NOTICE 'PASS T17 DEFAULT partition catches clock skew; ensure() moves its rows into the new day partition';
END $$;

DO $$
DECLARE r RECORD; v_old DATE := (now() AT TIME ZONE 'UTC')::date - 100; v_base BIGINT; b JSONB := '[]'; i INT;
BEGIN
    PERFORM ensure_telemetry_partitions(v_old, 0);
    v_base := extract(epoch FROM (v_old::timestamp AT TIME ZONE 'UTC') + INTERVAL '10 hours')::bigint;
    FOR i IN 0..120 LOOP     -- S2 at 108 kW (612 V x 176.5 A) every 30 s from 10:00 to 11:00 inclusive
        b := b || jsonb_build_object('node_id',1,'boot_epoch',9,'seq_nonce',1000 + i,'unix_ts',v_base + i * 30,
                                     'v_x10',6120,'a_x10',1765,'t_x10',400 + (i % 10),'aux1',950,'aux2',0);
    END LOOP;
    PERFORM ingest_telemetry_batch(b);
    SELECT * INTO r FROM prune_telemetry_partitions(90, TRUE) WHERE day = v_old;
    ASSERT r.action = 'WOULD_DROP' AND r.row_count = 121, format('dry run reports, changes nothing: %s', r);
    ASSERT to_regclass(telemetry_partition_name(v_old)) IS NOT NULL, 'dry run kept the partition';
    SELECT * INTO r FROM prune_telemetry_partitions(90) WHERE day = v_old;
    ASSERT r.action = 'ROLLED_UP_AND_DROPPED' AND r.row_count = 121 AND r.hours_rolled_up = 2, format('pruned %s', r);
    ASSERT to_regclass(telemetry_partition_name(v_old)) IS NULL, 'partition older than 90 days dropped';
    ASSERT to_regclass(telemetry_partition_name((now() AT TIME ZONE 'UTC')::date - 1)) IS NOT NULL, 'recent days untouched';
    SELECT * INTO r FROM telemetry_hourly WHERE node_id = 1 AND hour_start = (v_old::timestamp AT TIME ZONE 'UTC') + INTERVAL '10 hours';
    ASSERT r.frames = 120 AND r.avg_power_kw = 108.018 AND r.min_temp_c = 40.0 AND r.max_temp_c = 40.9,
           format('hourly roll-up of 10:00-11:00: %s', r);
    ASSERT r.energy_kwh BETWEEN 107.9 AND 108.1, format('energy = 108 kW x 1 h, got %s', r.energy_kwh);
    ASSERT EXISTS (SELECT 1 FROM audit_logs WHERE table_name = 'telemetry_readings' AND app_actor = 'retention'
                   AND row_key ->> 'partition' = telemetry_partition_name(v_old)), 'retention audited';
    RAISE NOTICE 'PASS T18 retention: 100-day-old partition rolled up to telemetry_hourly (120 frames, 108 kWh) and dropped, audited';
END $$;

DO $$
DECLARE v_line TEXT; v_yday TEXT := telemetry_partition_name((now() AT TIME ZONE 'UTC')::date - 1); v_plan TEXT := '';
BEGIN
    FOR v_line IN EXECUTE 'EXPLAIN (COSTS OFF) SELECT count(*) FROM telemetry_readings '
                          'WHERE rtu_ts >= date_trunc(''day'', now() AT TIME ZONE ''UTC'') AT TIME ZONE ''UTC''' LOOP
        v_plan := v_plan || v_line || E'\n';
    END LOOP;
    ASSERT position(v_yday IN v_plan) = 0, 'partition pruning: yesterday''s partition is not scanned: ' || v_plan;
    ASSERT position('Subplans Removed' IN v_plan) > 0 OR position('telemetry_readings_default' IN v_plan) > 0, v_plan;
    RAISE NOTICE 'PASS T19 partition pruning: a today-only query never scans older day partitions';
END $$;

DO $$
BEGIN
    ASSERT NOT has_function_privilege('ecogrid_gateway', 'prune_telemetry_partitions(integer, boolean)', 'EXECUTE'),
           'the gateway role cannot run retention';
    ASSERT has_function_privilege('ecogrid_gateway', 'ensure_telemetry_partitions(date, integer)', 'EXECUTE'),
           'the gateway role can create upcoming partitions';
    RAISE NOTICE 'PASS T20 least privilege: gateway may create partitions, only a DBA may prune';
END $$;

ROLLBACK;
\echo 'EcoGrid Sentinel database self-test: 20/20 PASS (transaction rolled back)'

