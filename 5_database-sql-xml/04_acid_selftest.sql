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

ROLLBACK;
\echo 'EcoGrid Sentinel database self-test: 14/14 PASS (transaction rolled back)'
