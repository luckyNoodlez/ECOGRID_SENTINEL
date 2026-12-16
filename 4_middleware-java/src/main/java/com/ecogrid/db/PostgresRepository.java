package com.ecogrid.db;

import com.ecogrid.model.TelemetryRecord;
import com.ecogrid.resilience.CircuitBreakerAndWal.WriteResult;
import com.ecogrid.util.MiniJson;
import java.sql.Array;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

/**
 * PostgreSQL 16 persistence through plain JDBC (driver org.postgresql:postgresql on the classpath).
 *
 * <ul>
 *   <li>Telemetry: one round trip per batch, {@code SELECT * FROM ingest_telemetry_batch(?::jsonb)} - the PL/pgSQL
 *       function does a set-based {@code INSERT ... ON CONFLICT (node_id, boot_epoch, seq_nonce) DO NOTHING}, so WAL
 *       replays and retried batches are idempotent.</li>
 *   <li>Reservations: {@code reserve_resource(...)} takes {@code SELECT ... FOR UPDATE} row locks on the node and
 *       its safety limits; LOTO / DoD / ceiling / capacity violations come back as SQLSTATE EG001..EG005.</li>
 *   <li>Two connections: one owned by the DB flusher thread, one for the HTTP API, so a slow reservation never
 *       stalls ingest. A broken connection is dropped and re-opened on the next call (the circuit breaker in
 *       front of this class decides when that next call happens).</li>
 * </ul>
 * T-SQL note: the same calls map to {@code EXEC dbo.ingest_telemetry_batch @batch = N'...'} (OPENJSON) and
 * {@code EXEC dbo.reserve_resource ...} with {@code WITH (UPDLOCK, HOLDLOCK)} - see 5_database-sql-xml comments.
 */
public final class PostgresRepository implements Repository {
    private final String url;
    private final Properties props = new Properties();
    private Connection ingestConn;
    private Connection apiConn;
    private volatile boolean blackout;
    private final Object ingestLock = new Object();
    private final Object apiLock = new Object();
    /** v2.1: telemetry_readings is partitioned by day; upcoming partitions are created on connect and every 6 h. */
    public static final long PARTITION_CHECK_INTERVAL_MS = 6L * 3600_000L;
    private long lastPartitionCheckMs;
    private volatile String partitionStatus = "not checked yet";

    public PostgresRepository(String url, String user, String password) {
        this.url = url;
        props.setProperty("user", user);
        if (password != null) props.setProperty("password", password);
        props.setProperty("connectTimeout", "3");
        props.setProperty("socketTimeout", "15");
        props.setProperty("loginTimeout", "3");
        props.setProperty("ApplicationName", "ecogrid-dmz-gateway");
        props.setProperty("reWriteBatchedInserts", "true");
    }

    /** Opens a first connection and checks that the schema is installed. Throws if PostgreSQL is unreachable. */
    public String probe() throws SQLException {
        synchronized (apiLock) {
            Connection c = api();
            String info;
            try (PreparedStatement ps = c.prepareStatement("SELECT version(), (SELECT count(*) FROM nodes)");
                 ResultSet rs = ps.executeQuery()) {
                rs.next();
                info = rs.getString(1).split(",")[0] + ", " + rs.getInt(2) + " nodes seeded";
            }
            synchronized (ingestLock) {
                lastPartitionCheckMs = 0;
                maintainPartitions(c);
            }
            return info + ", telemetry partitions " + partitionStatus;
        }
    }

    /** Caller holds ingestLock. Best effort: a schema without partitions (or without the grant) only logs. */
    private void maintainPartitions(Connection c) {
        long now = System.currentTimeMillis();
        if (lastPartitionCheckMs != 0 && now - lastPartitionCheckMs < PARTITION_CHECK_INTERVAL_MS) return;
        lastPartitionCheckMs = now;
        try (PreparedStatement ps = c.prepareStatement("SELECT ensure_telemetry_partitions()");
             ResultSet rs = ps.executeQuery()) {
            rs.next();
            partitionStatus = "ensured (" + rs.getInt(1) + " new day partitions)";
        } catch (SQLException e) {
            partitionStatus = "ensure failed: " + e.getMessage();
        }
    }

    private Connection open() throws SQLException {
        if (blackout) throw new SQLException("simulated database blackout (Chaos #4)", "08001");
        DriverManager.setLoginTimeout(3);
        Connection c = DriverManager.getConnection(url, props);
        c.setAutoCommit(true);
        return c;
    }

    private Connection ingest() throws SQLException {
        if (blackout) throw new SQLException("simulated database blackout (Chaos #4)", "08001");
        if (ingestConn == null || ingestConn.isClosed()) ingestConn = open();
        return ingestConn;
    }

    private Connection api() throws SQLException {
        if (blackout) throw new SQLException("simulated database blackout (Chaos #4)", "08001");
        if (apiConn == null || apiConn.isClosed()) apiConn = open();
        return apiConn;
    }

    private static void closeQuietly(Connection c) {
        try {
            if (c != null) c.close();
        } catch (SQLException ignored) {
            // already broken
        }
    }

    public String partitionStatus() { return partitionStatus; }

    static String toJson(List<TelemetryRecord> batch) {
        List<Object> arr = new ArrayList<>(batch.size());
        for (TelemetryRecord r : batch) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("node_id", r.nodeId());
            m.put("boot_epoch", r.bootEpoch());
            m.put("seq_nonce", r.seq());
            m.put("unix_ts", r.unixTs());
            m.put("v_x10", r.fields()[0]);
            m.put("a_x10", r.fields()[1]);
            m.put("t_x10", r.fields()[2]);
            m.put("aux1", r.fields()[3]);
            m.put("aux2", r.fields()[4]);
            m.put("flags", r.flags());
            m.put("compressed", r.compressed());
            m.put("fec_repairs", r.fecRepairs());
            m.put("entropy_h_mm", r.entropyHmm());
            m.put("source", r.source());
            arr.add(m);
        }
        return MiniJson.write(arr);
    }

    @Override
    public WriteResult write(List<TelemetryRecord> batch) throws Exception {
        synchronized (ingestLock) {
            try {
                Connection c = ingest();
                maintainPartitions(c);
                try (PreparedStatement ps = c.prepareStatement(
                        "SELECT inserted, duplicates, rejected, loto_violations FROM ingest_telemetry_batch(?::jsonb)")) {
                    ps.setString(1, toJson(batch));
                    try (ResultSet rs = ps.executeQuery()) {
                        rs.next();
                        return new WriteResult(rs.getInt(1), rs.getInt(2));
                    }
                }
            } catch (SQLException e) {
                closeQuietly(ingestConn);
                ingestConn = null;
                throw e;
            }
        }
    }

    @Override
    public void writeAnomalies(List<Map<String, Object>> anomalies) throws Exception {
        if (anomalies.isEmpty()) return;
        synchronized (ingestLock) {
            try {
                Connection c = ingest();
                try (PreparedStatement ps = c.prepareStatement("SELECT ingest_anomaly_batch(?::jsonb)")) {
                    ps.setString(1, MiniJson.write(anomalies));
                    ps.executeQuery().close();
                }
            } catch (SQLException e) {
                closeQuietly(ingestConn);
                ingestConn = null;
                throw e;
            }
        }
    }

    @Override
    public Map<String, Object> reserve(ReservationRequest req) throws ReservationException {
        req.validate();
        synchronized (apiLock) {
            try {
                Connection c = api();
                try (PreparedStatement ps = c.prepareStatement(
                        "SELECT allocation_id, receipt_code, node_id, requester_id, requester_email, lower(slot) AS slot_start, "
                                + "upper(slot) AS slot_end, duration_hours, threshold_pct, reserved_quantity, priority, "
                                + "array_to_string(channels, ',') AS channels, notes, status, created_at "
                                + "FROM reserve_resource(?, ?, ?, ?::date, ?, ?::numeric, ?, ?::text[], ?, ?)")) {
                    ps.setString(1, req.nodeCode());
                    ps.setString(2, req.requesterId());
                    ps.setString(3, req.email());
                    ps.setString(4, req.startDate().toString());
                    ps.setInt(5, req.hours());
                    ps.setString(6, Double.toString(req.thresholdPct()));
                    ps.setString(7, req.priority());
                    Array arr = c.createArrayOf("text", req.channels().toArray());
                    ps.setArray(8, arr);
                    ps.setString(9, req.notes());
                    ps.setString(10, req.actor());
                    try (ResultSet rs = ps.executeQuery()) {
                        rs.next();
                        Map<String, Object> row = new LinkedHashMap<>();
                        ResultSetMetaData md = rs.getMetaData();
                        for (int i = 1; i <= md.getColumnCount(); i++) {
                            Object v = rs.getObject(i);
                            row.put(md.getColumnLabel(i), v instanceof Number || v == null ? v : v.toString());
                        }
                        row.put("store", "postgres");
                        return row;
                    }
                }
            } catch (SQLException e) {
                String state = e.getSQLState();
                if (state != null && (state.startsWith("EG") || state.equals("23514"))) {
                    throw new ReservationException(state, ReservationException.httpFor(state), serverMessage(e));
                }
                closeQuietly(apiConn);
                apiConn = null;
                throw new ReservationException("EG503", 503, "database unavailable: " + serverMessage(e));
            }
        }
    }

    private static String serverMessage(SQLException e) {
        String m = String.valueOf(e.getMessage());
        int nl = m.indexOf('\n');
        if (nl > 0) m = m.substring(0, nl);
        return m.startsWith("ERROR: ") ? m.substring(7) : m;
    }

    @Override
    public String mode() { return "postgres"; }

    @Override
    public void setBlackout(boolean on) {
        blackout = on;
        if (on) {
            synchronized (ingestLock) { closeQuietly(ingestConn); ingestConn = null; }
            synchronized (apiLock) { closeQuietly(apiConn); apiConn = null; }
        }
    }

    @Override
    public boolean blackout() { return blackout; }

    @Override
    public void close() {
        closeQuietly(ingestConn);
        closeQuietly(apiConn);
    }
}
