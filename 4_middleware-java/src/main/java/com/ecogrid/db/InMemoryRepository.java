package com.ecogrid.db;

import com.ecogrid.config.Topology;
import com.ecogrid.model.TelemetryRecord;
import com.ecogrid.resilience.CircuitBreakerAndWal.WriteResult;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Fallback store used when no DB_URL is configured (laptop demo without PostgreSQL). It enforces exactly the
 * same rules as 02_procs_triggers.sql - idempotent (node_id, boot_epoch, seq_nonce) key, LOTO, 80 % DoD,
 * sector ceilings, SMS for critical, cumulative capacity per time slot - behind one lock (the in-process
 * equivalent of SELECT ... FOR UPDATE). Chaos #4 blackout makes every call fail, like an unreachable DB host.
 */
public final class InMemoryRepository implements Repository {
    private static final int MAX_KEYS = 2_000_000;
    private static final ZoneId BAGHDAD = ZoneId.of("Asia/Baghdad");

    private final Topology topology;
    private final LinkedHashSet<String> keys = new LinkedHashSet<>();
    private final List<Map<String, Object>> allocations = new ArrayList<>();
    private final AtomicLong receiptSeq = new AtomicLong(1000);
    private final AtomicLong anomalies = new AtomicLong();
    private volatile boolean blackout;
    public final AtomicLong rows = new AtomicLong();

    public InMemoryRepository(Topology topology) {
        this.topology = topology;
    }

    @Override
    public WriteResult write(List<TelemetryRecord> batch) throws Exception {
        if (blackout) throw new java.sql.SQLException("simulated database blackout (Chaos #4)", "08001");
        int ins = 0, dup = 0;
        synchronized (keys) {
            for (TelemetryRecord r : batch) {
                if (keys.add(r.key())) ins++;
                else dup++;
            }
            if (keys.size() > MAX_KEYS) {
                Iterator<String> it = keys.iterator();
                for (int i = keys.size() - MAX_KEYS; i > 0 && it.hasNext(); i--) { it.next(); it.remove(); }
            }
        }
        rows.addAndGet(ins);
        return new WriteResult(ins, dup);
    }

    public boolean contains(String key) {
        synchronized (keys) {
            return keys.contains(key);
        }
    }

    public int size() {
        synchronized (keys) {
            return keys.size();
        }
    }

    @Override
    public void writeAnomalies(List<Map<String, Object>> list) throws Exception {
        if (blackout) throw new java.sql.SQLException("simulated database blackout (Chaos #4)", "08001");
        anomalies.addAndGet(list.size());
    }

    @Override
    public synchronized Map<String, Object> reserve(ReservationRequest req) throws ReservationException {
        req.validate();
        if (blackout) throw new ReservationException("EG503", 503, "database unavailable: simulated blackout (Chaos #4)");
        Topology.Node n = topology.byCode(req.nodeCode());
        if (n == null) throw new ReservationException("EG404", 404, "unknown node " + req.nodeCode());
        if (n.locked() || n.maintenance() || "FAULT".equals(n.state())) {
            throw new ReservationException("EG001", 409, "node " + n.code() + " is " + n.state()
                    + " with edge interlock " + (n.locked() ? "LOCKED" : "unlocked") + ": reservations are blocked (LOTO)");
        }
        double ceiling;
        if ("BATTERY_VAULT".equals(n.sector())) {
            if (req.thresholdPct() > n.maxDodPct()) {
                throw new ReservationException("EG002", 409, String.format("battery %s reservation of %.0f %% depth of discharge exceeds the %.2f %% DoD limit (SoC floor %.2f %%)",
                        n.code(), req.thresholdPct(), n.maxDodPct(), n.minSocPct()));
            }
            ceiling = n.maxDodPct();
        } else {
            ceiling = "SOLAR_BANK".equals(n.sector()) ? 95 : 90;
        }
        if (req.thresholdPct() > ceiling) {
            throw new ReservationException("EG003", 409, String.format("%s threshold %.0f %% exceeds the sector ceiling %.0f %%",
                    n.sector(), req.thresholdPct(), ceiling));
        }
        if ("critical".equals(req.priority()) && !req.channels().contains("sms")) {
            throw new ReservationException("EG004", 409, "critical reservations must include the SMS channel");
        }
        ZonedDateTime start = LocalDateTime.of(req.startDate(), java.time.LocalTime.of(8, 0)).atZone(BAGHDAD);
        ZonedDateTime end = start.plusHours(req.hours());
        double booked = 0;
        for (Map<String, Object> a : allocations) {
            if (!n.code().equals(a.get("node_code")) || !"RESERVED".equals(a.get("status"))) continue;
            ZonedDateTime s = ZonedDateTime.parse((String) a.get("slot_start"));
            ZonedDateTime e = ZonedDateTime.parse((String) a.get("slot_end"));
            if (s.isBefore(end) && start.isBefore(e)) booked += ((Number) a.get("threshold_pct")).doubleValue();
        }
        if (booked + req.thresholdPct() > ceiling) {
            throw new ReservationException("EG005", 409, String.format("node %s already has %.2f %% booked in that slot; %.0f %% more would exceed %.2f %%",
                    n.code(), booked, req.thresholdPct(), ceiling));
        }
        Map<String, Object> row = new LinkedHashMap<>();
        long id = receiptSeq.incrementAndGet();
        row.put("allocation_id", id - 1000);
        row.put("receipt_code", String.format("EG-%s-%s-%05d", req.startDate().format(java.time.format.DateTimeFormatter.ofPattern("yyMMdd")), n.code(), id));
        row.put("node_id", n.id());
        row.put("node_code", n.code());
        row.put("requester_id", req.requesterId());
        row.put("requester_email", req.email().toLowerCase());
        row.put("slot_start", start.toString());
        row.put("slot_end", end.toString());
        row.put("duration_hours", req.hours());
        row.put("threshold_pct", req.thresholdPct());
        row.put("reserved_quantity", Math.round(n.capacity() * req.thresholdPct()) / 100.0);
        row.put("priority", req.priority());
        row.put("channels", String.join(",", req.channels()));
        row.put("notes", req.notes());
        row.put("status", "RESERVED");
        row.put("created_at", ZonedDateTime.now(BAGHDAD).toString());
        row.put("store", "memory");
        allocations.add(row);
        return new LinkedHashMap<>(row);
    }

    public long anomalyCount() { return anomalies.get(); }

    @Override
    public String mode() { return "memory"; }

    @Override
    public void setBlackout(boolean on) { blackout = on; }

    @Override
    public boolean blackout() { return blackout; }

    @Override
    public void close() { }
}
