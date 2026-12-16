package com.ecogrid.core;

import com.ecogrid.codec.WireCodec;
import com.ecogrid.codec.WireCodec.Opened;
import com.ecogrid.codec.WireCodec.Status;
import com.ecogrid.config.Topology;
import com.ecogrid.model.TelemetryRecord;
import com.ecogrid.resilience.CircuitBreakerAndWal;
import com.ecogrid.security.EntropyMonitor;
import com.ecogrid.security.PreAuthGuard;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;

/**
 * The uplink pipeline, stage by stage:
 * <ol>
 *   <li>PRE_AUTH   - datagram length, per-source token bucket (PreAuthGuard)</li>
 *   <li>FEC_CRYPTO - Hamming(7,4) repair, CRC-32, header sanity, uplink-key-only policy, anti-replay pre-check,
 *                    AES-256-GCM verify/decrypt, anti-replay commit, Huffman/raw payload decode</li>
 *   <li>SEMANTIC   - Miller-Madow entropy of the temperature deltas per node</li>
 *   <li>RESILIENCE - hand-off to the ring buffer / WAL / circuit breaker (never blocks on the DB)</li>
 * </ol>
 * ACK frames (CMD_FRAME flag, payload starting 0xAC) are authenticated like telemetry and then routed to the
 * command bus instead of the database. v2.1 diagnostic fragments (minor 2, payload starting 0xDF) are authenticated
 * the same way and reassembled per (node, boot_epoch, diag_id) into text messages for the NOC.
 */
public final class IngestPipeline {

    // ------------------------------------------------------------------------------------------ counters
    public final AtomicLong rxDatagrams = new AtomicLong();
    public final AtomicLong rxBytes = new AtomicLong();
    public final AtomicLong malformedLength = new AtomicLong();
    public final AtomicLong rateLimited = new AtomicLong();
    public final AtomicLong rateLimitedEndpoint = new AtomicLong();
    public final AtomicLong rateLimitedSourceIp = new AtomicLong();
    public final AtomicLong rateLimitedGlobal = new AtomicLong();
    public final AtomicLong nodeRateLimited = new AtomicLong();
    public final AtomicLong fecFramesRepaired = new AtomicLong();
    public final AtomicLong fecBitsRepaired = new AtomicLong();
    public final AtomicLong crcRejected = new AtomicLong();
    public final AtomicLong headerRejected = new AtomicLong();
    public final AtomicLong replayRejected = new AtomicLong();
    public final AtomicLong gcmRejected = new AtomicLong();
    public final AtomicLong decodeFailed = new AtomicLong();
    public final AtomicLong accepted = new AtomicLong();
    public final AtomicLong compressedFrames = new AtomicLong();
    public final AtomicLong criticalFrames = new AtomicLong();
    public final AtomicLong acks = new AtomicLong();
    public final AtomicLong payloadBytes = new AtomicLong();
    public final AtomicLong entropyAlerts = new AtomicLong();
    public final AtomicLong diagFragments = new AtomicLong();
    public final AtomicLong diagMessages = new AtomicLong();
    public final AtomicLong[] codebookFrames = new AtomicLong[WireCodec.numCodebooks()];

    public enum Outcome { ACCEPTED, ACK, DIAG, MALFORMED, RATE_LIMITED, NODE_RATE_LIMITED, CRC, HEADER, REPLAY, GCM, DECODE }

    // ------------------------------------------------------------------------------------------ v2.1 diagnostics
    /** Reassembles authenticated 0xDF fragments; incomplete messages expire after 30 s, at most 64 in flight. */
    public static final class DiagReassembler {
        public static final long TTL_MS = 30_000;
        private static final class Partial {
            final long firstMs;
            final byte[][] parts;
            int have;
            Partial(long now, int count) { firstMs = now; parts = new byte[count][]; }
        }
        private final LinkedHashMap<String, Partial> inFlight = new LinkedHashMap<>();
        private final ArrayDeque<Map<String, Object>> done = new ArrayDeque<>();

        /** Returns the completed message text when this fragment completes one, else null. */
        public synchronized String offer(int node, int epoch, byte[] payload, long nowMs) {
            int idx = (payload[1] >> 4) & 0x0F, cnt = payload[1] & 0x0F, id = payload[2] & 0xFF;
            inFlight.values().removeIf(p -> nowMs - p.firstMs > TTL_MS);
            String key = node + "/" + epoch + "/" + id;
            Partial p = inFlight.get(key);
            if (p == null || p.parts.length != cnt) {
                p = new Partial(nowMs, cnt);
                inFlight.put(key, p);
                while (inFlight.size() > 64) inFlight.remove(inFlight.keySet().iterator().next());
            }
            if (p.parts[idx] == null) {
                p.parts[idx] = java.util.Arrays.copyOfRange(payload, 3, 3 + WireCodec.DIAG_DATA_BYTES);
                p.have++;
            }
            if (p.have < cnt) return null;
            inFlight.remove(key);
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            for (byte[] part : p.parts) bos.write(part, 0, part.length);
            byte[] all = bos.toByteArray();
            int n = all.length;
            while (n > 0 && all[n - 1] == 0) n--;
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < n; i++) {
                int c = all[i] & 0xFF;
                sb.append(c >= 0x20 && c < 0x7F ? (char) c : '?');   // printable ASCII only: the NOC renders it as text
            }
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("ts", nowMs);
            m.put("node", node);
            m.put("bootEpoch", epoch);
            m.put("diagId", id);
            m.put("fragments", cnt);
            m.put("text", sb.toString());
            done.addFirst(m);
            while (done.size() > 50) done.removeLast();
            return sb.toString();
        }

        public synchronized List<Map<String, Object>> recent(int max) {
            List<Map<String, Object>> out = new ArrayList<>();
            for (Map<String, Object> m : done) {
                if (out.size() >= max) break;
                out.add(new LinkedHashMap<>(m));
            }
            return out;
        }

        public synchronized int inFlight() { return inFlight.size(); }
    }

    public final DiagReassembler diagnostics = new DiagReassembler();

    // ------------------------------------------------------------------------------------------ node state
    public static final class NodeLive {
        public volatile long lastSeenMs;
        public volatile int bootEpoch = -1;
        public volatile long seq = -1;
        public volatile int[] fields;
        public volatile int flags;
        public volatile boolean compressed;
        public final AtomicLong frames = new AtomicLong();
        public final AtomicLong repairs = new AtomicLong();
        public volatile String entropyClass = "WARMUP";
        public volatile double entropyHmm;
        public volatile int entropySamples;
        public volatile String entropyTrigger = "TEMP";
        public volatile Map<String, Object> entropyChannels = Map.of();
    }

    /** Key frames (seq % 8 == 0) per node, needed to undo the delta coding. Small LRU per node. */
    static final class KeyFrameStore {
        private final List<LinkedHashMap<Long, int[]>> perNode = new ArrayList<>();

        KeyFrameStore() {
            for (int i = 0; i < 12; i++) {
                perNode.add(new LinkedHashMap<>(32, 0.75f, true) {
                    private static final long serialVersionUID = 1L;
                    @Override
                    protected boolean removeEldestEntry(Map.Entry<Long, int[]> e) { return size() > 64; }
                });
            }
        }

        synchronized void put(int node, int epoch, long seq, int[] fields) { perNode.get(node).put(((long) epoch << 32) | seq, fields); }

        synchronized int[] get(int node, int epoch, long seq) { return perNode.get(node).get(((long) epoch << 32) | seq); }
    }

    // ------------------------------------------------------------------------------------------ anomalies
    public static final class AnomalyLog {
        private final ArrayDeque<Map<String, Object>> recent = new ArrayDeque<>();
        private final List<Map<String, Object>> pending = new ArrayList<>();
        private final Map<String, Map<String, Object>> open = new LinkedHashMap<>();
        public final AtomicLong total = new AtomicLong();

        public synchronized void raise(String stage, String type, String severity, Integer node, Integer epoch, Long seq,
                                       String endpoint, Double hmm, String detail) {
            total.incrementAndGet();
            long now = System.currentTimeMillis();
            String key = stage + "|" + type + "|" + node + "|" + (node == null ? endpoint : "");
            Map<String, Object> e = open.get(key);
            if (e != null && now - (Long) e.get("firstMs") < 1000) {
                e.put("count", (Long) e.get("count") + 1);
                e.put("ts", now);
                if (detail != null) e.put("detail", detail);
                return;
            }
            e = new LinkedHashMap<>();
            e.put("ts", now);
            e.put("firstMs", now);
            e.put("stage", stage);
            e.put("type", type);
            e.put("severity", severity);
            e.put("node", node);
            e.put("bootEpoch", epoch);
            e.put("seq", seq);
            e.put("endpoint", endpoint);
            e.put("entropy", hmm);
            e.put("count", 1L);
            e.put("detail", detail);
            open.put(key, e);
            if (open.size() > 256) open.remove(open.keySet().iterator().next());
            recent.addFirst(e);
            while (recent.size() > 200) recent.removeLast();
            pending.add(e);
        }

        public synchronized List<Map<String, Object>> recent(int max) {
            List<Map<String, Object>> out = new ArrayList<>();
            for (Map<String, Object> e : recent) {
                if (out.size() >= max) break;
                out.add(new LinkedHashMap<>(e));
            }
            return out;
        }

        /** Rows for ingest_anomaly_batch (aggregated, at most once per second per key). */
        public synchronized List<Map<String, Object>> drainForDb() {
            List<Map<String, Object>> out = new ArrayList<>();
            long now = System.currentTimeMillis();
            for (java.util.Iterator<Map<String, Object>> it = pending.iterator(); it.hasNext(); ) {
                Map<String, Object> e = it.next();
                if (now - (Long) e.get("firstMs") < 1000) continue;   // still aggregating
                it.remove();
                Map<String, Object> r = new LinkedHashMap<>();
                r.put("node_id", e.get("node"));
                r.put("boot_epoch", e.get("bootEpoch"));
                r.put("seq_nonce", e.get("seq"));
                r.put("stage", e.get("stage"));
                r.put("type", e.get("type"));
                r.put("severity", e.get("severity"));
                r.put("endpoint", e.get("endpoint"));
                r.put("entropy_h_mm", e.get("entropy"));
                r.put("occurrences", e.get("count"));
                r.put("details", com.ecogrid.util.MiniJson.obj("detail", e.get("detail")));
                r.put("unix_ts", ((Long) e.get("firstMs")) / 1000);
                out.add(r);
            }
            return out;
        }
    }

    // ------------------------------------------------------------------------------------------ wiring
    private final Topology topology;
    private final WireCodec.KeyRing keys;
    private final PreAuthGuard guard;
    private final EntropyMonitor entropy;
    private final CircuitBreakerAndWal resilience;
    private final KeyFrameStore keyFrames = new KeyFrameStore();
    private final KeyFrameStore replayKeyFrames = new KeyFrameStore();
    public final AnomalyLog anomalies = new AnomalyLog();
    public final NodeLive[] nodes = new NodeLive[12];
    private volatile BiConsumer<Opened, WireCodec.Ack> ackHandler = (o, a) -> { };

    public IngestPipeline(Topology topology, WireCodec.KeyRing keys, PreAuthGuard guard, EntropyMonitor entropy,
                          CircuitBreakerAndWal resilience) {
        this.topology = topology;
        this.keys = keys;
        this.guard = guard;
        this.entropy = entropy;
        this.resilience = resilience;
        for (int i = 0; i < 12; i++) nodes[i] = new NodeLive();
        for (int i = 0; i < codebookFrames.length; i++) codebookFrames[i] = new AtomicLong();
    }

    public void onAck(BiConsumer<Opened, WireCodec.Ack> handler) { this.ackHandler = handler; }

    public Topology topology() { return topology; }

    /** Processes one UDP datagram end to end. Never throws, never blocks on the database. */
    public Outcome process(byte[] data, int len, String source) {
        rxDatagrams.incrementAndGet();
        rxBytes.addAndGet(len);
        // ---- Stage 1: PRE_AUTH ------------------------------------------------------------------------
        PreAuthGuard.Tier tier = guard.admitTier(source, System.nanoTime());
        if (tier != PreAuthGuard.Tier.ADMIT) {
            rateLimited.incrementAndGet();
            PreAuthGuard.Limits l = guard.limits();
            String detail;
            switch (tier) {
                case ENDPOINT -> { rateLimitedEndpoint.incrementAndGet(); detail = String.format("endpoint bucket %.0f msg/s, burst %.0f exceeded", l.endpointRate(), l.endpointBurst()); }
                case SOURCE_IP -> { rateLimitedSourceIp.incrementAndGet(); detail = String.format("source-IP bucket %.0f msg/s, burst %.0f exceeded (all ports of %s)", l.ipRate(), l.ipBurst(), PreAuthGuard.hostOf(source)); }
                default -> { rateLimitedGlobal.incrementAndGet(); detail = String.format("global bucket %.0f msg/s, burst %.0f exceeded", l.globalRate(), l.globalBurst()); }
            }
            anomalies.raise("PRE_AUTH", "RATE_LIMIT_" + tier.name(), "WARNING", null, null, null, source, null, detail);
            return Outcome.RATE_LIMITED;
        }
        if (len != WireCodec.WIRE_BYTES) {
            malformedLength.incrementAndGet();
            anomalies.raise("PRE_AUTH", "MALFORMED_LENGTH", "WARNING", null, null, null, source, null, len + " bytes");
            return Outcome.MALFORMED;
        }
        byte[] wire = len == data.length ? data : java.util.Arrays.copyOf(data, len);
        // ---- Stage 2: FEC + CRC + header ----------------------------------------------------------------
        Opened o = WireCodec.unwrap(wire);
        if (o.correctedBits > 0) {
            fecFramesRepaired.incrementAndGet();
            fecBitsRepaired.addAndGet(o.correctedBits);
        }
        if (o.status == Status.CRC32_MISMATCH) {
            crcRejected.incrementAndGet();      // expected RF channel loss: counted, not an anomaly
            return Outcome.CRC;
        }
        if (o.status != Status.OK || o.keyId != WireCodec.KEY_ID_UPLINK) {
            headerRejected.incrementAndGet();
            String why = o.status != Status.OK ? o.status.name() : "DOWNLINK_KEY_ON_UPLINK";
            anomalies.raise("FEC_CRYPTO", why, "WARNING", null, null, null, source, null,
                    "node_id=" + o.nodeId + " key_id=" + o.keyId + " len=" + o.payloadLen);
            return Outcome.HEADER;
        }
        PreAuthGuard.ReplayVerdict rv = guard.checkReplay(o.nodeId, o.bootEpoch, o.seq);
        if (rv != PreAuthGuard.ReplayVerdict.FRESH) return replay(o, rv, source);
        // ---- Stage 2b: AES-256-GCM ---------------------------------------------------------------------
        WireCodec.decrypt(o, keys);
        if (o.status == Status.GCM_AUTH_FAILED) {
            gcmRejected.incrementAndGet();
            anomalies.raise("FEC_CRYPTO", "GCM_AUTH_FAILED", "CRITICAL", o.nodeId, o.bootEpoch, o.seq, source, null,
                    "tag mismatch: forged or tampered frame (CRC was valid)");
            return Outcome.GCM;
        }
        rv = guard.commitReplay(o.nodeId, o.bootEpoch, o.seq);
        if (rv != PreAuthGuard.ReplayVerdict.FRESH) return replay(o, rv, source);
        if (!guard.admitNode(o.nodeId, System.nanoTime())) {
            nodeRateLimited.incrementAndGet();
            PreAuthGuard.Limits l = guard.limits();
            anomalies.raise("FEC_CRYPTO", "RATE_LIMIT_NODE", "CRITICAL", o.nodeId, o.bootEpoch, o.seq, source, null,
                    String.format("authenticated frames above %.0f msg/s (burst %.0f): key holder flooding, frames dropped before the WAL",
                            l.nodeRate(), l.nodeBurst()));
            return Outcome.NODE_RATE_LIMITED;
        }

        if (o.isCommand()) {
            WireCodec.Ack ack = WireCodec.Ack.parse(o.payload, o.payloadLen);
            if (ack != null) {
                acks.incrementAndGet();
                if (ack.verdict() != WireCodec.SisVerdict.APPROVED) {
                    anomalies.raise("EDGE_SIS", "SIS_" + ack.verdict().name(), "WARNING", o.nodeId, o.bootEpoch, o.seq, source,
                            null, String.format("opcode 0x%02X target %d rejected at the edge", ack.opcode(), ack.target()));
                }
                ackHandler.accept(o, ack);
                return Outcome.ACK;
            }
        }
        if (o.isDiagFragment()) {
            diagFragments.incrementAndGet();
            String text = diagnostics.offer(o.nodeId, o.bootEpoch, o.payload, System.currentTimeMillis());
            if (text != null) {
                diagMessages.incrementAndGet();
                anomalies.raise("DIAGNOSTIC", "RTU_DIAGNOSTIC", "INFO", o.nodeId, o.bootEpoch, o.seq, source, null, text);
            }
            return Outcome.DIAG;
        }
        // ---- payload decode ----------------------------------------------------------------------------
        int[] fields = decodeFields(o, keyFrames);
        if (fields == null) {
            decodeFailed.incrementAndGet();
            if (!o.isCompressed()) {                 // orphaned deltas (key frame lost to the channel) are expected
                anomalies.raise("SEMANTIC", "BAD_PAYLOAD_LENGTH", "WARNING", o.nodeId, o.bootEpoch, o.seq, source, null,
                        "authenticated raw frame with payload_len " + o.payloadLen);
            }
            return Outcome.DECODE;
        }
        // ---- Stage 3: SEMANTIC entropy -----------------------------------------------------------------
        NodeLive n = nodes[o.nodeId];
        String before = n.entropyClass;
        EntropyMonitor.MultiResult mr = entropy.updateChannels(o.nodeId, topology.node(o.nodeId).sector(), fields);
        EntropyMonitor.Result er = mr.overall();
        n.entropyClass = er.classification();
        n.entropyHmm = er.hMm();
        n.entropySamples = er.samples();
        n.entropyTrigger = mr.trigger().name();
        Map<String, Object> chView = new LinkedHashMap<>();
        for (Map.Entry<EntropyMonitor.Channel, EntropyMonitor.Result> e : mr.channels().entrySet()) {
            chView.put(e.getKey().name(), com.ecogrid.util.MiniJson.obj("hmm", Math.round(e.getValue().hMm() * 1000.0) / 1000.0,
                    "class", e.getValue().classification()));
        }
        n.entropyChannels = chView;
        if (er.anomalous() && !er.classification().equals(before)) {
            entropyAlerts.incrementAndGet();
            anomalies.raise("SEMANTIC", er.classification(), "CRITICAL", o.nodeId, o.bootEpoch, o.seq, source, er.hMm(),
                    String.format("%s channel: H_MM=%.3f bits over %d samples, %d occupied bins", mr.trigger().name(), er.hMm(),
                            er.samples(), er.kHat()));
        }
        // ---- live view + Stage 4 hand-off --------------------------------------------------------------
        accepted.incrementAndGet();
        payloadBytes.addAndGet(o.payloadLen);
        if (o.isCompressed()) {
            compressedFrames.incrementAndGet();
            codebookFrames[o.codebookId].incrementAndGet();
        }
        if (o.isCritical()) criticalFrames.incrementAndGet();
        n.lastSeenMs = System.currentTimeMillis();
        n.bootEpoch = o.bootEpoch;
        n.seq = o.seq;
        n.fields = fields;
        n.flags = o.flags;
        n.compressed = o.isCompressed();
        n.frames.incrementAndGet();
        n.repairs.addAndGet(o.correctedBits);
        resilience.offer(new TelemetryRecord(o.nodeId, o.bootEpoch, o.seq, o.unixTs, fields, o.flags, o.isCompressed(),
                o.correctedBits, er.samples() >= EntropyMonitor.MIN_SAMPLES ? er.hMm() : null, "LIVE", o.frame48.clone()));
        return Outcome.ACCEPTED;
    }

    private Outcome replay(Opened o, PreAuthGuard.ReplayVerdict rv, String source) {
        replayRejected.incrementAndGet();
        anomalies.raise("FEC_CRYPTO", "REPLAY_" + rv.name(), "WARNING", o.nodeId, o.bootEpoch, o.seq, source, null,
                "64-slot anti-replay window per (node_id, boot_epoch)");
        return Outcome.REPLAY;
    }

    private static int[] decodeFields(Opened o, KeyFrameStore store) {
        int[] fields;
        if (o.isCompressed()) {
            int[] ref = store.get(o.nodeId, o.bootEpoch, o.seq - o.seq % WireCodec.KEYFRAME_INTERVAL);
            if (ref == null) return null;
            int[] d = WireCodec.huffmanDecode(o.codebookId, o.payload, o.payloadLen);
            if (d == null) return null;
            fields = new int[WireCodec.NUM_FIELDS];
            for (int i = 0; i < fields.length; i++) fields[i] = WireCodec.wrap16(ref[i] + d[i]);
        } else {
            if (o.payloadLen != WireCodec.RAW_PAYLOAD_BYTES) return null;
            fields = WireCodec.fieldsFromRaw(o.payload);
            if (o.seq % WireCodec.KEYFRAME_INTERVAL == 0) store.put(o.nodeId, o.bootEpoch, o.seq, fields);
        }
        return fields;
    }

    /** WAL replay decoder: re-verifies CRC + GCM of the stored frame, then undoes the delta coding. */
    public TelemetryRecord decodeForReplay(byte[] frame48) {
        Opened o = WireCodec.decrypt(WireCodec.fromFrame48(frame48), keys);
        if (o.status != Status.OK || o.isCommand() || o.isDiagFragment()) return null;
        int[] f = decodeFields(o, replayKeyFrames);
        if (f == null) f = decodeFields(o, keyFrames);
        if (f == null) return null;
        return new TelemetryRecord(o.nodeId, o.bootEpoch, o.seq, o.unixTs, f, o.flags, o.isCompressed(), 0, null,
                "WAL_REPLAY", frame48);
    }

    // ------------------------------------------------------------------------------------------ engineering units
    /** Converts a node's latest fields to engineering units for the NOC (same model as codec-twin.js). */
    public Map<String, Object> nodeView(int id, long nowMs) {
        Topology.Node spec = topology.node(id);
        NodeLive n = nodes[id];
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("code", spec.code());
        m.put("sector", spec.sector());
        m.put("name", spec.name());
        m.put("state", spec.state());
        m.put("locked", spec.locked());
        m.put("capacity", spec.capacity());
        m.put("unit", spec.unit());
        boolean online = n.lastSeenMs > 0 && nowMs - n.lastSeenMs < 5000;
        m.put("online", online);
        m.put("lastSeenMs", n.lastSeenMs);
        m.put("bootEpoch", n.bootEpoch);
        m.put("seq", n.seq);
        m.put("frames", n.frames.get());
        m.put("fecRepairs", n.repairs.get());
        m.put("compressed", n.compressed);
        int[] f = n.fields;
        if (f != null) {
            double v = f[0] / 10.0, a = f[1] / 10.0, t = f[2] / 10.0;
            m.put("voltageV", v);
            m.put("currentA", a);
            m.put("tempC", t);
            double kw = v * a / 1000.0 * ("FILTRATION_BAY".equals(spec.sector()) ? Math.sqrt(3.0) : 1.0);
            m.put("powerKw", Math.round(kw * 10.0) / 10.0);
            switch (spec.sector()) {
                case "SOLAR_BANK": m.put("irradiance", f[3]); break;
                case "BATTERY_VAULT": m.put("socPct", f[3] / 10.0); break;
                default: m.put("pm25", f[3] / 10.0); m.put("tds", f[4]); break;
            }
            m.put("critical", (n.flags & WireCodec.FLAG_CRITICAL) != 0);
        } else {
            m.put("critical", false);
        }
        m.put("maxTempC", spec.maxTempC());
        if ("BATTERY_VAULT".equals(spec.sector())) m.put("minSocPct", spec.minSocPct());
        if ("FILTRATION_BAY".equals(spec.sector())) { m.put("maxPm25", spec.maxPm25()); m.put("maxTds", spec.maxTdsPpm()); }
        m.put("entropy", com.ecogrid.util.MiniJson.obj("hmm", Math.round(n.entropyHmm * 1000.0) / 1000.0,
                "class", n.entropyClass, "samples", n.entropySamples, "trigger", n.entropyTrigger, "channels", n.entropyChannels));
        return m;
    }
}
