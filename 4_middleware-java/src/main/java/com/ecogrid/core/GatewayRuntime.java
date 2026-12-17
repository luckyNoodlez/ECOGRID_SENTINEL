package com.ecogrid.core;

import com.ecogrid.codec.WireCodec;
import com.ecogrid.config.Topology;
import com.ecogrid.db.Repository;
import com.ecogrid.resilience.CircuitBreakerAndWal;
import com.ecogrid.security.EntropyMonitor;
import com.ecogrid.security.PreAuthGuard;
import com.ecogrid.util.MiniJson;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Owns the gateway's moving parts: UDP 5001 ingest thread, downlink command bus on UDP 5002, chaos state,
 * anomaly persistence and the JSON state model served by the NOC bridge (/api/state and /api/stream).
 */
public final class GatewayRuntime implements AutoCloseable {

    public record Config(int uplinkPort, String rtuHost, int rtuPort, Path walDir, boolean verbose) { }

    private final Config cfg;
    private final Topology topology;
    private final WireCodec.KeyRing keys;
    private final Repository repo;
    private final CircuitBreakerAndWal resilience;
    private final IngestPipeline pipeline;
    private final int gatewayEpoch;
    private final AtomicLong downlinkSeq = new AtomicLong(1);
    private final Map<Long, CompletableFuture<WireCodec.Ack>> pendingAcks = new ConcurrentHashMap<>();
    private final ArrayDeque<Map<String, Object>> recentCommands = new ArrayDeque<>();
    private final long startedMs = System.currentTimeMillis();
    private DatagramSocket uplink;
    private DatagramSocket downlink;
    private volatile boolean running;
    private final List<Thread> threads = new ArrayList<>();

    // chaos state as acknowledged by the RTU daemon (or local for the DB blackout)
    private volatile boolean dust;
    private volatile double ber;
    private volatile long floodUntilMs;

    // per-second rates
    private volatile double rxRate;
    private volatile double acceptRate;
    private volatile double rateLimitedRate;
    private volatile double measuredBer;

    public GatewayRuntime(Config cfg, Topology topology, WireCodec.KeyRing keys, Repository repo) throws IOException {
        this.cfg = cfg;
        this.topology = topology;
        this.keys = keys;
        this.repo = repo;
        Files.createDirectories(cfg.walDir());
        this.gatewayEpoch = nextGatewayEpoch(cfg.walDir());
        this.resilience = new CircuitBreakerAndWal(cfg.walDir().resolve("wal"));
        this.pipeline = new IngestPipeline(topology, keys, new PreAuthGuard(), new EntropyMonitor(12), resilience);
        this.pipeline.onAck((o, ack) -> {
            CompletableFuture<WireCodec.Ack> f = pendingAcks.remove(ack.commandSeq());
            if (f != null) f.complete(ack);
        });
    }

    /**
     * Persisted gateway boot counter: the downlink IV (node||key||epoch||seq||ts) never repeats across restarts.
     * Fail-closed: no file = first start; a file that exists but cannot be read or parsed throws (restarting at
     * epoch 1 would reuse downlink IVs), as does a failed write or fsync.
     */
    public static int nextGatewayEpoch(Path dir) throws IOException {
        Path p = dir.resolve("gateway_epoch.dat");
        int e = 0;
        if (Files.exists(p)) {
            try {
                e = Integer.parseInt(Files.readString(p, StandardCharsets.US_ASCII).trim());
            } catch (NumberFormatException bad) {
                e = -1;
            }
            if (e < 1 || e > 0xFFFF) {
                throw new IOException(p + " is unreadable or corrupt: refusing to start (GCM IV reuse risk)");
            }
        }
        e = (e + 1) & 0xFFFF;
        if (e == 0) e = 1;
        Path tmp = dir.resolve("gateway_epoch.tmp");
        // v2.1: fsync before the atomic rename, so a power cut can never roll the epoch back and reopen a
        // downlink replay window on the RTU (which rejects every command from an older gateway epoch).
        try (java.nio.channels.FileChannel ch = java.nio.channels.FileChannel.open(tmp, java.nio.file.StandardOpenOption.CREATE,
                java.nio.file.StandardOpenOption.WRITE, java.nio.file.StandardOpenOption.TRUNCATE_EXISTING)) {
            ch.write(java.nio.ByteBuffer.wrap(Integer.toString(e).getBytes(StandardCharsets.US_ASCII)));
            ch.force(true);
        }
        Files.move(tmp, p, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        return e;
    }

    public IngestPipeline pipeline() { return pipeline; }
    public CircuitBreakerAndWal resilience() { return resilience; }
    public Repository repository() { return repo; }
    public Topology topology() { return topology; }
    public int gatewayEpoch() { return gatewayEpoch; }
    public int uplinkPort() { return uplink == null ? cfg.uplinkPort() : uplink.getLocalPort(); }

    public void start() throws SocketException {
        running = true;
        uplink = new DatagramSocket(null);
        uplink.setReuseAddress(true);
        uplink.setReceiveBufferSize(4 << 20);
        uplink.bind(new InetSocketAddress(cfg.uplinkPort()));
        downlink = new DatagramSocket();
        resilience.start(repo, pipeline::decodeForReplay);
        spawn("udp-ingest", this::ingestLoop);
        spawn("anomaly-flusher", this::anomalyLoop);
        spawn("rate-meter", this::rateLoop);
    }

    private void spawn(String name, Runnable r) {
        Thread t = new Thread(r, name);
        t.setDaemon(true);
        threads.add(t);
        t.start();
    }

    private void ingestLoop() {
        byte[] buf = new byte[2048];
        DatagramPacket p = new DatagramPacket(buf, buf.length);
        while (running) {
            try {
                p.setLength(buf.length);
                uplink.receive(p);
                String src = p.getAddress().getHostAddress() + ":" + p.getPort();
                pipeline.process(buf, p.getLength(), src);
            } catch (IOException e) {
                if (running) log("ingest error: " + e.getMessage());
            } catch (RuntimeException e) {
                log("pipeline error: " + e);
            }
        }
    }

    private void anomalyLoop() {
        while (running) {
            sleep(2000);
            List<Map<String, Object>> rows = pipeline.anomalies.drainForDb();
            if (rows.isEmpty() || resilience.breaker().state() == CircuitBreakerAndWal.State.OPEN) continue;
            try {
                repo.writeAnomalies(rows);
            } catch (Exception e) {
                // anomalies are best-effort audit data; telemetry durability is the WAL's job
            }
        }
    }

    private void rateLoop() {
        long lastRx = 0, lastAcc = 0, lastRl = 0, lastRep = 0, lastDec = 0;
        while (running) {
            sleep(1000);
            long rx = pipeline.rxDatagrams.get(), acc = pipeline.accepted.get(), rl = pipeline.rateLimited.get();
            long rep = pipeline.fecBitsRepaired.get();
            long dec = rx - rl - pipeline.malformedLength.get();
            rxRate = rx - lastRx;
            acceptRate = acc - lastAcc;
            rateLimitedRate = rl - lastRl;
            // channel BER estimate from Hamming(7,4) syndromes: repaired bits / received code bits (672 per frame)
            if (dec - lastDec >= 4) measuredBer = (double) (rep - lastRep) / ((dec - lastDec) * 672.0);
            lastRx = rx;
            lastAcc = acc;
            lastRl = rl;
            lastRep = rep;
            lastDec = dec;
            if (cfg.verbose()) {
                log(String.format("rx %.0f/s accepted %.0f/s rate-limited %.0f/s | breaker %s ring %d wal %d",
                        rxRate, acceptRate, rateLimitedRate, resilience.breaker().state(), resilience.ringSize(),
                        resilience.wal().pending()));
            }
        }
    }

    private static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    static void log(String m) {
        System.out.printf("[%tT] [gateway] %s%n", System.currentTimeMillis(), m);
    }

    // ================================================================================== downlink command bus
    /**
     * Seals an authenticated downlink command (key 2, gateway boot epoch, monotonic seq), sends it to the RTU
     * daemon and waits for the signed ACK that carries the Edge SIS verdict. Stop-and-wait ARQ: the ACK crosses
     * the same noisy RF channel as telemetry (about 35 % frame loss at 1.5 % BER), so an unanswered command is
     * re-sealed with a fresh sequence number (fresh GCM IV, passes the RTU's anti-replay window) and resent, up
     * to 4 attempts. Every opcode sets an absolute value, so executing a command twice is harmless.
     */
    public Map<String, Object> sendCommand(int target, int opcode, int argX10, int role, long timeoutMs) {
        final int attempts = 4;
        long perAttempt = Math.max(150, timeoutMs / attempts);
        int nodeId = target <= WireCodec.MAX_NODE_ID ? target : 0;
        WireCodec.DownlinkCommand cmd = new WireCodec.DownlinkCommand(opcode, target, argX10 & 0xFFFF, role);
        CompletableFuture<WireCodec.Ack> fut = new CompletableFuture<>();
        List<Long> seqs = new ArrayList<>();
        long t0 = System.nanoTime();
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("ts", System.currentTimeMillis());
        r.put("gatewayEpoch", gatewayEpoch);
        r.put("opcode", opcodeName(opcode));
        r.put("target", target == WireCodec.TARGET_DAEMON ? "DAEMON" : topology.node(target).code());
        r.put("argX10", argX10);
        r.put("role", roleName(role));
        try {
            InetSocketAddress dst = new InetSocketAddress(cfg.rtuHost(), cfg.rtuPort());
            WireCodec.Ack ack = null;
            for (int i = 0; i < attempts && ack == null; i++) {
                long seq = downlinkSeq.getAndIncrement();
                seqs.add(seq);
                pendingAcks.put(seq, fut);
                byte[] frame = WireCodec.sealFrame(keys.downlink(), nodeId, WireCodec.KEY_ID_DOWNLINK, gatewayEpoch, seq,
                        System.currentTimeMillis() / 1000, cmd.serialize(), WireCodec.DownlinkCommand.WIRE_LEN, WireCodec.FLAG_CMD_FRAME);
                r.put("commandSeq", seq);
                r.put("frameHex", MiniJson.hex(frame));
                byte[] wire = WireCodec.fecEncode(frame);
                downlink.send(new java.net.DatagramPacket(wire, wire.length, dst));
                try {
                    ack = fut.get(perAttempt, TimeUnit.MILLISECONDS);
                } catch (TimeoutException retry) {
                    // ACK lost on the RF channel (or RTU offline): re-seal and resend
                }
            }
            r.put("attempts", seqs.size());
            if (ack == null) {
                r.put("ok", false);
                r.put("verdict", "NO_ACK");
                r.put("approved", false);
                r.put("error", "no signed ACK after " + attempts + " attempts (RTU daemon offline, or the RF channel BER is too high)");
            } else {
                r.put("ok", true);
                r.put("verdict", ack.verdict().name());
                r.put("approved", ack.verdict() == WireCodec.SisVerdict.APPROVED);
                r.put("ackedSeq", ack.commandSeq());
                if (ack.verdict() == WireCodec.SisVerdict.APPROVED && opcode == WireCodec.OP_SET_STATE && target <= WireCodec.MAX_NODE_ID) {
                    stateOverride.put(target, Math.min(3, argX10));
                }
            }
        } catch (Exception e) {
            r.put("ok", false);
            r.put("verdict", "SEND_FAILED");
            r.put("approved", false);
            r.put("error", e.getClass().getSimpleName() + ": " + e.getMessage());
        } finally {
            for (Long s : seqs) pendingAcks.remove(s);
        }
        r.put("latencyMs", Math.round((System.nanoTime() - t0) / 1e5) / 10.0);
        synchronized (recentCommands) {
            recentCommands.addFirst(r);
            while (recentCommands.size() > 20) recentCommands.removeLast();
        }
        return r;
    }

    /** Runtime node state confirmed by APPROVED SET_STATE ACKs: 0 ACTIVE, 1 STANDBY, 2 MAINTENANCE, 3 FAULT. */
    private final Map<Integer, Integer> stateOverride = new ConcurrentHashMap<>();
    public static final String[] STATE_NAMES = {"ACTIVE", "STANDBY", "MAINTENANCE", "FAULT"};

    public static String opcodeName(int op) {
        switch (op) {
            case WireCodec.OP_SET_STATE: return "SET_STATE";
            case WireCodec.OP_SET_TARGET_SOC: return "SET_TARGET_SOC";
            case WireCodec.OP_ALLOCATE_LOAD: return "ALLOCATE_LOAD";
            case WireCodec.OP_CHAOS_DUST: return "CHAOS_DUST";
            case WireCodec.OP_CHAOS_BER: return "CHAOS_BER";
            case WireCodec.OP_CHAOS_FLOOD: return "CHAOS_FLOOD";
            default: return String.format("0x%02X", op);
        }
    }

    public static String roleName(int r) {
        return r >= WireCodec.ROLE_ADMIN ? "ADMIN" : r == WireCodec.ROLE_OPERATOR ? "OPERATOR" : "VIEWER";
    }

    // ================================================================================== chaos engineering
    public Map<String, Object> chaos(String type, Map<String, Object> body) {
        Map<String, Object> r;
        switch (type) {
            case "dust": {
                boolean on = MiniJson.bool(body, "enabled", !dust);
                r = sendCommand(WireCodec.TARGET_DAEMON, WireCodec.OP_CHAOS_DUST, on ? 1 : 0, WireCodec.ROLE_ADMIN, 1500);
                if (Boolean.TRUE.equals(r.get("approved"))) dust = on;
                break;
            }
            case "ber": {
                double pct = Math.max(0.0, Math.min(5.0, MiniJson.dbl(body, "percent", 1.5)));
                int arg = (int) Math.round(pct * 100.0);          // BER x 1e4: 1.5 % -> 150
                r = sendCommand(WireCodec.TARGET_DAEMON, WireCodec.OP_CHAOS_BER, arg, WireCodec.ROLE_ADMIN, 1500);
                if (Boolean.TRUE.equals(r.get("approved"))) {
                    ber = pct / 100.0;
                } else if ("NO_ACK".equals(r.get("verdict"))) {
                    // at high BER the RTU usually applied the setting but its ACK died on the channel; the measured
                    // BER (Hamming syndrome statistics) in /api/state shows what the channel really does
                    ber = pct / 100.0;
                    r.put("note", "ACK lost on the noisy channel; check measuredBerPercent to confirm");
                }
                break;
            }
            case "flood": {
                boolean on = MiniJson.bool(body, "enabled", floodUntilMs < System.currentTimeMillis());
                int seconds = (int) Math.max(1, Math.min(120, MiniJson.num(body, "seconds", 20)));
                r = sendCommand(WireCodec.TARGET_DAEMON, WireCodec.OP_CHAOS_FLOOD, on ? seconds : 0, WireCodec.ROLE_ADMIN, 1500);
                if (Boolean.TRUE.equals(r.get("approved"))) floodUntilMs = on ? System.currentTimeMillis() + seconds * 1000L : 0;
                break;
            }
            case "db": {
                boolean on = MiniJson.bool(body, "enabled", !repo.blackout());
                repo.setBlackout(on);
                r = new LinkedHashMap<>();
                r.put("ok", true);
                r.put("approved", true);
                r.put("verdict", "LOCAL");
                r.put("dbBlackout", on);
                break;
            }
            default:
                r = MiniJson.obj("ok", false, "error", "unknown chaos type " + type);
        }
        r.put("chaos", chaosView());
        return r;
    }

    public Map<String, Object> chaosView() {
        long now = System.currentTimeMillis();
        return MiniJson.obj("dustStorm", dust, "ber", ber, "berPercent", Math.round(ber * 1000.0) / 10.0,
                "measuredBerPercent", Math.round(measuredBer * 10000.0) / 100.0,
                "flood", floodUntilMs > now, "floodRemainingS", floodUntilMs > now ? (floodUntilMs - now) / 1000 : 0,
                "dbBlackout", repo.blackout());
    }

    // ================================================================================== state model
    public Map<String, Object> state() {
        long now = System.currentTimeMillis();
        IngestPipeline p = pipeline;
        List<Object> nodes = new ArrayList<>();
        double solar = 0, battery = 0, filtration = 0, socSum = 0, storedKwh = 0;
        int socN = 0, online = 0, critical = 0;
        for (int i = 0; i < 12; i++) {
            Map<String, Object> n = p.nodeView(i, now);
            Integer ov = stateOverride.get(i);
            if (ov != null) {
                n.put("state", STATE_NAMES[ov]);
                if (ov == 2) n.put("locked", true);
            }
            nodes.add(n);
            if (Boolean.TRUE.equals(n.get("online"))) online++;
            if (Boolean.TRUE.equals(n.get("critical"))) critical++;
            Object kw = n.get("powerKw");
            double v = kw instanceof Number ? ((Number) kw).doubleValue() : 0;
            switch (topology.node(i).sector()) {
                case "SOLAR_BANK": solar += v; break;
                case "BATTERY_VAULT":
                    battery += v;
                    if (n.get("socPct") instanceof Number) {
                        double soc = ((Number) n.get("socPct")).doubleValue();
                        socSum += soc;
                        socN++;
                        storedKwh += soc / 100.0 * topology.node(i).capacity();
                    }
                    break;
                default: filtration += v; break;
            }
        }
        Map<String, Object> totals = new LinkedHashMap<>();
        totals.put("solarKw", round1(solar));
        totals.put("batteryKw", round1(battery));                   // + charging / - discharging
        totals.put("filtrationKw", round1(filtration));
        totals.put("campusLoadKw", round1(Math.max(0, solar - battery - filtration)));   // energy balance
        totals.put("avgSocPct", socN == 0 ? null : round1(socSum / socN));
        totals.put("storedKwh", round1(storedKwh));
        totals.put("onlineNodes", online);
        totals.put("criticalNodes", critical);

        long frames = Math.max(1, p.accepted.get());
        Map<String, Object> pipe = new LinkedHashMap<>();
        pipe.put("rxDatagrams", p.rxDatagrams.get());
        pipe.put("rxPerSec", rxRate);
        pipe.put("acceptedPerSec", acceptRate);
        pipe.put("rateLimitedPerSec", rateLimitedRate);
        pipe.put("measuredBerPercent", Math.round(measuredBer * 10000.0) / 100.0);
        pipe.put("rateLimited", p.rateLimited.get());
        pipe.put("rateLimitedEndpoint", p.rateLimitedEndpoint.get());
        pipe.put("rateLimitedSourceIp", p.rateLimitedSourceIp.get());
        pipe.put("rateLimitedGlobal", p.rateLimitedGlobal.get());
        pipe.put("nodeRateLimited", p.nodeRateLimited.get());
        pipe.put("malformedLength", p.malformedLength.get());
        pipe.put("fecFramesRepaired", p.fecFramesRepaired.get());
        pipe.put("fecBitsRepaired", p.fecBitsRepaired.get());
        pipe.put("crcRejected", p.crcRejected.get());
        pipe.put("headerRejected", p.headerRejected.get());
        pipe.put("replayRejected", p.replayRejected.get());
        pipe.put("gcmRejected", p.gcmRejected.get());
        pipe.put("decodeFailed", p.decodeFailed.get());
        pipe.put("accepted", p.accepted.get());
        pipe.put("acks", p.acks.get());
        pipe.put("compressedFrames", p.compressedFrames.get());
        pipe.put("compressedPct", round1(100.0 * p.compressedFrames.get() / frames));
        pipe.put("meanPayloadBytes", Math.round(100.0 * p.payloadBytes.get() / frames) / 100.0);
        pipe.put("criticalFrames", p.criticalFrames.get());
        pipe.put("entropyAlerts", p.entropyAlerts.get());
        pipe.put("diagFragments", p.diagFragments.get());
        pipe.put("diagMessages", p.diagMessages.get());
        int[] perBook = new int[p.codebookFrames.length];
        for (int i = 0; i < perBook.length; i++) perBook[i] = (int) Math.min(Integer.MAX_VALUE, p.codebookFrames[i].get());
        pipe.put("codebookFrames", perBook);
        // RF channel survival = 84 B frames that passed Hamming + CRC-32 / 84 B frames that reached the decoder
        long decoded = p.rxDatagrams.get() - p.rateLimited.get() - p.malformedLength.get();
        pipe.put("frameSurvivalPct", decoded <= 0 ? null : round1(100.0 * (decoded - p.crcRejected.get()) / decoded));
        pipe.put("orphanDeltaPct", p.accepted.get() + p.decodeFailed.get() == 0 ? null
                : round1(100.0 * p.decodeFailed.get() / (p.accepted.get() + p.decodeFailed.get())));

        Map<String, Object> res = resilience.snapshot();
        res.put("dbMode", repo.mode());

        Map<String, Object> s = new LinkedHashMap<>();
        s.put("schema", "ecogrid.state.v2");
        s.put("mode", "live");
        s.put("source", "java-gateway");
        s.put("generatedAt", now);
        s.put("uptimeS", (now - startedMs) / 1000);
        s.put("gatewayEpoch", gatewayEpoch);
        s.put("system", topology.systemName());
        s.put("totals", totals);
        s.put("nodes", nodes);
        s.put("pipeline", pipe);
        s.put("resilience", res);
        s.put("chaos", chaosView());
        s.put("anomalies", p.anomalies.recent(40));
        s.put("diagnostics", p.diagnostics.recent(10));
        synchronized (recentCommands) {
            s.put("commands", new ArrayList<>(recentCommands));
        }
        return s;
    }

    private static double round1(double v) { return Math.round(v * 10.0) / 10.0; }

    @Override
    public void close() {
        running = false;
        if (uplink != null) uplink.close();
        if (downlink != null) downlink.close();
        try {
            resilience.close();
        } catch (IOException e) {
            log("WAL close failed: " + e.getMessage());
        }
        repo.close();
    }
}
