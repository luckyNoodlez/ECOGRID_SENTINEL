package com.ecogrid.security;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Stage 1 - pre-authentication ingress guard.
 *
 * <ul>
 *   <li><b>Three-tier token buckets on the raw datagram</b> (v2.1), consulted in order and each charged only when
 *       the previous tier admitted the datagram, so a flooder never drains the tokens of the tiers above it:
 *       <ol>
 *         <li>per source endpoint (IP:port) - 100 msg/s, burst 150: one RTU socket;</li>
 *         <li>per source IP - 1,000 msg/s, burst 1,500: stops port rotation, where every new source port would
 *             otherwise get a fresh endpoint burst (spoofed source IPs are dropped upstream by uRPF/ACLs);</li>
 *         <li>global - 2,000 msg/s, burst 3,000: caps the total CPU spent on Hamming, CRC and GCM.</li>
 *       </ol>
 *       All three run before Hamming decoding and before any key is touched, so a 10,000 msg/s flood costs three
 *       hash lookups per packet and never reaches the CRC, GCM or the disk WAL. The node_id inside the frame is
 *       attacker-controlled before GCM verifies it, so these buckets are keyed on the transport source.</li>
 *   <li><b>Authenticated per-node_id bucket</b> - 100 msg/s, burst 150, charged by {@link #admitNode} only after
 *       the GCM tag verified, so spoofing a node_id cannot starve that node; it stops an RTU that holds the key
 *       (compromised or misbehaving) from flooding the WAL and the database.</li>
 *   <li><b>64-slot sliding anti-replay bitmap per (node_id, boot_epoch)</b> - RFC 4303 / IPsec style.
 *       {@link #checkReplay} runs before AES-GCM (cheap rejection of replays), {@link #commitReplay} runs only
 *       after the tag verified, so forged frames can never advance or poison the window. A frame from an older
 *       boot epoch than the newest one seen for that node is a replay of a previous life of the RTU.</li>
 * </ul>
 */
public final class PreAuthGuard {

    public enum ReplayVerdict { FRESH, DUPLICATE, TOO_OLD, STALE_EPOCH }

    /** Which pre-auth tier dropped a datagram (ADMIT = none). */
    public enum Tier { ADMIT, ENDPOINT, SOURCE_IP, GLOBAL }

    // ---------------------------------------------------------------------------------- token bucket
    public static final class TokenBucket {
        private final double ratePerSec;
        private final double burst;
        private double tokens;
        private long lastNanos;
        volatile long lastUsedMs;

        public TokenBucket(double ratePerSec, double burst, long nowNanos) {
            this.ratePerSec = ratePerSec;
            this.burst = burst;
            this.tokens = burst;
            this.lastNanos = nowNanos;
        }

        public synchronized boolean tryAcquire(long nowNanos) {
            double elapsed = (nowNanos - lastNanos) / 1e9;
            if (elapsed > 0) {
                tokens = Math.min(burst, tokens + elapsed * ratePerSec);
                lastNanos = nowNanos;
            }
            if (tokens >= 1.0) {
                tokens -= 1.0;
                return true;
            }
            return false;
        }
    }

    // ---------------------------------------------------------------------------------- replay window
    static final class ReplayWindow {
        int epoch = -1;
        long highest = -1;
        long bitmap;

        synchronized ReplayVerdict check(int bootEpoch, long seq) {
            if (epoch < 0 || bootEpoch > epoch) return ReplayVerdict.FRESH;
            if (bootEpoch < epoch) return ReplayVerdict.STALE_EPOCH;
            if (seq > highest) return ReplayVerdict.FRESH;
            long diff = highest - seq;
            if (diff >= WINDOW) return ReplayVerdict.TOO_OLD;
            return (bitmap & (1L << diff)) != 0 ? ReplayVerdict.DUPLICATE : ReplayVerdict.FRESH;
        }

        /** Commit after authentication; re-checks so two racing copies of one frame cannot both pass. */
        synchronized ReplayVerdict commit(int bootEpoch, long seq) {
            ReplayVerdict v = check(bootEpoch, seq);
            if (v != ReplayVerdict.FRESH) return v;
            if (epoch < 0 || bootEpoch > epoch) {
                epoch = bootEpoch;
                highest = seq;
                bitmap = 1L;
            } else if (seq > highest) {
                long shift = seq - highest;
                bitmap = shift >= WINDOW ? 1L : (bitmap << shift) | 1L;
                highest = seq;
            } else {
                bitmap |= 1L << (highest - seq);
            }
            return ReplayVerdict.FRESH;
        }
    }

    public static final int WINDOW = 64;
    private static final int MAX_TRACKED_SOURCES = 4096;

    /** Rates of the four buckets; {@link #defaults()} are the documented production values. */
    public record Limits(double endpointRate, double endpointBurst, double ipRate, double ipBurst,
                         double globalRate, double globalBurst, double nodeRate, double nodeBurst) {
        public static Limits defaults() { return new Limits(100, 150, 1000, 1500, 2000, 3000, 100, 150); }
    }

    private final Limits limits;
    private final TokenBucket global;
    private final BucketMap endpoints;
    private final BucketMap sourceIps;
    private final TokenBucket[] nodeBuckets = new TokenBucket[12];
    private final ReplayWindow[] windows = new ReplayWindow[12];

    /** Bounded map of buckets; past 4,096 keys idle ones are evicted, then newcomers share one overflow bucket. */
    private static final class BucketMap {
        final Map<String, TokenBucket> map = new ConcurrentHashMap<>();
        final TokenBucket overflow;
        final double rate, burst;

        BucketMap(double rate, double burst, long now) {
            this.rate = rate;
            this.burst = burst;
            this.overflow = new TokenBucket(rate, burst, now);
        }

        TokenBucket get(String key, long nowNanos) {
            TokenBucket b = map.get(key);
            if (b == null) {
                if (map.size() >= MAX_TRACKED_SOURCES) {
                    long cutoff = System.currentTimeMillis() - 60_000;
                    for (Iterator<Map.Entry<String, TokenBucket>> it = map.entrySet().iterator(); it.hasNext(); ) {
                        if (it.next().getValue().lastUsedMs < cutoff) it.remove();
                    }
                }
                b = map.size() >= MAX_TRACKED_SOURCES ? overflow : map.computeIfAbsent(key, k -> new TokenBucket(rate, burst, nowNanos));
            }
            b.lastUsedMs = System.currentTimeMillis();
            return b;
        }
    }

    public PreAuthGuard() { this(Limits.defaults()); }

    /** v2.0 signature: per-endpoint and global limits; the per-IP and per-node tiers keep their defaults. */
    public PreAuthGuard(double perSourceRate, double perSourceBurst, double globalRate, double globalBurst) {
        this(new Limits(perSourceRate, perSourceBurst, 1000, 1500, globalRate, globalBurst, 100, 150));
    }

    public PreAuthGuard(Limits limits) {
        this.limits = limits;
        long now = System.nanoTime();
        this.global = new TokenBucket(limits.globalRate(), limits.globalBurst(), now);
        this.endpoints = new BucketMap(limits.endpointRate(), limits.endpointBurst(), now);
        this.sourceIps = new BucketMap(limits.ipRate(), limits.ipBurst(), now);
        for (int i = 0; i < windows.length; i++) {
            windows[i] = new ReplayWindow();
            nodeBuckets[i] = new TokenBucket(limits.nodeRate(), limits.nodeBurst(), now);
        }
    }

    public Limits limits() { return limits; }

    /** Stage 1 admission. Returns false when the datagram must be dropped before any decoding. */
    public boolean admit(String sourceEndpoint, long nowNanos) { return admitTier(sourceEndpoint, nowNanos) == Tier.ADMIT; }

    /** Stage 1 admission with the tier that dropped the datagram: endpoint, then source IP, then global. */
    public Tier admitTier(String sourceEndpoint, long nowNanos) {
        if (!endpoints.get(sourceEndpoint, nowNanos).tryAcquire(nowNanos)) return Tier.ENDPOINT;
        if (!sourceIps.get(hostOf(sourceEndpoint), nowNanos).tryAcquire(nowNanos)) return Tier.SOURCE_IP;
        if (!global.tryAcquire(nowNanos)) return Tier.GLOBAL;
        return Tier.ADMIT;
    }

    /** Post-authentication per-node bucket (node_id is trustworthy only after the GCM tag verified). */
    public boolean admitNode(int nodeId, long nowNanos) { return nodeBuckets[nodeId].tryAcquire(nowNanos); }

    /** "10.0.1.11:40000" -> "10.0.1.11", "fd00:ec0:1::11:40000" -> "fd00:ec0:1::11", "[fd00::1]:5" -> "fd00::1". */
    public static String hostOf(String endpoint) {
        int c = endpoint.lastIndexOf(':');
        String h = c > 0 ? endpoint.substring(0, c) : endpoint;
        return h.startsWith("[") && h.endsWith("]") ? h.substring(1, h.length() - 1) : h;
    }

    public int trackedSourceIps() { return sourceIps.map.size(); }

    public int trackedSources() { return endpoints.map.size(); }

    public ReplayVerdict checkReplay(int nodeId, int bootEpoch, long seq) {
        return windows[nodeId].check(bootEpoch, seq);
    }

    public ReplayVerdict commitReplay(int nodeId, int bootEpoch, long seq) {
        return windows[nodeId].commit(bootEpoch, seq);
    }

    /** Highest accepted boot epoch for a node (-1 before the first frame). */
    public int currentEpoch(int nodeId) {
        synchronized (windows[nodeId]) {
            return windows[nodeId].epoch;
        }
    }
}
