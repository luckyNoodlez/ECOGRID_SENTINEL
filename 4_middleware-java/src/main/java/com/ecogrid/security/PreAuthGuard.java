package com.ecogrid.security;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Stage 1 - pre-authentication ingress guard.
 *
 * <ul>
 *   <li><b>Token bucket per source endpoint</b> (100 msg/s, burst 150) plus a global ceiling. It runs on the raw
 *       UDP datagram, before Hamming decoding and before any key is touched, so a 10,000 msg/s flood costs one
 *       hash lookup per packet and never reaches the CRC, GCM or the disk WAL. The node_id inside the frame is
 *       attacker-controlled before GCM verifies it, so the bucket is keyed on the transport source instead.</li>
 *   <li><b>64-slot sliding anti-replay bitmap per (node_id, boot_epoch)</b> - RFC 4303 / IPsec style.
 *       {@link #checkReplay} runs before AES-GCM (cheap rejection of replays), {@link #commitReplay} runs only
 *       after the tag verified, so forged frames can never advance or poison the window. A frame from an older
 *       boot epoch than the newest one seen for that node is a replay of a previous life of the RTU.</li>
 * </ul>
 */
public final class PreAuthGuard {

    public enum ReplayVerdict { FRESH, DUPLICATE, TOO_OLD, STALE_EPOCH }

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

    private final double perSourceRate;
    private final double perSourceBurst;
    private final TokenBucket global;
    private final TokenBucket overflow;
    private final Map<String, TokenBucket> buckets = new ConcurrentHashMap<>();
    private final ReplayWindow[] windows = new ReplayWindow[12];

    public PreAuthGuard() { this(100.0, 150.0, 2000.0, 3000.0); }

    public PreAuthGuard(double perSourceRate, double perSourceBurst, double globalRate, double globalBurst) {
        this.perSourceRate = perSourceRate;
        this.perSourceBurst = perSourceBurst;
        long now = System.nanoTime();
        this.global = new TokenBucket(globalRate, globalBurst, now);
        this.overflow = new TokenBucket(perSourceRate, perSourceBurst, now);
        for (int i = 0; i < windows.length; i++) windows[i] = new ReplayWindow();
    }

    /** Stage 1 admission. Returns false when the datagram must be dropped before any decoding. */
    public boolean admit(String sourceEndpoint, long nowNanos) {
        TokenBucket b = buckets.get(sourceEndpoint);
        if (b == null) {
            if (buckets.size() >= MAX_TRACKED_SOURCES) evictIdle();
            b = buckets.size() >= MAX_TRACKED_SOURCES
                    ? overflow
                    : buckets.computeIfAbsent(sourceEndpoint, k -> new TokenBucket(perSourceRate, perSourceBurst, nowNanos));
        }
        b.lastUsedMs = System.currentTimeMillis();
        return b.tryAcquire(nowNanos) && global.tryAcquire(nowNanos);
    }

    private void evictIdle() {
        long cutoff = System.currentTimeMillis() - 60_000;
        for (Iterator<Map.Entry<String, TokenBucket>> it = buckets.entrySet().iterator(); it.hasNext(); ) {
            if (it.next().getValue().lastUsedMs < cutoff) it.remove();
        }
    }

    public int trackedSources() { return buckets.size(); }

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
