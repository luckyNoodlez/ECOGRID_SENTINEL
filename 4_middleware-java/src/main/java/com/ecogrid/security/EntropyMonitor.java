package com.ecogrid.security;

import java.util.List;

/**
 * Stage 3 - post-authentication semantic entropy detector.
 *
 * <p>A frame that passed AES-GCM is authentic, but an authentic RTU can still be compromised (fuzzed sensor
 * values) or stuck (frozen ADC, replayed values re-signed by a cloned device). For each node the gateway
 * quantises the temperature delta between consecutive readings into K = 64 bins
 * (symbol = (delta_x10 + 32) mod 64) and keeps a sliding window of W = 256 symbols.
 *
 * <pre>
 *   H_plugin = - sum p_k log2 p_k                       (maximum-likelihood estimate, biased low)
 *   H_MM     = H_plugin + (K_hat - 1) / (2 n ln 2)       (Miller-Madow bias correction, K_hat = occupied bins)
 *   H_MM &lt; 0.35  -> ANOMALY_STUCK_REPLAY   |  1.40 &lt;= H_MM &lt;= 3.20 -> NORMAL
 *   H_MM &gt; 5.00  -> ANOMALY_FUZZING_SPOOF  |  otherwise -> DRIFT_WATCH ;  n &lt; 64 -> WARMUP
 * </pre>
 * Counts are updated incrementally, so each frame costs O(K) for the entropy sum.
 */
public final class EntropyMonitor {
    public static final int BINS = 64;
    public static final int WINDOW = 256;
    public static final int MIN_SAMPLES = 64;
    public static final double H_STUCK = 0.35, H_NORMAL_LO = 1.40, H_NORMAL_HI = 3.20, H_FUZZ = 5.00;

    public record Result(double hPlugin, double hMm, int kHat, int samples, String classification) {
        public boolean anomalous() { return classification.startsWith("ANOMALY"); }
    }

    private static final class NodeWindow {
        final int[] ring = new int[WINDOW];
        final int[] counts = new int[BINS];
        int size, head;
        boolean hasLast;
        int lastValue;
        Result last = new Result(0, 0, 0, 0, "WARMUP");
    }

    private final NodeWindow[] nodes;

    public EntropyMonitor(int nodeCount) {
        nodes = new NodeWindow[nodeCount];
        for (int i = 0; i < nodeCount; i++) nodes[i] = new NodeWindow();
    }

    public static int symbol(int delta) { return ((delta + 32) % BINS + BINS) % BINS; }

    /** Feeds one authenticated reading (temperature x10) and returns the node's current classification. */
    public Result update(int nodeId, int valueX10) {
        NodeWindow w = nodes[nodeId];
        synchronized (w) {
            if (!w.hasLast) {
                w.hasLast = true;
                w.lastValue = valueX10;
                return w.last;
            }
            int s = symbol(valueX10 - w.lastValue);
            w.lastValue = valueX10;
            if (w.size == WINDOW) {
                w.counts[w.ring[w.head]]--;
            } else {
                w.size++;
            }
            w.ring[w.head] = s;
            w.counts[s]++;
            w.head = (w.head + 1) % WINDOW;
            w.last = compute(w.counts, w.size);
            return w.last;
        }
    }

    public Result current(int nodeId) {
        NodeWindow w = nodes[nodeId];
        synchronized (w) {
            return w.last;
        }
    }

    public void reset(int nodeId) {
        NodeWindow w = nodes[nodeId];
        synchronized (w) {
            java.util.Arrays.fill(w.counts, 0);
            w.size = 0;
            w.head = 0;
            w.hasLast = false;
            w.last = new Result(0, 0, 0, 0, "WARMUP");
        }
    }

    private static Result compute(int[] counts, int n) {
        double h = 0.0;
        int k = 0;
        for (int c : counts) {
            if (c > 0) {
                k++;
                double p = (double) c / n;
                h -= p * (Math.log(p) / Math.log(2.0));
            }
        }
        double hmm = h + (k - 1) / (2.0 * n * Math.log(2.0));
        return new Result(h, hmm, k, n, classify(hmm, n));
    }

    public static String classify(double hMm, int n) {
        if (n < MIN_SAMPLES) return "WARMUP";
        if (hMm < H_STUCK) return "ANOMALY_STUCK_REPLAY";
        if (hMm > H_FUZZ) return "ANOMALY_FUZZING_SPOOF";
        if (hMm >= H_NORMAL_LO && hMm <= H_NORMAL_HI) return "NORMAL";
        return "DRIFT_WATCH";
    }

    /** Batch estimator over an explicit symbol list (golden entropy vectors in shared/test_vectors.json). */
    public static Result ofSymbols(List<Integer> symbols) {
        int[] counts = new int[BINS];
        for (int s : symbols) counts[s & 63]++;
        return compute(counts, symbols.size());
    }
}
