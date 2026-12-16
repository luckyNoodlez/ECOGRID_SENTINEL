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
 *
 * <p><b>v2.1 multi-channel residuals</b> ({@link #updateChannels}). One sensor is easy to evade: a compromised
 * RTU can keep its temperature plausible while fuzzing current, or a cloned device can replay a frozen snapshot
 * of every field. Each node therefore runs one window per physical channel of its sector, on the prediction
 * residual of that channel:
 * <pre>
 *   channel      source field          residual (predictor)          bin width   stuck-eligible
 *   TEMP         degC x10              x_t - x_(t-1)                 1           yes  (golden-vector channel)
 *   POWER        V x A, 0.1 kW steps   x_t - x_(t-1)                 1           yes
 *   IRRADIANCE   W/m2      (solar)     x_t - 2 x_(t-1) + x_(t-2)     8           no   (0 all night)
 *   SOC          % x10     (battery)   x_t - 2 x_(t-1) + x_(t-2)     1           no   (smooth ramps)
 *   PM25         ug/m3 x10 (filter)    x_t - x_(t-1)                 2           yes
 *   TDS          ppm       (filter)    x_t - x_(t-1)                 1           no   (sub-ppm noise)
 * Bin widths were tuned on 20 Hz sector_sim runs at 06:00, 11:00 and 22:00 so that healthy channels sit below
 * the 5.00-bit fuzz line (midday irradiance noise reached 5.3 bits at width 1) while uniform fuzzing still
 * wraps across all 64 bins (about 6 bits).
 * </pre>
 * The second-order residual removes linear trends (charging ramps, sunrise), so only non-physical jumps raise
 * its entropy. Node verdict: ANOMALY_FUZZING_SPOOF if <i>any</i> channel exceeds 5.00 bits; ANOMALY_STUCK_REPLAY
 * only if <i>every</i> stuck-eligible channel with a full warm-up is below 0.35 bits (a genuinely steady
 * temperature next to a noisy current is no longer a false alarm); otherwise the TEMP verdict.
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
    private final ChannelWindow[][] channels;

    /** Physical channels of the v2.1 multi-channel detector. */
    public enum Channel {
        TEMP(1, 1, true), POWER(1, 1, true), IRRADIANCE(2, 8, false), SOC(2, 1, false), PM25(1, 2, true), TDS(1, 1, false);

        public final int order;
        public final int binWidth;
        public final boolean stuckEligible;

        Channel(int order, int binWidth, boolean stuckEligible) {
            this.order = order;
            this.binWidth = binWidth;
            this.stuckEligible = stuckEligible;
        }

        /** Channels a sector reports (fields = [V x10, A x10, degC x10, aux1, aux2]). */
        public static Channel[] forSector(String sector) {
            return switch (sector) {
                case "SOLAR_BANK" -> new Channel[] {TEMP, POWER, IRRADIANCE};
                case "BATTERY_VAULT" -> new Channel[] {TEMP, POWER, SOC};
                case "FILTRATION_BAY" -> new Channel[] {TEMP, POWER, PM25, TDS};
                default -> new Channel[] {TEMP};
            };
        }

        int value(int[] f) {
            return switch (this) {
                case TEMP -> f[2];
                case POWER -> (int) ((long) f[0] * f[1] / 10_000L);   // (V x10)(A x10)/10^4 = kW x10 (0.1 kW steps)
                case IRRADIANCE, SOC, PM25 -> f[3];
                case TDS -> f[4];
            };
        }
    }

    /** Result of {@link #updateChannels}: the node verdict, the channel that decided it, and every channel. */
    public record MultiResult(Result overall, Channel trigger, java.util.Map<Channel, Result> channels) {
        public boolean anomalous() { return overall.anomalous(); }
    }

    private static final class ChannelWindow {
        final int[] ring = new int[WINDOW];
        final int[] counts = new int[BINS];
        int size, head, history;
        int prev1, prev2;
        Result last = new Result(0, 0, 0, 0, "WARMUP");

        Result push(int value, int order, int binWidth) {
            if (history < order) {
                prev2 = prev1;
                prev1 = value;
                history++;
                return last;
            }
            long residual = order == 1 ? (long) value - prev1 : (long) value - 2L * prev1 + prev2;
            residual = Math.floorDiv(residual + binWidth / 2, binWidth);   // round to the channel's bin width
            prev2 = prev1;
            prev1 = value;
            int s = (int) (((residual + 32) % BINS + BINS) % BINS);
            if (size == WINDOW) counts[ring[head]]--;
            else size++;
            ring[head] = s;
            counts[s]++;
            head = (head + 1) % WINDOW;
            last = compute(counts, size);
            return last;
        }
    }

    public EntropyMonitor(int nodeCount) {
        nodes = new NodeWindow[nodeCount];
        channels = new ChannelWindow[nodeCount][Channel.values().length];
        for (int i = 0; i < nodeCount; i++) {
            nodes[i] = new NodeWindow();
            for (int c = 0; c < Channel.values().length; c++) channels[i][c] = new ChannelWindow();
        }
    }

    /** v2.1: feeds every channel of one authenticated reading and returns the combined node verdict. */
    public MultiResult updateChannels(int nodeId, String sector, int[] fields) {
        ChannelWindow[] cw = channels[nodeId];
        synchronized (cw) {
            java.util.Map<Channel, Result> all = new java.util.EnumMap<>(Channel.class);
            for (Channel ch : Channel.forSector(sector)) all.put(ch, cw[ch.ordinal()].push(ch.value(fields), ch.order, ch.binWidth));
            Result temp = all.get(Channel.TEMP);
            Channel fuzz = null;
            for (java.util.Map.Entry<Channel, Result> e : all.entrySet()) {
                if (e.getValue().classification().equals("ANOMALY_FUZZING_SPOOF")
                        && (fuzz == null || e.getValue().hMm() > all.get(fuzz).hMm())) fuzz = e.getKey();
            }
            if (fuzz != null) return new MultiResult(all.get(fuzz), fuzz, all);
            boolean allStuck = temp.classification().equals("ANOMALY_STUCK_REPLAY");
            for (java.util.Map.Entry<Channel, Result> e : all.entrySet()) {
                Result r = e.getValue();
                if (e.getKey().stuckEligible && r.samples() >= MIN_SAMPLES && !r.classification().equals("ANOMALY_STUCK_REPLAY")) allStuck = false;
            }
            if (allStuck) return new MultiResult(temp, Channel.TEMP, all);
            if (temp.classification().equals("ANOMALY_STUCK_REPLAY")) {   // steady temperature, other channels alive
                temp = new Result(temp.hPlugin(), temp.hMm(), temp.kHat(), temp.samples(), "DRIFT_WATCH");
            }
            return new MultiResult(temp, Channel.TEMP, all);
        }
    }

    public void resetChannels(int nodeId) {
        ChannelWindow[] cw = channels[nodeId];
        synchronized (cw) {
            for (int c = 0; c < cw.length; c++) cw[c] = new ChannelWindow();
        }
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
