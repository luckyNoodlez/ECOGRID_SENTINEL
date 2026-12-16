package com.ecogrid.resilience;

import com.ecogrid.model.TelemetryRecord;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.zip.CRC32;

/**
 * Stage 4 - circuit breaker, bounded priority ring buffer and crash-safe disk write-ahead log.
 *
 * <pre>
 *  ingest --offer--> [ring 16,384: CRITICAL deque | normal deque] --flusher--> Sink (PostgreSQL)
 *                         |  full (one frame)      | breaker OPEN (bulk)     ^
 *                         v                        v                         | 30 % of every batch while WAL has data
 *                  [group-commit stage] --64 rec or 10 ms--> [disk WAL: 4B len | 48B frame | 4B CRC-32, fsync] --+
 *
 *  breaker: CLOSED --5 consecutive failures--> OPEN --5 s cooldown--> HALF_OPEN --probe ok--> CLOSED
 *                                               ^------------------ probe fails ---------------|
 * </pre>
 * <ul>
 *   <li>CRITICAL frames are never dropped: when the ring is full they evict a normal frame to the WAL.</li>
 *   <li>The WAL stores the authenticated 48-byte frame, not decoded values: replay re-verifies CRC-32 and the
 *       GCM tag, so a tampered WAL file cannot inject data.</li>
 *   <li>The consumer offset is persisted (tmp + atomic rename) only after the DB commit. A crash between commit
 *       and offset write replays a few frames, which the DB's UNIQUE (node_id, boot_epoch, seq_nonce) upsert
 *       absorbs - at-least-once delivery + idempotent sink = exactly-once effect.</li>
 *   <li>A torn record at the WAL tail (power loss mid-write) is detected by length/CRC and truncated on start.</li>
 *   <li>v2.1 group commit: single-frame overflow spills are staged and written + fsync'd together by a committer
 *       thread as soon as 64 records are staged or the oldest has waited 10 ms, so a 10,000 msg/s flood costs
 *       ~100-150 fsyncs/s instead of 10,000. Bulk spills (breaker OPEN, shutdown) drain the stage first and
 *       commit synchronously in one fsync, preserving arrival order. Exposure on power loss: at most 10 ms of
 *       overflow frames, which are UDP telemetry the RTU never expected acknowledged.</li>
 *   <li>Drain policy after recovery: 70 % of each batch from the live ring, 30 % from WAL replay, so the NOC
 *       stays real-time while the backlog drains; either side takes the whole batch when the other is empty.</li>
 * </ul>
 */
public final class CircuitBreakerAndWal implements AutoCloseable {

    public interface Sink {
        WriteResult write(List<TelemetryRecord> batch) throws Exception;
    }

    public record WriteResult(int inserted, int duplicates) { }

    /** Re-opens a WAL frame (CRC + GCM + payload decode). Returns null when the frame cannot be decoded. */
    public interface ReplayDecoder {
        TelemetryRecord decode(byte[] frame48);
    }

    public enum State { CLOSED, OPEN, HALF_OPEN }

    // =========================================================================================== breaker
    public static final class CircuitBreaker {
        private final int failureThreshold;
        private final long cooldownMs;
        private State state = State.CLOSED;
        private int consecutiveFailures;
        private long openedAtMs;
        private long opens;
        private final ArrayDeque<String> transitions = new ArrayDeque<>();

        public CircuitBreaker(int failureThreshold, long cooldownMs) {
            this.failureThreshold = failureThreshold;
            this.cooldownMs = cooldownMs;
        }

        /** True if a DB call may be attempted now (moves OPEN -> HALF_OPEN after the cooldown). */
        public synchronized boolean allowRequest() {
            if (state == State.OPEN && System.currentTimeMillis() - openedAtMs >= cooldownMs) move(State.HALF_OPEN, "cooldown elapsed");
            return state != State.OPEN;
        }

        public synchronized void onSuccess() {
            consecutiveFailures = 0;
            if (state != State.CLOSED) move(State.CLOSED, "probe succeeded");
        }

        public synchronized void onFailure(String why) {
            consecutiveFailures++;
            if (state == State.HALF_OPEN || (state == State.CLOSED && consecutiveFailures >= failureThreshold)) {
                openedAtMs = System.currentTimeMillis();
                opens++;
                move(State.OPEN, why);
            }
        }

        private void move(State to, String why) {
            transitions.addLast(System.currentTimeMillis() + " " + state + "->" + to + " (" + why + ")");
            while (transitions.size() > 20) transitions.removeFirst();
            state = to;
        }

        public synchronized State state() { return state; }
        public synchronized int failures() { return consecutiveFailures; }
        public synchronized long opens() { return opens; }
        public synchronized List<String> transitions() { return new ArrayList<>(transitions); }
        public synchronized long cooldownRemainingMs() {
            return state == State.OPEN ? Math.max(0, cooldownMs - (System.currentTimeMillis() - openedAtMs)) : 0;
        }
    }

    // =========================================================================================== disk WAL
    public static final class DiskWal implements AutoCloseable {
        public static final int RECORD_BYTES = 4 + 48 + 4;
        private static final long SEGMENT_LIMIT = 4L << 20;

        public record Position(int segment, long offset) { }

        public record ReadBatch(List<byte[]> frames, Position next, int corrupt) { }

        private final Path dir;
        private FileChannel writer;
        private int writeSegment;
        private Position committed;
        private long pending;
        private long truncatedBytes;
        private long bytesWritten;
        private long fsyncs;

        // ---- v2.1 group commit (single-frame spills)
        public static final int GROUP_COMMIT_RECORDS = 64;
        public static final long GROUP_COMMIT_DELAY_NANOS = 10_000_000L;
        /** Staging bound: past this the enqueuing thread commits synchronously (backpressure, bounded memory). */
        public static final int STAGE_LIMIT = 4096;
        private final Object stageLock = new Object();
        private final ArrayList<byte[]> staged = new ArrayList<>();
        private long stagedSinceNanos;
        private volatile boolean committerRunning = true;
        private Thread committer;
        private long groupCommits;
        private long groupedRecords;
        private long maxGroup;
        private long maxCommitLatencyNanos;
        private long lostRecords;
        private volatile String lastFailure = "";

        public DiskWal(Path dir) throws IOException {
            this.dir = dir;
            Files.createDirectories(dir);
            List<Integer> segs = segments();
            committed = readOffset();
            if (segs.isEmpty()) {
                writeSegment = Math.max(1, committed.segment());
            } else {
                writeSegment = segs.get(segs.size() - 1);
                recoverTail(segPath(writeSegment));
            }
            if (committed.segment() == 0 || (!segs.isEmpty() && committed.segment() < segs.get(0))) {
                committed = new Position(segs.isEmpty() ? writeSegment : segs.get(0), 0);
            }
            writer = FileChannel.open(segPath(writeSegment), StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                    StandardOpenOption.APPEND);
            pending = countFrom(committed);
            committer = new Thread(this::commitLoop, "wal-group-commit");
            committer.setDaemon(true);
            committer.start();
        }

        /** Stages one frame for the next group commit (returns without waiting for the disk). */
        public void enqueue(byte[] frame48) throws IOException {
            boolean commitNow;
            synchronized (stageLock) {
                if (staged.isEmpty()) stagedSinceNanos = System.nanoTime();
                staged.add(frame48);
                commitNow = staged.size() >= STAGE_LIMIT || !committerRunning;
                if (staged.size() == 1 || staged.size() == GROUP_COMMIT_RECORDS) stageLock.notifyAll();
            }
            if (commitNow) flushStaged();
        }

        /** Commits whatever is staged now (one write + one fsync); returns the number of records committed. */
        public synchronized int flushStaged() throws IOException {
            return writeGroup(List.of());
        }

        private void commitLoop() {
            while (committerRunning) {
                try {
                    synchronized (stageLock) {
                        if (staged.isEmpty()) {
                            stageLock.wait(100);
                            continue;
                        }
                        long due = stagedSinceNanos + GROUP_COMMIT_DELAY_NANOS - System.nanoTime();
                        if (staged.size() < GROUP_COMMIT_RECORDS && due > 0) {
                            stageLock.wait(due / 1_000_000L, (int) (due % 1_000_000L));
                            continue;
                        }
                    }
                    flushStaged();
                } catch (InterruptedException e) {
                    return;
                } catch (IOException e) {
                    lastFailure = e.getMessage();
                }
            }
        }

        /** Caller holds this. Writes the staged frames followed by extra, in arrival order, with one fsync. */
        private int writeGroup(List<byte[]> extra) throws IOException {
            List<byte[]> group;
            long since;
            synchronized (stageLock) {
                group = new ArrayList<>(staged.size() + extra.size());
                group.addAll(staged);
                since = stagedSinceNanos;
                staged.clear();
            }
            int fromStage = group.size();
            group.addAll(extra);
            if (group.isEmpty()) return 0;
            try {
                writeAndSync(group);
            } catch (IOException e) {
                lostRecords += fromStage;
                lastFailure = e.getMessage();
                throw e;
            }
            // every fsync'd write is one group commit: staged frames plus a direct spill batch share one sync
            groupCommits++;
            groupedRecords += group.size();
            maxGroup = Math.max(maxGroup, group.size());
            if (fromStage > 0) maxCommitLatencyNanos = Math.max(maxCommitLatencyNanos, System.nanoTime() - since);
            return group.size();
        }

        private Path segPath(int n) { return dir.resolve(String.format("wal-%08d.seg", n)); }

        private List<Integer> segments() throws IOException {
            try (Stream<Path> s = Files.list(dir)) {
                return s.map(p -> p.getFileName().toString()).filter(n -> n.matches("wal-\\d{8}\\.seg"))
                        .map(n -> Integer.parseInt(n.substring(4, 12))).sorted().collect(Collectors.toList());
            }
        }

        private Position readOffset() {
            try {
                String[] p = Files.readString(dir.resolve("wal.offset"), StandardCharsets.US_ASCII).trim().split("\\s+");
                return new Position(Integer.parseInt(p[0]), Long.parseLong(p[1]));
            } catch (IOException | RuntimeException e) {
                return new Position(0, 0);
            }
        }

        /** Truncates a torn final record (crash during append). */
        private void recoverTail(Path seg) throws IOException {
            long size = Files.size(seg);
            long good = 0;
            try (FileChannel ch = FileChannel.open(seg, StandardOpenOption.READ)) {
                ByteBuffer rec = ByteBuffer.allocate(RECORD_BYTES);
                while (good + RECORD_BYTES <= size) {
                    rec.clear();
                    ch.read(rec, good);
                    if (!valid(rec.array())) break;
                    good += RECORD_BYTES;
                }
            }
            if (good < size) {
                truncatedBytes += size - good;
                try (FileChannel ch = FileChannel.open(seg, StandardOpenOption.WRITE)) {
                    ch.truncate(good);
                    ch.force(true);
                }
            }
        }

        private static boolean valid(byte[] r) {
            int len = ((r[0] & 0xFF) << 24) | ((r[1] & 0xFF) << 16) | ((r[2] & 0xFF) << 8) | (r[3] & 0xFF);
            if (len != 48) return false;
            CRC32 c = new CRC32();
            c.update(r, 4, 48);
            long crc = ((long) (r[52] & 0xFF) << 24) | ((r[53] & 0xFF) << 16) | ((r[54] & 0xFF) << 8) | (r[55] & 0xFF);
            return c.getValue() == crc;
        }

        private long countFrom(Position p) throws IOException {
            long n = 0;
            for (int seg : segments()) {
                if (seg < p.segment()) continue;
                long size = Files.size(segPath(seg));
                long start = seg == p.segment() ? p.offset() : 0;
                n += Math.max(0, size - start) / RECORD_BYTES;
            }
            return n;
        }

        /** Appends frames synchronously (after anything staged) and fsyncs once for the whole group. */
        public synchronized void append(List<byte[]> frames) throws IOException {
            writeGroup(frames);
        }

        private void writeAndSync(List<byte[]> frames) throws IOException {
            if (writer.size() >= SEGMENT_LIMIT) {
                writer.force(true);
                writer.close();
                writeSegment++;
                writer = FileChannel.open(segPath(writeSegment), StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                        StandardOpenOption.APPEND);
            }
            ByteBuffer buf = ByteBuffer.allocate(RECORD_BYTES * frames.size());
            CRC32 c = new CRC32();
            for (byte[] f : frames) {
                c.reset();
                c.update(f, 0, 48);
                buf.putInt(48).put(f, 0, 48).putInt((int) c.getValue());
            }
            buf.flip();
            while (buf.hasRemaining()) writer.write(buf);
            writer.force(true);
            fsyncs++;
            bytesWritten += (long) RECORD_BYTES * frames.size();
            pending += frames.size();
        }

        /** Reads up to max frames from the committed position without consuming them. */
        public synchronized ReadBatch read(int max) throws IOException {
            List<byte[]> out = new ArrayList<>();
            int corrupt = 0;
            Position pos = committed;
            List<Integer> segs = segments();
            ByteBuffer rec = ByteBuffer.allocate(RECORD_BYTES);
            while (out.size() < max) {
                Path p = segPath(pos.segment());
                long size = Files.exists(p) ? Files.size(p) : 0;
                if (pos.offset() + RECORD_BYTES > size) {
                    int idx = segs.indexOf(pos.segment());
                    if (idx >= 0 && idx + 1 < segs.size()) { pos = new Position(segs.get(idx + 1), 0); continue; }
                    break;
                }
                try (FileChannel ch = FileChannel.open(p, StandardOpenOption.READ)) {
                    long off = pos.offset();
                    while (out.size() < max && off + RECORD_BYTES <= size) {
                        rec.clear();
                        ch.read(rec, off);
                        off += RECORD_BYTES;
                        if (valid(rec.array())) {
                            byte[] f = new byte[48];
                            System.arraycopy(rec.array(), 4, f, 0, 48);
                            out.add(f);
                        } else {
                            corrupt++;
                        }
                    }
                    pos = new Position(pos.segment(), off);
                }
            }
            return new ReadBatch(out, pos, corrupt);
        }

        /** Persists the consumer offset after the sink committed; deletes fully consumed segments. */
        public synchronized void commit(ReadBatch b) throws IOException {
            long consumed = countBetween(committed, b.next());
            committed = b.next();
            Path tmp = dir.resolve("wal.offset.tmp");
            Files.writeString(tmp, committed.segment() + " " + committed.offset() + "\n", StandardCharsets.US_ASCII);
            Files.move(tmp, dir.resolve("wal.offset"), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            pending = Math.max(0, pending - consumed);
            for (int seg : segments()) {
                if (seg < committed.segment() && seg != writeSegment) Files.deleteIfExists(segPath(seg));
            }
            if (pending == 0 && committed.segment() == writeSegment && writer.size() > SEGMENT_LIMIT / 4) {
                // everything consumed: start a fresh segment so the old one can be removed
                writer.close();
                Files.deleteIfExists(segPath(writeSegment));
                writeSegment++;
                writer = FileChannel.open(segPath(writeSegment), StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                        StandardOpenOption.APPEND);
                committed = new Position(writeSegment, 0);
                Files.writeString(tmp, committed.segment() + " 0\n", StandardCharsets.US_ASCII);
                Files.move(tmp, dir.resolve("wal.offset"), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            }
        }

        private long countBetween(Position a, Position b) throws IOException {
            if (a.segment() == b.segment()) return (b.offset() - a.offset()) / RECORD_BYTES;
            long n = 0;
            for (int seg : segments()) {
                if (seg < a.segment() || seg > b.segment()) continue;
                long size = Files.exists(segPath(seg)) ? Files.size(segPath(seg)) : 0;
                long start = seg == a.segment() ? a.offset() : 0;
                long end = seg == b.segment() ? b.offset() : size;
                n += Math.max(0, end - start) / RECORD_BYTES;
            }
            return n;
        }

        public synchronized long pending() { return pending; }
        public synchronized long truncatedBytes() { return truncatedBytes; }
        public synchronized long bytesWritten() { return bytesWritten; }
        public synchronized long fsyncs() { return fsyncs; }
        public synchronized Position committed() { return committed; }
        public int staged() { synchronized (stageLock) { return staged.size(); } }
        public synchronized long groupCommits() { return groupCommits; }
        public synchronized long groupedRecords() { return groupedRecords; }
        public synchronized long maxGroup() { return maxGroup; }
        public synchronized double maxCommitLatencyMs() { return maxCommitLatencyNanos / 1e6; }
        public synchronized long lostRecords() { return lostRecords; }
        public String lastFailure() { return lastFailure; }

        /** Stops the committer, commits anything staged, then closes. Not synchronized: the committer may be
         *  waiting for this monitor, so it must be joined before the final flush takes it. */
        @Override
        public void close() throws IOException {
            committerRunning = false;
            Thread t = committer;
            if (t != null) {
                t.interrupt();
                try {
                    t.join(2000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            synchronized (this) {
                flushStaged();
                writer.force(true);
                writer.close();
            }
        }
    }

    // =========================================================================================== orchestration
    public static final int RING_CAPACITY = 16_384;
    public static final double LIVE_SHARE = 0.70;

    private final CircuitBreaker breaker;
    private final DiskWal wal;
    private final int capacity;
    private final int batchSize;
    private final ArrayDeque<TelemetryRecord> critical = new ArrayDeque<>();
    private final ArrayDeque<TelemetryRecord> normal = new ArrayDeque<>();
    private final Object ringLock = new Object();
    private volatile Sink sink;
    private volatile ReplayDecoder decoder;
    private volatile boolean running;
    private Thread flusher;
    private volatile String lastError = "";

    public final AtomicLong offered = new AtomicLong();
    public final AtomicLong spilled = new AtomicLong();
    public final AtomicLong dropped = new AtomicLong();
    public final AtomicLong writtenLive = new AtomicLong();
    public final AtomicLong writtenReplay = new AtomicLong();
    public final AtomicLong duplicates = new AtomicLong();
    public final AtomicLong undecodableReplay = new AtomicLong();
    public final AtomicLong corruptWal = new AtomicLong();
    public final AtomicLong batches = new AtomicLong();
    public final AtomicLong failedBatches = new AtomicLong();

    public CircuitBreakerAndWal(Path walDir) throws IOException {
        this(walDir, RING_CAPACITY, 512, new CircuitBreaker(5, 5_000));
    }

    public CircuitBreakerAndWal(Path walDir, int capacity, int batchSize, CircuitBreaker breaker) throws IOException {
        this.wal = new DiskWal(walDir);
        this.capacity = capacity;
        this.batchSize = batchSize;
        this.breaker = breaker;
    }

    public CircuitBreaker breaker() { return breaker; }
    public DiskWal wal() { return wal; }

    /** Called by the ingest thread for every authenticated telemetry frame. Never blocks on the database. */
    public void offer(TelemetryRecord r) {
        offered.incrementAndGet();
        TelemetryRecord spill = null;
        synchronized (ringLock) {
            if (critical.size() + normal.size() < capacity) {
                (r.critical() ? critical : normal).addLast(r);
                return;
            }
            if (r.critical() && !normal.isEmpty()) {
                spill = normal.pollFirst();      // CRITICAL is never dropped: evict the oldest normal frame
                critical.addLast(r);
            } else {
                spill = r;
            }
        }
        try {
            wal.enqueue(spill.frame48());           // v2.1: group commit (64 records or 10 ms), no fsync per frame
            spilled.incrementAndGet();
        } catch (IOException e) {
            lastError = "WAL append failed: " + e.getMessage();   // the staged group is counted in wal.lostRecords()
        }
    }

    public int ringSize() {
        synchronized (ringLock) {
            return critical.size() + normal.size();
        }
    }

    public int ringCritical() {
        synchronized (ringLock) {
            return critical.size();
        }
    }

    private List<TelemetryRecord> takeLive(int max) {
        List<TelemetryRecord> out = new ArrayList<>(Math.min(max, 1024));
        synchronized (ringLock) {
            while (out.size() < max && !critical.isEmpty()) out.add(critical.pollFirst());
            while (out.size() < max && !normal.isEmpty()) out.add(normal.pollFirst());
        }
        return out;
    }

    /** Moves every frame in the ring to the WAL (breaker OPEN, or shutdown). */
    public void spillRing() {
        List<TelemetryRecord> all = takeLive(Integer.MAX_VALUE);
        spillToWal(all);
    }

    private void spillToWal(List<TelemetryRecord> recs) {
        if (recs.isEmpty()) return;
        List<byte[]> frames = new ArrayList<>(recs.size());
        for (TelemetryRecord r : recs) frames.add(r.frame48());
        try {
            wal.append(frames);
            spilled.addAndGet(recs.size());
        } catch (IOException e) {
            lastError = "WAL append failed: " + e.getMessage();
            synchronized (ringLock) {            // keep them in memory rather than lose them
                for (TelemetryRecord r : recs) (r.critical() ? critical : normal).addFirst(r);
            }
        }
    }

    /** One flush cycle; returns the number of frames committed (used directly by the self-test). */
    public int flushOnce() {
        Sink s = sink;
        if (s == null) return 0;
        if (!breaker.allowRequest()) {
            spillRing();
            return 0;
        }
        int max = breaker.state() == State.HALF_OPEN ? 16 : batchSize;
        long walPending = wal.pending();
        int ring = ringSize();
        int liveQuota;
        int walQuota;
        if (walPending > 0 && ring > 0) {
            liveQuota = (int) Math.ceil(max * LIVE_SHARE);
            walQuota = max - liveQuota;
            if (ring < liveQuota) { walQuota += liveQuota - ring; liveQuota = ring; }
            if (walPending < walQuota) { liveQuota += walQuota - (int) walPending; walQuota = (int) walPending; }
        } else if (walPending > 0) {
            liveQuota = 0;
            walQuota = max;
        } else {
            liveQuota = max;
            walQuota = 0;
        }
        List<TelemetryRecord> live = takeLive(liveQuota);
        DiskWal.ReadBatch wb = null;
        List<TelemetryRecord> replay = new ArrayList<>();
        if (walQuota > 0) {
            try {
                wb = wal.read(walQuota);
                corruptWal.addAndGet(wb.corrupt());
                ReplayDecoder d = decoder;
                for (byte[] f : wb.frames()) {
                    TelemetryRecord r = d == null ? null : d.decode(f);
                    if (r == null) undecodableReplay.incrementAndGet();
                    else replay.add(r.asReplay());
                }
            } catch (IOException e) {
                lastError = "WAL read failed: " + e.getMessage();
                wb = null;
            }
        }
        if (live.isEmpty() && replay.isEmpty()) {
            if (wb != null && !wb.frames().isEmpty()) commitQuietly(wb);   // only undecodable frames: skip past them
            return 0;
        }
        List<TelemetryRecord> batch = new ArrayList<>(live.size() + replay.size());
        batch.addAll(live);
        batch.addAll(replay);
        try {
            WriteResult res = s.write(batch);
            breaker.onSuccess();
            if (wb != null) wal.commit(wb);
            writtenLive.addAndGet(live.size());
            writtenReplay.addAndGet(replay.size());
            duplicates.addAndGet(res.duplicates());
            batches.incrementAndGet();
            return batch.size();
        } catch (Exception e) {
            failedBatches.incrementAndGet();
            lastError = e.getClass().getSimpleName() + ": " + e.getMessage();
            breaker.onFailure(lastError);
            spillToWal(live);                      // live frames become durable; WAL frames stay uncommitted
            return 0;
        }
    }

    private void commitQuietly(DiskWal.ReadBatch wb) {
        try {
            wal.commit(wb);
        } catch (IOException e) {
            lastError = "WAL commit failed: " + e.getMessage();
        }
    }

    /** Wires the sink and replay decoder without starting the flusher thread (synchronous tests call flushOnce). */
    public void attach(Sink s, ReplayDecoder d) {
        this.sink = s;
        this.decoder = d;
    }

    public void start(Sink s, ReplayDecoder d) {
        attach(s, d);
        running = true;
        flusher = new Thread(() -> {
            while (running) {
                int n = flushOnce();
                if (n < batchSize / 2) {
                    try {
                        Thread.sleep(breaker.state() == State.OPEN ? 250 : 100);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
            }
        }, "db-flusher");
        flusher.setDaemon(true);
        flusher.start();
    }

    public String lastError() { return lastError; }

    public Map<String, Object> snapshot() {
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("circuitBreaker", breaker.state().name());
        m.put("consecutiveFailures", breaker.failures());
        m.put("breakerOpens", breaker.opens());
        m.put("cooldownRemainingMs", breaker.cooldownRemainingMs());
        m.put("ringSize", ringSize());
        m.put("ringCritical", ringCritical());
        m.put("ringCapacity", capacity);
        m.put("walPending", wal.pending());
        m.put("walBytesWritten", wal.bytesWritten());
        m.put("walFsyncs", wal.fsyncs());
        m.put("walStaged", wal.staged());
        m.put("walGroupCommits", wal.groupCommits());
        m.put("walMaxGroup", wal.maxGroup());
        m.put("walMaxCommitLatencyMs", Math.round(wal.maxCommitLatencyMs() * 100) / 100.0);
        m.put("walTornBytesRecovered", wal.truncatedBytes());
        m.put("spilled", spilled.get());
        m.put("dropped", dropped.get() + wal.lostRecords());
        m.put("writtenLive", writtenLive.get());
        m.put("writtenReplay", writtenReplay.get());
        m.put("duplicatesAbsorbed", duplicates.get());
        m.put("undecodableReplay", undecodableReplay.get());
        m.put("batches", batches.get());
        m.put("failedBatches", failedBatches.get());
        m.put("liveSharePct", 70);
        m.put("walSharePct", 30);
        m.put("lastError", lastError);
        m.put("transitions", breaker.transitions());
        return m;
    }

    @Override
    public void close() throws IOException {
        running = false;
        if (flusher != null) {
            flusher.interrupt();
            try {
                flusher.join(2000);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        }
        spillRing();                               // nothing in memory is lost on a graceful stop
        wal.close();
    }
}
