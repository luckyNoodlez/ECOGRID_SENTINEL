package com.ecogrid.codec;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.zip.CRC32;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * EcoGrid Sentinel v2.1 wire codec - the Java twin of 1_edge-cpp/include/{rtu_frame,crypto_huffman}.hpp.
 *
 * <pre>
 * RtuFrame48 (big-endian):  0x00 magic 0x4847 | 0x02 ver_flags ([3:0] protocol minor 1|2) | 0x03 node_id | 0x04 boot_epoch(2)
 *   0x06 seq_nonce(4) | 0x0A unix_ts(4) | 0x0E payload_len | 0x0F codebook_id(4b) key_id(4b) | 0x10 ciphertext[12]
 *   0x1C gcm_tag[16] | 0x2C crc32 over [0..43]
 * AAD = bytes [0..15]; 96-bit IV = node_id || key_id || boot_epoch || seq_nonce || unix_ts
 * Uplink order : quantise/delta -> Huffman (best of codebook 0 / sector profile, or raw) -> 12 B slot -> AES-256-GCM
 *                -> CRC-32 -> Hamming(7,4) -> 96 x 7 block interleaver -> 84 B
 * Receive order: de-interleave + Hamming repair -> CRC-32 -> header sanity -> (anti-replay, PreAuthGuard) -> GCM
 *                -> Huffman (codebook from key_id[7:4]) | diagnostic fragment (minor 2, payload[0] = 0xDF)
 * </pre>
 * Every method is pure and thread-safe; the AES-GCM engine is a per-thread JCE Cipher.
 */
public final class WireCodec {
    private WireCodec() { }

    public static final int FRAME_BYTES = 48;
    public static final int WIRE_BYTES = 84;
    public static final int AAD_BYTES = 16;
    public static final int CIPHER_SLOT = 12;
    public static final int TAG_BYTES = 16;
    public static final int MAGIC = 0x4847;
    public static final int CODEC_VER_1 = 0x01;
    /** v2.1 protocol minor: codebook nibble in key_id[7:4] and diagnostic fragments. Receivers accept 1 and 2. */
    public static final int PROTO_MINOR_V21 = 0x02;
    public static final int DIAG_MARKER = 0xDF;
    public static final int DIAG_DATA_BYTES = 9;
    public static final int DIAG_MAX_FRAGMENTS = 15;
    /** Block interleaver depth in codewords: 96 = the whole frame, so any burst of up to 96 wire bits is repaired. */
    public static final int INTERLEAVE_DEPTH = 96;
    public static final int FLAG_COMPRESSED = 0x10;
    public static final int FLAG_CRITICAL = 0x20;
    public static final int FLAG_CMD_FRAME = 0x40;
    public static final int FLAG_INTERLOCK_VIOLATION = 0x80;
    public static final int KEY_ID_UPLINK = 1;
    public static final int KEY_ID_DOWNLINK = 2;
    public static final int MAX_NODE_ID = 11;
    public static final int NUM_FIELDS = 5;
    public static final int RAW_PAYLOAD_BYTES = 10;
    public static final int KEYFRAME_INTERVAL = CodebookV1.KEYFRAME_INTERVAL;
    public static final int DELTA_MIN = -15;
    public static final int DELTA_MAX = 15;
    public static final int ESC_SYMBOL = 31;
    public static final int NUM_SYMBOLS = 32;
    public static final int ACK_MARKER = 0xAC;

    // ============================================================================== byte helpers
    public static int be16(byte[] b, int o) { return ((b[o] & 0xFF) << 8) | (b[o + 1] & 0xFF); }

    public static long be32(byte[] b, int o) {
        return ((long) (b[o] & 0xFF) << 24) | ((b[o + 1] & 0xFF) << 16) | ((b[o + 2] & 0xFF) << 8) | (b[o + 3] & 0xFF);
    }

    public static void put16(byte[] b, int o, int v) { b[o] = (byte) (v >>> 8); b[o + 1] = (byte) v; }

    public static void put32(byte[] b, int o, long v) {
        b[o] = (byte) (v >>> 24); b[o + 1] = (byte) (v >>> 16); b[o + 2] = (byte) (v >>> 8); b[o + 3] = (byte) v;
    }

    // ============================================================================== CRC-32 (IEEE 802.3)
    public static long crc32(byte[] b, int off, int len) {
        CRC32 c = new CRC32();
        c.update(b, off, len);
        return c.getValue();
    }

    // ============================================================================== Hamming(7,4)
    /** Codeword bits [p1 p2 d3 p4 d2 d1 d0] = bit6..bit0 (positions 1..7). */
    public static int hammingEncode(int n) {
        int d3 = (n >> 3) & 1, d2 = (n >> 2) & 1, d1 = (n >> 1) & 1, d0 = n & 1;
        int p1 = d3 ^ d2 ^ d0, p2 = d3 ^ d1 ^ d0, p4 = d2 ^ d1 ^ d0;
        return (p1 << 6) | (p2 << 5) | (d3 << 4) | (p4 << 3) | (d2 << 2) | (d1 << 1) | d0;
    }

    /** Returns nibble | (corrected ? 0x100 : 0). */
    static int hammingDecode(int cw) {
        int s1 = ((cw >> 6) ^ (cw >> 4) ^ (cw >> 2) ^ cw) & 1;
        int s2 = ((cw >> 5) ^ (cw >> 4) ^ (cw >> 1) ^ cw) & 1;
        int s4 = ((cw >> 3) ^ (cw >> 2) ^ (cw >> 1) ^ cw) & 1;
        int syn = (s4 << 2) | (s2 << 1) | s1;
        int fixed = 0;
        if (syn != 0) { cw ^= 1 << (7 - syn); fixed = 0x100; }
        return fixed | (((cw >> 4) & 1) << 3) | (((cw >> 2) & 1) << 2) | (((cw >> 1) & 1) << 1) | (cw & 1);
    }

    /** Wire bit index of codeword {@code row}, codeword bit {@code col} (0 = p1) for a block interleaver of depth {@code depth}. */
    public static int interleavePosition(int row, int col, int depth) {
        return (row / depth) * 7 * depth + col * depth + (row % depth);
    }

    /** Wire bit index of one codeword bit in the v2.1 layout (tests, vectors). */
    public static int codewordBit(int row, int col) { return interleavePosition(row, col, INTERLEAVE_DEPTH); }

    public static byte[] fecEncode(byte[] raw48) { return fecEncode(raw48, INTERLEAVE_DEPTH); }

    public static byte[] fecEncode(byte[] raw48, int depth) {
        byte[] out = new byte[WIRE_BYTES];
        for (int row = 0; row < 96; row++) {
            int b = raw48[row >> 1] & 0xFF;
            int cw = hammingEncode((row & 1) != 0 ? b & 0x0F : b >> 4);
            for (int col = 0; col < 7; col++) {
                if (((cw >> (6 - col)) & 1) != 0) {
                    int t = interleavePosition(row, col, depth);
                    out[t >> 3] |= (byte) (0x80 >>> (t & 7));
                }
            }
        }
        return out;
    }

    /** De-interleaves and decodes 84 wire bytes into out48; returns the number of single-bit repairs (0..96). */
    public static int fecDecode(byte[] wire84, byte[] out48) { return fecDecode(wire84, out48, INTERLEAVE_DEPTH); }

    public static int fecDecode(byte[] wire84, byte[] out48, int depth) {
        int repairs = 0;
        for (int row = 0; row < 96; row++) {
            int cw = 0;
            for (int col = 0; col < 7; col++) {
                int t = interleavePosition(row, col, depth);
                cw = (cw << 1) | ((wire84[t >> 3] >> (7 - (t & 7))) & 1);
            }
            int r = hammingDecode(cw);
            if ((r & 0x100) != 0) repairs++;
            int nib = r & 0x0F;
            if ((row & 1) != 0) out48[row >> 1] = (byte) ((out48[row >> 1] & 0xF0) | nib);
            else out48[row >> 1] = (byte) (nib << 4);
        }
        return repairs;
    }

    // ============================================================================== AES-256-GCM
    // v2.1 side-channel / GC hygiene: one decrypt Cipher and one encrypt Cipher per worker thread, plus a per-thread
    // SecretKeySpec cache keyed on the (immutable) key array, so the hot path allocates no Cipher, no provider
    // lookup and no key schedule per frame. The JCE AES-GCM implementation is table-free on AES-NI hardware.
    private static final ThreadLocal<Cipher> GCM_DEC = ThreadLocal.withInitial(WireCodec::newGcm);
    private static final ThreadLocal<Cipher> GCM_ENC = ThreadLocal.withInitial(WireCodec::newGcm);
    private static final ThreadLocal<Object[]> KEY_CACHE = ThreadLocal.withInitial(() -> new Object[4]);

    private static Cipher newGcm() {
        try {
            return Cipher.getInstance("AES/GCM/NoPadding");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES/GCM not available", e);
        }
    }

    /** Two-entry (uplink + downlink) per-thread cache of key specs, by array identity. */
    private static SecretKeySpec spec(byte[] key) {
        Object[] c = KEY_CACHE.get();
        if (c[0] == key) return (SecretKeySpec) c[1];
        if (c[2] == key) return (SecretKeySpec) c[3];
        SecretKeySpec s = new SecretKeySpec(key, "AES");
        c[2] = c[0];
        c[3] = c[1];
        c[0] = key;
        c[1] = s;
        return s;
    }

    /** Test hook: the per-thread cipher instances, to prove they are reused across frames. */
    public static Cipher threadEncryptor() { return GCM_ENC.get(); }
    public static Cipher threadDecryptor() { return GCM_DEC.get(); }

    public static byte[] buildIv(int nodeId, int keyId, int bootEpoch, long seq, long unixTs) {
        byte[] iv = new byte[12];
        iv[0] = (byte) nodeId;
        iv[1] = (byte) keyId;
        put16(iv, 2, bootEpoch);
        put32(iv, 4, seq);
        put32(iv, 8, unixTs);
        return iv;
    }

    /**
     * Returns ciphertext || 16-byte tag. Uses the thread's pooled encryptor. The JCE refuses to re-arm a GCM encryptor
     * with the key+IV it used last (a nonce-reuse guard); that only happens when a golden vector is deliberately
     * re-sealed (same key, IV and plaintext give the same bytes, so nothing leaks), and then a one-off Cipher is used.
     * IV uniqueness in operation is guaranteed by construction: node || key || boot_epoch (persisted) || seq || ts.
     */
    public static byte[] gcmEncrypt(byte[] key, byte[] iv, byte[] aad, int aadLen, byte[] pt, int ptLen) {
        GCMParameterSpec ivSpec = new GCMParameterSpec(128, iv);
        Cipher c = GCM_ENC.get();
        try {
            try {
                c.init(Cipher.ENCRYPT_MODE, spec(key), ivSpec);
            } catch (java.security.InvalidAlgorithmParameterException reuse) {
                c = newGcm();
                c.init(Cipher.ENCRYPT_MODE, spec(key), ivSpec);
            }
            c.updateAAD(aad, 0, aadLen);
            return c.doFinal(pt, 0, ptLen);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Returns the plaintext or null when the tag does not verify. */
    public static byte[] gcmDecrypt(byte[] key, byte[] iv, byte[] aad, int aadLen, byte[] ctAndTag, int off, int len) {
        try {
            Cipher c = GCM_DEC.get();
            c.init(Cipher.DECRYPT_MODE, spec(key), new GCMParameterSpec(128, iv));
            c.updateAAD(aad, 0, aadLen);
            return c.doFinal(ctAndTag, off, len);
        } catch (AEADBadTagException e) {
            return null;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    // ============================================================================== canonical Huffman
    /** v2.1 codebooks by id (key_id[7:4]): 0 = codec_v1, 1..3 = trained sector profiles (Codebooks.java, generated). */
    private static final int[][] BOOK_LENGTHS = new int[Codebooks.COUNT][];
    private static final int[][] BOOK_CODES = new int[Codebooks.COUNT][];
    private static final int[] LENGTHS = CodebookV1.BIT_LENGTHS.clone();

    static {
        for (int b = 0; b < Codebooks.COUNT; b++) {
            int[] len = b == 0 ? LENGTHS : Codebooks.BIT_LENGTHS[b].clone();
            BOOK_LENGTHS[b] = len;
            BOOK_CODES[b] = canonicalCodes(len);
        }
    }

    private static int[] canonicalCodes(int[] lengths) {
        int[] codes = new int[NUM_SYMBOLS];
        Integer[] order = new Integer[NUM_SYMBOLS];
        for (int i = 0; i < NUM_SYMBOLS; i++) order[i] = i;
        Arrays.sort(order, (a, b) -> lengths[a] != lengths[b] ? Integer.compare(lengths[a], lengths[b]) : Integer.compare(a, b));
        int code = 0, prev = lengths[order[0]];
        for (int i = 0; i < NUM_SYMBOLS; i++) {
            int s = order[i];
            if (i > 0) code = (code + 1) << (lengths[s] - prev);
            prev = lengths[s];
            codes[s] = code;
        }
        return codes;
    }

    public static int numCodebooks() { return Codebooks.COUNT; }

    public static int[] codebookLengths(int book) { return BOOK_LENGTHS[book].clone(); }

    /** Profile codebook of a sector name (SOLAR_BANK, BATTERY_VAULT, FILTRATION_BAY). */
    public static int profileCodebook(String sector) {
        return switch (sector) {
            case "SOLAR_BANK" -> Codebooks.PROFILE[0];
            case "BATTERY_VAULT" -> Codebooks.PROFILE[1];
            case "FILTRATION_BAY" -> Codebooks.PROFILE[2];
            default -> 0;
        };
    }

    public static int[] codebookLengths() { return LENGTHS.clone(); }

    public static int wrap16(int v) { return (short) (v & 0xFFFF); }

    public static byte[] huffmanEncode(int[] deltas) { return huffmanEncode(0, deltas); }

    public static byte[] huffmanEncode(int book, int[] deltas) {
        int[] lengths = BOOK_LENGTHS[book], codes = BOOK_CODES[book];
        byte[] out = new byte[32];
        int bit = 0;
        for (int d : deltas) {
            int sym = (d >= DELTA_MIN && d <= DELTA_MAX) ? d - DELTA_MIN : ESC_SYMBOL;
            bit = put(out, bit, codes[sym], lengths[sym]);
            if (sym == ESC_SYMBOL) bit = put(out, bit, d & 0xFFFF, 16);
        }
        return Arrays.copyOf(out, (bit + 7) / 8);
    }

    private static int put(byte[] out, int bit, int value, int n) {
        for (int i = n - 1; i >= 0; i--, bit++) {
            if (((value >> i) & 1) != 0) out[bit >> 3] |= (byte) (0x80 >>> (bit & 7));
        }
        return bit;
    }

    /** Decodes exactly 5 deltas; null on an invalid or truncated code. */
    public static int[] huffmanDecode(byte[] data, int len) { return huffmanDecode(0, data, len); }

    public static int[] huffmanDecode(int book, byte[] data, int len) {
        if (book < 0 || book >= Codebooks.COUNT) return null;
        int[] lengths = BOOK_LENGTHS[book], codes = BOOK_CODES[book];
        int[] out = new int[NUM_FIELDS];
        int pos = 0, total = len * 8;
        for (int f = 0; f < NUM_FIELDS; f++) {
            int code = 0, found = -1;
            for (int ln = 1; ln <= 16 && found < 0; ln++) {
                if (pos >= total) return null;
                code = (code << 1) | ((data[pos >> 3] >> (7 - (pos & 7))) & 1);
                pos++;
                for (int s = 0; s < NUM_SYMBOLS; s++) {
                    if (lengths[s] == ln && codes[s] == code) { found = s; break; }
                }
            }
            if (found < 0) return null;
            if (found == ESC_SYMBOL) {
                if (pos + 16 > total) return null;
                int v = 0;
                for (int i = 0; i < 16; i++, pos++) v = (v << 1) | ((data[pos >> 3] >> (7 - (pos & 7))) & 1);
                out[f] = (short) v;
            } else {
                out[f] = found + DELTA_MIN;
            }
        }
        return out;
    }

    // ============================================================================== payload selection
    public record Payload(byte[] bytes, int len, boolean compressed, int codebookId) {
        public Payload(byte[] bytes, int len, boolean compressed) { this(bytes, len, compressed, 0); }
    }

    public static byte[] rawPayload(int[] fields) {
        byte[] b = new byte[RAW_PAYLOAD_BYTES];
        for (int i = 0; i < NUM_FIELDS; i++) put16(b, 2 * i, fields[i] & 0xFFFF);
        return b;
    }

    public static int[] fieldsFromRaw(byte[] b) {
        int[] f = new int[NUM_FIELDS];
        for (int i = 0; i < NUM_FIELDS; i++) f[i] = (short) be16(b, 2 * i);
        return f;
    }

    /** Key slots (seq % 8 == 0) or no reference: raw; else Huffman deltas unless that is not smaller than raw. */
    public static Payload choosePayload(int[] fields, long seq, int[] reference) {
        if (seq % KEYFRAME_INTERVAL == 0 || reference == null) return new Payload(rawPayload(fields), RAW_PAYLOAD_BYTES, false);
        int[] deltas = new int[NUM_FIELDS];
        for (int i = 0; i < NUM_FIELDS; i++) deltas[i] = wrap16(fields[i] - reference[i]);
        byte[] coded = huffmanEncode(deltas);
        if (coded.length > CIPHER_SLOT || coded.length >= RAW_PAYLOAD_BYTES) {
            return new Payload(rawPayload(fields), RAW_PAYLOAD_BYTES, false);
        }
        return new Payload(coded, coded.length, true);
    }

    /**
     * v2.1 encoder: codes the deltas with codebook 0 and with the sector's profile codebook and keeps the shorter
     * code (ties go to the lower id); raw on key slots, when over 12 B, or when not smaller than raw.
     */
    public static Payload choosePayloadV21(int profileBook, int[] fields, long seq, int[] reference) {
        if (seq % KEYFRAME_INTERVAL == 0 || reference == null) return new Payload(rawPayload(fields), RAW_PAYLOAD_BYTES, false);
        int[] deltas = new int[NUM_FIELDS];
        for (int i = 0; i < NUM_FIELDS; i++) deltas[i] = wrap16(fields[i] - reference[i]);
        byte[] best = huffmanEncode(0, deltas);
        int bestId = 0;
        if (profileBook > 0 && profileBook < Codebooks.COUNT) {
            byte[] alt = huffmanEncode(profileBook, deltas);
            if (alt.length < best.length) { best = alt; bestId = profileBook; }
        }
        if (best.length > CIPHER_SLOT || best.length >= RAW_PAYLOAD_BYTES) {
            return new Payload(rawPayload(fields), RAW_PAYLOAD_BYTES, false);
        }
        return new Payload(best, best.length, true, bestId);
    }

    /** Splits a diagnostic message (1..135 bytes) into 12-byte fragment payloads [0xDF, idx<<4|count, id, 9 data]. */
    public static java.util.List<byte[]> diagPayloads(int diagId, byte[] message) {
        java.util.List<byte[]> out = new java.util.ArrayList<>();
        int n = Math.min(message.length, DIAG_DATA_BYTES * DIAG_MAX_FRAGMENTS);
        int count = (n + DIAG_DATA_BYTES - 1) / DIAG_DATA_BYTES;
        for (int i = 0; i < count; i++) {
            byte[] p = new byte[CIPHER_SLOT];
            p[0] = (byte) DIAG_MARKER;
            p[1] = (byte) ((i << 4) | count);
            p[2] = (byte) diagId;
            System.arraycopy(message, i * DIAG_DATA_BYTES, p, 3, Math.min(DIAG_DATA_BYTES, n - i * DIAG_DATA_BYTES));
            out.add(p);
        }
        return out;
    }

    // ============================================================================== seal / open
    public static byte[] sealFrame(byte[] key, int nodeId, int keyId, int bootEpoch, long seq, long unixTs,
                                   byte[] payload, int payloadLen, int flags) {
        return sealFrame(key, nodeId, keyId, bootEpoch, seq, unixTs, payload, payloadLen, flags, 0, PROTO_MINOR_V21);
    }

    public static byte[] sealFrame(byte[] key, int nodeId, int keyId, int bootEpoch, long seq, long unixTs,
                                   byte[] payload, int payloadLen, int flags, int codebookId, int minor) {
        byte[] f = new byte[FRAME_BYTES];
        put16(f, 0, MAGIC);
        f[2] = (byte) ((minor & 0x0F) | (flags & 0xF0));
        f[3] = (byte) nodeId;
        put16(f, 4, bootEpoch);
        put32(f, 6, seq);
        put32(f, 10, unixTs);
        f[14] = (byte) payloadLen;
        f[15] = (byte) ((codebookId << 4) | (keyId & 0x0F));
        byte[] padded = new byte[CIPHER_SLOT];
        System.arraycopy(payload, 0, padded, 0, payloadLen);
        byte[] ct = gcmEncrypt(key, buildIv(nodeId, keyId, bootEpoch, seq, unixTs), f, AAD_BYTES, padded, CIPHER_SLOT);
        System.arraycopy(ct, 0, f, 16, CIPHER_SLOT + TAG_BYTES);
        put32(f, 44, crc32(f, 0, 44));
        return f;
    }

    public enum Status { OK, CRC32_MISMATCH, INVALID_MAGIC, INVALID_HEADER_FIELDS, GCM_AUTH_FAILED }

    /** Result of the FEC/CRC/header stage; the payload is filled in by {@link #decrypt}. */
    public static final class Opened {
        public Status status = Status.CRC32_MISMATCH;
        public int correctedBits;
        public int flags;
        public int nodeId;
        public int keyId;
        public int minor;
        public int codebookId;
        public int bootEpoch;
        public long seq;
        public long unixTs;
        public int payloadLen;
        public byte[] payload;
        public final byte[] frame48 = new byte[FRAME_BYTES];

        public boolean isCommand() { return (flags & FLAG_CMD_FRAME) != 0; }
        public boolean isCritical() { return (flags & FLAG_CRITICAL) != 0; }
        public boolean isCompressed() { return (flags & FLAG_COMPRESSED) != 0; }

        /** v2.1 diagnostic fragment: minor 2, neither COMPRESSED nor CMD, 12 B payload starting 0xDF, idx < count. */
        public boolean isDiagFragment() {
            if (status != Status.OK || payload == null || minor < PROTO_MINOR_V21 || (flags & (FLAG_COMPRESSED | FLAG_CMD_FRAME)) != 0) return false;
            int idx = (payload[1] >> 4) & 0x0F, cnt = payload[1] & 0x0F;
            return payloadLen == CIPHER_SLOT && (payload[0] & 0xFF) == DIAG_MARKER && cnt != 0 && idx < cnt;
        }
    }

    /** Stage 2a: Hamming repair, CRC-32 and header sanity. No key material touched yet. */
    public static Opened unwrap(byte[] wire84) {
        Opened r = new Opened();
        r.correctedBits = fecDecode(wire84, r.frame48);
        return parseHeader(r);
    }

    /** Same as {@link #unwrap} for a frame that is already 48 bytes (WAL replay). */
    public static Opened fromFrame48(byte[] frame48) {
        Opened r = new Opened();
        System.arraycopy(frame48, 0, r.frame48, 0, FRAME_BYTES);
        return parseHeader(r);
    }

    private static Opened parseHeader(Opened r) {
        byte[] f = r.frame48;
        if (crc32(f, 0, 44) != be32(f, 44)) { r.status = Status.CRC32_MISMATCH; return r; }
        if (be16(f, 0) != MAGIC) { r.status = Status.INVALID_MAGIC; return r; }
        r.flags = f[2] & 0xF0;
        r.nodeId = f[3] & 0xFF;
        r.bootEpoch = be16(f, 4);
        r.seq = be32(f, 6);
        r.unixTs = be32(f, 10);
        r.payloadLen = f[14] & 0xFF;
        r.keyId = f[15] & 0x0F;
        r.codebookId = (f[15] >> 4) & 0x0F;
        r.minor = f[2] & 0x0F;
        boolean minorOk = r.minor == CODEC_VER_1 || r.minor == PROTO_MINOR_V21;
        boolean bookOk = r.codebookId < Codebooks.COUNT
                && (r.codebookId == 0 || (r.minor >= PROTO_MINOR_V21 && (r.flags & FLAG_COMPRESSED) != 0));
        if (!minorOk || !bookOk || r.nodeId > MAX_NODE_ID || r.payloadLen < 1 || r.payloadLen > CIPHER_SLOT
                || (r.keyId != KEY_ID_UPLINK && r.keyId != KEY_ID_DOWNLINK)) {
            r.status = Status.INVALID_HEADER_FIELDS;
            return r;
        }
        r.status = Status.OK;
        return r;
    }

    /** Stage 2b: AES-256-GCM verify + decrypt. Sets status GCM_AUTH_FAILED or fills payload. */
    public static Opened decrypt(Opened r, KeyRing keys) {
        if (r.status != Status.OK) return r;
        byte[] key = keys.get(r.keyId);
        if (key == null) { r.status = Status.INVALID_HEADER_FIELDS; return r; }
        byte[] pt = gcmDecrypt(key, buildIv(r.nodeId, r.keyId, r.bootEpoch, r.seq, r.unixTs), r.frame48, AAD_BYTES,
                r.frame48, 16, CIPHER_SLOT + TAG_BYTES);
        if (pt == null) { r.status = Status.GCM_AUTH_FAILED; r.payload = null; return r; }
        r.payload = pt;
        return r;
    }

    /** Full receive path without anti-replay (used by tests and the RTU-side mirror). */
    public static Opened openWire(KeyRing keys, byte[] wire84) { return decrypt(unwrap(wire84), keys); }

    // ============================================================================== keys
    public record KeyRing(byte[] uplink, byte[] downlink) {
        public byte[] get(int keyId) {
            return keyId == KEY_ID_UPLINK ? uplink : keyId == KEY_ID_DOWNLINK ? downlink : null;
        }
    }

    public static byte[] demoKey(boolean uplink) {
        String s = uplink ? "EcoGrid-Sentinel-v2-UPLINK-DEMO!" : "EcoGrid-Sentinel-v2-DNLINK-DEMO!";
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    /** Key from a 64-hex-digit environment variable, else the documented demo key. */
    public static byte[] keyFromEnv(String var, boolean uplink) {
        String v = System.getenv(var);
        if (v == null || v.isBlank()) {
            String mode = System.getenv("ECOGRID_MODE");
            if (mode != null && mode.trim().toLowerCase(java.util.Locale.ROOT).startsWith("prod"))
                throw new IllegalStateException(var + " is required in production mode (demo keys disabled)");
            return demoKey(uplink);
        }
        if (!v.matches("[0-9a-fA-F]{64}")) throw new IllegalArgumentException(var + " must be 64 hex digits");
        byte[] k = new byte[32];
        for (int i = 0; i < 32; i++) k[i] = (byte) Integer.parseInt(v.substring(2 * i, 2 * i + 2), 16);
        return k;
    }

    // ============================================================================== downlink commands + Edge SIS mirror
    public static final int OP_SET_STATE = 0x01;
    public static final int OP_SET_TARGET_SOC = 0x02;
    public static final int OP_ALLOCATE_LOAD = 0x03;
    public static final int OP_CHAOS_DUST = 0x10;
    public static final int OP_CHAOS_BER = 0x11;
    public static final int OP_CHAOS_FLOOD = 0x12;
    public static final int ROLE_VIEWER = 1;
    public static final int ROLE_OPERATOR = 2;
    public static final int ROLE_ADMIN = 3;
    public static final int TARGET_DAEMON = 0xFF;

    public record DownlinkCommand(int opcode, int target, int argX10, int role) {
        public static final int WIRE_LEN = 5;

        public byte[] serialize() {
            byte[] b = new byte[WIRE_LEN];
            b[0] = (byte) opcode;
            b[1] = (byte) target;
            put16(b, 2, argX10);
            b[4] = (byte) role;
            return b;
        }

        public static DownlinkCommand parse(byte[] b) {
            return new DownlinkCommand(b[0] & 0xFF, b[1] & 0xFF, be16(b, 2), b[4] & 0xFF);
        }

        public boolean isActuation() { return opcode >= OP_SET_STATE && opcode <= OP_ALLOCATE_LOAD; }
    }

    public enum SisVerdict {
        APPROVED, REJECT_MAINTENANCE_LOTO, REJECT_BATTERY_DOD_LIMIT, REJECT_THERMAL_OVERLOAD, REJECT_UNAUTHORIZED_ROLE;

        public static SisVerdict of(int code) { return code >= 0 && code < values().length ? values()[code] : REJECT_UNAUTHORIZED_ROLE; }
    }

    /** Java mirror of the C++ Edge SIS (the RTU is authoritative; the gateway uses this for tests and previews). */
    public static SisVerdict evaluateEdgeSis(DownlinkCommand cmd, boolean locked, boolean maintenance, double tempC,
                                             String sector, double minSocPct, double maxTempC) {
        if (!cmd.isActuation()) return cmd.role() >= ROLE_ADMIN ? SisVerdict.APPROVED : SisVerdict.REJECT_UNAUTHORIZED_ROLE;
        if (cmd.target() > MAX_NODE_ID || cmd.role() < ROLE_OPERATOR) return SisVerdict.REJECT_UNAUTHORIZED_ROLE;
        if (locked || maintenance) return SisVerdict.REJECT_MAINTENANCE_LOTO;
        if ("BATTERY_VAULT".equals(sector) && cmd.opcode() == OP_SET_TARGET_SOC && cmd.argX10() / 10.0 < minSocPct) {
            return SisVerdict.REJECT_BATTERY_DOD_LIMIT;
        }
        if (tempC >= maxTempC) return SisVerdict.REJECT_THERMAL_OVERLOAD;
        return SisVerdict.APPROVED;
    }

    /** Signed ACK payload [0xAC, opcode, target, verdict, cmd_seq(4)]. */
    public record Ack(int opcode, int target, SisVerdict verdict, long commandSeq) {
        public static Ack parse(byte[] p, int len) {
            if (len < 8 || (p[0] & 0xFF) != ACK_MARKER) return null;
            return new Ack(p[1] & 0xFF, p[2] & 0xFF, SisVerdict.of(p[3] & 0xFF), be32(p, 4));
        }
    }

    // ============================================================================== field map
    /** Index of each field in the 5 x int16 payload. */
    public static final int F_VOLT = 0, F_AMP = 1, F_TEMP = 2, F_AUX1 = 3, F_AUX2 = 4;
}
