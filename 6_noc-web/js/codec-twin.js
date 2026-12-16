/* =============================================================================================
   EcoGrid Sentinel v2.0 - Browser Digital Twin (js/codec-twin.js)

   Classic script, no ES-module syntax: attaches window.EcoGridDigitalTwin so every page also works
   when it is double-clicked and opened from file:// (where <script type="module"> is blocked).

   It is a byte-exact JavaScript port of the wire codec that the C++ RTU and the Java gateway use:
     quantise -> delta -> static canonical Huffman (raw fallback) -> 12 B zero-padded slot
     -> AES-256-GCM (16 B AAD, IV = node|key|epoch|seq|ts) -> CRC-32 -> Hamming(7,4) 96 nibbles = 84 B
     -> RF bit-error injector
   plus the gateway side (Hamming repair, CRC-32, anti-replay, GCM verify, Huffman decode, Miller-Madow
   entropy, circuit breaker + WAL model) and the Edge SIS interlocks. AES-256-GCM is implemented in plain
   JavaScript (no WebCrypto), so it runs synchronously, offline and deterministically; runGoldenVectors()
   proves it against NIST FIPS-197, GCM test case 16 and the 10 shared golden frames that C++ and Java
   also assert, and crossCheckWebCrypto() compares it with the browser's own AES-GCM when available.

   Depends on js/topology.generated.js (ECOGRID_TOPOLOGY, ECOGRID_CODEBOOK, ECOGRID_TEST_VECTORS).
   ============================================================================================= */
(function (global) {
  "use strict";

  var TOPO = global.ECOGRID_TOPOLOGY;
  var CODEBOOK = global.ECOGRID_CODEBOOK;
  var VECTORS = global.ECOGRID_TEST_VECTORS;

  // ------------------------------------------------------------------------------------------ constants
  var C = {
    FRAME_BYTES: 48, WIRE_BYTES: 84, AAD_BYTES: 16, CIPHER_SLOT: 12, TAG_BYTES: 16,
    MAGIC: 0x4847, CODEC_VER: 0x01, PROTO_MINOR_V21: 0x02, DIAG_MARKER: 0xDF, DIAG_DATA_BYTES: 9, INTERLEAVE_DEPTH: 96,
    FLAG_COMPRESSED: 0x10, FLAG_CRITICAL: 0x20, FLAG_CMD_FRAME: 0x40, FLAG_INTERLOCK: 0x80,
    KEY_UPLINK: 1, KEY_DOWNLINK: 2, MAX_NODE_ID: 11, NUM_FIELDS: 5, RAW_PAYLOAD: 10,
    KEYFRAME_INTERVAL: (CODEBOOK && CODEBOOK.keyframeInterval) || 8,
    DELTA_MIN: -15, DELTA_MAX: 15, ESC: 31, NUM_SYMBOLS: 32,
    OP_SET_STATE: 0x01, OP_SET_TARGET_SOC: 0x02, OP_ALLOCATE_LOAD: 0x03,
    OP_CHAOS_DUST: 0x10, OP_CHAOS_BER: 0x11, OP_CHAOS_FLOOD: 0x12,
    ROLE_VIEWER: 1, ROLE_OPERATOR: 2, ROLE_ADMIN: 3, TARGET_DAEMON: 0xFF,
    BINS: 64, WINDOW: 256, MIN_SAMPLES: 64,
    H_STUCK: 0.35, H_NORMAL_LO: 1.40, H_NORMAL_HI: 3.20, H_FUZZ: 5.00
  };
  var SIS = ["APPROVED", "REJECT_MAINTENANCE_LOTO", "REJECT_BATTERY_DOD_LIMIT", "REJECT_THERMAL_OVERLOAD", "REJECT_UNAUTHORIZED_ROLE"];
  var STATE_NAMES = ["ACTIVE", "STANDBY", "MAINTENANCE", "FAULT"];
  var OPCODES = { 1: "SET_STATE", 2: "SET_TARGET_SOC", 3: "ALLOCATE_LOAD", 16: "CHAOS_DUST", 17: "CHAOS_BER", 18: "CHAOS_FLOOD" };

  // ------------------------------------------------------------------------------------------ bytes
  function hex(b, off, len) {
    off = off || 0;
    len = len === undefined ? b.length - off : len;
    var s = "";
    for (var i = off; i < off + len; i++) s += (b[i] < 16 ? "0" : "") + b[i].toString(16);
    return s;
  }
  function unhex(h) {
    var out = new Uint8Array(h.length >> 1);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(h.substr(2 * i, 2), 16);
    return out;
  }
  function ascii(s) {
    var out = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xFF;
    return out;
  }
  function be16(b, o) { return (b[o] << 8) | b[o + 1]; }
  function be32(b, o) { return ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3]; }
  function put16(b, o, v) { b[o] = (v >>> 8) & 0xFF; b[o + 1] = v & 0xFF; }
  function put32(b, o, v) { b[o] = (v >>> 24) & 0xFF; b[o + 1] = (v >>> 16) & 0xFF; b[o + 2] = (v >>> 8) & 0xFF; b[o + 3] = v & 0xFF; }
  function wrap16(v) { v = v & 0xFFFF; return v >= 0x8000 ? v - 0x10000 : v; }
  function q16(v) { var r = Math.round(v); return r > 32767 ? 32767 : (r < -32768 ? -32768 : r); }

  // ------------------------------------------------------------------------------------------ CRC-32
  var CRC_TABLE = (function () {
    var t = new Uint32Array(256);
    for (var n = 0; n < 256; n++) {
      var c = n;
      for (var k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
      t[n] = c >>> 0;
    }
    return t;
  })();
  /**
   * IEEE 802.3 CRC-32 (reflected, poly 0xEDB88320), as in rtu_frame.hpp and WireCodec.java.
   * @param {Uint8Array} b @param {number} [off] @param {number} [len] @returns {number} unsigned 32-bit CRC
   */
  function crc32(b, off, len) {
    var c = 0xFFFFFFFF;
    for (var i = off; i < off + len; i++) c = CRC_TABLE[(c ^ b[i]) & 0xFF] ^ (c >>> 8);
    return (c ^ 0xFFFFFFFF) >>> 0;
  }

  // ------------------------------------------------------------------------------------------ Hamming(7,4)
  // codeword bits [p1 p2 d3 p4 d2 d1 d0] = bit6..bit0
  /** @param {number} n data nibble 0..15 @returns {number} 7-bit codeword */
  function hammingEncode(n) {
    var d3 = (n >> 3) & 1, d2 = (n >> 2) & 1, d1 = (n >> 1) & 1, d0 = n & 1;
    var p1 = d3 ^ d2 ^ d0, p2 = d3 ^ d1 ^ d0, p4 = d2 ^ d1 ^ d0;
    return (p1 << 6) | (p2 << 5) | (d3 << 4) | (p4 << 3) | (d2 << 2) | (d1 << 1) | d0;
  }
  /** @param {number} cw 7-bit codeword (may carry one bit error) @returns {number} data nibble in bits 0..3, 0x100 set when a bit was corrected */
  function hammingDecode(cw) {
    var s1 = ((cw >> 6) ^ (cw >> 4) ^ (cw >> 2) ^ cw) & 1;
    var s2 = ((cw >> 5) ^ (cw >> 4) ^ (cw >> 1) ^ cw) & 1;
    var s4 = ((cw >> 3) ^ (cw >> 2) ^ (cw >> 1) ^ cw) & 1;
    var syn = (s4 << 2) | (s2 << 1) | s1, fixed = 0;
    if (syn !== 0) { cw ^= 1 << (7 - syn); fixed = 0x100; }
    return fixed | (((cw >> 4) & 1) << 3) | (((cw >> 2) & 1) << 2) | (((cw >> 1) & 1) << 1) | (cw & 1);
  }
  /**
   * Wire bit of codeword row, codeword bit col (0 = p1) for a block interleaver of `depth` codewords (v2.1: 96).
   * @param {number} row @param {number} col @param {number} depth @returns {number}
   */
  function interleavePosition(row, col, depth) {
    return Math.floor(row / depth) * 7 * depth + col * depth + (row % depth);
  }
  /**
   * 48 B frame -> 96 Hamming(7,4) codewords, block-interleaved into the 84 B wire frame.
   * @param {Uint8Array} raw48 @param {number} [depth] interleaver depth (default C.INTERLEAVE_DEPTH) @returns {Uint8Array}
   */
  function fecEncode(raw48, depth) {
    depth = depth || C.INTERLEAVE_DEPTH;
    var out = new Uint8Array(C.WIRE_BYTES);
    for (var row = 0; row < 96; row++) {
      var b = raw48[row >> 1], cw = hammingEncode(row & 1 ? b & 0x0F : (b >> 4) & 0x0F);
      for (var col = 0; col < 7; col++) {
        if ((cw >> (6 - col)) & 1) { var t = interleavePosition(row, col, depth); out[t >> 3] |= 0x80 >>> (t & 7); }
      }
    }
    return out;
  }
  /**
   * De-interleave and Hamming-repair an 84 B wire frame into out48.
   * @param {Uint8Array} wire84 @param {Uint8Array} out48 @param {number} [depth] @returns {number} bits corrected
   */
  function fecDecode(wire84, out48, depth) {
    depth = depth || C.INTERLEAVE_DEPTH;
    var repairs = 0;
    for (var row = 0; row < 96; row++) {
      var cw = 0;
      for (var col = 0; col < 7; col++) {
        var t = interleavePosition(row, col, depth);
        cw = (cw << 1) | ((wire84[t >> 3] >> (7 - (t & 7))) & 1);
      }
      var r = hammingDecode(cw);
      if (r & 0x100) repairs++;
      if (row & 1) out48[row >> 1] = (out48[row >> 1] & 0xF0) | (r & 0x0F);
      else out48[row >> 1] = (r & 0x0F) << 4;
    }
    return repairs;
  }

  // ------------------------------------------------------------------------------------------ AES-256 (FIPS-197)
  var SBOX = new Uint8Array(256);
  (function () {
    function rotl8(x, s) { return ((x << s) | (x >>> (8 - s))) & 0xFF; }
    var p = 1, q = 1;
    do {
      p = (p ^ (p << 1) ^ (p & 0x80 ? 0x1B : 0)) & 0xFF;
      q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xFF;
      if (q & 0x80) q ^= 0x09;
      SBOX[p] = (q ^ rotl8(q, 1) ^ rotl8(q, 2) ^ rotl8(q, 3) ^ rotl8(q, 4) ^ 0x63) & 0xFF;
    } while (p !== 1);
    SBOX[0] = 0x63;
  })();
  function xtime(a) { return ((a << 1) ^ (a & 0x80 ? 0x1B : 0)) & 0xFF; }

  function expandKey(key) {           // AES-256: Nk = 8, Nr = 14 -> 240 bytes of round keys
    var w = new Uint8Array(240), rcon = 1;
    w.set(key);
    for (var i = 32; i < 240; i += 4) {
      var t0 = w[i - 4], t1 = w[i - 3], t2 = w[i - 2], t3 = w[i - 1];
      if (i % 32 === 0) {
        var tmp = t0;
        t0 = SBOX[t1] ^ rcon; t1 = SBOX[t2]; t2 = SBOX[t3]; t3 = SBOX[tmp];
        rcon = xtime(rcon);
      } else if (i % 32 === 16) {
        t0 = SBOX[t0]; t1 = SBOX[t1]; t2 = SBOX[t2]; t3 = SBOX[t3];
      }
      w[i] = w[i - 32] ^ t0; w[i + 1] = w[i - 31] ^ t1; w[i + 2] = w[i - 30] ^ t2; w[i + 3] = w[i - 29] ^ t3;
    }
    return w;
  }

  function aesEncryptBlock(rk, input) {
    var s = new Uint8Array(16), t = new Uint8Array(16), r, c, i;
    for (i = 0; i < 16; i++) s[i] = input[i] ^ rk[i];
    for (r = 1; r <= 14; r++) {
      for (i = 0; i < 16; i++) s[i] = SBOX[s[i]];
      for (c = 0; c < 4; c++) for (var row = 0; row < 4; row++) t[row + 4 * c] = s[row + 4 * ((c + row) % 4)];
      if (r < 14) {
        for (c = 0; c < 4; c++) {
          var a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3], all = a0 ^ a1 ^ a2 ^ a3;
          s[4 * c] = a0 ^ all ^ xtime(a0 ^ a1);
          s[4 * c + 1] = a1 ^ all ^ xtime(a1 ^ a2);
          s[4 * c + 2] = a2 ^ all ^ xtime(a2 ^ a3);
          s[4 * c + 3] = a3 ^ all ^ xtime(a3 ^ a0);
        }
      } else {
        s.set(t);
      }
      for (i = 0; i < 16; i++) s[i] ^= rk[16 * r + i];
    }
    return s;
  }

  // ------------------------------------------------------------------------------------------ GCM (SP 800-38D)
  function gmul(X, Y) {
    var Z = new Uint8Array(16), V = new Uint8Array(Y), i, j;
    for (i = 0; i < 128; i++) {
      if (X[i >> 3] & (0x80 >> (i & 7))) for (j = 0; j < 16; j++) Z[j] ^= V[j];
      var lsb = V[15] & 1;
      for (j = 15; j > 0; j--) V[j] = (V[j] >>> 1) | ((V[j - 1] & 1) << 7);
      V[0] >>>= 1;
      if (lsb) V[0] ^= 0xE1;
    }
    return Z;
  }
  var KEY_CACHE = {};
  function gcmContext(key) {
    var id = hex(key);
    var ctx = KEY_CACHE[id];
    if (!ctx) {
      var rk = expandKey(key);
      ctx = KEY_CACHE[id] = { rk: rk, H: aesEncryptBlock(rk, new Uint8Array(16)) };
    }
    return ctx;
  }
  function ghash(H, aad, ct) {
    var X = new Uint8Array(16);
    function absorb(data) {
      for (var o = 0; o < data.length; o += 16) {
        for (var k = 0; k < 16 && o + k < data.length; k++) X[k] ^= data[o + k];
        X = gmul(X, H);
      }
    }
    absorb(aad);
    absorb(ct);
    var lens = new Uint8Array(16);
    put32(lens, 4, aad.length * 8);
    put32(lens, 12, ct.length * 8);
    for (var i = 0; i < 16; i++) X[i] ^= lens[i];
    return gmul(X, H);
  }
  function gctr(rk, iv, data) {
    var out = new Uint8Array(data.length), ctr = new Uint8Array(16);
    ctr.set(iv);
    var n = 1;
    for (var o = 0; o < data.length; o += 16) {
      put32(ctr, 12, ++n);
      var ks = aesEncryptBlock(rk, ctr);
      for (var k = 0; k < 16 && o + k < data.length; k++) out[o + k] = data[o + k] ^ ks[k];
    }
    return out;
  }
  function tagFor(ctx, iv, aad, ct) {
    var j0 = new Uint8Array(16);
    j0.set(iv);
    j0[15] = 1;
    var s = ghash(ctx.H, aad, ct), ekj0 = aesEncryptBlock(ctx.rk, j0);
    for (var i = 0; i < 16; i++) s[i] ^= ekj0[i];
    return s;
  }
  /**
   * AES-256-GCM with a 96-bit IV; returns ciphertext || 16-byte tag.
   * @param {Uint8Array} key 32 B @param {Uint8Array} iv 12 B @param {Uint8Array} aad @param {Uint8Array} pt @returns {Uint8Array}
   */
  function gcmEncrypt(key, iv, aad, pt) {
    var ctx = gcmContext(key), ct = gctr(ctx.rk, iv, pt), tag = tagFor(ctx, iv, aad, ct);
    var out = new Uint8Array(ct.length + 16);
    out.set(ct);
    out.set(tag, ct.length);
    return out;
  }
  /**
   * Returns the plaintext, or null when the tag does not verify (constant-time compare).
   * @param {Uint8Array} key @param {Uint8Array} iv @param {Uint8Array} aad @param {Uint8Array} ctTag @returns {Uint8Array|null}
   */
  function gcmDecrypt(key, iv, aad, ctTag) {
    var ctx = gcmContext(key), ct = ctTag.subarray(0, ctTag.length - 16), tag = tagFor(ctx, iv, aad, ct), diff = 0;
    for (var i = 0; i < 16; i++) diff |= tag[i] ^ ctTag[ctTag.length - 16 + i];
    return diff === 0 ? gctr(ctx.rk, iv, ct) : null;
  }
  /**
   * 96-bit GCM IV rebuilt from the AAD: node(1) | key_id(1) | boot_epoch(2) | seq(4) | unix_ts(4).
   * @param {number} node @param {number} keyId @param {number} epoch @param {number} seq @param {number} ts @returns {Uint8Array}
   */
  function buildIv(node, keyId, epoch, seq, ts) {
    var iv = new Uint8Array(12);
    iv[0] = node; iv[1] = keyId; put16(iv, 2, epoch); put32(iv, 4, seq); put32(iv, 8, ts);
    return iv;
  }

  // ------------------------------------------------------------------------------------------ canonical Huffman
  var LENGTHS = (CODEBOOK && CODEBOOK.bitLengths) || [9, 9, 9, 9, 9, 9, 9, 8, 8, 7, 6, 5, 4, 4, 3, 2, 3, 3, 4, 5, 6, 7, 7, 8, 9, 9, 9, 9, 9, 9, 9, 5];
  function canonicalCodes(lengths) {
    var order = [], codes = new Array(C.NUM_SYMBOLS), i;
    for (i = 0; i < C.NUM_SYMBOLS; i++) order.push(i);
    order.sort(function (a, b) { return lengths[a] !== lengths[b] ? lengths[a] - lengths[b] : a - b; });
    var code = 0, prev = lengths[order[0]];
    for (i = 0; i < C.NUM_SYMBOLS; i++) {
      var s = order[i];
      if (i > 0) code = (code + 1) << (lengths[s] - prev);
      prev = lengths[s];
      codes[s] = code;
    }
    return codes;
  }
  var CODES = canonicalCodes(LENGTHS);
  /** v2.1 codebooks by id (key_id[7:4]): 0 = codec_v1, 1..3 = trained sector profiles. */
  var BOOKS = ((CODEBOOK && CODEBOOK.books) || [LENGTHS]).map(function (len, i) {
    return i === 0 ? { lengths: LENGTHS, codes: CODES } : { lengths: len.slice(), codes: canonicalCodes(len) };
  });
  var PROFILE = (CODEBOOK && CODEBOOK.profile) || { SOLAR_BANK: 0, BATTERY_VAULT: 0, FILTRATION_BAY: 0 };
  function huffmanEncode(deltas, book) {
    var bk = BOOKS[book || 0], out = new Uint8Array(32), bit = 0;
    function put(value, n) {
      for (var i = n - 1; i >= 0; i--, bit++) if ((value >> i) & 1) out[bit >> 3] |= 0x80 >>> (bit & 7);
    }
    for (var f = 0; f < deltas.length; f++) {
      var d = deltas[f], sym = d >= C.DELTA_MIN && d <= C.DELTA_MAX ? d - C.DELTA_MIN : C.ESC;
      put(bk.codes[sym], bk.lengths[sym]);
      if (sym === C.ESC) put(d & 0xFFFF, 16);
    }
    return out.slice(0, (bit + 7) >> 3);
  }
  function huffmanDecode(data, len, book) {
    var bk = BOOKS[book || 0];
    if (!bk) return null;
    var out = [], pos = 0, total = len * 8;
    for (var f = 0; f < C.NUM_FIELDS; f++) {
      var code = 0, found = -1;
      for (var ln = 1; ln <= 16 && found < 0; ln++) {
        if (pos >= total) return null;
        code = (code << 1) | ((data[pos >> 3] >> (7 - (pos & 7))) & 1);
        pos++;
        for (var s = 0; s < C.NUM_SYMBOLS; s++) if (bk.lengths[s] === ln && bk.codes[s] === code) { found = s; break; }
      }
      if (found < 0) return null;
      if (found === C.ESC) {
        if (pos + 16 > total) return null;
        var v = 0;
        for (var i = 0; i < 16; i++, pos++) v = (v << 1) | ((data[pos >> 3] >> (7 - (pos & 7))) & 1);
        out.push(wrap16(v));
      } else {
        out.push(found + C.DELTA_MIN);
      }
    }
    return out;
  }
  function rawPayload(fields) {
    var b = new Uint8Array(C.RAW_PAYLOAD);
    for (var i = 0; i < C.NUM_FIELDS; i++) put16(b, 2 * i, fields[i] & 0xFFFF);
    return b;
  }
  function fieldsFromRaw(b) {
    var f = [];
    for (var i = 0; i < C.NUM_FIELDS; i++) f.push(wrap16(be16(b, 2 * i)));
    return f;
  }
  /** Key slots (seq % 8 == 0) or no reference: raw; else Huffman deltas unless that is not smaller than raw. */
  function choosePayload(fields, seq, ref) {
    if (seq % C.KEYFRAME_INTERVAL === 0 || !ref) return { bytes: rawPayload(fields), len: C.RAW_PAYLOAD, compressed: false };
    var deltas = [];
    for (var i = 0; i < C.NUM_FIELDS; i++) deltas.push(wrap16(fields[i] - ref[i]));
    var coded = huffmanEncode(deltas);
    if (coded.length > C.CIPHER_SLOT || coded.length >= C.RAW_PAYLOAD) return { bytes: rawPayload(fields), len: C.RAW_PAYLOAD, compressed: false };
    return { bytes: coded, len: coded.length, compressed: true, codebookId: 0 };
  }
  /** v2.1: best of codebook 0 and the sector's profile codebook (ties -> lower id); raw on key slots / no gain. */
  function choosePayloadV21(profileBook, fields, seq, ref) {
    if (seq % C.KEYFRAME_INTERVAL === 0 || !ref) return { bytes: rawPayload(fields), len: C.RAW_PAYLOAD, compressed: false, codebookId: 0 };
    var deltas = [];
    for (var i = 0; i < C.NUM_FIELDS; i++) deltas.push(wrap16(fields[i] - ref[i]));
    var best = huffmanEncode(deltas, 0), bestId = 0;
    if (profileBook > 0 && profileBook < BOOKS.length) {
      var alt = huffmanEncode(deltas, profileBook);
      if (alt.length < best.length) { best = alt; bestId = profileBook; }
    }
    if (best.length > C.CIPHER_SLOT || best.length >= C.RAW_PAYLOAD) return { bytes: rawPayload(fields), len: C.RAW_PAYLOAD, compressed: false, codebookId: 0 };
    return { bytes: best, len: best.length, compressed: true, codebookId: bestId };
  }
  /** v2.1: 12-byte diagnostic fragment payloads [0xDF, idx<<4|count, id, 9 data bytes]. */
  function diagPayloads(diagId, message) {
    var n = Math.min(message.length, C.DIAG_DATA_BYTES * 15), count = Math.ceil(n / C.DIAG_DATA_BYTES), out = [];
    for (var i = 0; i < count; i++) {
      var p = new Uint8Array(C.CIPHER_SLOT);
      p[0] = C.DIAG_MARKER; p[1] = (i << 4) | count; p[2] = diagId & 0xFF;
      for (var j = 0; j < C.DIAG_DATA_BYTES && i * C.DIAG_DATA_BYTES + j < n; j++) p[3 + j] = message[i * C.DIAG_DATA_BYTES + j];
      out.push(p);
    }
    return out;
  }
  function isDiagFragment(o) {
    if (o.status !== "OK" || !o.payload || o.minor < C.PROTO_MINOR_V21 || (o.flags & (C.FLAG_COMPRESSED | C.FLAG_CMD_FRAME))) return false;
    var idx = o.payload[1] >> 4, cnt = o.payload[1] & 0x0F;
    return o.payloadLen === C.CIPHER_SLOT && o.payload[0] === C.DIAG_MARKER && cnt !== 0 && idx < cnt;
  }

  // ------------------------------------------------------------------------------------------ seal / open
  function sealFrame(key, node, keyId, epoch, seq, ts, payload, len, flags, codebookId, minor) {
    var f = new Uint8Array(C.FRAME_BYTES);
    put16(f, 0, C.MAGIC);
    f[2] = ((minor === undefined ? C.PROTO_MINOR_V21 : minor) & 0x0F) | (flags & 0xF0);
    f[3] = node;
    put16(f, 4, epoch);
    put32(f, 6, seq);
    put32(f, 10, ts);
    f[14] = len;
    f[15] = (((codebookId || 0) & 0x0F) << 4) | (keyId & 0x0F);
    var slot = new Uint8Array(C.CIPHER_SLOT);
    slot.set(payload.subarray ? payload.subarray(0, len) : payload.slice(0, len));
    var ct = gcmEncrypt(key, buildIv(node, keyId, epoch, seq, ts), f.subarray(0, 16), slot);
    f.set(ct, 16);
    put32(f, 44, crc32(f, 0, 44));
    return f;
  }
  function parseHeader(r) {
    var f = r.frame48;
    if (crc32(f, 0, 44) !== be32(f, 44)) { r.status = "CRC32_MISMATCH"; return r; }
    if (be16(f, 0) !== C.MAGIC) { r.status = "INVALID_MAGIC"; return r; }
    r.flags = f[2] & 0xF0; r.nodeId = f[3]; r.bootEpoch = be16(f, 4); r.seq = be32(f, 6); r.unixTs = be32(f, 10);
    r.payloadLen = f[14]; r.keyId = f[15] & 0x0F; r.codebookId = f[15] >> 4; r.minor = f[2] & 0x0F;
    var minorOk = r.minor === C.CODEC_VER || r.minor === C.PROTO_MINOR_V21;
    var bookOk = r.codebookId < BOOKS.length && (r.codebookId === 0 || (r.minor >= C.PROTO_MINOR_V21 && (r.flags & C.FLAG_COMPRESSED)));
    if (!minorOk || !bookOk || r.nodeId > C.MAX_NODE_ID || r.payloadLen < 1 || r.payloadLen > C.CIPHER_SLOT ||
        (r.keyId !== C.KEY_UPLINK && r.keyId !== C.KEY_DOWNLINK)) { r.status = "INVALID_HEADER_FIELDS"; return r; }
    r.status = "OK";
    return r;
  }
  function unwrap(wire84) {
    var r = { status: "CRC32_MISMATCH", correctedBits: 0, frame48: new Uint8Array(C.FRAME_BYTES), payload: null };
    r.correctedBits = fecDecode(wire84, r.frame48);
    return parseHeader(r);
  }
  function decrypt(r, keys) {
    if (r.status !== "OK") return r;
    var key = r.keyId === C.KEY_UPLINK ? keys.uplink : keys.downlink;
    var pt = gcmDecrypt(key, buildIv(r.nodeId, r.keyId, r.bootEpoch, r.seq, r.unixTs), r.frame48.subarray(0, 16), r.frame48.subarray(16, 44));
    if (!pt) { r.status = "GCM_AUTH_FAILED"; r.payload = null; return r; }
    r.payload = pt;
    return r;
  }
  /**
   * Gateway receive path for one 84 B wire frame: FEC repair, CRC-32, header checks, GCM verify, payload decode.
   * @param {{uplink: Uint8Array, downlink: Uint8Array}} keys @param {Uint8Array} wire84
   */
  function openWire(keys, wire84) { return decrypt(unwrap(wire84), keys); }

  /**
   * Inject independent bit errors with probability ber into a copy of the wire frame.
   * @param {Uint8Array} wire @param {number} ber 0..1 @param {function(): number} rand uniform [0,1)
   * @returns {{wire: Uint8Array, flipped: number}}
   */
  function injectNoise(wire, ber, rand) {
    var out = new Uint8Array(wire), flipped = 0;
    if (ber <= 0) return { wire: out, flipped: 0 };
    // geometric skipping: O(number of errors) instead of one random draw per bit
    var lnq = Math.log(1 - ber), bit = -1, total = wire.length * 8;
    for (;;) {
      bit += 1 + Math.floor(Math.log(1 - rand()) / lnq);
      if (bit >= total) break;
      out[bit >> 3] ^= 0x80 >>> (bit & 7);
      flipped++;
    }
    return { wire: out, flipped: flipped };
  }

  // ------------------------------------------------------------------------------------------ entropy
  function entropySymbol(delta) { return (((delta + 32) % C.BINS) + C.BINS) % C.BINS; }
  /**
   * Miller-Madow entropy verdict for a window of n samples (thresholds 0.35 / 1.40-3.20 / 5.00 bits).
   * @param {number} hmm corrected entropy in bits @param {number} n samples in the window @returns {string}
   */
  function classify(hmm, n) {
    if (n < C.MIN_SAMPLES) return "WARMUP";
    if (hmm < C.H_STUCK) return "ANOMALY_STUCK_REPLAY";
    if (hmm > C.H_FUZZ) return "ANOMALY_FUZZING_SPOOF";
    if (hmm >= C.H_NORMAL_LO && hmm <= C.H_NORMAL_HI) return "NORMAL";
    return "DRIFT_WATCH";
  }
  function entropyOf(counts, n) {
    var h = 0, k = 0;
    for (var i = 0; i < counts.length; i++) {
      if (counts[i] > 0) { k++; var p = counts[i] / n; h -= p * Math.log2(p); }
    }
    var hmm = n > 0 ? h + (k - 1) / (2 * n * Math.LN2) : 0;
    return { hPlugin: h, hMm: hmm, kHat: k, samples: n, classification: classify(hmm, n) };
  }
  function entropyOfSymbols(symbols) {
    var counts = new Array(C.BINS).fill(0);
    symbols.forEach(function (s) { counts[s & 63]++; });
    return entropyOf(counts, symbols.length);
  }
  function EntropyWindow() { this.counts = new Array(C.BINS).fill(0); this.ring = []; this.last = null; this.result = entropyOf(this.counts, 0); }
  EntropyWindow.prototype.update = function (valueX10) {
    if (this.last === null) { this.last = valueX10; return this.result; }
    var s = entropySymbol(valueX10 - this.last);
    this.last = valueX10;
    if (this.ring.length === C.WINDOW) this.counts[this.ring.shift()]--;
    this.ring.push(s);
    this.counts[s]++;
    this.result = entropyOf(this.counts, this.ring.length);
    return this.result;
  };

  // ------------------------------------------------------------------------------------------ Edge SIS
  /**
   * Same interlock logic as the C++ RTU (authoritative) and the Java mirror. Returns the verdict name.
   * @param {{opcode: number, target: number, argX10: number, role: number}} cmd
   * @param {boolean} locked @param {boolean} maintenance @param {number} tempC @param {string} sector
   * @param {number} minSocPct @param {number} maxTempC @returns {string}
   */
  function evaluateEdgeSis(cmd, locked, maintenance, tempC, sector, minSocPct, maxTempC) {
    var actuation = cmd.opcode >= C.OP_SET_STATE && cmd.opcode <= C.OP_ALLOCATE_LOAD;
    if (!actuation) return cmd.role >= C.ROLE_ADMIN ? SIS[0] : SIS[4];
    if (cmd.target > C.MAX_NODE_ID || cmd.role < C.ROLE_OPERATOR) return SIS[4];
    if (locked || maintenance) return SIS[1];
    if (sector === "BATTERY_VAULT" && cmd.opcode === C.OP_SET_TARGET_SOC && cmd.argX10 / 10 < minSocPct) return SIS[2];
    if (tempC >= maxTempC) return SIS[3];
    return SIS[0];
  }
  function serializeCommand(cmd) {
    var b = new Uint8Array(5);
    b[0] = cmd.opcode; b[1] = cmd.target; put16(b, 2, cmd.argX10 & 0xFFFF); b[4] = cmd.role;
    return b;
  }
  function parseCommand(b) { return { opcode: b[0], target: b[1], argX10: be16(b, 2), role: b[4] }; }

  // ------------------------------------------------------------------------------------------ reservation rules
  var REQUESTER_RE = /^(UOB-[0-9]{4}-[0-9]{5}|LAB-[A-Z]{2,4}-[0-9]{2})$/;
  var EMAIL_RE = /^[A-Za-z0-9._%+-]+@uobabylon\.edu\.iq$/;
  function nodeByCode(code) {
    code = String(code || "").toUpperCase();
    for (var i = 0; i < TOPO.nodes.length; i++) if (TOPO.nodes[i].code === code) return TOPO.nodes[i];
    return null;
  }
  function ceilingFor(n) { return n.sector === "BATTERY_VAULT" ? n.maxDodPct : (n.sector === "SOLAR_BANK" ? 95 : 90); }
  /**
   * Browser mirror of reserve_resource() in 02_procs_triggers.sql (same order of checks, same EG codes).
   * bookings = existing receipts [{node, start_date, threshold, status}]. Throws {code, httpStatus, message}.
   */
  function checkReservation(req, bookings, runtimeNode) {
    /** @param {string} code @param {number} status @param {string} msg @returns {never} */
    function fail(code, status, msg) {
      var e = /** @type {Error & {code: string, httpStatus: number}} */ (new Error(msg));
      e.code = code; e.httpStatus = status; throw e;
    }
    if (!REQUESTER_RE.test(req.requester_id || "")) fail("EG422", 422, "requester ID must look like UOB-2024-12345 or LAB-EE-07");
    if (!EMAIL_RE.test(req.email || "")) fail("EG422", 422, "e-mail must end with @uobabylon.edu.iq");
    if (!(req.duration >= 1 && req.duration <= 4)) fail("EG422", 422, "duration must be 1 to 4 hours");
    if (!(req.threshold >= 10 && req.threshold <= 95)) fail("EG422", 422, "threshold must be 10 to 95 %");
    var n = nodeByCode(req.node);
    if (!n) fail("EG404", 404, "unknown node " + req.node);
    var locked = runtimeNode ? runtimeNode.locked : n.locked;
    var state = runtimeNode ? runtimeNode.state : n.state;
    if (locked || state === "MAINTENANCE" || state === "FAULT") {
      fail("EG001", 409, "node " + n.code + " is " + state + " with edge interlock " + (locked ? "LOCKED" : "unlocked") + ": reservations are blocked (LOTO)");
    }
    if (n.sector === "BATTERY_VAULT" && req.threshold > n.maxDodPct) {
      fail("EG002", 409, "battery " + n.code + " reservation of " + req.threshold + " % depth of discharge exceeds the " + n.maxDodPct.toFixed(2) +
        " % DoD limit (SoC floor " + n.minSocPct.toFixed(2) + " %)");
    }
    var ceiling = ceilingFor(n);
    if (req.threshold > ceiling) fail("EG003", 409, n.sector + " threshold " + req.threshold + " % exceeds the sector ceiling " + ceiling + " %");
    var channels = req.channels || [];
    if (req.priority === "critical" && channels.indexOf("sms") < 0) fail("EG004", 409, "critical reservations must include the SMS channel");
    var booked = 0;
    (bookings || []).forEach(function (b) {
      if (b.node === n.code && b.start_date === req.start_date && (b.status || "RESERVED") === "RESERVED") booked += Number(b.threshold);
    });
    if (booked + req.threshold > ceiling) {
      fail("EG005", 409, "node " + n.code + " already has " + booked.toFixed(2) + " % booked in that slot; " + req.threshold +
        " % more would exceed " + ceiling.toFixed(2) + " %");
    }
    return { node: n, ceiling: ceiling, reservedQuantity: Math.round(n.capacity * req.threshold) / 100 };
  }

  // ------------------------------------------------------------------------------------------ PRNG
  function mulberry32(seed) {
    var a = seed >>> 0;
    return function () {
      a = (a + 0x6D2B79F5) >>> 0;
      var t = a;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  function gaussian(rand) {
    var u = 1 - rand(), v = rand();
    return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v);
  }

  // ------------------------------------------------------------------------------------------ golden vectors
  /** Runs every case of shared/test_vectors.json through this JavaScript codec. */
  function runGoldenVectors() {
    var res = { frames: [], entropy: [], checks: [], passed: 0, failed: 0 };
    function check(ok, what) { res.checks.push({ ok: !!ok, what: what }); if (ok) res.passed++; else res.failed++; return !!ok; }
    if (!VECTORS) { check(false, "ECOGRID_TEST_VECTORS missing (load js/topology.generated.js first)"); return res; }
    var keys = { uplink: unhex(VECTORS.keys.uplink_hex), downlink: unhex(VECTORS.keys.downlink_hex) };
    var aes = VECTORS.nist.aes256_fips197;
    check(hex(aesEncryptBlock(expandKey(unhex(aes.key_hex)), unhex(aes.plaintext_hex))) === aes.ciphertext_hex, "FIPS-197 AES-256 known answer");
    var g = VECTORS.nist.gcm_tc16;
    var ct = gcmEncrypt(unhex(g.key_hex), unhex(g.iv_hex), unhex(g.aad_hex), unhex(g.plaintext_hex));
    check(hex(ct) === g.ciphertext_hex + g.tag_hex, "NIST GCM test case 16");
    ct[ct.length - 1] ^= 1;
    check(gcmDecrypt(unhex(g.key_hex), unhex(g.iv_hex), unhex(g.aad_hex), ct) === null, "GCM rejects a flipped tag bit");
    var crcIn = ascii(VECTORS.nist.crc32_check.ascii);
    check(("00000000" + crc32(crcIn, 0, crcIn.length).toString(16)).slice(-8) === VECTORS.nist.crc32_check.crc_hex, "CRC-32 check value");
    check(JSON.stringify(VECTORS.codebook_bit_lengths) === JSON.stringify(LENGTHS), "codebook_v1 bit lengths");
    check(JSON.stringify(VECTORS.codebooks) === JSON.stringify(BOOKS.map(function (b) { return b.lengths; })), "v2.1 codebooks 0..3 bit lengths");

    VECTORS.frame_vectors.forEach(function (v) {
      var before = res.failed, inp = v.input, keyId = inp.key_id;
      if (v.encode_check) {
        var ee = v.expected_encode, payload, len, flags = inp.flags || 0, book = 0;
        if (inp.kind === "diagnostic") {
          payload = diagPayloads(inp.diag_id, unhex(inp.message_hex))[0];
          len = C.CIPHER_SLOT;
        } else if (inp.kind === "command") {
          var c = inp.command;
          payload = serializeCommand({ opcode: c.opcode, target: c.target_node, argX10: c.arg_x10, role: c.operator_role });
          len = 5;
        } else {
          var p = choosePayloadV21(PROFILE[TOPO.nodes[inp.node_id].sector] || 0, inp.fields, inp.seq_nonce, inp.reference_fields);
          check(p.compressed === !!ee.compressed, v.id + " compressed decision");
          check(p.codebookId === ee.codebook_id, v.id + " codebook id " + p.codebookId);
          book = p.codebookId;
          payload = p.bytes; len = p.len;
          if (p.compressed) flags |= C.FLAG_COMPRESSED;
        }
        check(len === ee.payload_len && hex(payload, 0, len) === ee.payload_hex, v.id + " payload");
        var frame = sealFrame(keyId === 1 ? keys.uplink : keys.downlink, inp.node_id, keyId, inp.boot_epoch, inp.seq_nonce, inp.unix_ts, payload, len, flags,
          book, inp.minor === undefined ? C.PROTO_MINOR_V21 : inp.minor);
        check(hex(frame) === ee.frame48_hex, v.id + " sealed 48 B frame");
        if (ee.wire84_hex) check(hex(fecEncode(frame)) === ee.wire84_hex, v.id + " 84 B Hamming wire");
      }
      var ed = v.expected_decode, o = openWire(keys, unhex(v.rx_wire84_hex));
      check(o.status === ed.status, v.id + " status " + o.status);
      check(o.correctedBits === ed.corrected_bits, v.id + " corrected bits " + o.correctedBits);
      if (ed.payload_hex !== undefined && o.payload) check(hex(o.payload, 0, o.payloadLen) === ed.payload_hex, v.id + " decrypted payload");
      if (ed.status === "OK") {
        check(o.minor === ed.minor && o.codebookId === ed.codebook_id, v.id + " minor version + codebook id");
        check(isDiagFragment(o) === !!ed.diag, v.id + " diagnostic fragment detection");
      }
      if (ed.diag && o.payload) {
        check((o.payload[1] >> 4) === ed.diag.index && (o.payload[1] & 0x0F) === ed.diag.count && o.payload[2] === ed.diag.diag_id &&
          hex(o.payload, 3, C.DIAG_DATA_BYTES) === ed.diag.data_hex, v.id + " diagnostic fragment fields");
      }
      if (ed.fields && o.payload) {
        var got;
        if (o.flags & C.FLAG_COMPRESSED) {
          var d = huffmanDecode(o.payload, o.payloadLen, o.codebookId);
          got = d ? d.map(function (x, i) { return wrap16(inp.reference_fields[i] + x); }) : null;
        } else {
          got = fieldsFromRaw(o.payload);
        }
        check(got && JSON.stringify(got) === JSON.stringify(ed.fields), v.id + " fields");
      }
      var sisVerdict = null;
      if (v.sis && o.payload) {
        var cmd = parseCommand(o.payload), n = TOPO.nodes[cmd.target];
        sisVerdict = evaluateEdgeSis(cmd, n.locked, n.state === "MAINTENANCE", v.sis.current_temp_c, n.sector, n.minSocPct, n.maxTempC);
        check(sisVerdict === v.sis.expected_verdict, v.id + " Edge SIS " + sisVerdict);
      }
      res.frames.push({ id: v.id, name: v.name, status: o.status, corrected: o.correctedBits, sis: sisVerdict, ok: res.failed === before });
    });
    VECTORS.entropy_vectors.forEach(function (e) {
      var r = entropyOfSymbols(e.symbols);
      var ok = Math.abs(r.hMm - e.expected_h_mm) < 1e-3 && r.kHat === e.expected_k_hat && r.classification === e.expected_class;
      check(ok, "entropy " + e.name);
      res.entropy.push({ name: e.name, hMm: r.hMm, kHat: r.kHat, classification: r.classification, ok: ok });
    });
    res.framePass = res.frames.filter(function (f) { return f.ok; }).length;
    res.frameTotal = res.frames.length;
    return res;
  }

  /** Compares this pure-JS AES-GCM with the browser's WebCrypto on GCM test case 16 (resolves null if unavailable). */
  function crossCheckWebCrypto() {
    var subtle = global.crypto && global.crypto.subtle;
    if (!subtle || !VECTORS) return Promise.resolve(null);
    var g = VECTORS.nist.gcm_tc16;
    return subtle.importKey("raw", unhex(g.key_hex), { name: "AES-GCM" }, false, ["encrypt"]).then(function (k) {
      return subtle.encrypt({ name: "AES-GCM", iv: unhex(g.iv_hex), additionalData: unhex(g.aad_hex), tagLength: 128 }, k, unhex(g.plaintext_hex));
    }).then(function (buf) {
      var mine = hex(gcmEncrypt(unhex(g.key_hex), unhex(g.iv_hex), unhex(g.aad_hex), unhex(g.plaintext_hex)));
      return { equal: hex(new Uint8Array(buf)) === mine, webcrypto: hex(new Uint8Array(buf)) };
    }).catch(function () { return null; });
  }

  // =========================================================================================== the twin
  /**
   * A complete offline microgrid: 12 RTUs (same physics as sector_sim.cpp), the RF channel, and the DMZ
   * gateway pipeline, producing the same state JSON as GET /api/state of the Java gateway.
   * options: { seed, rateHz (4), simHour (null = local clock), ber (0.015) }
   */
  function Twin(options) {
    options = options || {};
    this.rand = mulberry32(options.seed || 62443);
    this.rateHz = options.rateHz || 4;
    this.simHour = typeof options.simHour === "number" ? options.simHour : null;
    this.started = Date.now();
    this.lastTick = null;
    this.keys = { uplink: ascii("EcoGrid-Sentinel-v2-UPLINK-DEMO!"), downlink: ascii("EcoGrid-Sentinel-v2-DNLINK-DEMO!") };
    this.bootEpoch = 1;
    this.gatewayEpoch = 1;
    this.downlinkSeq = 1;
    this.chaosState = { dust: false, ber: typeof options.ber === "number" ? options.ber : 0.015, floodUntil: 0, db: false };
    this.fuzzNode = -1;
    this.soc = [76.0, 74.5, 78.0, 75.5];
    this.campusLoadKw = 0;
    this.irradiance = 0;
    var self = this;
    this.rt = TOPO.nodes.map(function (n) {
      var maint = n.state === "MAINTENANCE";
      return { spec: n, locked: !!n.locked, maintenance: maint, state: maint ? 2 : 0, targetSoc: 0, extraLoadKw: 0, powerKw: 0,
        tempDrift: 0, lastTempC: 30, loadShed: false,
        // RTU side
        seq: 0, ref: null, refSeq: -1,
        // gateway side
        gwHighest: -1, gwBitmap: 0, keyFrames: {}, entropy: new EntropyWindow(), fields: null, flags: 0, compressed: false,
        lastSeenMs: 0, frames: 0, repairs: 0, gwEpoch: -1, lastSeq: -1 };
    });
    this.p = { rxDatagrams: 0, rateLimited: 0, malformedLength: 0, fecFramesRepaired: 0, fecBitsRepaired: 0, crcRejected: 0,
      headerRejected: 0, replayRejected: 0, gcmRejected: 0, decodeFailed: 0, accepted: 0, acks: 0, compressedFrames: 0,
      criticalFrames: 0, payloadBytes: 0, entropyAlerts: 0, bitsFlipped: 0 };
    this.rates = { rx: 0, accepted: 0, rateLimited: 0, measuredBer: 0 };
    this.rateMark = { t: Date.now(), rx: 0, acc: 0, rl: 0, rep: 0, dec: 0 };
    this.res = { state: "CLOSED", failures: 0, openedAt: 0, opens: 0, ring: 0, ringCritical: 0, walPending: 0, spilled: 0,
      writtenLive: 0, writtenReplay: 0, duplicates: 0, batches: 0, failedBatches: 0, lastError: "", transitions: [], walBytes: 0, fsyncs: 0 };
    this.anomalies = [];
    this.openAnomalies = {};
    this.commands = [];
    this.stateOverride = {};
    this.advancePlant(0);
    void self;
  }

  Twin.prototype.hour = function () {
    if (this.simHour !== null) return (this.simHour + (Date.now() - this.started) / 3600000) % 24;
    var d = new Date();
    return d.getHours() + d.getMinutes() / 60 + d.getSeconds() / 3600;
  };

  Twin.prototype.advancePlant = function (dtS) {
    var h = this.hour(), dust = this.chaosState.dust, i;
    var sun = h < 6 || h > 18 ? 0 : Math.sin(Math.PI * (h - 6) / 12);
    this.irradiance = 1000 * sun * (dust ? 0.25 : 1);
    var solar = 0, filt = 0;
    for (i = 0; i < 4; i++) {
      var r = this.rt[i];
      r.powerKw = r.state === 0 ? r.spec.capacity * this.irradiance / 1000 * 0.85 * (0.97 + 0.02 * i) : 0;
      solar += r.powerKw;
    }
    for (i = 8; i < 12; i++) {
      var f = this.rt[i], on = f.state === 0 && !f.locked;
      f.powerKw = on ? Math.min(f.spec.capacity, (dust ? 112 : 78) + f.extraLoadKw) : 0;
      filt += f.powerKw;
    }
    var base = h >= 8 && h < 16 ? 240 : 170;
    this.campusLoadKw = base * (dust ? 1.3 : 1);
    var net = solar - this.campusLoadKw - filt, active = 0;
    for (i = 4; i < 8; i++) if (this.rt[i].state === 0 && !this.rt[i].locked) active++;
    for (i = 4; i < 8; i++) {
      var b = this.rt[i], pw = active > 0 && b.state === 0 && !b.locked ? net / active : 0;
      var floor = Math.max(b.spec.minSocPct, b.targetSoc);
      b.loadShed = false;
      if (pw < 0 && this.soc[i - 4] <= floor) { pw = 0; b.loadShed = true; }
      if (pw > 0 && this.soc[i - 4] >= 100) pw = 0;
      b.powerKw = pw;
      this.soc[i - 4] = Math.min(100, Math.max(0, this.soc[i - 4] + pw * dtS / 3600 / b.spec.capacity * 100));
    }
  };

  Twin.prototype.sample = function (id) {
    var r = this.rt[id], spec = r.spec, rand = this.rand, t = {};
    r.tempDrift = Math.min(1.5, Math.max(-1.5, r.tempDrift + 0.02 * gaussian(rand)));
    if (spec.sector === "SOLAR_BANK") {
      var g = this.irradiance * (1 + 0.004 * gaussian(rand));
      t.voltageV = (r.state === 0 ? 612 : 0) + 0.3 * gaussian(rand);
      t.currentA = r.state === 0 ? r.powerKw * 1000 / Math.max(1, t.voltageV) : 0;
      t.tempC = 34 + 0.022 * g + r.tempDrift + 0.12 * gaussian(rand);
      t.irradiance = Math.max(0, g);
    } else if (spec.sector === "BATTERY_VAULT") {
      var soc = this.soc[id - 4];
      t.voltageV = 716 + 0.9 * soc + 0.25 * gaussian(rand);
      t.currentA = r.powerKw * 1000 / t.voltageV;
      t.tempC = 29 + Math.abs(r.powerKw) * 0.03 + r.tempDrift + 0.12 * gaussian(rand);
      t.socPct = soc;
    } else {
      t.voltageV = 400 + 0.3 * gaussian(rand);
      t.currentA = r.powerKw * 1000 / (Math.sqrt(3) * t.voltageV);
      t.tempC = 31 + r.powerKw * 0.05 + r.tempDrift + 0.12 * gaussian(rand);
      t.pm25 = (this.chaosState.dust ? 218 : 24) + 0.4 * gaussian(rand);
      t.tds = 152 + 0.5 * gaussian(rand);
    }
    if (this.fuzzNode === id) { t.tempC = -40 + 160 * rand(); t.currentA = (-40 + 160 * rand()) * 5; }
    r.lastTempC = t.tempC;
    return t;
  };

  Twin.prototype.isCritical = function (id, t) {
    var r = this.rt[id], s = r.spec;
    if (t.tempC >= s.maxTempC) return true;
    if (s.sector === "BATTERY_VAULT" && (t.socPct <= s.minSocPct || r.loadShed)) return true;
    if (s.sector === "FILTRATION_BAY" && (t.pm25 > s.maxPm25 || t.tds > s.maxTdsPpm)) return true;
    return false;
  };

  function quantize(sector, t) {
    var f = [q16(t.voltageV * 10), q16(t.currentA * 10), q16(t.tempC * 10), 0, 0];
    if (sector === "SOLAR_BANK") f[3] = q16(t.irradiance);
    else if (sector === "BATTERY_VAULT") f[3] = q16(t.socPct * 10);
    else { f[3] = q16(t.pm25 * 10); f[4] = q16(t.tds); }
    return f;
  }

  /** RTU side: sample, quantise, choose payload, seal, Hamming-encode, add channel noise. */
  Twin.prototype.rtuFrame = function (id) {
    var r = this.rt[id], t = this.sample(id), fields = quantize(r.spec.sector, t), seq = r.seq++;
    var refOk = r.ref && r.refSeq === seq - (seq % C.KEYFRAME_INTERVAL);
    var p = choosePayloadV21(PROFILE[r.spec.sector] || 0, fields, seq, refOk ? r.ref : null);
    if (seq % C.KEYFRAME_INTERVAL === 0) { r.ref = fields; r.refSeq = seq; }
    var flags = p.compressed ? C.FLAG_COMPRESSED : 0;
    if (this.isCritical(id, t)) flags |= C.FLAG_CRITICAL;
    var frame = sealFrame(this.keys.uplink, id, C.KEY_UPLINK, this.bootEpoch, seq, Math.floor(Date.now() / 1000), p.bytes, p.len, flags,
      p.codebookId);
    var noisy = injectNoise(fecEncode(frame), this.chaosState.ber, this.rand);
    this.p.bitsFlipped += noisy.flipped;
    return noisy.wire;
  };

  Twin.prototype.raise = function (stage, type, severity, node, detail, hmm) {
    var now = Date.now(), key = stage + "|" + type + "|" + node, e = this.openAnomalies[key];
    if (e && now - e.firstMs < 1000) { e.count++; e.ts = now; if (detail) e.detail = detail; return; }
    e = { ts: now, firstMs: now, stage: stage, type: type, severity: severity, node: node, bootEpoch: this.bootEpoch,
      seq: node === null ? null : (this.rt[node] ? this.rt[node].seq : null), endpoint: node === null ? "10.0.1.66:6666" : (this.rt[node] ? this.rt[node].spec.ipv4 + ":40000" : null),
      entropy: hmm === undefined ? null : hmm, count: 1, detail: detail || null };
    this.openAnomalies[key] = e;
    this.anomalies.unshift(e);
    if (this.anomalies.length > 200) this.anomalies.length = 200;
  };

  /** Gateway side: Stage 2 (FEC, CRC, header, anti-replay, GCM), payload decode, Stage 3 entropy, Stage 4 hand-off. */
  Twin.prototype.ingest = function (wire) {
    var P = this.p;
    P.rxDatagrams++;
    var o = unwrap(wire);
    if (o.correctedBits > 0) { P.fecFramesRepaired++; P.fecBitsRepaired += o.correctedBits; }
    if (o.status === "CRC32_MISMATCH") { P.crcRejected++; return "CRC"; }
    if (o.status !== "OK" || o.keyId !== C.KEY_UPLINK) {
      P.headerRejected++;
      this.raise("FEC_CRYPTO", o.status !== "OK" ? o.status : "DOWNLINK_KEY_ON_UPLINK", "WARNING", null, "header rejected");
      return "HEADER";
    }
    var r = this.rt[o.nodeId];
    // 64-slot anti-replay window per (node, boot_epoch)
    if (r.gwEpoch !== o.bootEpoch) {
      if (r.gwEpoch > o.bootEpoch) { P.replayRejected++; this.raise("FEC_CRYPTO", "REPLAY_STALE_EPOCH", "WARNING", o.nodeId); return "REPLAY"; }
    } else if (o.seq <= r.gwHighest) {
      var back = r.gwHighest - o.seq;
      if (back >= 64 || (r.gwBitmap[back >> 5] >>> (back & 31)) & 1) {
        P.replayRejected++;
        this.raise("FEC_CRYPTO", back >= 64 ? "REPLAY_TOO_OLD" : "REPLAY_DUPLICATE", "WARNING", o.nodeId, "64-slot anti-replay window per (node_id, boot_epoch)");
        return "REPLAY";
      }
    }
    decrypt(o, this.keys);
    if (o.status === "GCM_AUTH_FAILED") {
      P.gcmRejected++;
      this.raise("FEC_CRYPTO", "GCM_AUTH_FAILED", "CRITICAL", o.nodeId, "tag mismatch: forged or tampered frame (CRC was valid)");
      return "GCM";
    }
    this.commitReplay(r, o.bootEpoch, o.seq);
    if (o.flags & C.FLAG_CMD_FRAME && o.payload[0] === 0xAC) { P.acks++; return { ack: o }; }
    // payload decode
    var fields;
    if (o.flags & C.FLAG_COMPRESSED) {
      var ref = r.keyFrames[o.bootEpoch + ":" + (o.seq - o.seq % C.KEYFRAME_INTERVAL)];
      var d = ref ? huffmanDecode(o.payload, o.payloadLen, o.codebookId) : null;
      if (!d) { P.decodeFailed++; return "DECODE"; }
      fields = d.map(function (x, i) { return wrap16(ref[i] + x); });
    } else {
      if (o.payloadLen !== C.RAW_PAYLOAD) { P.decodeFailed++; return "DECODE"; }
      fields = fieldsFromRaw(o.payload);
      if (o.seq % C.KEYFRAME_INTERVAL === 0) {
        r.keyFrames[o.bootEpoch + ":" + o.seq] = fields;
        var ks = Object.keys(r.keyFrames);
        if (ks.length > 16) delete r.keyFrames[ks[0]];
      }
    }
    var before = r.entropy.result.classification, er = r.entropy.update(fields[2]);
    if (er.classification.indexOf("ANOMALY") === 0 && er.classification !== before) {
      P.entropyAlerts++;
      this.raise("SEMANTIC", er.classification, "CRITICAL", o.nodeId,
        "H_MM=" + er.hMm.toFixed(3) + " bits over " + er.samples + " samples, " + er.kHat + " occupied bins", er.hMm);
    }
    P.accepted++;
    P.payloadBytes += o.payloadLen;
    if (o.flags & C.FLAG_COMPRESSED) P.compressedFrames++;
    if (o.flags & C.FLAG_CRITICAL) P.criticalFrames++;
    r.lastSeenMs = Date.now(); r.lastSeq = o.seq; r.fields = fields; r.flags = o.flags; r.compressed = !!(o.flags & C.FLAG_COMPRESSED);
    r.frames++; r.repairs += o.correctedBits;
    this.res.ring++;
    if (o.flags & C.FLAG_CRITICAL) this.res.ringCritical++;
    return "ACCEPTED";
  };

  Twin.prototype.commitReplay = function (r, epoch, seq) {
    if (r.gwEpoch !== epoch) { r.gwEpoch = epoch; r.gwHighest = -1; r.gwBitmap = [0, 0]; }
    if (!r.gwBitmap || !r.gwBitmap.length) r.gwBitmap = [0, 0];
    if (seq > r.gwHighest) {
      var shift = r.gwHighest < 0 ? 64 : seq - r.gwHighest;
      if (shift >= 64) { r.gwBitmap = [0, 0]; }
      else {
        for (var s = 0; s < shift; s++) {        // 64-bit shift left by one, done on two 32-bit words
          r.gwBitmap[1] = ((r.gwBitmap[1] << 1) | (r.gwBitmap[0] >>> 31)) >>> 0;
          r.gwBitmap[0] = (r.gwBitmap[0] << 1) >>> 0;
        }
      }
      r.gwBitmap[0] = (r.gwBitmap[0] | 1) >>> 0;
      r.gwHighest = seq;
    } else {
      var back = r.gwHighest - seq;
      r.gwBitmap[back >> 5] = (r.gwBitmap[back >> 5] | (1 << (back & 31))) >>> 0;
    }
  };

  /** Stage 4 model: circuit breaker (5 failures, 5 s cooldown), ring -> WAL spill, 70/30 drain, idempotent sink. */
  Twin.prototype.flush = function (now) {
    var R = this.res;
    if (R.ring === 0 && R.walPending === 0) return;
    if (R.state === "OPEN") {
      if (now - R.openedAt >= 5000) this.transition("HALF_OPEN", "cooldown elapsed");
      else { this.spill(); return; }
    }
    var max = R.state === "HALF_OPEN" ? 16 : 512;
    if (this.chaosState.db) {
      R.failures++; R.failedBatches++;
      R.lastError = "SQLException: simulated database blackout (Chaos #4)";
      if (R.state === "HALF_OPEN" || (R.state === "CLOSED" && R.failures >= 5)) { R.openedAt = now; R.opens++; this.transition("OPEN", R.lastError); }
      this.spill();
      return;
    }
    var live, wal;
    if (R.walPending > 0 && R.ring > 0) {
      live = Math.min(R.ring, Math.ceil(max * 0.7)); wal = Math.min(R.walPending, max - live);
      if (live + wal < max) live = Math.min(R.ring, max - wal);
    } else if (R.walPending > 0) { live = 0; wal = Math.min(R.walPending, max); }
    else { live = Math.min(R.ring, max); wal = 0; }
    R.ring -= live; R.ringCritical = Math.min(R.ringCritical, R.ring);
    R.walPending -= wal; R.writtenLive += live; R.writtenReplay += wal; R.batches++;
    R.failures = 0;
    if (R.state !== "CLOSED") this.transition("CLOSED", "probe succeeded");
  };
  Twin.prototype.spill = function () {
    var R = this.res;
    if (R.ring === 0) return;
    R.walPending += R.ring; R.spilled += R.ring; R.walBytes += R.ring * 56; R.fsyncs++;
    R.ring = 0; R.ringCritical = 0;
  };
  Twin.prototype.transition = function (to, why) {
    var R = this.res;
    R.transitions.push(Date.now() + " " + R.state + "->" + to + " (" + why + ")");
    if (R.transitions.length > 20) R.transitions.shift();
    R.state = to;
  };

  /** Advances the whole twin to wall-clock time now (call about once a second). */
  Twin.prototype.tick = function (now) {
    now = now || Date.now();
    if (this.lastTick === null) this.lastTick = now - 1000;
    var dt = Math.min(5000, Math.max(0, now - this.lastTick));
    this.lastTick = now;
    var frames = Math.max(1, Math.round(dt / 1000 * this.rateHz)), id, k;
    var steps = Math.min(frames, 20);
    for (k = 0; k < steps; k++) {
      this.advancePlant(dt / 1000 / steps);
      for (id = 0; id < 12; id++) this.ingest(this.rtuFrame(id));
    }
    // Chaos #3: 10,000 msg/s flood of replayed captures from a rogue socket. Modelled statistically: the
    // per-source token bucket (100 msg/s, burst 150) admits ~100/s; those die in the anti-replay window.
    if (this.chaosState.floodUntil > now) {
      var flood = Math.round(10000 * dt / 1000), admitted = Math.round(100 * dt / 1000);
      this.p.rxDatagrams += flood; this.p.rateLimited += flood - admitted; this.p.replayRejected += admitted;
      this.raise("PRE_AUTH", "RATE_LIMIT", "WARNING", null, "token bucket 100 msg/s, burst 150 exceeded");
      this.openAnomalies["PRE_AUTH|RATE_LIMIT|null"].count += flood - admitted - 1;
      this.raise("FEC_CRYPTO", "REPLAY_DUPLICATE", "WARNING", 7, "64-slot anti-replay window per (node_id, boot_epoch)");
    } else if (this.chaosState.floodUntil && this.fuzzNode >= 0) {
      this.fuzzNode = -1;
      this.chaosState.floodUntil = 0;
    }
    this.flush(now);
    // per-second rates + Hamming-syndrome BER estimate
    var m = this.rateMark;
    if (now - m.t >= 900) {
      var secs = (now - m.t) / 1000, P = this.p, dec = P.rxDatagrams - P.rateLimited - P.malformedLength;
      this.rates.rx = Math.round((P.rxDatagrams - m.rx) / secs);
      this.rates.accepted = Math.round((P.accepted - m.acc) / secs);
      this.rates.rateLimited = Math.round((P.rateLimited - m.rl) / secs);
      var frames84 = (dec - m.dec) - (this.chaosState.floodUntil > now ? Math.round(100 * secs) : 0);
      if (frames84 >= 4) this.rates.measuredBer = (P.fecBitsRepaired - m.rep) / (frames84 * 672);
      this.rateMark = { t: now, rx: P.rxDatagrams, acc: P.accepted, rl: P.rateLimited, rep: P.fecBitsRepaired, dec: dec };
    }
  };

  /** Downlink command with Edge SIS evaluation on the twin RTU and an ACK that crosses the noisy channel (4-try ARQ). */
  Twin.prototype.command = function (target, opcode, argX10, role) {
    var t0 = (global.performance && performance.now()) || Date.now();
    var cmd = { opcode: opcode, target: target, argX10: argX10 & 0xFFFF, role: role };
    var result = { ts: Date.now(), gatewayEpoch: this.gatewayEpoch, opcode: OPCODES[opcode] || ("0x" + opcode.toString(16)),
      target: target === C.TARGET_DAEMON ? "DAEMON" : TOPO.nodes[target].code, argX10: argX10,
      role: role >= 3 ? "ADMIN" : role === 2 ? "OPERATOR" : "VIEWER" };
    var verdict = null, attempts = 0;
    for (attempts = 1; attempts <= 4 && verdict === null; attempts++) {
      var seq = this.downlinkSeq++;
      var frame = sealFrame(this.keys.downlink, target <= 11 ? target : 0, C.KEY_DOWNLINK, this.gatewayEpoch, seq,
        Math.floor(Date.now() / 1000), serializeCommand(cmd), 5, C.FLAG_CMD_FRAME);
      result.commandSeq = seq;
      result.frameHex = hex(frame);
      // RTU: verify + Edge SIS (the downlink itself is wired, the ACK goes back over the RF uplink)
      var rtuSide = openWire(this.keys, fecEncode(frame));
      var parsed = parseCommand(rtuSide.payload), v;
      if (parsed.target === C.TARGET_DAEMON) v = parsed.role >= C.ROLE_ADMIN ? SIS[0] : SIS[4];
      else {
        var r = this.rt[parsed.target];
        v = evaluateEdgeSis(parsed, r.locked, r.maintenance, r.lastTempC, r.spec.sector, r.spec.minSocPct, r.spec.maxTempC);
      }
      if (v === SIS[0]) this.apply(parsed);
      var ackNode = parsed.target <= 11 ? parsed.target : 0, ackRt = this.rt[ackNode];
      var ack = new Uint8Array(8);
      ack[0] = 0xAC; ack[1] = parsed.opcode; ack[2] = parsed.target; ack[3] = SIS.indexOf(v); put32(ack, 4, seq);
      var ackFrame = sealFrame(this.keys.uplink, ackNode, C.KEY_UPLINK, this.bootEpoch, ackRt.seq++, Math.floor(Date.now() / 1000), ack, 8,
        C.FLAG_CMD_FRAME | (v === SIS[0] ? 0 : C.FLAG_INTERLOCK));
      var got = /** @type {any} */ (this.ingest(injectNoise(fecEncode(ackFrame), this.chaosState.ber, this.rand).wire));
      if (got && got.ack) verdict = SIS[got.ack.payload[3]] || SIS[4];
    }
    result.attempts = attempts - 1;
    if (verdict === null) {
      result.ok = false; result.verdict = "NO_ACK"; result.approved = false;
      result.error = "no signed ACK after 4 attempts (the RF channel BER is too high)";
    } else {
      result.ok = true; result.verdict = verdict; result.approved = verdict === SIS[0];
      if (verdict !== SIS[0]) this.raise("EDGE_SIS", "SIS_" + verdict, "WARNING", target <= 11 ? target : null,
        "opcode 0x" + ("0" + opcode.toString(16)).slice(-2) + " target " + target + " rejected at the edge");
      if (result.approved && opcode === C.OP_SET_STATE && target <= 11) this.stateOverride[target] = Math.min(3, argX10);
    }
    var t1 = (global.performance && performance.now()) || Date.now();
    result.latencyMs = Math.round((t1 - t0) * 10) / 10;
    this.commands.unshift(result);
    if (this.commands.length > 20) this.commands.length = 20;
    return result;
  };

  Twin.prototype.apply = function (cmd) {
    if (cmd.target === C.TARGET_DAEMON) {
      if (cmd.opcode === C.OP_CHAOS_DUST) this.chaosState.dust = cmd.argX10 !== 0;
      else if (cmd.opcode === C.OP_CHAOS_BER) this.chaosState.ber = Math.min(cmd.argX10, 500) / 10000;
      else if (cmd.opcode === C.OP_CHAOS_FLOOD) {
        this.chaosState.floodUntil = cmd.argX10 === 0 ? 0 : Date.now() + cmd.argX10 * 1000;
        this.fuzzNode = cmd.argX10 === 0 ? -1 : 2;
      }
      return;
    }
    if (cmd.target > 11) return;
    var r = this.rt[cmd.target];
    if (cmd.opcode === C.OP_SET_STATE) {
      r.state = Math.min(cmd.argX10, 3); r.maintenance = r.state === 2; r.locked = r.maintenance;
    } else if (cmd.opcode === C.OP_SET_TARGET_SOC) {
      r.targetSoc = cmd.argX10 / 10;
    } else if (cmd.opcode === C.OP_ALLOCATE_LOAD) {
      r.extraLoadKw = Math.min(cmd.argX10 / 10, r.spec.capacity);
    }
  };

  /** Same contract as POST /api/chaos. */
  Twin.prototype.chaos = function (type, body) {
    body = body || {};
    /** @type {Object<string, any>} */
    var r;
    if (type === "dust") {
      var on = body.enabled === undefined ? !this.chaosState.dust : !!body.enabled;
      r = this.command(C.TARGET_DAEMON, C.OP_CHAOS_DUST, on ? 1 : 0, C.ROLE_ADMIN);
    } else if (type === "ber") {
      var pct = Math.max(0, Math.min(5, Number(body.percent === undefined ? 1.5 : body.percent)));
      var oldBer = this.chaosState.ber;
      r = this.command(C.TARGET_DAEMON, C.OP_CHAOS_BER, Math.round(pct * 100), C.ROLE_ADMIN);
      if (!r.approved) {        // RTU applied it but the ACK died on the (old or new) channel: same as the live gateway
        this.chaosState.ber = r.verdict === "NO_ACK" ? pct / 100 : oldBer;
        if (r.verdict === "NO_ACK") r.note = "ACK lost on the noisy channel; check measuredBerPercent to confirm";
      }
    } else if (type === "flood") {
      var flood = body.enabled === undefined ? !(this.chaosState.floodUntil > Date.now()) : !!body.enabled;
      var seconds = Math.max(1, Math.min(120, Number(body.seconds || 20)));
      r = this.command(C.TARGET_DAEMON, C.OP_CHAOS_FLOOD, flood ? seconds : 0, C.ROLE_ADMIN);
    } else if (type === "db") {
      this.chaosState.db = body.enabled === undefined ? !this.chaosState.db : !!body.enabled;
      r = { ok: true, approved: true, verdict: "LOCAL", dbBlackout: this.chaosState.db };
    } else {
      r = { ok: false, error: "unknown chaos type " + type };
    }
    r.chaos = this.chaosView();
    return r;
  };

  Twin.prototype.chaosView = function () {
    var now = Date.now();
    return { dustStorm: this.chaosState.dust, ber: this.chaosState.ber, berPercent: Math.round(this.chaosState.ber * 1000) / 10,
      measuredBerPercent: Math.round(this.rates.measuredBer * 10000) / 100,
      flood: this.chaosState.floodUntil > now, floodRemainingS: this.chaosState.floodUntil > now ? Math.floor((this.chaosState.floodUntil - now) / 1000) : 0,
      dbBlackout: this.chaosState.db };
  };

  function round1(v) { return Math.round(v * 10) / 10; }

  /** Same JSON schema as GET /api/state of the Java gateway (schema "ecogrid.state.v2"). */
  Twin.prototype.state = function () {
    var now = Date.now(), self = this, P = this.p, R = this.res;
    var solar = 0, battery = 0, filtration = 0, socSum = 0, socN = 0, stored = 0, online = 0, critical = 0;
    var nodes = this.rt.map(function (r, i) {
      var s = r.spec, n = { id: i, code: s.code, sector: s.sector, name: s.name, state: s.state, locked: r.locked, capacity: s.capacity, unit: s.unit };
      var ov = self.stateOverride[i];
      if (ov !== undefined) n.state = STATE_NAMES[ov];
      if (ov === undefined && !s.locked && s.state !== "MAINTENANCE") n.locked = false;
      n.online = r.lastSeenMs > 0 && now - r.lastSeenMs < 5000;
      n.lastSeenMs = r.lastSeenMs; n.bootEpoch = self.bootEpoch; n.seq = r.lastSeq; n.frames = r.frames; n.fecRepairs = r.repairs; n.compressed = r.compressed;
      if (r.fields) {
        var v = r.fields[0] / 10, a = r.fields[1] / 10, t = r.fields[2] / 10;
        n.voltageV = v; n.currentA = a; n.tempC = t;
        n.powerKw = round1(v * a / 1000 * (s.sector === "FILTRATION_BAY" ? Math.sqrt(3) : 1));
        if (s.sector === "SOLAR_BANK") n.irradiance = r.fields[3];
        else if (s.sector === "BATTERY_VAULT") n.socPct = r.fields[3] / 10;
        else { n.pm25 = r.fields[3] / 10; n.tds = r.fields[4]; }
        n.critical = !!(r.flags & C.FLAG_CRITICAL);
      } else {
        n.critical = false;
      }
      n.maxTempC = s.maxTempC;
      if (s.sector === "BATTERY_VAULT") n.minSocPct = s.minSocPct;
      if (s.sector === "FILTRATION_BAY") { n.maxPm25 = s.maxPm25; n.maxTds = s.maxTdsPpm; }
      var e = r.entropy.result;
      n.entropy = { hmm: Math.round(e.hMm * 1000) / 1000, "class": e.classification, samples: e.samples };
      if (n.online) online++;
      if (n.critical) critical++;
      var kw = typeof n.powerKw === "number" ? n.powerKw : 0;
      if (s.sector === "SOLAR_BANK") solar += kw;
      else if (s.sector === "BATTERY_VAULT") {
        battery += kw;
        if (typeof n.socPct === "number") { socSum += n.socPct; socN++; stored += n.socPct / 100 * s.capacity; }
      } else filtration += kw;
      return n;
    });
    var frames = Math.max(1, P.accepted), decoded = P.rxDatagrams - P.rateLimited - P.malformedLength;
    var transitions = R.transitions.slice();
    return {
      schema: "ecogrid.state.v2", mode: "twin", source: "browser-digital-twin", generatedAt: now,
      uptimeS: Math.floor((now - this.started) / 1000), gatewayEpoch: this.gatewayEpoch, system: TOPO.metadata.SystemName,
      totals: { solarKw: round1(solar), batteryKw: round1(battery), filtrationKw: round1(filtration),
        campusLoadKw: round1(Math.max(0, solar - battery - filtration)), avgSocPct: socN ? round1(socSum / socN) : null,
        storedKwh: round1(stored), onlineNodes: online, criticalNodes: critical },
      nodes: nodes,
      pipeline: { rxDatagrams: P.rxDatagrams, rxPerSec: this.rates.rx, acceptedPerSec: this.rates.accepted, rateLimitedPerSec: this.rates.rateLimited,
        measuredBerPercent: Math.round(this.rates.measuredBer * 10000) / 100,
        rateLimited: P.rateLimited, malformedLength: P.malformedLength, fecFramesRepaired: P.fecFramesRepaired, fecBitsRepaired: P.fecBitsRepaired,
        crcRejected: P.crcRejected, headerRejected: P.headerRejected, replayRejected: P.replayRejected, gcmRejected: P.gcmRejected,
        decodeFailed: P.decodeFailed, accepted: P.accepted, acks: P.acks, compressedFrames: P.compressedFrames,
        compressedPct: round1(100 * P.compressedFrames / frames), meanPayloadBytes: Math.round(100 * P.payloadBytes / frames) / 100,
        criticalFrames: P.criticalFrames, entropyAlerts: P.entropyAlerts,
        frameSurvivalPct: decoded <= 0 ? null : round1(100 * (decoded - P.crcRejected) / decoded),
        orphanDeltaPct: P.accepted + P.decodeFailed === 0 ? null : round1(100 * P.decodeFailed / (P.accepted + P.decodeFailed)) },
      resilience: { circuitBreaker: R.state, consecutiveFailures: R.failures, breakerOpens: R.opens,
        cooldownRemainingMs: R.state === "OPEN" ? Math.max(0, 5000 - (now - R.openedAt)) : 0, ringSize: R.ring, ringCritical: R.ringCritical,
        ringCapacity: 16384, walPending: R.walPending, walBytesWritten: R.walBytes, walFsyncs: R.fsyncs, walTornBytesRecovered: 0,
        spilled: R.spilled, dropped: 0, writtenLive: R.writtenLive, writtenReplay: R.writtenReplay, duplicatesAbsorbed: R.duplicates,
        undecodableReplay: 0, batches: R.batches, failedBatches: R.failedBatches, liveSharePct: 70, walSharePct: 30,
        lastError: R.lastError, transitions: transitions, dbMode: "browser-twin" },
      chaos: this.chaosView(),
      anomalies: this.anomalies.slice(0, 40).map(function (a) { return Object.assign({}, a); }),
      commands: this.commands.slice()
    };
  };

  // =========================================================================================== export
  global.EcoGridDigitalTwin = {
    version: "2.1.0",
    constants: C,
    sisVerdicts: SIS.slice(),
    stateNames: STATE_NAMES.slice(),
    codec: {
      hex: hex, unhex: unhex, crc32: crc32, hammingEncode: hammingEncode, hammingDecode: hammingDecode, fecEncode: fecEncode,
      fecDecode: fecDecode, aesEncryptBlock: function (key, block) { return aesEncryptBlock(expandKey(key), block); },
      gcmEncrypt: gcmEncrypt, gcmDecrypt: gcmDecrypt, buildIv: buildIv, huffmanEncode: huffmanEncode, huffmanDecode: huffmanDecode,
      choosePayload: choosePayload, choosePayloadV21: choosePayloadV21, diagPayloads: diagPayloads, isDiagFragment: isDiagFragment,
      interleavePosition: interleavePosition, sealFrame: sealFrame, unwrap: unwrap, openWire: openWire, injectNoise: injectNoise,
      codes: CODES.slice(), lengths: LENGTHS.slice(), books: BOOKS.map(function (b) { return b.lengths.slice(); })
    },
    entropy: { symbol: entropySymbol, ofSymbols: entropyOfSymbols, classify: classify },
    evaluateEdgeSis: evaluateEdgeSis,
    checkReservation: checkReservation,
    nodeByCode: nodeByCode,
    ceilingFor: ceilingFor,
    runGoldenVectors: runGoldenVectors,
    crossCheckWebCrypto: crossCheckWebCrypto,
    createTwin: function (options) { return new Twin(options); }
  };
})(window);
