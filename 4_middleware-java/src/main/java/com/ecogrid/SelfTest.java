package com.ecogrid;

import com.ecogrid.api.NocHttpBridge;
import com.ecogrid.codec.Codebooks;
import com.ecogrid.codec.WireCodec;
import com.ecogrid.codec.WireCodec.Opened;
import com.ecogrid.config.Topology;
import com.ecogrid.core.GatewayRuntime;
import com.ecogrid.core.IngestPipeline;
import com.ecogrid.db.InMemoryRepository;
import com.ecogrid.db.Repository;
import com.ecogrid.model.TelemetryRecord;
import com.ecogrid.resilience.CircuitBreakerAndWal;
import com.ecogrid.security.EntropyMonitor;
import com.ecogrid.security.PreAuthGuard;
import com.ecogrid.util.MiniJson;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/**
 * {@code GatewayMain --self-test}: proves every gateway stage without a network or a database.
 * Sections: golden vectors (shared/test_vectors.json), XML/XSD topology, pre-auth guard, full ingest pipeline,
 * circuit breaker + WAL crash recovery + 70/30 drain, reservation rules, and the HTTP/SSE bridge with an
 * in-process RTU stand-in that answers downlink commands with signed Edge SIS ACKs.
 */
final class SelfTest {
    private int pass;
    private int fail;
    private int sectionPass;
    private int sectionFail;
    private final List<String> summary = new ArrayList<>();

    private void check(boolean ok, String what) {
        if (ok) {
            pass++;
            sectionPass++;
        } else {
            fail++;
            sectionFail++;
            System.out.println("      FAIL: " + what);
        }
    }

    private void section(String name) {
        sectionPass = 0;
        sectionFail = 0;
        System.out.println();
        System.out.println("  == " + name);
    }

    private void endSection(String name) {
        String line = String.format("  [%s] %-44s %3d checks%s", sectionFail == 0 ? "PASS" : "FAIL", name,
                sectionPass + sectionFail, sectionFail == 0 ? "" : ", " + sectionFail + " failed");
        summary.add(line);
    }

    static int run(Path vectors, Path repoRoot) {
        SelfTest t = new SelfTest();
        System.out.println("EcoGrid Sentinel DMZ Gateway self-test (Java " + Runtime.version() + ")");
        Path tmp = null;
        try {
            tmp = Files.createTempDirectory("ecogrid-selftest");
            Topology topo = t.topology(repoRoot, tmp);
            t.golden(vectors, topo);
            t.guard();
            t.multiChannel();
            IngestPipelineFixture fx = t.pipeline(topo, tmp);
            t.resilience(topo, tmp, fx);
            t.walGroupCommit(tmp);
            t.reservations(topo);
            t.http(topo, tmp, repoRoot);
            t.production(topo, tmp);
        } catch (Exception e) {
            t.fail++;
            System.out.println("  ABORTED: " + e);
            e.printStackTrace(System.out);
        } finally {
            if (tmp != null) deleteTree(tmp);
        }
        System.out.println();
        System.out.println("  ---------------------------------------------------------------------");
        t.summary.forEach(System.out::println);
        System.out.println("  ---------------------------------------------------------------------");
        System.out.printf("  SELF-TEST %s: %d passed, %d failed%n", t.fail == 0 ? "PASSED" : "FAILED", t.pass, t.fail);
        return t.fail == 0 ? 0 : 1;
    }

    // ====================================================================================== 1. topology
    private Topology topology(Path root, Path tmp) throws Exception {
        String name = "XML SSOT + XSD validation";
        section(name);
        Path xml = root.resolve("5_database-sql-xml/xml/campus_microgrid.xml");
        Path xsd = root.resolve("5_database-sql-xml/xml/microgrid_schema.xsd");
        Topology topo = Topology.load(xml, xsd);
        check(topo.nodes().size() == 12, "12 nodes");
        double solar = 0, battery = 0, filt = 0;
        for (Topology.Node n : topo.nodes()) {
            switch (n.sector()) {
                case "SOLAR_BANK": solar += n.capacity(); break;
                case "BATTERY_VAULT": battery += n.capacity(); check(n.minSocPct() == 20.0 && n.maxDodPct() == 80.0, n.code() + " 20 % SoC floor / 80 % DoD"); break;
                default: filt += n.capacity(); break;
            }
        }
        check(solar == 540.0 && battery == 1000.0 && filt == 480.0, "capacities 540 kWp / 1000 kWh / 480 kW");
        Topology.Node f2 = topo.node(9);
        check("F2".equals(f2.code()) && f2.locked() && f2.maintenance(), "F2 = node 9, MAINTENANCE + LOTO locked");
        check(topo.zones().size() == 3 && topo.zones().get(1).ipv6Cidr().equals("fd00:ec0:2::/64"), "3 IEC 62443 zones, DMZ ULA");
        System.out.printf("    loaded %s: %d nodes, %d zones, schema-valid%n", xml.getFileName(), topo.nodes().size(), topo.zones().size());
        // negative: a duplicated numericId must be rejected by xs:unique
        String text = Files.readString(xml, StandardCharsets.UTF_8).replaceFirst("numericId=\"1\" ", "numericId=\"0\" ");
        Path bad = tmp.resolve("dup.xml");
        Files.writeString(bad, text, StandardCharsets.UTF_8);
        boolean rejected = false;
        try {
            Topology.load(bad, xsd);
        } catch (Exception e) {
            rejected = String.valueOf(e.getMessage()).contains("UniqueNodeNumericId") || e.getMessage() != null;
            System.out.println("    duplicate numericId rejected: " + firstLine(e.getMessage()));
        }
        check(rejected, "XSD rejects duplicated numericId");
        // negative: XXE / DOCTYPE must be refused
        Path xxe = tmp.resolve("xxe.xml");
        Files.writeString(xxe, "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY e SYSTEM \"file:///c:/windows/win.ini\">]><x>&e;</x>");
        boolean xxeRefused = false;
        try {
            Topology.load(xxe, xsd);
        } catch (Exception e) {
            xxeRefused = true;
        }
        check(xxeRefused, "DOCTYPE / external entity refused (XXE)");
        endSection(name);
        return topo;
    }

    // ====================================================================================== 2. golden vectors
    @SuppressWarnings("unchecked")
    private void golden(Path vectors, Topology topo) throws Exception {
        String name = "Golden vectors (shared/test_vectors.json)";
        section(name);
        Map<String, Object> doc = MiniJson.parseObject(Files.readString(vectors, StandardCharsets.UTF_8));
        Map<String, Object> keysJ = (Map<String, Object>) doc.get("keys");
        WireCodec.KeyRing keys = new WireCodec.KeyRing(MiniJson.unhex((String) keysJ.get("uplink_hex")),
                MiniJson.unhex((String) keysJ.get("downlink_hex")));
        Map<String, Object> nist = (Map<String, Object>) doc.get("nist");
        Map<String, Object> aes = (Map<String, Object>) nist.get("aes256_fips197");
        Cipher ecb = Cipher.getInstance("AES/ECB/NoPadding");
        ecb.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(MiniJson.unhex((String) aes.get("key_hex")), "AES"));
        check(MiniJson.hex(ecb.doFinal(MiniJson.unhex((String) aes.get("plaintext_hex")))).equals(aes.get("ciphertext_hex")),
                "FIPS-197 AES-256 known answer");
        Map<String, Object> g = (Map<String, Object>) nist.get("gcm_tc16");
        byte[] aad = MiniJson.unhex((String) g.get("aad_hex"));
        byte[] pt = MiniJson.unhex((String) g.get("plaintext_hex"));
        byte[] ct = WireCodec.gcmEncrypt(MiniJson.unhex((String) g.get("key_hex")), MiniJson.unhex((String) g.get("iv_hex")),
                aad, aad.length, pt, pt.length);
        String ctHex = MiniJson.hex(ct);
        check(ctHex.equals(g.get("ciphertext_hex").toString() + g.get("tag_hex")), "NIST GCM test case 16 ciphertext + tag");
        ct[ct.length - 1] ^= 1;
        check(WireCodec.gcmDecrypt(MiniJson.unhex((String) g.get("key_hex")), MiniJson.unhex((String) g.get("iv_hex")), aad,
                aad.length, ct, 0, ct.length) == null, "GCM rejects a flipped tag bit");
        Map<String, Object> crc = (Map<String, Object>) nist.get("crc32_check");
        byte[] ascii = crc.get("ascii").toString().getBytes(StandardCharsets.US_ASCII);
        check(String.format("%08x", WireCodec.crc32(ascii, 0, ascii.length)).equals(crc.get("crc_hex")), "CRC-32 check value");
        List<Object> lens = (List<Object>) doc.get("codebook_bit_lengths");
        int[] mine = WireCodec.codebookLengths();
        boolean same = lens.size() == mine.length;
        for (int i = 0; same && i < mine.length; i++) same = ((Number) lens.get(i)).intValue() == mine[i];
        check(same, "Huffman codebook_v1 bit lengths match");
        List<Object> books = (List<Object>) doc.get("codebooks");
        boolean sameBooks = books != null && books.size() == WireCodec.numCodebooks();
        for (int b = 0; sameBooks && b < books.size(); b++) {
            int[] mb = WireCodec.codebookLengths(b);
            List<Object> jb = (List<Object>) books.get(b);
            for (int i = 0; sameBooks && i < mb.length; i++) sameBooks = ((Number) jb.get(i)).intValue() == mb[i];
        }
        check(sameBooks, "v2.1 codebooks 0..3 bit lengths match Codebooks.java");
        System.out.println("    NIST AES-256 / GCM TC16 / CRC-32 / codebook: OK");

        int framePass = 0;
        List<Object> fv = (List<Object>) doc.get("frame_vectors");
        for (Object o : fv) {
            Map<String, Object> v = (Map<String, Object>) o;
            int before = sectionFail;
            String id = (String) v.get("id");
            Map<String, Object> in = (Map<String, Object>) v.get("input");
            int keyId = (int) MiniJson.num(in, "key_id", 1);
            if (Boolean.TRUE.equals(v.get("encode_check"))) {
                Map<String, Object> ee = (Map<String, Object>) v.get("expected_encode");
                byte[] payload;
                int len;
                int flags = (int) MiniJson.num(in, "flags", 0);
                int codebookId = 0;
                int minor = (int) MiniJson.num(in, "minor", WireCodec.PROTO_MINOR_V21);
                if ("diagnostic".equals(in.get("kind"))) {
                    payload = WireCodec.diagPayloads((int) MiniJson.num(in, "diag_id", 0), MiniJson.unhex((String) in.get("message_hex"))).get(0);
                    len = WireCodec.CIPHER_SLOT;
                } else if ("command".equals(in.get("kind"))) {
                    Map<String, Object> c = (Map<String, Object>) in.get("command");
                    payload = new WireCodec.DownlinkCommand((int) MiniJson.num(c, "opcode", 0), (int) MiniJson.num(c, "target_node", 0),
                            (int) MiniJson.num(c, "arg_x10", 0), (int) MiniJson.num(c, "operator_role", 0)).serialize();
                    len = WireCodec.DownlinkCommand.WIRE_LEN;
                } else {
                    int[] fields = ints((List<Object>) in.get("fields"));
                    int[] ref = in.get("reference_fields") == null ? null : ints((List<Object>) in.get("reference_fields"));
                    int profile = WireCodec.profileCodebook(topo.node((int) MiniJson.num(in, "node_id", 0)).sector());
                    WireCodec.Payload p = WireCodec.choosePayloadV21(profile, fields, MiniJson.num(in, "seq_nonce", 0), ref);
                    check(p.compressed() == Boolean.TRUE.equals(ee.get("compressed")), id + " compressed decision");
                    check(p.codebookId() == MiniJson.num(ee, "codebook_id", -1), id + " codebook id " + p.codebookId());
                    codebookId = p.codebookId();
                    payload = p.bytes();
                    len = p.len();
                    if (p.compressed()) flags |= WireCodec.FLAG_COMPRESSED;
                }
                check(len == MiniJson.num(ee, "payload_len", -1), id + " payload_len");
                check(MiniJson.hex(payload, 0, len).equals(ee.get("payload_hex")), id + " payload bytes");
                byte[] frame = WireCodec.sealFrame(keys.get(keyId), (int) MiniJson.num(in, "node_id", 0), keyId,
                        (int) MiniJson.num(in, "boot_epoch", 0), MiniJson.num(in, "seq_nonce", 0), MiniJson.num(in, "unix_ts", 0),
                        payload, len, flags, codebookId, minor);
                check(MiniJson.hex(frame).equals(ee.get("frame48_hex")), id + " sealed 48 B frame (AES-GCM + CRC)");
                if (ee.get("wire84_hex") != null) check(MiniJson.hex(WireCodec.fecEncode(frame)).equals(ee.get("wire84_hex")), id + " Hamming 84 B wire");
            }
            Map<String, Object> ed = (Map<String, Object>) v.get("expected_decode");
            Opened op = WireCodec.openWire(keys, MiniJson.unhex((String) v.get("rx_wire84_hex")));
            check(op.status.name().equals(ed.get("status")), id + " status " + op.status + " expected " + ed.get("status"));
            check(op.correctedBits == MiniJson.num(ed, "corrected_bits", 0), id + " corrected bits " + op.correctedBits);
            if (ed.containsKey("flags")) check(op.flags == MiniJson.num(ed, "flags", -1), id + " flags");
            if (ed.containsKey("node_id")) check(op.nodeId == MiniJson.num(ed, "node_id", -1), id + " node_id");
            if (ed.containsKey("boot_epoch")) check(op.bootEpoch == MiniJson.num(ed, "boot_epoch", -1), id + " boot_epoch");
            if (ed.containsKey("seq_nonce")) check(op.seq == MiniJson.num(ed, "seq_nonce", -1), id + " seq_nonce");
            if (ed.containsKey("key_id")) check(op.keyId == MiniJson.num(ed, "key_id", -1), id + " key_id");
            if (ed.containsKey("minor")) check(op.minor == MiniJson.num(ed, "minor", -1), id + " protocol minor");
            if (ed.containsKey("codebook_id")) check(op.codebookId == MiniJson.num(ed, "codebook_id", -1), id + " codebook id");
            if ("OK".equals(ed.get("status"))) check(op.isDiagFragment() == ed.containsKey("diag"), id + " diagnostic fragment detection");
            if (ed.containsKey("diag") && op.payload != null) {
                Map<String, Object> dg = (Map<String, Object>) ed.get("diag");
                check(((op.payload[1] >> 4) & 0x0F) == MiniJson.num(dg, "index", -1) && (op.payload[1] & 0x0F) == MiniJson.num(dg, "count", -1)
                        && (op.payload[2] & 0xFF) == MiniJson.num(dg, "diag_id", -1)
                        && MiniJson.hex(op.payload, 3, WireCodec.DIAG_DATA_BYTES).equals(dg.get("data_hex")), id + " diagnostic fragment fields");
            }
            if (ed.containsKey("payload_hex") && op.payload != null) {
                check(MiniJson.hex(op.payload, 0, op.payloadLen).equals(ed.get("payload_hex")), id + " decrypted payload");
            }
            if (ed.containsKey("fields") && op.payload != null) {
                int[] got;
                if (op.isCompressed()) {
                    int[] d = WireCodec.huffmanDecode(op.codebookId, op.payload, op.payloadLen);
                    int[] ref = ints((List<Object>) in.get("reference_fields"));
                    got = new int[WireCodec.NUM_FIELDS];
                    for (int i = 0; d != null && i < got.length; i++) got[i] = WireCodec.wrap16(ref[i] + d[i]);
                    check(d != null, id + " Huffman decode");
                } else {
                    got = WireCodec.fieldsFromRaw(op.payload);
                }
                int[] exp = ints((List<Object>) ed.get("fields"));
                check(java.util.Arrays.equals(got, exp), id + " fields " + java.util.Arrays.toString(got));
            }
            String sis = "";
            if (v.get("sis") != null && op.payload != null) {
                Map<String, Object> s = (Map<String, Object>) v.get("sis");
                WireCodec.DownlinkCommand cmd = WireCodec.DownlinkCommand.parse(op.payload);
                Topology.Node n = topo.node(cmd.target());
                WireCodec.SisVerdict verdict = WireCodec.evaluateEdgeSis(cmd, n.locked(), n.maintenance(),
                        MiniJson.dbl(s, "current_temp_c", 25), n.sector(), n.minSocPct(), n.maxTempC());
                check(verdict.name().equals(s.get("expected_verdict")), id + " Edge SIS " + verdict);
                sis = " / SIS " + verdict;
            }
            boolean ok = sectionFail == before;
            if (ok) framePass++;
            System.out.printf("    [%s] %s %-28s -> %s%s%n", ok ? "PASS" : "FAIL", id, v.get("name"), op.status, sis);
        }
        check(framePass == fv.size() && fv.size() >= 15, framePass + "/" + fv.size() + " frame vectors");
        int entPass = 0;
        for (Object o : (List<Object>) doc.get("entropy_vectors")) {
            Map<String, Object> e = (Map<String, Object>) o;
            List<Integer> syms = new ArrayList<>();
            for (Object s : (List<Object>) e.get("symbols")) syms.add(((Number) s).intValue());
            EntropyMonitor.Result r = EntropyMonitor.ofSymbols(syms);
            boolean ok = Math.abs(r.hMm() - MiniJson.dbl(e, "expected_h_mm", -9)) < 1e-3
                    && r.kHat() == MiniJson.num(e, "expected_k_hat", -1) && r.classification().equals(e.get("expected_class"));
            check(ok, "entropy vector " + e.get("name"));
            if (ok) entPass++;
            System.out.printf("    [%s] entropy %-16s H_MM=%.4f k=%d %s%n", ok ? "PASS" : "FAIL", e.get("name"), r.hMm(), r.kHat(), r.classification());
        }
        System.out.printf("    frame vectors %d/10, entropy vectors %d/3%n", framePass, entPass);
        endSection(name);
    }

    // ====================================================================================== 3b. multi-channel entropy
    private void multiChannel() {
        String name = "Stage 3 multi-channel residual entropy (v2.1)";
        section(name);
        java.util.Random r = new java.util.Random(1010);
        // (a) temperature plausible, current fuzzed: the v2.0 temperature-only detector misses it, POWER catches it
        EntropyMonitor m = new EntropyMonitor(12), legacy = new EntropyMonitor(12);
        EntropyMonitor.MultiResult mr = null;
        for (int i = 0; i < 300; i++) {
            int temp = 410 + (int) Math.round(r.nextGaussian() * 1.2);
            int[] f = {4000 + (int) Math.round(r.nextGaussian() * 3), r.nextInt(6000) - 3000, temp, 812, 0};
            mr = m.updateChannels(2, "SOLAR_BANK", f);
            legacy.update(2, temp);
        }
        check(!legacy.current(2).anomalous(), "temperature-only detector misses the current fuzzing (" + legacy.current(2).classification() + ")");
        check(mr.overall().classification().equals("ANOMALY_FUZZING_SPOOF") && mr.trigger() == EntropyMonitor.Channel.POWER,
                "multi-channel: current fuzzing -> ANOMALY_FUZZING_SPOOF on POWER (H_MM=" + fmt(mr.overall().hMm()) + ")");
        // (b) steady temperature next to a live, noisy power reading: no longer a stuck false alarm
        EntropyMonitor m2 = new EntropyMonitor(12);
        for (int i = 0; i < 300; i++) {
            mr = m2.updateChannels(5, "BATTERY_VAULT", new int[] {4000 + (int) Math.round(r.nextGaussian() * 3),
                    1440 + (int) Math.round(r.nextGaussian() * 4), 302, 7400 + i / 10, 0});
        }
        check(mr.channels().get(EntropyMonitor.Channel.TEMP).classification().equals("ANOMALY_STUCK_REPLAY") && !mr.anomalous(),
                "steady temperature with live power -> " + mr.overall().classification() + " (no false STUCK alarm)");
        check(!mr.channels().get(EntropyMonitor.Channel.SOC).anomalous(),
                "battery SoC charging ramp: 2nd-order residual stays " + mr.channels().get(EntropyMonitor.Channel.SOC).classification());
        // (c) frozen snapshot of every field (cloned RTU replaying re-signed values) -> STUCK
        EntropyMonitor m3 = new EntropyMonitor(12);
        for (int i = 0; i < 100; i++) mr = m3.updateChannels(9, "FILTRATION_BAY", new int[] {4000, 1700, 330, 240, 152});
        check(mr.overall().classification().equals("ANOMALY_STUCK_REPLAY"), "frozen snapshot on every channel -> ANOMALY_STUCK_REPLAY");
        // (d) SoC fuzzing on an otherwise healthy battery node -> SOC channel
        EntropyMonitor m4 = new EntropyMonitor(12);
        for (int i = 0; i < 300; i++) {
            mr = m4.updateChannels(6, "BATTERY_VAULT", new int[] {4000 + (int) Math.round(r.nextGaussian() * 3),
                    1440 + (int) Math.round(r.nextGaussian() * 4), 302 + (int) Math.round(r.nextGaussian()), r.nextInt(1000), 0});
        }
        check(mr.anomalous() && mr.trigger() == EntropyMonitor.Channel.SOC, "SoC fuzzing -> " + mr.overall().classification() + " on " + mr.trigger());
        System.out.println("    channels by sector: SOLAR {TEMP, POWER, IRRADIANCE}, BATTERY {TEMP, POWER, SOC}, FILTRATION {TEMP, POWER, PM25, TDS}");
        endSection(name);
    }

    // ====================================================================================== 3. guard
    private void guard() {
        String name = "Stage 1 pre-auth guard";
        section(name);
        PreAuthGuard g = new PreAuthGuard();
        long t0 = 1_000_000_000L;
        int ok = 0;
        for (int i = 0; i < 1000; i++) if (g.admit("10.6.6.6:666", t0)) ok++;
        check(ok == 150, "burst of 1000 msgs in 0 s: exactly 150 admitted (got " + ok + ")");
        int later = 0;
        for (int i = 0; i < 200; i++) if (g.admit("10.6.6.6:666", t0 + 1_000_000_000L)) later++;
        check(later == 100, "1 s later: refilled 100 tokens (got " + later + ")");
        check(g.admit("10.0.1.12:40001", t0), "other RTUs unaffected by the flood");
        check(g.commitReplay(4, 7, 100) == PreAuthGuard.ReplayVerdict.FRESH, "seq 100 fresh");
        check(g.checkReplay(4, 7, 100) == PreAuthGuard.ReplayVerdict.DUPLICATE, "seq 100 again = DUPLICATE");
        check(g.commitReplay(4, 7, 98) == PreAuthGuard.ReplayVerdict.FRESH, "seq 98 (reordered, inside window) accepted once");
        check(g.checkReplay(4, 7, 98) == PreAuthGuard.ReplayVerdict.DUPLICATE, "seq 98 replay = DUPLICATE");
        check(g.checkReplay(4, 7, 30) == PreAuthGuard.ReplayVerdict.TOO_OLD, "seq 30 (70 behind) = TOO_OLD");
        check(g.commitReplay(4, 8, 1) == PreAuthGuard.ReplayVerdict.FRESH, "reboot to epoch 8 accepted from seq 1");
        check(g.checkReplay(4, 7, 101) == PreAuthGuard.ReplayVerdict.STALE_EPOCH, "old epoch 7 now STALE_EPOCH");
        // v2.1 tiers: port rotation is capped per source IP; the per-IP flooder does not drain the global bucket
        PreAuthGuard t = new PreAuthGuard();
        long t1 = 5_000_000_000L;
        int rotated = 0;
        for (int port = 1; port <= 100; port++) {
            for (int i = 0; i < 150; i++) if (t.admit("10.6.6.7:" + port, t1)) rotated++;
        }
        check(rotated == 1500, "port rotation (100 ports x 150): source-IP bucket admits exactly 1,500 (got " + rotated + ")");
        check(t.admitTier("10.6.6.7:101", t1) == PreAuthGuard.Tier.SOURCE_IP, "101st port of the same IP dropped at the SOURCE_IP tier");
        int others = 0;
        for (int h = 1; h <= 20; h++) if (t.admit("10.0.1." + h + ":40000", t1)) others++;
        check(others == 20, "20 other source IPs still admitted: the flooder did not drain the global bucket (" + others + "/20)");
        PreAuthGuard gl = new PreAuthGuard(PreAuthGuard.Limits.defaults());
        int glOk = 0;
        for (int h = 0; h < 400; h++) for (int i = 0; i < 10; i++) if (gl.admit("10.9." + (h / 250) + "." + (h % 250) + ":7", t1)) glOk++;
        check(glOk == 3000 && gl.admitTier("10.9.9.9:7", t1) == PreAuthGuard.Tier.GLOBAL,
                "400 IPs x 10 msgs: global bucket admits exactly its 3,000 burst, then drops at the GLOBAL tier (" + glOk + ")");
        check(PreAuthGuard.hostOf("fd00:ec0:1::11:40000").equals("fd00:ec0:1::11") && PreAuthGuard.hostOf("[fd00::1]:5").equals("fd00::1")
                && PreAuthGuard.hostOf("10.0.1.11:40000").equals("10.0.1.11"), "IPv4 / IPv6 source host extraction");
        int nodeOk = 0;
        for (int i = 0; i < 400; i++) if (t.admitNode(3, t1)) nodeOk++;
        check(nodeOk == 150 && t.admitNode(4, t1), "authenticated per-node bucket: node 3 capped at its 150 burst, node 4 unaffected");
        System.out.println("    tiers endpoint 100/150 -> source IP 1000/1500 -> global 2000/3000; per-node 100/150 after GCM: OK");
        System.out.println("    token bucket 100/s burst 150, 64-slot window per (node, boot_epoch): OK");
        endSection(name);
    }

    // ====================================================================================== 4. pipeline
    /** Builds wire frames exactly like the C++ RTU: key frame every 8, Huffman deltas otherwise. */
    static final class SimRtu {
        final byte[] key;
        final int node;
        final int epoch;
        long seq;
        int[] keyFields;
        final List<byte[]> sentFrames = new ArrayList<>();

        SimRtu(byte[] key, int node, int epoch, long firstSeq) {
            this.key = key;
            this.node = node;
            this.epoch = epoch;
            this.seq = firstSeq;
        }

        byte[] frame(int[] fields, int extraFlags) {
            WireCodec.Payload p = WireCodec.choosePayloadV21(Codebooks.PROFILE[node / 4], fields, seq,
                    seq % WireCodec.KEYFRAME_INTERVAL == 0 ? null : keyFields);
            if (seq % WireCodec.KEYFRAME_INTERVAL == 0) keyFields = fields.clone();
            int flags = extraFlags | (p.compressed() ? WireCodec.FLAG_COMPRESSED : 0);
            byte[] f = WireCodec.sealFrame(key, node, WireCodec.KEY_ID_UPLINK, epoch, seq, 1_797_380_000L + seq, p.bytes(), p.len(), flags,
                    p.codebookId(), WireCodec.PROTO_MINOR_V21);
            seq++;
            sentFrames.add(f);
            return f;
        }

        byte[] wire(int[] fields, int extraFlags) { return WireCodec.fecEncode(frame(fields, extraFlags)); }
    }

    static final class IngestPipelineFixture {
        IngestPipeline pipeline;
        WireCodec.KeyRing keys;
    }

    private IngestPipelineFixture pipeline(Topology topo, Path tmp) throws Exception {
        String name = "Stages 1-3 ingest pipeline";
        section(name);
        WireCodec.KeyRing keys = new WireCodec.KeyRing(WireCodec.demoKey(true), WireCodec.demoKey(false));
        CircuitBreakerAndWal res = new CircuitBreakerAndWal(tmp.resolve("wal-pipe"));
        IngestPipeline p = new IngestPipeline(topo, keys, new PreAuthGuard(), new EntropyMonitor(12), res);
        AtomicReference<WireCodec.Ack> lastAck = new AtomicReference<>();
        p.onAck((o, a) -> lastAck.set(a));
        Random rnd = new Random(62443);

        // normal solar telemetry with a realistic random walk -> NORMAL entropy, mostly Huffman-compressed
        SimRtu s1 = new SimRtu(keys.uplink(), 0, 5, 0);
        int temp = 420;
        int okCount = 0;
        for (int i = 0; i < 100; i++) {
            temp += rnd.nextInt(7) - 3;
            int[] f = {6100 + rnd.nextInt(9) - 4, 1600 + rnd.nextInt(9) - 4, temp, 850 + rnd.nextInt(5) - 2, 0};
            if (p.process(s1.wire(f, 0), 84, "10.0.1.11:40000") == IngestPipeline.Outcome.ACCEPTED) okCount++;
        }
        check(okCount == 100, "100/100 clean S1 frames accepted");
        check(p.compressedFrames.get() >= 80, "delta frames Huffman-compressed (" + p.compressedFrames.get() + "/100)");
        check("NORMAL".equals(p.nodes[0].entropyClass), "S1 entropy NORMAL (H_MM=" + fmt(p.nodes[0].entropyHmm) + ")");
        double meanPayload = p.payloadBytes.get() / 100.0;
        System.out.printf("    S1: 100 accepted, %d compressed, mean payload %.2f B (raw 10 B), H_MM=%.3f %s%n",
                p.compressedFrames.get(), meanPayload, p.nodes[0].entropyHmm, p.nodes[0].entropyClass);

        // Hamming(7,4): one flipped bit in each of 30 codewords is repaired
        int[] f0 = {6105, 1601, temp, 851, 0};
        byte[] wire = s1.wire(f0, 0);
        byte[] noisy = wire.clone();
        for (int cw = 0; cw < 30; cw++) flipBit(noisy, WireCodec.codewordBit(cw, rnd.nextInt(7)));
        long repBefore = p.fecBitsRepaired.get();
        check(p.process(noisy, 84, "10.0.1.11:40000") == IngestPipeline.Outcome.ACCEPTED, "30 single-bit errors repaired, frame accepted");
        check(p.fecBitsRepaired.get() - repBefore == 30, "30 bits counted as repaired");
        // replay of that same (repaired) frame
        check(p.process(wire, 84, "10.0.1.11:40000") == IngestPipeline.Outcome.REPLAY, "verbatim replay rejected by anti-replay");
        // burst: 2 errors in one codeword -> miscorrection -> CRC-32 catches it
        byte[] burst = s1.wire(f0, 0);
        flipBit(burst, WireCodec.codewordBit(20, 0));
        flipBit(burst, WireCodec.codewordBit(20, 3));
        check(p.process(burst, 84, "10.0.1.11:40000") == IngestPipeline.Outcome.CRC, "2-bit burst in one codeword -> CRC-32 reject");
        // MITM: ciphertext bit flipped, CRC recomputed -> GCM tag rejects
        byte[] fr = s1.frame(f0, 0);
        fr[20] ^= 1;
        WireCodec.put32(fr, 44, WireCodec.crc32(fr, 0, 44));
        check(p.process(WireCodec.fecEncode(fr), 84, "10.0.1.11:40000") == IngestPipeline.Outcome.GCM, "tampered ciphertext with valid CRC -> GCM reject");
        // forged header: node_id 200
        byte[] forged = s1.frame(f0, 0);
        forged[3] = (byte) 200;
        WireCodec.put32(forged, 44, WireCodec.crc32(forged, 0, 44));
        check(p.process(WireCodec.fecEncode(forged), 84, "10.0.1.11:40000") == IngestPipeline.Outcome.HEADER, "node_id 200 -> header reject");
        // downlink key used on the uplink port (key confusion)
        byte[] cmdFrame = WireCodec.sealFrame(keys.downlink(), 4, WireCodec.KEY_ID_DOWNLINK, 1, 9, 1_797_380_000L,
                new byte[] {2, 4, 0, (byte) 150, 2}, 5, WireCodec.FLAG_CMD_FRAME);
        check(p.process(WireCodec.fecEncode(cmdFrame), 84, "10.0.1.11:40000") == IngestPipeline.Outcome.HEADER, "downlink-keyed frame on uplink rejected");
        check(p.process(new byte[60], 60, "10.0.1.11:40000") == IngestPipeline.Outcome.MALFORMED, "60 B datagram rejected");

        // stuck / replayed sensor on S2: constant temperature -> H_MM ~ 0
        SimRtu s2 = new SimRtu(keys.uplink(), 1, 5, 0);
        for (int i = 0; i < 80; i++) p.process(s2.wire(new int[] {6080, 1590, 400, 840, 0}, 0), 84, "10.0.1.12:40000");
        check("ANOMALY_STUCK_REPLAY".equals(p.nodes[1].entropyClass), "S2 stuck sensor -> ANOMALY_STUCK_REPLAY (H_MM=" + fmt(p.nodes[1].entropyHmm) + ")");
        // fuzzing / spoofed values on S3 (valid crypto, absurd physics) -> H_MM > 5
        SimRtu s3 = new SimRtu(keys.uplink(), 2, 5, 0);
        for (int i = 0; i < 120; i++) {
            p.process(s3.wire(new int[] {rnd.nextInt(7000), rnd.nextInt(3000), -400 + rnd.nextInt(1600), rnd.nextInt(1100), 0}, 0), 84, "10.0.1.13:40000");
        }
        check("ANOMALY_FUZZING_SPOOF".equals(p.nodes[2].entropyClass), "S3 fuzzing -> ANOMALY_FUZZING_SPOOF (H_MM=" + fmt(p.nodes[2].entropyHmm) + ")");
        System.out.printf("    entropy: S1 %.3f %s | S2 %.3f %s | S3 %.3f %s%n", p.nodes[0].entropyHmm, p.nodes[0].entropyClass,
                p.nodes[1].entropyHmm, p.nodes[1].entropyClass, p.nodes[2].entropyHmm, p.nodes[2].entropyClass);

        // flood from a rogue source: 1,000 replayed frames at once
        long rl = p.rateLimited.get();
        long rp = p.replayRejected.get();
        for (int i = 0; i < 1000; i++) p.process(wire, 84, "10.0.1.66:6666");
        check(p.rateLimited.get() - rl >= 800, "flood: >= 800 of 1000 dropped by the token bucket before any crypto (" + (p.rateLimited.get() - rl) + ")");
        check(p.replayRejected.get() - rp >= 100, "flood: admitted burst rejected as replays");
        check(p.accepted.get() == 101 + 80 + 120, "no flood frame reached the database queue");

        // signed ACK from the RTU (F2 LOTO rejection) is routed to the command bus, not stored
        SimRtu f2 = new SimRtu(keys.uplink(), 9, 5, 500);
        byte[] ackPayload = {(byte) 0xAC, 1, 9, 1, 0, 0, 0, 42};
        byte[] ack = WireCodec.sealFrame(keys.uplink(), 9, 1, 5, f2.seq, 1_797_380_000L, ackPayload, 8,
                WireCodec.FLAG_CMD_FRAME | WireCodec.FLAG_INTERLOCK_VIOLATION);
        check(p.process(WireCodec.fecEncode(ack), 84, "10.0.1.32:40000") == IngestPipeline.Outcome.ACK, "ACK frame routed to command bus");
        check(lastAck.get() != null && lastAck.get().verdict() == WireCodec.SisVerdict.REJECT_MAINTENANCE_LOTO && lastAck.get().commandSeq() == 42,
                "ACK carries REJECT_MAINTENANCE_LOTO for command 42");

        // v2.1: a 60-bit RF burst of adjacent wire bits is spread over 60 codewords by the 96 x 7 interleaver
        long accBefore = p.accepted.get();
        SimRtu f1 = new SimRtu(keys.uplink(), 8, 5, 0);
        byte[] bw = f1.wire(new int[] {4001, 1125, 349, 241, 151}, 0);
        for (int b = 200; b < 260; b++) flipBit(bw, b);
        long rb = p.fecBitsRepaired.get();
        check(p.process(bw, 84, "10.0.1.31:40000") == IngestPipeline.Outcome.ACCEPTED && p.fecBitsRepaired.get() - rb == 60,
                "60-bit RF burst repaired by the interleaver, frame accepted");
        byte[] v20 = WireCodec.fecEncode(WireCodec.fromFrame48(f1.sentFrames.get(0)).frame48, 1);
        flipBit(v20, 200); flipBit(v20, 201); flipBit(v20, 202);
        check(WireCodec.openWire(keys, v20).status == WireCodec.Status.CRC32_MISMATCH, "same burst without interleaving (depth 1) is not repairable");
        // v2.1: battery deltas coded with the trained BATTERY_VAULT codebook (key_id[7:4] = 2)
        SimRtu b3 = new SimRtu(keys.uplink(), 6, 5, 0);
        p.process(b3.wire(new int[] {7408, 568, 302, 812, 0}, 0), 84, "10.0.1.23:40000");
        long cb2 = p.codebookFrames[2].get();
        check(p.process(b3.wire(new int[] {7408, 568, 302, 813, 0}, 0), 84, "10.0.1.23:40000") == IngestPipeline.Outcome.ACCEPTED
                && p.codebookFrames[2].get() == cb2 + 1 && p.nodes[6].fields[3] == 813, "B3 delta frame decoded with profile codebook 2");
        // v2.1: diagnostic message in 3 authenticated fragments, delivered out of order, reassembled once
        List<byte[]> frags = WireCodec.diagPayloads(7, "B3 SIS: SoC floor 20% hold".getBytes(StandardCharsets.US_ASCII));
        int[] order = {2, 0, 1};
        IngestPipeline.Outcome last = null;
        for (int k : order) {
            byte[] df = WireCodec.sealFrame(keys.uplink(), 6, 1, 5, b3.seq + k, 1_797_380_500L, frags.get(k), 12, 0);
            last = p.process(WireCodec.fecEncode(df), 84, "10.0.1.23:40000");
        }
        b3.seq += 3;
        List<Map<String, Object>> diags = p.diagnostics.recent(1);
        check(last == IngestPipeline.Outcome.DIAG && p.diagMessages.get() == 1 && !diags.isEmpty()
                && "B3 SIS: SoC floor 20% hold".equals(diags.get(0).get("text")), "26-byte RTU diagnostic reassembled from 3 out-of-order fragments");
        byte[] dupe = WireCodec.sealFrame(keys.uplink(), 6, 1, 5, b3.seq - 3, 1_797_380_500L, frags.get(0), 12, 0);
        check(p.process(WireCodec.fecEncode(dupe), 84, "10.0.1.23:40000") == IngestPipeline.Outcome.REPLAY && p.diagMessages.get() == 1,
                "replayed diagnostic fragment rejected by anti-replay");
        // v2.1: unknown codebook id and unsupported minor version are header rejects
        byte[] badBook = WireCodec.sealFrame(keys.uplink(), 6, 1, 5, b3.seq++, 1_797_380_600L, new byte[] {1, 2, 3}, 3,
                WireCodec.FLAG_COMPRESSED, 9, WireCodec.PROTO_MINOR_V21);
        check(p.process(WireCodec.fecEncode(badBook), 84, "10.0.1.23:40000") == IngestPipeline.Outcome.HEADER, "codebook id 9 -> header reject");
        byte[] badMinor = WireCodec.sealFrame(keys.uplink(), 6, 1, 5, b3.seq++, 1_797_380_600L, new byte[10], 10, 0, 0, 3);
        check(p.process(WireCodec.fecEncode(badMinor), 84, "10.0.1.23:40000") == IngestPipeline.Outcome.HEADER, "protocol minor 3 -> header reject");
        byte[] book1OnMinor1 = WireCodec.sealFrame(keys.uplink(), 6, 1, 5, b3.seq++, 1_797_380_600L, new byte[] {1, 2, 3}, 3,
                WireCodec.FLAG_COMPRESSED, 1, WireCodec.CODEC_VER_1);
        check(p.process(WireCodec.fecEncode(book1OnMinor1), 84, "10.0.1.23:40000") == IngestPipeline.Outcome.HEADER,
                "codebook nibble on a minor-1 (v2.0) frame -> header reject");
        check(p.accepted.get() - accBefore == 3, "v2.1 checks: exactly 3 telemetry frames accepted");
        // v2.1: an authenticated key holder (node S4, fresh seqs) flooding from many source ports is stopped by the
        // per-node bucket after GCM, before the WAL; other nodes keep flowing
        SimRtu s4 = new SimRtu(keys.uplink(), 3, 5, 0);
        long nrl = p.nodeRateLimited.get(), acc4 = p.accepted.get();
        int floodOk = 0;
        for (int i = 0; i < 400; i++) {
            if (p.process(s4.wire(new int[] {6000 + (i % 7), 1500, 400 + (i % 5), 800, 0}, 0), 84, "10.0.1.14:" + (41000 + i))
                    == IngestPipeline.Outcome.ACCEPTED) floodOk++;
        }
        long dropped4 = p.nodeRateLimited.get() - nrl;   // burst 150 + refill at 100/s during the loop's wall time
        check(dropped4 >= 200 && floodOk >= 150 && floodOk <= 200, "key-holder flood: per-node bucket admits " + floodOk + " of 400, drops "
                + (p.nodeRateLimited.get() - nrl) + " after GCM");
        check(p.accepted.get() - acc4 == floodOk, "dropped key-holder frames never reached the DB queue");
        long anomalies = p.anomalies.total.get();
        System.out.printf("    rejected: CRC %d, GCM %d, header %d, replay %d, rate-limited %d, malformed %d; anomalies raised %d%n",
                p.crcRejected.get(), p.gcmRejected.get(), p.headerRejected.get(), p.replayRejected.get(), p.rateLimited.get(),
                p.malformedLength.get(), anomalies);
        check(res.ringSize() == p.accepted.get(), "every accepted frame queued for the DB (" + res.ringSize() + ")");
        res.close();
        endSection(name);
        IngestPipelineFixture fx = new IngestPipelineFixture();
        fx.pipeline = p;
        fx.keys = keys;
        return fx;
    }

    // ====================================================================================== 5b. WAL group commit (v2.1)
    private void walGroupCommit(Path tmp) throws Exception {
        String name = "WAL group commit (64 records or 10 ms)";
        section(name);
        Random rnd = new Random(11);
        java.util.function.Supplier<byte[]> frame = () -> {
            byte[] f = new byte[48];
            rnd.nextBytes(f);
            return f;
        };
        // baseline: the v2.0 behaviour, one synchronous append + fsync per spilled frame
        CircuitBreakerAndWal.DiskWal base = new CircuitBreakerAndWal.DiskWal(tmp.resolve("wal-gc-base"));
        int nBase = 200;
        long t0 = System.nanoTime();
        for (int i = 0; i < nBase; i++) base.append(List.of(frame.get()));
        double baseMs = (System.nanoTime() - t0) / 1e6;
        long baseFsyncs = base.fsyncs();
        base.close();

        CircuitBreakerAndWal.DiskWal wal = new CircuitBreakerAndWal.DiskWal(tmp.resolve("wal-gc"));
        int n = 5000;
        List<byte[]> sent = new ArrayList<>(n);
        t0 = System.nanoTime();
        for (int i = 0; i < n; i++) {
            byte[] f = frame.get();
            sent.add(f);
            wal.enqueue(f);
        }
        double enqueueMs = (System.nanoTime() - t0) / 1e6;
        long deadline = System.currentTimeMillis() + 3000;
        while ((wal.staged() > 0 || wal.pending() < n) && System.currentTimeMillis() < deadline) Thread.sleep(1);
        double groupMs = (System.nanoTime() - t0) / 1e6;
        check(wal.pending() == n && wal.staged() == 0, n + " staged frames committed by the group committer (" + wal.pending() + ")");
        double perFsync = (double) n / wal.fsyncs();
        check(wal.fsyncs() <= n / 8, "group commit: " + wal.fsyncs() + " fsyncs for " + n + " frames ("
                + String.format("%.1f", perFsync) + " records/fsync; v2.0 baseline 1.0)");
        check(baseFsyncs == nBase, "baseline per-frame append = 1 fsync per frame (" + baseFsyncs + ")");
        CircuitBreakerAndWal.DiskWal.ReadBatch rb = wal.read(n + 10);
        boolean inOrder = rb.frames().size() == n && rb.corrupt() == 0;
        for (int i = 0; inOrder && i < n; i++) inOrder = java.util.Arrays.equals(rb.frames().get(i), sent.get(i));
        check(inOrder, "all " + n + " frames read back intact (CRC-32) and in arrival order");
        System.out.printf("    per-frame fsync: %.3f ms/frame (%d frames, %.0f ms); group commit: %.3f ms/frame "
                + "(%d frames, %.0f ms incl. drain, enqueue %.1f ms), max group %d, x%.0f fewer fsyncs%n",
                baseMs / nBase, nBase, baseMs, groupMs / n, n, groupMs, enqueueMs, wal.maxGroup(), perFsync);
        wal.commit(rb);

        // latency bound: a single overflow frame is durable within the 10 ms window (+ scheduler slack)
        long before = wal.pending();
        t0 = System.nanoTime();
        wal.enqueue(frame.get());
        while (wal.pending() == before && System.nanoTime() - t0 < 1_000_000_000L) Thread.sleep(0, 200_000);
        double latMs = (System.nanoTime() - t0) / 1e6;
        check(wal.pending() == before + 1 && latMs < 60, String.format("lone frame committed by the 10 ms timer after %.1f ms", latMs));

        // ordering: a bulk spill (breaker OPEN) drains the stage first, in one fsync
        byte[] a = frame.get();
        byte[] b = frame.get();
        long fs = wal.fsyncs();
        wal.enqueue(a);
        wal.append(List.of(b));
        CircuitBreakerAndWal.DiskWal.ReadBatch rb2 = wal.read(10);
        int k = rb2.frames().size();
        check(k >= 2 && java.util.Arrays.equals(rb2.frames().get(k - 2), a) && java.util.Arrays.equals(rb2.frames().get(k - 1), b)
                && wal.fsyncs() - fs <= 2, "bulk append commits the staged frame first (order preserved)");
        wal.commit(rb2);

        // graceful stop: close() commits what is staged; a restart finds it
        for (int i = 0; i < 5; i++) wal.enqueue(frame.get());
        wal.close();
        CircuitBreakerAndWal.DiskWal again = new CircuitBreakerAndWal.DiskWal(tmp.resolve("wal-gc"));
        check(again.pending() == 5, "close() commits staged frames; restart sees " + again.pending() + " pending");
        again.close();
        endSection(name);
    }

    // ====================================================================================== 5. resilience
    private void resilience(Topology topo, Path tmp, IngestPipelineFixture fx) throws Exception {
        String name = "Stage 4 breaker + WAL + 70/30 drain";
        section(name);
        Path walDir = tmp.resolve("wal-res");
        InMemoryRepository db = new InMemoryRepository(topo);
        CircuitBreakerAndWal.CircuitBreaker br = new CircuitBreakerAndWal.CircuitBreaker(5, 300);
        CircuitBreakerAndWal res = new CircuitBreakerAndWal(walDir, 64, 32, br);
        IngestPipeline p = new IngestPipeline(topo, fx.keys, new PreAuthGuard(), new EntropyMonitor(12), res);
        res.attach(db, p::decodeForReplay);
        List<SimRtu> rtus = new ArrayList<>();
        for (int n = 0; n < 8; n++) rtus.add(new SimRtu(fx.keys.uplink(), n, 11, 0));
        Random rnd = new Random(7);
        int[] counter = {0};
        Runnable feedOne = () -> {
            SimRtu r = rtus.get(counter[0] % rtus.size());
            int flags = counter[0] % 5 == 0 ? WireCodec.FLAG_CRITICAL : 0;
            int[] f = {6000 + rnd.nextInt(20), 1500 + rnd.nextInt(20), 400 + rnd.nextInt(10), 800 + rnd.nextInt(10), 100};
            p.process(r.wire(f, flags), 84, "10.0.1." + (11 + r.node) + ":40000");
            counter[0]++;
        };

        for (int i = 0; i < 40; i++) feedOne.run();
        while (res.ringSize() > 0) res.flushOnce();
        check(db.size() == 40 && br.state() == CircuitBreakerAndWal.State.CLOSED, "40 frames written while CLOSED");

        db.setBlackout(true);                                    // Chaos #4
        for (int i = 0; i < 100; i++) feedOne.run();
        check(res.spilled.get() == 36, "ring (64) overflow spilled 36 frames to the WAL");
        for (int i = 0; i < 5; i++) res.flushOnce();
        check(br.state() == CircuitBreakerAndWal.State.OPEN, "5 consecutive DB failures -> OPEN");
        check(res.ringSize() == 0 && res.wal().pending() == 100, "OPEN: everything durable in the WAL (" + res.wal().pending() + ")");
        for (int i = 0; i < 20; i++) feedOne.run();
        res.flushOnce();
        check(res.wal().pending() == 120 && res.ringSize() == 0, "frames arriving while OPEN go straight to the WAL");
        Thread.sleep(350);
        res.flushOnce();                                          // HALF_OPEN probe fails
        check(br.state() == CircuitBreakerAndWal.State.OPEN && br.opens() == 2, "HALF_OPEN probe fails -> OPEN again");

        db.setBlackout(false);
        Thread.sleep(350);
        int probe = res.flushOnce();
        check(probe == 16 && br.state() == CircuitBreakerAndWal.State.CLOSED, "HALF_OPEN probe of 16 frames succeeds -> CLOSED");
        String trans = String.join(" | ", br.transitions());
        check(trans.contains("CLOSED->OPEN") && trans.contains("OPEN->HALF_OPEN") && trans.contains("HALF_OPEN->CLOSED"), "transition log complete");
        System.out.println("    breaker: " + trans.replaceAll("\\d{13} ", ""));
        CircuitBreakerAndWal.DiskWal.Position walStart = new CircuitBreakerAndWal.DiskWal.Position(1, 0);
        long pendingBefore = res.wal().pending();
        res.close();                                              // gateway process dies

        // crash artefacts: a torn record at the tail + an offset file that lags behind the DB commit
        Path seg;
        try (Stream<Path> s = Files.list(walDir.resolve("."))) {
            seg = s.filter(x -> x.getFileName().toString().endsWith(".seg")).max(Comparator.naturalOrder()).orElseThrow();
        }
        Files.write(seg, new byte[] {0, 0, 0, 48, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, StandardOpenOption.APPEND);
        Files.writeString(walDir.resolve("wal.offset"), walStart.segment() + " " + walStart.offset() + "\n");

        CircuitBreakerAndWal res2 = new CircuitBreakerAndWal(walDir, 64, 32, new CircuitBreakerAndWal.CircuitBreaker(5, 300));
        res2.attach(db, p::decodeForReplay);
        check(res2.wal().truncatedBytes() == 20, "torn 20 B tail record detected and truncated on restart");
        check(res2.wal().pending() == pendingBefore + 16, "restart replays from the lagging offset (" + res2.wal().pending() + " pending)");
        System.out.printf("    restart: %d frames pending in WAL, %d torn bytes truncated%n", res2.wal().pending(), res2.wal().truncatedBytes());

        // live traffic resumes while the backlog drains: first batch is 70 % live / 30 % WAL
        for (int i = 0; i < 40; i++) {
            SimRtu r = rtus.get(i % rtus.size());
            byte[] f = r.frame(new int[] {6000 + i, 1500, 400 + i % 7, 800, 100}, 0);
            TelemetryRecord rec = p.decodeForReplay(f);
            res2.offer(new TelemetryRecord(rec.nodeId(), rec.bootEpoch(), rec.seq(), rec.unixTs(), rec.fields(), rec.flags(),
                    rec.compressed(), 0, null, "LIVE", f));
        }
        res2.flushOnce();
        check(res2.writtenLive.get() == 23 && res2.writtenReplay.get() == 9, "first drain batch = 23 live + 9 WAL (70/30 of 32)");
        int guard = 0;
        while ((res2.ringSize() > 0 || res2.wal().pending() > 0) && guard++ < 100) res2.flushOnce();
        check(res2.ringSize() == 0 && res2.wal().pending() == 0, "backlog fully drained");
        check(res2.duplicates.get() == 16, "16 re-sent frames absorbed by the idempotent upsert (" + res2.duplicates.get() + ")");
        int expected = 40 + 100 + 20 + 40;
        check(db.size() == expected, "exactly-once effect: " + db.size() + " unique rows of " + expected + " frames");
        boolean allThere = true;
        for (SimRtu r : rtus) {
            for (byte[] f : r.sentFrames) {
                Opened o = WireCodec.fromFrame48(f);
                allThere &= db.contains(o.nodeId + ":" + o.bootEpoch + ":" + o.seq);
            }
        }
        check(allThere, "every frame of every RTU present (CRITICAL never dropped, dropped=" + res.dropped.get() + ")");
        System.out.printf("    drained: %d live + %d replayed (first batch 23/9), %d duplicates absorbed, %d unique rows%n",
                res2.writtenLive.get(), res2.writtenReplay.get(), res2.duplicates.get(), db.size());
        res2.close();
        endSection(name);
    }

    // ====================================================================================== 6. reservations
    private void reservations(Topology topo) {
        String name = "ACID reservation rules (in-memory mirror)";
        section(name);
        InMemoryRepository db = new InMemoryRepository(topo);
        LocalDate day = LocalDate.now().plusDays(3);
        expect(db, req("F2", 30, "normal", List.of("dashboard"), day), "EG001", "F2 LOTO -> EG001");
        expect(db, req("B1", 85, "normal", List.of("dashboard"), day), "EG002", "B1 85 % > 80 % DoD -> EG002");
        expect(db, req("F1", 92, "normal", List.of("dashboard"), day), "EG003", "F1 92 % > 90 % ceiling -> EG003");
        expect(db, req("S1", 50, "critical", List.of("dashboard", "email"), day), "EG004", "critical without SMS -> EG004");
        expect(db, new Repository.ReservationRequest("S1", "UOB-2024-12345", "someone@gmail.com", day, 2, 50, "normal",
                List.of("dashboard"), null, "selftest"), "EG422", "non-UOB e-mail -> EG422");
        try {
            Map<String, Object> r = db.reserve(req("S2", 60, "critical", List.of("dashboard", "sms"), day));
            check(String.valueOf(r.get("receipt_code")).matches("EG-\\d{6}-S2-\\d{5}"), "S2 60 % reserved, receipt " + r.get("receipt_code"));
            check(((Number) r.get("reserved_quantity")).doubleValue() == 81.0, "reserved quantity 81 kWp (60 % of 135)");
            System.out.println("    receipt " + r.get("receipt_code") + " slot " + r.get("slot_start"));
        } catch (Repository.ReservationException e) {
            check(false, "S2 reservation failed: " + e.getMessage());
        }
        expect(db, req("S2", 40, "normal", List.of("dashboard"), day), "EG005", "S2 +40 % same slot (100 % > 95 %) -> EG005");
        try {
            db.reserve(req("S2", 30, "normal", List.of("dashboard"), day.plusDays(1)));
            check(true, "S2 next day is free");
        } catch (Repository.ReservationException e) {
            check(false, "S2 next day: " + e.getMessage());
        }
        endSection(name);
    }

    private static Repository.ReservationRequest req(String node, double pct, String prio, List<String> ch, LocalDate day) {
        return new Repository.ReservationRequest(node, "UOB-2024-12345", "student.eng@uobabylon.edu.iq", day, 2, pct, prio, ch,
                "self-test", "selftest");
    }

    private void expect(Repository db, Repository.ReservationRequest r, String code, String what) {
        try {
            db.reserve(r);
            check(false, what + " (was accepted)");
        } catch (Repository.ReservationException e) {
            check(code.equals(e.code()), what + " (got " + e.code() + ")");
            System.out.printf("    %-46s %s %d %s%n", what, e.code(), e.httpStatus(), firstLine(e.getMessage()));
        }
    }

    // ====================================================================================== 7. HTTP + command bus
    private void http(Topology topo, Path tmp, Path root) throws Exception {
        String name = "NOC HTTP/SSE bridge + downlink command bus";
        section(name);
        WireCodec.KeyRing keys = new WireCodec.KeyRing(WireCodec.demoKey(true), WireCodec.demoKey(false));
        DatagramSocket rtu = new DatagramSocket(0, InetAddress.getLoopbackAddress());
        InMemoryRepository db = new InMemoryRepository(topo);
        GatewayRuntime rt = new GatewayRuntime(new GatewayRuntime.Config(0, "127.0.0.1", rtu.getLocalPort(), tmp.resolve("gw"), false),
                topo, keys, db);
        rt.start();
        Thread fake = new Thread(() -> fakeRtu(rtu, keys, topo, rt.uplinkPort()), "fake-rtu");
        fake.setDaemon(true);
        fake.start();
        NocHttpBridge http = new NocHttpBridge(rt, 0, root.resolve("6_noc-web"));
        http.start();
        String base = "http://127.0.0.1:" + http.port();
        HttpClient c = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
        try {
            HttpResponse<String> h = c.send(HttpRequest.newBuilder(URI.create(base + "/api/health")).build(), HttpResponse.BodyHandlers.ofString());
            check(h.statusCode() == 200 && h.body().contains("\"UP\""), "GET /api/health");
            check("nosniff".equals(h.headers().firstValue("X-Content-Type-Options").orElse("")) && h.headers().firstValue("Content-Security-Policy").isPresent(),
                    "security headers present");
            Map<String, Object> st = MiniJson.parseObject(get(c, base + "/api/state").body());
            check(((List<?>) st.get("nodes")).size() == 12 && "ecogrid.state.v2".equals(st.get("schema")), "GET /api/state (12 nodes, schema v2)");

            HttpResponse<String> r = post(c, base + "/api/reserve", "{\"node\":\"S3\",\"requester_id\":\"UOB-2024-12345\","
                    + "\"email\":\"lab.user@uobabylon.edu.iq\",\"start_date\":\"" + LocalDate.now().plusDays(2) + "\",\"duration\":2,"
                    + "\"threshold\":70,\"priority\":\"normal\",\"channels\":[\"dashboard\",\"email\"]}", "null");
            check(r.statusCode() == 201 && r.body().contains("receipt_code"), "POST /api/reserve -> 201 + receipt");
            check("null".equals(r.headers().firstValue("Access-Control-Allow-Origin").orElse("")), "file:// origin (null) allowed by CORS");
            r = post(c, base + "/api/reserve", "{\"node\":\"F2\",\"requester_id\":\"UOB-2024-12345\",\"email\":\"a@uobabylon.edu.iq\","
                    + "\"start_date\":\"" + LocalDate.now().plusDays(2) + "\",\"duration\":1,\"threshold\":20,\"priority\":\"low\"}", null);
            check(r.statusCode() == 409 && r.body().contains("EG001"), "POST /api/reserve F2 -> 409 EG001 (LOTO)");
            r = post(c, base + "/api/reserve", "{}", "https://evil.example");
            check(r.statusCode() == 403, "foreign Origin -> 403");
            r = post(c, base + "/api/reserve", "{}", base);
            check(r.statusCode() != 403 && base.equals(r.headers().firstValue("Access-Control-Allow-Origin").orElse("")),
                    "same-origin POST from the page this gateway serves is allowed on any port (" + r.statusCode() + ")");
            r = post(c, base + "/api/reserve", "{}", "http://127.0.0.1:1");
            check(r.statusCode() == 403, "same host, other port -> 403");
            HttpResponse<String> trav = c.send(HttpRequest.newBuilder(URI.create(base + "/%2e%2e/%2e%2e/README.md")).build(),
                    HttpResponse.BodyHandlers.ofString());
            check(trav.statusCode() == 404, "path traversal blocked (" + trav.statusCode() + ")");
            HttpResponse<String> idx = get(c, base + "/index.html");
            check(idx.statusCode() == 200 || !Files.exists(root.resolve("6_noc-web/index.html")), "static NOC page served");

            // downlink command bus -> in-process RTU stand-in -> signed ACK with the Edge SIS verdict
            r = post(c, base + "/api/command", "{\"node\":\"F2\",\"opcode\":\"SET_STATE\",\"value\":1,\"role\":\"ADMIN\"}", null);
            check(r.body().contains("REJECT_MAINTENANCE_LOTO"), "command F2 SET_STATE -> REJECT_MAINTENANCE_LOTO");
            System.out.println("    F2 SET_STATE      -> " + MiniJson.parseObject(r.body()).get("verdict") + " in " + MiniJson.parseObject(r.body()).get("latencyMs") + " ms");
            r = post(c, base + "/api/command", "{\"node\":\"B1\",\"opcode\":\"SET_TARGET_SOC\",\"value\":15,\"role\":\"OPERATOR\"}", null);
            check(r.body().contains("REJECT_BATTERY_DOD_LIMIT"), "command B1 SoC 15 % -> REJECT_BATTERY_DOD_LIMIT");
            System.out.println("    B1 SET_TARGET_SOC -> " + MiniJson.parseObject(r.body()).get("verdict"));
            r = post(c, base + "/api/command", "{\"node\":\"S1\",\"opcode\":\"SET_STATE\",\"value\":1,\"role\":\"OPERATOR\"}", null);
            check(r.body().contains("\"APPROVED\""), "command S1 SET_STATE by OPERATOR -> APPROVED");
            r = post(c, base + "/api/chaos", "{\"type\":\"dust\",\"enabled\":true}", null);
            check(r.statusCode() == 200 && r.body().contains("\"dustStorm\":true"), "chaos dust storm acknowledged");
            r = post(c, base + "/api/chaos", "{\"type\":\"ber\",\"percent\":2.0}", null);
            check(r.body().contains("\"berPercent\":2"), "chaos BER slider 2.0 % acknowledged");
            r = post(c, base + "/api/chaos", "{\"type\":\"db\",\"enabled\":true}", null);
            check(r.body().contains("\"dbBlackout\":true") && db.blackout(), "chaos DB blackout on");
            post(c, base + "/api/chaos", "{\"type\":\"db\",\"enabled\":false}", null);
            check(!db.blackout(), "chaos DB blackout off");

            // SSE: first event arrives within ~1 s
            HttpResponse<java.io.InputStream> sse = c.send(HttpRequest.newBuilder(URI.create(base + "/api/stream")).build(),
                    HttpResponse.BodyHandlers.ofInputStream());
            StringBuilder sb = new StringBuilder();
            try (java.io.InputStream in = sse.body()) {
                byte[] buf = new byte[8192];
                long end = System.currentTimeMillis() + 4000;
                while (System.currentTimeMillis() < end && !sb.toString().contains("\n\ndata") && !sb.toString().contains("event: state")) {
                    int n = in.read(buf);
                    if (n < 0) break;
                    sb.append(new String(buf, 0, n, StandardCharsets.UTF_8));
                }
            }
            check(sse.headers().firstValue("Content-Type").orElse("").startsWith("text/event-stream") && sb.toString().contains("event: state"),
                    "GET /api/stream emits SSE state events");
            System.out.println("    REST + SSE + CORS + traversal + 3 commands + 4 chaos calls: OK");
        } finally {
            http.close();
            rt.close();
            rtu.close();
        }
        endSection(name);
    }

    // ====================================================================================== 8. production policy
    /**
     * v2.1: ECOGRID_MODE=production fails fast without secrets, rejects demo/equal/short secrets, serves the NOC API
     * over PKCS#12 TLS only, and enforces X-EcoGrid-Token on every POST. Also proves the per-thread Cipher pool.
     */
    private void production(Topology topo, Path tmp) throws Exception {
        String name = "production policy + PKCS#12 TLS + API token";
        section(name);
        // gateway boot epoch: fsync'd and fail-closed (a corrupt counter must not restart at epoch 1 and reuse IVs)
        Path epochDir = Files.createDirectories(tmp.resolve("gw-epoch"));
        int e1 = GatewayRuntime.nextGatewayEpoch(epochDir), e2 = GatewayRuntime.nextGatewayEpoch(epochDir);
        Files.writeString(epochDir.resolve("gateway_epoch.dat"), "garbage");
        boolean epochRefused;
        try {
            GatewayRuntime.nextGatewayEpoch(epochDir);
            epochRefused = false;
        } catch (IOException expected) {
            epochRefused = true;
        }
        check(e1 == 1 && e2 == 2 && epochRefused, "gateway epoch persists (1 -> 2); corrupt gateway_epoch.dat -> refuse to start");
        java.util.function.Function<Map<String, String>, String> probe = env -> {
            try {
                com.ecogrid.config.SecurityPolicy.fromEnv(env);
                return "OK";
            } catch (com.ecogrid.config.SecurityPolicy.ConfigException e) {
                return String.join(" | ", e.problems());
            }
        };
        String up = "8f1c2a7e44d90b3e5a6f718293a4b5c6d7e8f90112233445566778899aabbccd";
        String dn = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809";
        String token = "noc-" + java.util.UUID.randomUUID();
        com.ecogrid.config.SecurityPolicy lab = com.ecogrid.config.SecurityPolicy.fromEnv(Map.of());
        check(!lab.production() && lab.demoKeys() && !lab.tokenRequired(), "lab mode (default): demo keys, no token, plain HTTP");
        String empty = probe.apply(Map.of("ECOGRID_MODE", "production"));
        check(empty.contains("ECOGRID_API_TOKEN is required") && empty.contains("ECOGRID_UPLINK_KEY_HEX is required")
                && empty.contains("ECOGRID_DOWNLINK_KEY_HEX is required") && empty.contains("ECOGRID_TLS_KEYSTORE"),
                "production without secrets: all 4 problems reported at once");
        String demoHex = java.util.HexFormat.of().formatHex(WireCodec.demoKey(true));
        check(probe.apply(Map.of("ECOGRID_MODE", "production", "ECOGRID_UPLINK_KEY_HEX", demoHex)).contains("published demo key"),
                "production rejects the published demo key");
        check(probe.apply(Map.of("ECOGRID_MODE", "production", "ECOGRID_UPLINK_KEY_HEX", up, "ECOGRID_DOWNLINK_KEY_HEX", up))
                .contains("must differ"), "production rejects uplink key == downlink key");
        check(probe.apply(Map.of("ECOGRID_MODE", "production", "ECOGRID_API_TOKEN", "short")).contains("at least 24"),
                "production rejects a short API token");
        check(probe.apply(Map.of("ECOGRID_MODE", "production", "ECOGRID_UPLINK_KEY_HEX", "00".repeat(32))).contains("not random"),
                "production rejects an all-zero key");
        check(probe.apply(Map.of("ECOGRID_UPLINK_KEY_HEX", "xyz")).contains("64 hex digits"), "malformed key fatal even in lab mode");
        check(probe.apply(Map.of("ECOGRID_MODE", "staging")).contains("must be 'lab' or 'production'"), "unknown ECOGRID_MODE rejected");

        // GatewayMain itself exits 78 (EX_CONFIG) before opening any socket
        ProcessBuilder pb = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-cp",
                System.getProperty("java.class.path"), "com.ecogrid.GatewayMain", "--udp-port", "0", "--http-port", "0");
        pb.environment().keySet().removeIf(k -> k.startsWith("ECOGRID_"));
        pb.environment().put("ECOGRID_MODE", "production");
        pb.environment().put("ECOGRID_STATE_DIR", tmp.resolve("gw-prod-fail").toString());
        pb.redirectErrorStream(true);
        Process proc = pb.start();
        String out = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        boolean exited = proc.waitFor(30, java.util.concurrent.TimeUnit.SECONDS);
        check(exited && proc.exitValue() == com.ecogrid.config.SecurityPolicy.EXIT_CONFIG && out.contains("FATAL"),
                "GatewayMain in production without secrets exits 78 (EX_CONFIG)");
        if (!exited) proc.destroyForcibly();

        // PKCS#12 keystore with a localhost certificate, made with the JDK's keytool
        Path ks = tmp.resolve("noc-tls.p12");
        String pw = "pw-" + java.util.UUID.randomUUID();
        Process kt = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(), "-genkeypair",
                "-alias", "noc", "-keyalg", "EC", "-groupname", "secp256r1", "-validity", "2", "-storetype", "PKCS12",
                "-keystore", ks.toString(), "-storepass", pw, "-dname", "CN=localhost,O=EcoGrid Sentinel Lab",
                "-ext", "SAN=dns:localhost,ip:127.0.0.1").redirectErrorStream(true).start();
        kt.getInputStream().readAllBytes();
        check(kt.waitFor(60, java.util.concurrent.TimeUnit.SECONDS) && kt.exitValue() == 0 && Files.size(ks) > 0, "keytool made a PKCS#12 keystore");

        Map<String, String> prodEnv = Map.of("ECOGRID_MODE", "production", "ECOGRID_API_TOKEN", token, "ECOGRID_UPLINK_KEY_HEX", up,
                "ECOGRID_DOWNLINK_KEY_HEX", dn, "ECOGRID_TLS_KEYSTORE", ks.toString(), "ECOGRID_TLS_PASSWORD", pw);
        com.ecogrid.config.SecurityPolicy pol = com.ecogrid.config.SecurityPolicy.fromEnv(prodEnv);
        check(pol.production() && !pol.demoKeys() && pol.tokenRequired(), "production policy accepted with all secrets");

        java.security.KeyStore trust = java.security.KeyStore.getInstance("PKCS12");
        try (java.io.InputStream in = Files.newInputStream(ks)) {
            trust.load(in, pw.toCharArray());
        }
        javax.net.ssl.TrustManagerFactory tmf = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trust);
        javax.net.ssl.SSLContext clientCtx = javax.net.ssl.SSLContext.getInstance("TLS");
        clientCtx.init(null, tmf.getTrustManagers(), null);
        HttpClient tls = HttpClient.newBuilder().sslContext(clientCtx).connectTimeout(Duration.ofSeconds(3)).build();

        WireCodec.KeyRing keys = pol.keyRing();
        GatewayRuntime rt = new GatewayRuntime(new GatewayRuntime.Config(0, "127.0.0.1", 9, tmp.resolve("gw-prod"), false),
                topo, keys, new InMemoryRepository(topo));
        rt.start();
        NocHttpBridge http = new NocHttpBridge(rt, 0, null, pol);
        http.start();
        String base = "https://localhost:" + http.port();
        try {
            HttpResponse<String> h = get(tls, base + "/api/health");
            check(http.tls() && h.statusCode() == 200 && h.body().contains("\"tls\":true") && h.body().contains("\"mode\":\"production\""),
                    "HTTPS /api/health over PKCS#12 TLS (" + h.version() + ")");
            String chaos = "{\"type\":\"dust\",\"enabled\":false}";
            HttpResponse<String> r = tls.send(HttpRequest.newBuilder(URI.create(base + "/api/chaos")).timeout(Duration.ofSeconds(5))
                    .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(chaos)).build(),
                    HttpResponse.BodyHandlers.ofString());
            check(r.statusCode() == 401, "POST without X-EcoGrid-Token -> 401");
            r = tls.send(HttpRequest.newBuilder(URI.create(base + "/api/chaos")).timeout(Duration.ofSeconds(5)).header("X-EcoGrid-Token", token + "x")
                    .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(chaos)).build(),
                    HttpResponse.BodyHandlers.ofString());
            check(r.statusCode() == 401, "POST with a wrong X-EcoGrid-Token -> 401");
            // a rejected POST with a 12 KiB body: its unread bytes must be drained, or the next request on the same
            // keep-alive connection stalls (CI regression, v2.1)
            String big = "{\"pad\":\"" + "x".repeat(12 * 1024) + "\"}";
            long tBig = System.nanoTime();
            r = tls.send(HttpRequest.newBuilder(URI.create(base + "/api/chaos")).timeout(Duration.ofSeconds(5)).header("X-EcoGrid-Token", token + "x")
                    .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(big)).build(),
                    HttpResponse.BodyHandlers.ofString());
            HttpResponse<String> after = get(tls, base + "/api/health");
            check(r.statusCode() == 401 && after.statusCode() == 200 && System.nanoTime() - tBig < 3_000_000_000L,
                    "rejected 12 KiB POST drained: next request on the connection answers at once");
            r = tls.send(HttpRequest.newBuilder(URI.create(base + "/api/reserve")).timeout(Duration.ofSeconds(5)).header("X-EcoGrid-Token", token)
                    .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString("{\"node\":\"S2\",\"requester_id\":\"UOB-2024-12345\","
                            + "\"email\":\"lab.user@uobabylon.edu.iq\",\"start_date\":\"" + LocalDate.now().plusDays(3) + "\",\"duration\":1,"
                            + "\"threshold\":60,\"priority\":\"normal\",\"channels\":[\"dashboard\"]}")).build(),
                    HttpResponse.BodyHandlers.ofString());
            check(r.statusCode() == 201, "POST with the right X-EcoGrid-Token -> accepted (" + r.statusCode() + ")");
            boolean plainRefused;
            try {
                HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://localhost:" + http.port() + "/api/health"))
                        .timeout(Duration.ofSeconds(3)).build(), HttpResponse.BodyHandlers.ofString());
                plainRefused = false;
            } catch (IOException e) {
                plainRefused = true;
            }
            check(plainRefused, "plain HTTP to the TLS port is refused");
            boolean untrusted;
            try {
                HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(base + "/api/health")).timeout(Duration.ofSeconds(3)).build(),
                        HttpResponse.BodyHandlers.ofString());
                untrusted = false;
            } catch (IOException e) {
                untrusted = true;
            }
            check(untrusted, "client without the CA rejects the certificate (no silent downgrade)");
        } finally {
            http.close();
            rt.close();
        }

        // per-thread Cipher pool: the same instances serve every frame, and the hot path allocates little
        javax.crypto.Cipher enc0 = WireCodec.threadEncryptor(), dec0 = WireCodec.threadDecryptor();
        com.sun.management.ThreadMXBean mx = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        byte[] payload = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
        for (int i = 0; i < 2000; i++) WireCodec.openWire(keys, WireCodec.fecEncode(WireCodec.sealFrame(keys.uplink(), i % 12, 1, 3, i, 1797379200L + i, payload, 10, 0)));
        long before = mx.getCurrentThreadAllocatedBytes();
        int ok = 0;
        final int n = 20_000;
        for (int i = 0; i < n; i++) {
            byte[] w = WireCodec.fecEncode(WireCodec.sealFrame(keys.uplink(), i % 12, 1, 4, i, 1797379200L + i, payload, 10, 0));
            if (WireCodec.openWire(keys, w).status == WireCodec.Status.OK) ok++;
        }
        long perFrame = (mx.getCurrentThreadAllocatedBytes() - before) / n;
        check(ok == n && WireCodec.threadEncryptor() == enc0 && WireCodec.threadDecryptor() == dec0,
                "20,000 seal+open round trips reuse one encrypt and one decrypt Cipher per thread");
        System.out.println("    seal+FEC+open: " + perFrame + " bytes allocated per frame (no Cipher/provider/key-schedule churn)");
        check(perFrame < 8192, "per-frame allocation bounded (" + perFrame + " B < 8 KiB)");
        endSection(name);
    }

    /** Minimal RTU stand-in: verifies the downlink frame, runs the Java Edge SIS mirror, answers with a signed ACK. */
    private static void fakeRtu(DatagramSocket s, WireCodec.KeyRing keys, Topology topo, int gatewayPort) {
        byte[] buf = new byte[256];
        long seq = 1;
        while (!s.isClosed()) {
            try {
                DatagramPacket p = new DatagramPacket(buf, buf.length);
                s.receive(p);
                Opened o = WireCodec.openWire(keys, java.util.Arrays.copyOf(buf, p.getLength()));
                if (o.status != WireCodec.Status.OK || o.keyId != WireCodec.KEY_ID_DOWNLINK) continue;
                WireCodec.DownlinkCommand cmd = WireCodec.DownlinkCommand.parse(o.payload);
                WireCodec.SisVerdict v;
                if (cmd.target() == WireCodec.TARGET_DAEMON) {
                    v = cmd.role() >= WireCodec.ROLE_ADMIN ? WireCodec.SisVerdict.APPROVED : WireCodec.SisVerdict.REJECT_UNAUTHORIZED_ROLE;
                } else {
                    Topology.Node n = topo.node(cmd.target());
                    v = WireCodec.evaluateEdgeSis(cmd, n.locked(), n.maintenance(), 30.0, n.sector(), n.minSocPct(), n.maxTempC());
                }
                byte[] ack = new byte[8];
                ack[0] = (byte) 0xAC;
                ack[1] = (byte) cmd.opcode();
                ack[2] = (byte) cmd.target();
                ack[3] = (byte) v.ordinal();
                WireCodec.put32(ack, 4, o.seq);
                int node = cmd.target() <= WireCodec.MAX_NODE_ID ? cmd.target() : 0;
                int flags = WireCodec.FLAG_CMD_FRAME | (v == WireCodec.SisVerdict.APPROVED ? 0 : WireCodec.FLAG_INTERLOCK_VIOLATION);
                byte[] frame = WireCodec.sealFrame(keys.uplink(), node, WireCodec.KEY_ID_UPLINK, 77, 10_000 + seq++,
                        System.currentTimeMillis() / 1000, ack, 8, flags);
                byte[] wire = WireCodec.fecEncode(frame);
                s.send(new DatagramPacket(wire, wire.length, InetAddress.getLoopbackAddress(), gatewayPort));
            } catch (IOException e) {
                return;
            }
        }
    }

    private static HttpResponse<String> get(HttpClient c, String url) throws Exception {
        return c.send(HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(5)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private static HttpResponse<String> post(HttpClient c, String url, String json, String origin) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(5))
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(json));
        if (origin != null) b.header("Origin", origin);
        return c.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    // ====================================================================================== helpers
    private static int[] ints(List<Object> l) {
        int[] r = new int[l.size()];
        for (int i = 0; i < r.length; i++) r[i] = ((Number) l.get(i)).intValue();
        return r;
    }

    private static void flipBit(byte[] b, int bit) { b[bit >> 3] ^= (byte) (0x80 >>> (bit & 7)); }

    private static String fmt(double d) { return String.format("%.3f", d); }

    private static String firstLine(String s) {
        if (s == null) return "";
        int i = s.indexOf('\n');
        return i < 0 ? s : s.substring(0, i);
    }

    private static void deleteTree(Path p) {
        try (Stream<Path> s = Files.walk(p)) {
            s.sorted(Comparator.reverseOrder()).forEach(x -> {
                try {
                    Files.deleteIfExists(x);
                } catch (IOException ignored) {
                    // best effort
                }
            });
        } catch (IOException ignored) {
            // best effort
        }
    }
}
