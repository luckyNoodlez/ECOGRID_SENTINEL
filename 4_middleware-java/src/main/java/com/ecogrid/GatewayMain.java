package com.ecogrid;

import com.ecogrid.api.NocHttpBridge;
import com.ecogrid.codec.WireCodec;
import com.ecogrid.config.SecurityPolicy;
import com.ecogrid.config.Topology;
import com.ecogrid.core.GatewayRuntime;
import com.ecogrid.db.InMemoryRepository;
import com.ecogrid.db.PostgresRepository;
import com.ecogrid.db.Repository;
import com.ecogrid.util.MiniJson;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;

/**
 * EcoGrid Sentinel v2.0 - DMZ gateway (Course 4, Java 17).
 *
 * <pre>
 *   java -jar ecogrid-gateway.jar                 run the daemon (UDP 5001 uplink, UDP 5002 downlink, HTTP 8443)
 *   java -jar ecogrid-gateway.jar --self-test     offline proof of every stage (exit code 0 = all passed)
 *
 *   options (each also readable from the environment variable in brackets)
 *     --udp-port N        uplink listen port                     [GATEWAY_UDP_PORT, 5001]
 *     --http-port N       NOC REST/SSE port                      [HTTP_PORT, 8443]
 *     --rtu-host H        RTU daemon host for downlink commands  [RTU_HOST, 127.0.0.1]
 *     --rtu-port N        RTU downlink port                      [RTU_DOWNLINK_PORT, 5002]
 *     --state-dir D       WAL + gateway boot epoch directory     [ECOGRID_STATE_DIR, ./var/gateway]
 *     --web-root D        static NOC files (6_noc-web)           [ECOGRID_WEB_ROOT, &lt;repo&gt;/6_noc-web]
 *     --db-url U          jdbc:postgresql://host:5432/ecogrid    [DB_URL; unset = in-memory store]
 *     --db-user U / --db-password P                              [DB_USER / DB_PASSWORD]
 *     --duration S        stop after S seconds (automated end-to-end tests)
 *     --summary-file F    write the final /api/state JSON there on exit
 *     --verbose           one status line per second
 *   keys: ECOGRID_UPLINK_KEY_HEX / ECOGRID_DOWNLINK_KEY_HEX (64 hex digits); demo keys otherwise.
 * </pre>
 */
public final class GatewayMain {
    private GatewayMain() { }

    public static void main(String[] args) throws Exception {
        Map<String, String> a = parse(args);
        Path root = Topology.findRepoRoot();
        if (a.containsKey("self-test")) {
            String v = a.get("self-test");
            Path vectors = v == null || v.isEmpty() || "true".equals(v) ? root.resolve("shared/test_vectors.json") : Path.of(v);
            System.exit(SelfTest.run(vectors, root));
            return;
        }
        if (a.containsKey("help")) {
            System.out.println("usage: GatewayMain [--self-test [vectors.json]] [--udp-port 5001] [--http-port 8443] [--rtu-host H] "
                    + "[--rtu-port 5002] [--state-dir D] [--web-root D] [--db-url jdbc:postgresql://...] [--db-user U] "
                    + "[--db-password P] [--duration S] [--summary-file F] [--verbose]");
            return;
        }

        int udpPort = Integer.parseInt(opt(a, "udp-port", "GATEWAY_UDP_PORT", "5001"));
        int httpPort = Integer.parseInt(opt(a, "http-port", "HTTP_PORT", "8443"));
        String rtuHost = opt(a, "rtu-host", "RTU_HOST", "127.0.0.1");
        int rtuPort = Integer.parseInt(opt(a, "rtu-port", "RTU_DOWNLINK_PORT", "5002"));
        Path stateDir = Path.of(opt(a, "state-dir", "ECOGRID_STATE_DIR", "var/gateway")).toAbsolutePath();
        Path webRoot = Path.of(opt(a, "web-root", "ECOGRID_WEB_ROOT", root.resolve("6_noc-web").toString()));
        String dbUrl = opt(a, "db-url", "DB_URL", "");
        boolean verbose = a.containsKey("verbose");

        Path xml = root.resolve("5_database-sql-xml/xml/campus_microgrid.xml");
        Path xsd = root.resolve("5_database-sql-xml/xml/microgrid_schema.xsd");
        Topology topo = Topology.load(xml, xsd);
        // v2.1: one validated policy for keys, API token and TLS; production mode refuses to start without them
        SecurityPolicy policy;
        try {
            policy = SecurityPolicy.fromEnv();
        } catch (SecurityPolicy.ConfigException e) {
            System.err.println("[gateway] FATAL: refusing to start with an insecure configuration:");
            for (String p : e.problems()) System.err.println("[gateway]   - " + p);
            System.exit(SecurityPolicy.EXIT_CONFIG);
            return;
        }
        WireCodec.KeyRing keys = policy.keyRing();

        Repository repo;
        String dbInfo;
        if (dbUrl.isBlank()) {
            repo = new InMemoryRepository(topo);
            dbInfo = "in-memory store (set DB_URL for PostgreSQL 16)";
        } else {
            PostgresRepository pg = new PostgresRepository(dbUrl, opt(a, "db-user", "DB_USER", "ecogrid"),
                    opt(a, "db-password", "DB_PASSWORD", ""));
            try {
                dbInfo = pg.probe() + " at " + dbUrl.replaceAll("password=[^&]*", "password=***");
            } catch (Exception e) {
                dbInfo = "PostgreSQL UNREACHABLE (" + e.getMessage() + "): frames will spill to the WAL until it is back";
            }
            repo = pg;
        }

        GatewayRuntime rt = new GatewayRuntime(new GatewayRuntime.Config(udpPort, rtuHost, rtuPort, stateDir, verbose), topo, keys, repo);
        rt.start();
        NocHttpBridge http = new NocHttpBridge(rt, httpPort, Files.isDirectory(webRoot) ? webRoot : null, policy);
        http.start();

        System.out.println("==================================================================================");
        System.out.println(" EcoGrid Sentinel v2.0 DMZ Gateway  |  " + topo.systemName());
        System.out.println("==================================================================================");
        System.out.printf(" topology   %s (XSD-valid, %d nodes, F2 %s)%n", xml.getFileName(), topo.nodes().size(),
                topo.node(9).locked() ? "LOTO-locked" : "unlocked");
        System.out.printf(" uplink     UDP %d  (Hamming(7,4) -> CRC-32 -> anti-replay -> AES-256-GCM -> Huffman)%n", rt.uplinkPort());
        System.out.printf(" downlink   UDP %s:%d (gateway boot epoch %d, key_id 2)%n", rtuHost, rtuPort, rt.gatewayEpoch());
        System.out.printf(" NOC API    %s://localhost:%d/api/state | /api/stream (SSE) | /api/reserve | /api/chaos | /api/command%n",
                http.tls() ? "https" : "http", http.port());
        System.out.printf(" web root   %s%n", Files.isDirectory(webRoot) ? webRoot : "(none)");
        System.out.printf(" database   %s%n", dbInfo);
        System.out.printf(" WAL        %s (pending %d frames)%n", stateDir.resolve("wal"), rt.resilience().wal().pending());
        System.out.printf(" security   mode %s | API token %s | %s%n", policy.mode(), policy.tokenRequired() ? "required" : "off (lab)",
                http.tls() ? "TLS (PKCS#12)" : "plain HTTP (lab)");
        if (policy.demoKeys()) {
            System.out.println(" keys       DEMO keys in use - set ECOGRID_UPLINK_KEY_HEX / ECOGRID_DOWNLINK_KEY_HEX outside the lab");
        }
        System.out.println("==================================================================================");

        CountDownLatch stop = new CountDownLatch(1);
        String summaryFile = a.get("summary-file");
        Thread hook = new Thread(() -> {
            writeSummary(rt, summaryFile);
            http.close();
            rt.close();
            stop.countDown();
        }, "shutdown");
        Runtime.getRuntime().addShutdownHook(hook);
        if (a.containsKey("duration")) {
            long seconds = Long.parseLong(a.get("duration"));
            Thread.sleep(seconds * 1000);
            Map<String, Object> st = rt.state();
            System.out.println("[gateway] duration elapsed; final pipeline counters: " + MiniJson.write(st.get("pipeline")));
            System.out.println("[gateway] resilience: " + MiniJson.write(compact(st.get("resilience"))));
            System.exit(0);
        }
        stop.await();
    }

    @SuppressWarnings("unchecked")
    private static Object compact(Object res) {
        Map<String, Object> m = new LinkedHashMap<>((Map<String, Object>) res);
        m.remove("transitions");
        return m;
    }

    private static void writeSummary(GatewayRuntime rt, String file) {
        if (file == null || file.isBlank()) return;
        try {
            Path p = Path.of(file).toAbsolutePath();
            if (p.getParent() != null) Files.createDirectories(p.getParent());
            Files.writeString(p, MiniJson.write(rt.state()), StandardCharsets.UTF_8);
        } catch (Exception e) {
            System.err.println("[gateway] could not write summary: " + e.getMessage());
        }
    }

    private static String opt(Map<String, String> a, String flag, String env, String def) {
        String v = a.get(flag);
        if (v != null && !v.isEmpty() && !"true".equals(v)) return v;
        String e = System.getenv(env);
        return e != null && !e.isBlank() ? e : def;
    }

    private static Map<String, String> parse(String[] args) {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 0; i < args.length; i++) {
            String s = args[i];
            if (!s.startsWith("--")) continue;
            String k = s.substring(2);
            int eq = k.indexOf('=');
            if (eq > 0) {
                m.put(k.substring(0, eq), k.substring(eq + 1));
            } else if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
                m.put(k, args[++i]);
            } else {
                m.put(k, "true");
            }
        }
        return m;
    }
}
