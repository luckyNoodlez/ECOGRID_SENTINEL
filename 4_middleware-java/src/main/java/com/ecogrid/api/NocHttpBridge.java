package com.ecogrid.api;

import com.ecogrid.codec.WireCodec;
import com.ecogrid.config.Topology;
import com.ecogrid.core.GatewayRuntime;
import com.ecogrid.db.Repository;
import com.ecogrid.util.MiniJson;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/**
 * NOC bridge on port 8443 (JDK built-in HTTP server; HTTPS when ECOGRID_TLS_KEYSTORE is set).
 *
 * <pre>
 *  GET  /api/health      liveness + breaker + DB mode
 *  GET  /api/state       full state model (same JSON schema the browser Digital Twin produces offline)
 *  GET  /api/stream      Server-Sent Events, one "state" event per second
 *  GET  /api/topology    nodes and zones from the validated XML SSOT
 *  POST /api/reserve     ACID reservation (PostgreSQL reserve_resource or in-memory equivalent)
 *  POST /api/command     authenticated downlink command -> Edge SIS verdict from the RTU's signed ACK
 *  POST /api/chaos       {type: dust|ber|flood|db, ...} chaos engineering triggers
 *  GET  /*               static files of 6_noc-web (so the NOC can also be served from the DMZ host)
 * </pre>
 * Hardening: CORS allow-list (the file:// origin "null" plus localhost dev origins), optional
 * X-EcoGrid-Token on every POST, 16 KiB request bodies, strict CSP and security headers, path-traversal-safe
 * static file resolution, bounded SSE client count.
 */
public final class NocHttpBridge implements AutoCloseable {
    private static final int MAX_BODY = 16 * 1024;
    private static final int MAX_SSE_CLIENTS = 24;
    private static final Set<String> DEFAULT_ORIGINS = Set.of("null", "http://localhost:8443", "http://127.0.0.1:8443",
            "https://localhost:8443", "http://localhost:8080", "http://127.0.0.1:8080", "http://localhost:5500",
            "http://127.0.0.1:5500");
    private static final String CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            + "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

    private final GatewayRuntime rt;
    private final Path webRoot;
    private final HttpServer server;
    private final ExecutorService pool = Executors.newFixedThreadPool(48, r -> {
        Thread t = new Thread(r, "noc-http");
        t.setDaemon(true);
        return t;
    });
    private final AtomicInteger sseClients = new AtomicInteger();
    private final Set<String> origins;
    private final com.ecogrid.config.SecurityPolicy policy;
    private volatile boolean running = true;

    public NocHttpBridge(GatewayRuntime rt, int port, Path webRoot) throws Exception {
        this(rt, port, webRoot, com.ecogrid.config.SecurityPolicy.fromEnv());
    }

    /** v2.1: token, TLS and mode come from one validated {@link com.ecogrid.config.SecurityPolicy}. */
    public NocHttpBridge(GatewayRuntime rt, int port, Path webRoot, com.ecogrid.config.SecurityPolicy policy) throws Exception {
        this.rt = rt;
        this.webRoot = webRoot == null ? null : webRoot.toAbsolutePath().normalize();
        this.policy = policy;
        String extra = System.getenv("ECOGRID_CORS_ORIGINS");
        java.util.HashSet<String> o = new java.util.HashSet<>(DEFAULT_ORIGINS);
        if (extra != null) for (String s : extra.split(",")) if (!s.isBlank()) o.add(s.trim());
        this.origins = o;
        Path ks = policy.tlsKeystore();
        if (ks != null) {
            char[] pw = policy.tlsPassword();
            KeyStore store = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(ks)) {
                store.load(in, pw);
            }
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(store, pw);
            SSLContext ctx = SSLContext.getInstance("TLSv1.3");
            ctx.init(kmf.getKeyManagers(), null, null);
            HttpsServer s = HttpsServer.create(new InetSocketAddress(port), 64);
            s.setHttpsConfigurator(new HttpsConfigurator(ctx) {
                @Override
                public void configure(com.sun.net.httpserver.HttpsParameters params) {
                    javax.net.ssl.SSLParameters p = ctx.getDefaultSSLParameters();
                    p.setProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
                    params.setSSLParameters(p);
                }
            });
            server = s;
        } else {
            server = HttpServer.create(new InetSocketAddress(port), 64);
        }
        server.setExecutor(pool);
        server.createContext("/", this::handle);
    }

    public void start() { server.start(); }

    public boolean tls() { return server instanceof HttpsServer; }

    public int port() { return server.getAddress().getPort(); }

    @Override
    public void close() {
        running = false;
        server.stop(0);
        pool.shutdownNow();
    }

    // ============================================================================================ dispatch
    private void handle(HttpExchange ex) throws IOException {
        try {
            String path = ex.getRequestURI().getPath();
            String method = ex.getRequestMethod();
            securityHeaders(ex);
            if (path.startsWith("/api/")) {
                if (!cors(ex)) {
                    reject(ex, 403, "origin not allowed");
                    return;
                }
                if ("OPTIONS".equals(method)) {
                    ex.getResponseHeaders().set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
                    ex.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type, X-EcoGrid-Token");
                    ex.getResponseHeaders().set("Access-Control-Max-Age", "600");
                    ex.sendResponseHeaders(204, -1);
                    return;
                }
                if ("POST".equals(method) && !policy.tokenAccepted(ex.getRequestHeaders().getFirst("X-EcoGrid-Token"))) {
                    reject(ex, 401, "missing or wrong X-EcoGrid-Token");
                    return;
                }
                api(ex, method, path);
            } else if ("GET".equals(method) || "HEAD".equals(method)) {
                serveStatic(ex, path);
            } else {
                reject(ex, 405, "method not allowed");
            }
        } catch (IllegalArgumentException e) {
            json(ex, 400, MiniJson.obj("ok", false, "error", e.getMessage()));
        } catch (IOException e) {
            // client went away
        } catch (RuntimeException e) {
            json(ex, 500, MiniJson.obj("ok", false, "error", e.getClass().getSimpleName()));
        } finally {
            ex.close();
        }
    }

    private boolean cors(HttpExchange ex) {
        String origin = ex.getRequestHeaders().getFirst("Origin");
        if (origin == null) return true;                     // same-origin or non-browser client
        // Browsers send Origin on every same-origin POST too: the page this gateway serves is always allowed,
        // whatever --http-port is (v2.1 fix; the allow-list used to name only :8443).
        String host = ex.getRequestHeaders().getFirst("Host");
        boolean sameOrigin = host != null && origin.equalsIgnoreCase((tls() ? "https://" : "http://") + host);
        if (!sameOrigin && !origins.contains(origin)) return false;
        Headers h = ex.getResponseHeaders();
        h.set("Access-Control-Allow-Origin", origin);
        h.set("Vary", "Origin");
        return true;
    }

    private static void securityHeaders(HttpExchange ex) {
        Headers h = ex.getResponseHeaders();
        h.set("X-Content-Type-Options", "nosniff");
        h.set("X-Frame-Options", "DENY");
        h.set("Referrer-Policy", "no-referrer");
        h.set("Cross-Origin-Opener-Policy", "same-origin");
        h.set("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
        h.set("Content-Security-Policy", CSP);
        h.set("Server", "ecogrid-gateway");
    }

    private void api(HttpExchange ex, String method, String path) throws IOException {
        switch (method + " " + path) {
            case "GET /api/health":
                json(ex, 200, MiniJson.obj("status", "UP", "gatewayEpoch", rt.gatewayEpoch(), "dbMode", rt.repository().mode(),
                        "circuitBreaker", rt.resilience().breaker().state().name(), "walPending", rt.resilience().wal().pending(),
                        "tls", tls(), "mode", policy.mode(), "tokenRequired", policy.tokenRequired()));
                return;
            case "GET /api/state":
                json(ex, 200, rt.state());
                return;
            case "GET /api/anomalies":
                json(ex, 200, MiniJson.obj("anomalies", rt.pipeline().anomalies.recent(200)));
                return;
            case "GET /api/topology":
                json(ex, 200, topologyJson(rt.topology()));
                return;
            case "GET /api/stream":
                stream(ex);
                return;
            case "POST /api/reserve":
                reserve(ex);
                return;
            case "POST /api/command":
                command(ex);
                return;
            case "POST /api/chaos":
                chaos(ex);
                return;
            default:
                json(ex, path.startsWith("/api/") && !"GET".equals(method) && !"POST".equals(method) ? 405 : 404,
                        MiniJson.obj("ok", false, "error", "no such endpoint " + method + " " + path));
        }
    }

    // ============================================================================================ SSE
    private void stream(HttpExchange ex) throws IOException {
        if (sseClients.incrementAndGet() > MAX_SSE_CLIENTS) {
            sseClients.decrementAndGet();
            json(ex, 503, MiniJson.obj("ok", false, "error", "too many stream clients"));
            return;
        }
        try {
            Headers h = ex.getResponseHeaders();
            h.set("Content-Type", "text/event-stream; charset=utf-8");
            h.set("Cache-Control", "no-cache, no-transform");
            h.set("X-Accel-Buffering", "no");
            ex.sendResponseHeaders(200, 0);
            OutputStream out = ex.getResponseBody();
            out.write("retry: 3000\n\n".getBytes(StandardCharsets.UTF_8));
            out.flush();
            long id = 0;
            while (running) {
                String payload = "id: " + (id++) + "\nevent: state\ndata: " + MiniJson.write(rt.state()) + "\n\n";
                out.write(payload.getBytes(StandardCharsets.UTF_8));
                out.flush();
                Thread.sleep(1000);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (IOException e) {
            // browser closed the EventSource
        } finally {
            sseClients.decrementAndGet();
        }
    }

    // ============================================================================================ POST handlers
    private Map<String, Object> body(HttpExchange ex) throws IOException {
        byte[] raw = readBody(ex);
        String ct = String.valueOf(ex.getRequestHeaders().getFirst("Content-Type")).toLowerCase();
        String text = new String(raw, StandardCharsets.UTF_8);
        if (text.isBlank()) return new LinkedHashMap<>();
        if (ct.startsWith("application/x-www-form-urlencoded")) {
            Map<String, Object> m = new LinkedHashMap<>();
            for (String kv : text.split("&")) {
                int eq = kv.indexOf('=');
                String k = URLDecoder.decode(eq < 0 ? kv : kv.substring(0, eq), StandardCharsets.UTF_8);
                String v = eq < 0 ? "" : URLDecoder.decode(kv.substring(eq + 1), StandardCharsets.UTF_8);
                Object prev = m.get(k);
                if (prev == null) m.put(k, v);
                else if (prev instanceof List) castList(prev).add(v);
                else { List<Object> l = new ArrayList<>(); l.add(prev); l.add(v); m.put(k, l); }
            }
            return m;
        }
        return MiniJson.parseObject(text);
    }

    @SuppressWarnings("unchecked")
    private static List<Object> castList(Object o) { return (List<Object>) o; }

    private static byte[] readBody(HttpExchange ex) throws IOException {
        try (InputStream in = ex.getRequestBody()) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) {
                bos.write(buf, 0, n);
                if (bos.size() > MAX_BODY) throw new IllegalArgumentException("request body larger than 16 KiB");
            }
            return bos.toByteArray();
        }
    }

    private void reserve(HttpExchange ex) throws IOException {
        Map<String, Object> b = body(ex);
        List<String> channels = new ArrayList<>();
        Object ch = b.get("channels");
        if (ch instanceof List) for (Object c : (List<?>) ch) channels.add(String.valueOf(c).toLowerCase());
        else if (ch != null) for (String c : ch.toString().split(",")) if (!c.isBlank()) channels.add(c.trim().toLowerCase());
        if (channels.isEmpty()) channels.add("dashboard");
        LocalDate start;
        try {
            start = LocalDate.parse(MiniJson.str(b, "start_date", ""));
        } catch (RuntimeException e) {
            json(ex, 422, MiniJson.obj("ok", false, "code", "EG422", "error", "start_date must be YYYY-MM-DD"));
            return;
        }
        Repository.ReservationRequest req = new Repository.ReservationRequest(
                MiniJson.str(b, "node", "").trim().toUpperCase(),
                MiniJson.str(b, "requester_id", "").trim(),
                MiniJson.str(b, "email", "").trim(),
                start,
                (int) MiniJson.num(b, "duration", 0),
                MiniJson.dbl(b, "threshold", 0),
                MiniJson.str(b, "priority", "normal").trim().toLowerCase(),
                channels,
                MiniJson.str(b, "notes", null),
                "noc-web");
        try {
            Map<String, Object> row = rt.repository().reserve(req);
            json(ex, 201, MiniJson.obj("ok", true, "receipt", row));
        } catch (Repository.ReservationException e) {
            json(ex, e.httpStatus(), MiniJson.obj("ok", false, "code", e.code(), "error", e.getMessage()));
        }
    }

    private void command(HttpExchange ex) throws IOException {
        Map<String, Object> b = body(ex);
        Object nodeArg = b.get("node");
        Topology.Node node = null;
        if (nodeArg instanceof Number) {
            int id = ((Number) nodeArg).intValue();
            if (id >= 0 && id <= WireCodec.MAX_NODE_ID) node = rt.topology().node(id);
        } else if (nodeArg != null) {
            node = rt.topology().byCode(nodeArg.toString());
        }
        if (node == null) {
            json(ex, 422, MiniJson.obj("ok", false, "error", "node must be a code (S1..F4) or id 0..11"));
            return;
        }
        String op = MiniJson.str(b, "opcode", "SET_STATE").toUpperCase();
        double value = MiniJson.dbl(b, "value", 0);
        Object stateName = b.get("state");
        if (stateName instanceof String) {
            int idx = java.util.Arrays.asList(GatewayRuntime.STATE_NAMES).indexOf(((String) stateName).toUpperCase());
            if (idx < 0) {
                json(ex, 422, MiniJson.obj("ok", false, "error", "state must be ACTIVE, STANDBY, MAINTENANCE or FAULT"));
                return;
            }
            value = idx;
        }
        int opcode;
        int arg;
        switch (op) {
            case "SET_STATE": opcode = WireCodec.OP_SET_STATE; arg = (int) Math.max(0, Math.min(3, value)); break;
            case "SET_TARGET_SOC": opcode = WireCodec.OP_SET_TARGET_SOC; arg = (int) Math.round(Math.max(0, Math.min(100, value)) * 10); break;
            case "ALLOCATE_LOAD": opcode = WireCodec.OP_ALLOCATE_LOAD; arg = (int) Math.round(Math.max(0, Math.min(500, value)) * 10); break;
            default:
                json(ex, 422, MiniJson.obj("ok", false, "error", "opcode must be SET_STATE, SET_TARGET_SOC or ALLOCATE_LOAD"));
                return;
        }
        String roleName = MiniJson.str(b, "role", "OPERATOR").toUpperCase();
        int role = "ADMIN".equals(roleName) ? WireCodec.ROLE_ADMIN : "VIEWER".equals(roleName) ? WireCodec.ROLE_VIEWER : WireCodec.ROLE_OPERATOR;
        Map<String, Object> r = rt.sendCommand(node.id(), opcode, arg, role, 1500);
        json(ex, Boolean.TRUE.equals(r.get("ok")) ? 200 : 202, r);   // 202: sent, but no signed ACK came back (outcome unknown)
    }

    private void chaos(HttpExchange ex) throws IOException {
        Map<String, Object> b = body(ex);
        String type = MiniJson.str(b, "type", "").toLowerCase();
        if (!type.matches("dust|ber|flood|db")) {
            json(ex, 422, MiniJson.obj("ok", false, "error", "type must be dust, ber, flood or db"));
            return;
        }
        Map<String, Object> r = rt.chaos(type, b);
        json(ex, Boolean.TRUE.equals(r.get("ok")) ? 200 : 202, r);   // 202: sent, but no signed ACK came back (outcome unknown)
    }

    static Map<String, Object> topologyJson(Topology t) {
        List<Object> nodes = new ArrayList<>();
        for (Topology.Node n : t.nodes()) {
            nodes.add(MiniJson.obj("id", n.id(), "code", n.code(), "sector", n.sector(), "name", n.name(), "state", n.state(),
                    "zone", n.zone(), "ipv4", n.ipv4(), "ipv6", n.ipv6(), "capacity", n.capacity(), "unit", n.unit(),
                    "maxTempC", n.maxTempC(), "minSocPct", Double.isNaN(n.minSocPct()) ? null : n.minSocPct(),
                    "maxDodPct", Double.isNaN(n.maxDodPct()) ? null : n.maxDodPct(),
                    "maxPm25", Double.isNaN(n.maxPm25()) ? null : n.maxPm25(),
                    "maxTdsPpm", Double.isNaN(n.maxTdsPpm()) ? null : n.maxTdsPpm(), "locked", n.locked()));
        }
        List<Object> zones = new ArrayList<>();
        for (Topology.Zone z : t.zones()) {
            zones.add(MiniJson.obj("id", z.id(), "role", z.role(), "vlan", z.vlan(), "ipv4", z.ipv4Cidr(), "ipv6", z.ipv6Cidr(),
                    "level", z.level()));
        }
        return MiniJson.obj("system", t.systemName(), "nodes", nodes, "zones", zones);
    }

    // ============================================================================================ static files
    private void serveStatic(HttpExchange ex, String path) throws IOException {
        if (webRoot == null) {
            json(ex, 404, MiniJson.obj("ok", false, "error", "no web root configured"));
            return;
        }
        String rel = path.equals("/") ? "index.html" : path.substring(1);
        Path p = webRoot.resolve(URLDecoder.decode(rel, StandardCharsets.UTF_8)).normalize();
        if (!p.startsWith(webRoot) || !Files.isRegularFile(p)) {
            byte[] msg = "404 not found".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
            ex.sendResponseHeaders(404, msg.length);
            ex.getResponseBody().write(msg);
            return;
        }
        String name = p.getFileName().toString().toLowerCase();
        String type = name.endsWith(".html") ? "text/html; charset=utf-8"
                : name.endsWith(".css") ? "text/css; charset=utf-8"
                : name.endsWith(".js") ? "text/javascript; charset=utf-8"
                : name.endsWith(".svg") ? "image/svg+xml"
                : name.endsWith(".json") ? "application/json"
                : name.endsWith(".png") ? "image/png"
                : name.endsWith(".ico") ? "image/x-icon"
                : name.endsWith(".woff2") ? "font/woff2" : "application/octet-stream";
        byte[] data = Files.readAllBytes(p);
        ex.getResponseHeaders().set("Content-Type", type);
        ex.getResponseHeaders().set("Cache-Control", "no-cache");
        if ("HEAD".equals(ex.getRequestMethod())) {
            ex.sendResponseHeaders(200, -1);
            return;
        }
        ex.sendResponseHeaders(200, data.length);
        ex.getResponseBody().write(data);
    }

    /**
     * Refuses a request before its body was read. The unread body is drained here (up to MAX_BODY) instead of
     * leaving it to the JDK server on close, so a keep-alive connection is clean for the next request; a body
     * too large to drain closes the connection. Hardening after an intermittent CI timeout on a second POST
     * over one TLS connection (not reproduced locally on JDK 21).
     */
    private static void reject(HttpExchange ex, int status, String error) {
        boolean drained = false;
        try (InputStream in = ex.getRequestBody()) {
            byte[] buf = new byte[4096];
            long total = 0;
            int n;
            while ((n = in.read(buf)) > 0) {
                total += n;
                if (total > MAX_BODY) break;
            }
            drained = n <= 0;
        } catch (IOException ignored) {
            // client went away; the connection is closed below
        }
        if (!drained) ex.getResponseHeaders().set("Connection", "close");
        json(ex, status, MiniJson.obj("ok", false, "error", error));
    }

    private static void json(HttpExchange ex, int status, Object body) {
        try {
            byte[] b = MiniJson.write(body).getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
            ex.getResponseHeaders().set("Cache-Control", "no-store");
            ex.sendResponseHeaders(status, b.length);
            ex.getResponseBody().write(b);
        } catch (IOException ignored) {
            // client went away or headers already sent
        }
    }
}
