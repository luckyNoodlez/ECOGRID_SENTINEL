package com.ecogrid.config;

import com.ecogrid.codec.WireCodec;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * v2.1 deployment security policy, resolved once at start-up from the environment.
 *
 * <p>{@code ECOGRID_MODE=lab} (default) keeps the classroom behaviour: the documented demo AES keys are used when
 * no key is configured, the REST API needs no token unless {@code ECOGRID_API_TOKEN} is set, and TLS is optional.
 *
 * <p>{@code ECOGRID_MODE=production} fails fast (exit code 78, EX_CONFIG) unless every secret is present and sane:
 * <ul>
 *   <li>{@code ECOGRID_API_TOKEN}: at least 24 characters; every POST must carry it in {@code X-EcoGrid-Token}</li>
 *   <li>{@code ECOGRID_UPLINK_KEY_HEX} / {@code ECOGRID_DOWNLINK_KEY_HEX}: 64 hex digits each, different from each
 *       other and from the published demo keys (which are never loaded in this mode)</li>
 *   <li>{@code ECOGRID_TLS_KEYSTORE} (PKCS#12 file) and {@code ECOGRID_TLS_PASSWORD}: the NOC API is HTTPS only</li>
 * </ul>
 */
public final class SecurityPolicy {

    /** Thrown by {@link #fromEnv} in production mode; lists every problem at once so operators fix them in one go. */
    public static final class ConfigException extends Exception {
        private static final long serialVersionUID = 1L;
        private final List<String> problems;

        ConfigException(List<String> problems) {
            super("insecure production configuration: " + String.join("; ", problems));
            this.problems = List.copyOf(problems);
        }

        public List<String> problems() { return problems; }
    }

    public static final int EXIT_CONFIG = 78;
    public static final int MIN_TOKEN_LENGTH = 24;

    private final boolean production;
    private final String apiToken;
    private final byte[] uplinkKey;
    private final byte[] downlinkKey;
    private final boolean demoKeys;
    private final Path tlsKeystore;
    private final char[] tlsPassword;

    private SecurityPolicy(boolean production, String apiToken, byte[] up, byte[] down, boolean demoKeys, Path ks, char[] pw) {
        this.production = production;
        this.apiToken = apiToken;
        this.uplinkKey = up;
        this.downlinkKey = down;
        this.demoKeys = demoKeys;
        this.tlsKeystore = ks;
        this.tlsPassword = pw;
    }

    public static SecurityPolicy fromEnv() throws ConfigException {
        return fromEnv(System.getenv());
    }

    public static SecurityPolicy fromEnv(Map<String, String> env) throws ConfigException {
        String mode = trim(env.get("ECOGRID_MODE"));
        boolean production = "production".equalsIgnoreCase(mode) || "prod".equalsIgnoreCase(mode);
        List<String> problems = new ArrayList<>();
        if (mode != null && !production && !"lab".equalsIgnoreCase(mode)) {
            problems.add("ECOGRID_MODE must be 'lab' or 'production' (got '" + mode + "')");
        }

        String token = trim(env.get("ECOGRID_API_TOKEN"));
        if (production && token == null) problems.add("ECOGRID_API_TOKEN is required");
        else if (production && token.length() < MIN_TOKEN_LENGTH)
            problems.add("ECOGRID_API_TOKEN must be at least " + MIN_TOKEN_LENGTH + " characters");

        byte[] up = key(env, "ECOGRID_UPLINK_KEY_HEX", production, problems);
        byte[] down = key(env, "ECOGRID_DOWNLINK_KEY_HEX", production, problems);
        boolean demo = false;
        if (up == null || down == null) {
            if (!production) {
                demo = up == null || down == null;
                if (up == null) up = WireCodec.demoKey(true);
                if (down == null) down = WireCodec.demoKey(false);
            }
        } else if (Arrays.equals(up, down)) {
            problems.add("uplink and downlink keys must differ (key separation, IEC 62443-3-3 SR 4.3)");
        }

        String ks = trim(env.get("ECOGRID_TLS_KEYSTORE"));
        String pw = env.get("ECOGRID_TLS_PASSWORD");
        Path ksPath = ks == null ? null : Path.of(ks);
        if (production && ksPath == null) problems.add("ECOGRID_TLS_KEYSTORE (PKCS#12) is required: the NOC API is HTTPS-only");
        if (ksPath != null && !Files.isReadable(ksPath)) problems.add("ECOGRID_TLS_KEYSTORE " + ksPath + " is not readable");
        if (ksPath != null && (pw == null || pw.isEmpty())) problems.add("ECOGRID_TLS_PASSWORD is required with ECOGRID_TLS_KEYSTORE");

        // a malformed key, an unknown mode or a broken keystore is fatal in every mode; missing secrets only in production
        if (!problems.isEmpty()) throw new ConfigException(problems);
        return new SecurityPolicy(production, token, up, down, demo, ksPath, pw == null ? null : pw.toCharArray());
    }

    private static byte[] key(Map<String, String> env, String var, boolean production, List<String> problems) {
        String v = trim(env.get(var));
        if (v == null) {
            if (production) problems.add(var + " is required (demo keys are disabled in production)");
            return null;
        }
        if (!v.matches("[0-9a-fA-F]{64}")) {
            problems.add(var + " must be exactly 64 hex digits");
            return null;
        }
        byte[] k = new byte[32];
        for (int i = 0; i < 32; i++) k[i] = (byte) Integer.parseInt(v.substring(2 * i, 2 * i + 2), 16);
        if (production && (Arrays.equals(k, WireCodec.demoKey(true)) || Arrays.equals(k, WireCodec.demoKey(false)))) {
            problems.add(var + " is a published demo key");
        }
        if (production && isWeak(k)) problems.add(var + " has fewer than 8 distinct byte values (not random)");
        return k;
    }

    private static boolean isWeak(byte[] k) {
        boolean[] seen = new boolean[256];
        int distinct = 0;
        for (byte b : k) if (!seen[b & 0xFF]) { seen[b & 0xFF] = true; distinct++; }
        return distinct < 8;
    }

    private static String trim(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }

    /** Constant-time token check; with no token configured (lab mode) every request is accepted. */
    public boolean tokenAccepted(String presented) {
        if (apiToken == null) return true;
        if (presented == null) return false;
        return MessageDigest.isEqual(apiToken.getBytes(StandardCharsets.UTF_8), presented.getBytes(StandardCharsets.UTF_8));
    }

    public boolean production() { return production; }
    public boolean tokenRequired() { return apiToken != null; }
    public boolean demoKeys() { return demoKeys; }
    public WireCodec.KeyRing keyRing() { return new WireCodec.KeyRing(uplinkKey.clone(), downlinkKey.clone()); }
    public Path tlsKeystore() { return tlsKeystore; }
    public char[] tlsPassword() { return tlsPassword == null ? null : tlsPassword.clone(); }
    public String mode() { return production ? "production" : "lab"; }
}
