package com.ecogrid.model;

/**
 * One authenticated, decoded uplink frame on its way to the database.
 *
 * @param frame48     the authenticated 48-byte frame: this, and only this, is what the disk WAL stores
 * @param fields      decoded [V x10, A x10, degC x10, aux1, aux2]
 * @param entropyHmm  Miller-Madow entropy at ingest time, or null (WAL replay recomputes nothing)
 * @param source      "LIVE" or "WAL_REPLAY"
 */
public record TelemetryRecord(int nodeId, int bootEpoch, long seq, long unixTs, int[] fields, int flags,
                              boolean compressed, int fecRepairs, Double entropyHmm, String source, byte[] frame48) {

    public boolean critical() { return (flags & 0x20) != 0; }

    /** Idempotency key, identical to the PostgreSQL UNIQUE (node_id, boot_epoch, seq_nonce). */
    public String key() { return nodeId + ":" + bootEpoch + ":" + seq; }

    public TelemetryRecord asReplay() {
        return new TelemetryRecord(nodeId, bootEpoch, seq, unixTs, fields, flags, compressed, fecRepairs, entropyHmm,
                "WAL_REPLAY", frame48);
    }
}
