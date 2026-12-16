package com.ecogrid.db;

import com.ecogrid.model.TelemetryRecord;
import com.ecogrid.resilience.CircuitBreakerAndWal;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** Persistence port used by the gateway. Implemented by PostgreSQL 16 and by an in-memory fallback. */
public interface Repository extends CircuitBreakerAndWal.Sink, AutoCloseable {

    Pattern REQUESTER_ID = Pattern.compile("^(UOB-[0-9]{4}-[0-9]{5}|LAB-[A-Z]{2,4}-[0-9]{2})$");
    Pattern UOB_EMAIL = Pattern.compile("^[A-Za-z0-9._%+-]+@uobabylon\\.edu\\.iq$");

    record ReservationRequest(String nodeCode, String requesterId, String email, LocalDate startDate, int hours,
                              double thresholdPct, String priority, List<String> channels, String notes, String actor) {

        /** Server-side validation mirroring reserve.html and the SQL CHECK constraints. */
        public void validate() throws ReservationException {
            if (nodeCode == null || !nodeCode.matches("(?i)[SBF][1-4]")) throw ReservationException.badRequest("node must be S1-S4, B1-B4 or F1-F4");
            if (requesterId == null || !REQUESTER_ID.matcher(requesterId).matches()) {
                throw ReservationException.badRequest("requester ID must look like UOB-2024-12345 or LAB-EE-07");
            }
            if (email == null || !UOB_EMAIL.matcher(email).matches()) throw ReservationException.badRequest("e-mail must end with @uobabylon.edu.iq");
            if (startDate == null) throw ReservationException.badRequest("start date is required");
            if (hours < 1 || hours > 4) throw ReservationException.badRequest("duration must be 1 to 4 hours");
            if (thresholdPct < 10 || thresholdPct > 95) throw ReservationException.badRequest("threshold must be 10 to 95 %");
            if (priority == null || !priority.matches("low|normal|critical")) throw ReservationException.badRequest("priority must be low, normal or critical");
            for (String c : channels) {
                if (!c.matches("dashboard|email|sms")) throw ReservationException.badRequest("unknown channel " + c);
            }
            if (notes != null && notes.length() > 500) throw ReservationException.badRequest("notes are limited to 500 characters");
        }
    }

    final class ReservationException extends Exception {
        private static final long serialVersionUID = 1L;
        private final String code;
        private final int httpStatus;

        public ReservationException(String code, int httpStatus, String message) {
            super(message);
            this.code = code;
            this.httpStatus = httpStatus;
        }

        public String code() { return code; }
        public int httpStatus() { return httpStatus; }

        static ReservationException badRequest(String m) { return new ReservationException("EG422", 422, m); }

        /** Maps the PL/pgSQL SQLSTATEs of 02_procs_triggers.sql to HTTP. */
        public static int httpFor(String sqlState) {
            if (sqlState == null) return 500;
            switch (sqlState) {
                case "EG001": case "EG002": case "EG003": case "EG004": case "EG005": return 409;
                case "EG404": return 404;
                case "EG422": case "23514": return 422;
                default: return 503;
            }
        }
    }

    /** Persists anomalies (best effort, outside the WAL path). */
    void writeAnomalies(List<Map<String, Object>> anomalies) throws Exception;

    /** ACID reservation; returns the receipt row as a JSON-ready map. */
    Map<String, Object> reserve(ReservationRequest req) throws ReservationException;

    /** "postgres" or "memory". */
    String mode();

    /** Chaos #4: simulated database blackout (every call fails as if the DB host were unreachable). */
    void setBlackout(boolean on);

    boolean blackout();

    @Override
    void close();
}
