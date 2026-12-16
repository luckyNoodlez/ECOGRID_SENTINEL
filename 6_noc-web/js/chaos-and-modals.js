/* =============================================================================================
   EcoGrid Sentinel v2.0 NOC - Chaos Engineering bar + (i) engineering trade-off modals
   (js/chaos-and-modals.js). Classic script; needs js/app.js (window.EcoGridNOC) loaded first.

   Chaos triggers (overview page), all sent as signed ADMIN downlink frames to the RTU daemon
   (or to the browser Digital Twin when the gateway is offline):
     #1 dust storm   #2 RF bit-error rate 0-5 %   #3 10k msg/s flood + S3 fuzzing   #4 DB blackout
   Modals use the native <dialog> element (showModal): focus moves in, Escape closes, focus returns
   to the (i) button that opened it. Content is static text, so no inline script or style is needed.
   ============================================================================================= */
(function (global) {
  "use strict";

  var NOC = global.EcoGridNOC;
  var doc = global.document;
  if (!NOC) return;
  var byId = NOC.byId, fmt = NOC.fmt;

  // ------------------------------------------------------------------------------------------ modal content
  function table(caption, head, rows) {
    var h = '<section class="table-wrap" tabindex="0" aria-label="' + caption + '"><table><caption>' + caption + "</caption><thead><tr>";
    head.forEach(function (c) { h += '<th scope="col">' + c + "</th>"; });
    h += "</tr></thead><tbody>";
    rows.forEach(function (r) {
      h += '<tr><th scope="row">' + r[0] + "</th>";
      for (var i = 1; i < r.length; i++) h += "<td>" + r[i] + "</td>";
      h += "</tr>";
    });
    return h + "</tbody></table></section>";
  }

  var MODALS = {
    dust: {
      title: "Dust storms and the Edge safety interlocks",
      body: "<p>A haboob over Hillah cuts irradiance to about a quarter and pushes PM2.5 past the 180 µg/m³ limit. The RTUs keep sampling, flag the filtration frames CRITICAL, and the ring buffer will never drop a CRITICAL frame, even when it is full.</p>" +
        table("Where to enforce the safety limits", ["Option", "Reacts in", "Survives a gateway or network loss", "Cost"], [
          ["Edge SIS on the RTU (chosen)", "Microseconds, before actuation", "Yes", "Limits duplicated in the RTU firmware (generated from the XML manifest)"],
          ["Central check in the gateway", "One network round trip", "No", "Single point of failure in the DMZ"],
          ["Operator judgement only", "Minutes", "Yes", "Human error under storm stress"]
        ]) +
        '<p class="verdict">Verdict: the RTU has the last word on its own hardware. The gateway and database repeat the checks for defence in depth, but a compromised DMZ can never start a locked-out bay.</p>'
    },
    fec: {
      title: "Hamming(7,4) forward error correction",
      body: "<p>The 2.4 GHz campus radio link sees bit-error rates of 1–2 % in dust and heat. A CRC alone only detects damage; the frame is lost. Hamming(7,4) adds 3 parity bits to every 4 data bits and corrects any single flipped bit in each 7-bit codeword.</p>" +
        table("Frame survival for a 48-byte frame", ["Channel BER", "No FEC (384 bits)", "Hamming(7,4) (672 bits)", "Repetition ×3 (1,152 bits)"], [
          ["0.5 %", "14.6 %", "95.2 %", "97.2 %"],
          ["1.5 % (default)", "0.30 %", "64.9 %", "77.4 %"],
          ["3.0 %", "0.0008 %", "19.1 %", "36.2 %"]
        ]) +
        "<p>Overhead: 48 → 84 bytes (+75 %), against +200 % for triple repetition. The RF noise is injected after encoding and before <code>sendto()</code>, because the operating system's UDP checksum would otherwise silently drop every damaged datagram before the gateway could repair it.</p>" +
        '<p class="verdict">Verdict: at the design BER, Hamming(7,4) turns a dead link (0.3 %) into a usable one (64.9 %, measured 64.2 % live) for a modest overhead. The gateway also estimates the live BER from the repair count and shows it next to the slider.</p>'
    },
    flood: {
      title: "Flood and fuzzing defence before authentication",
      body: "<p>Chaos #3 replays captured frames at 10,000 per second while sensor S3 is hijacked. Two cheap checks run before any decryption or disk write, so the attack cannot fill the write-ahead log with junk.</p>" +
        table("Stage 1 and Stage 3 controls", ["Control", "What it stops", "Cost"], [
          ["Token bucket, 100 msg/s, burst 150 per RTU address", "Volume floods; protects CPU and the WAL", "A genuine burst above 150 frames is shed"],
          ["64-slot anti-replay window per (node, boot epoch)", "Exact replays of captured, valid frames", "8 bytes of state per node"],
          ["AES-256-GCM tag", "Forged or edited frames", "16 bytes per frame"],
          ["Miller-Madow entropy over W = 256 deltas", "Authentic but nonsensical values (a hijacked sensor)", "Needs about 150 samples to be sure"]
        ]) +
        '<p class="verdict">Verdict: cheap filters first, cryptography second, semantics last. Each stage only sees traffic the previous stage could not reject.</p>'
    },
    breaker: {
      title: "Circuit breaker and crash-safe write-ahead log",
      body: "<p>When PostgreSQL stops answering, retrying every batch would stall the ingest threads. After 5 failures the breaker opens for 5 s, frames spill into a 16,384-slot priority ring and then to an fsync'd disk log of <code>[4 B length | 48 B frame | 4 B CRC-32]</code> records. A torn last record is detected by its CRC and cut off on restart.</p>" +
        table("Options for a database outage", ["Option", "Data loss", "Ingest stays up", "Complexity"], [
          ["Breaker + WAL + idempotent upsert (chosen)", "None, even across a gateway crash", "Yes", "Medium"],
          ["Block and retry", "None, until memory runs out", "No", "Low"],
          ["Drop while down", "Everything during the outage", "Yes", "Low"],
          ["External broker (Kafka)", "None", "Yes", "High; another service to secure in the DMZ"]
        ]) +
        "<p>On recovery a half-open probe of 16 rows tests the database, then each batch is 70 % live frames and 30 % WAL replay, so the dashboards stay current while the backlog drains. Every row is keyed on <code>(node_id, boot_epoch, seq_nonce)</code> with <code>ON CONFLICT DO NOTHING</code>, so a frame replayed twice is stored once.</p>" +
        '<p class="verdict">Verdict: exactly-once storage with no extra infrastructure. The live run stored 16,372 accepted frames as 16,372 rows, 1,695 of them from the WAL, with no duplicates.</p>'
    },
    huffman: {
      title: "Static canonical Huffman and key frames",
      body: "<p>Telemetry changes slowly, so most deltas from the last key frame are small. A fixed codebook built offline from a training trace gives the 31 most common deltas codes of 2–9 bits, plus an escape for anything larger.</p>" +
        table("Codec choices", ["Option", "Mean payload", "Survives a lost frame", "Notes"], [
          ["Raw int16 fields", "10 B", "Yes", "Simple, no gain"],
          ["Static Huffman on deltas (chosen)", "≈ 3.8 B", "Only frames whose key frame arrived", "Deterministic, same tables in C++, Java and JS"],
          ["Adaptive Huffman / LZ", "Smaller on long runs", "No; one loss desynchronises the model", "Unsafe on a lossy radio link"]
        ]) +
        "<p>Every frame still carries a fixed 12-byte ciphertext slot, so the size on the air never reveals what was sent. The space saved leaves room for more fields without changing the frame, and the measured 62 % saving is the information-theory result the course asks for. A delta whose key frame was lost cannot be decoded and is counted as an orphan.</p>" +
        '<p class="verdict">Verdict: a static code is the only kind that stays correct when frames are lost. A key frame every 8 frames bounds the damage.</p>'
    },
    gcm: {
      title: "AES-256-GCM authenticated encryption",
      body: "<p>Each frame is encrypted and authenticated in one pass. The 16-byte header is additional authenticated data: it travels in clear so the gateway can route and de-duplicate, but changing any header bit breaks the 16-byte tag.</p>" +
        table("Cipher choices", ["Option", "Integrity", "Overhead", "Risk"], [
          ["AES-256-GCM (chosen)", "Yes, header and payload", "16 B tag", "Catastrophic if an IV repeats"],
          ["AES-CBC + HMAC-SHA256", "Yes, if composed correctly", "16 B IV + 32 B MAC", "Padding-oracle mistakes"],
          ["ChaCha20-Poly1305", "Yes", "16 B tag", "Fine too; AES has hardware support on the gateway"],
          ["CRC only", "No: anyone can recompute it", "4 B", "Forgery is trivial"]
        ]) +
        "<p>The 96-bit IV is rebuilt from the header (node, key, boot epoch, sequence, timestamp), so it is never sent twice and never stored. The boot epoch is persisted by the RTU and bumped on every restart, so a reboot that resets the sequence counter cannot reuse an IV. Uplink and downlink use different keys, and the gateway refuses a downlink-key frame on the uplink port.</p>" +
        '<p class="verdict">Verdict: an AEAD with a structurally unique nonce gives confidentiality and integrity in 16 bytes. The JavaScript copy in this page is checked against NIST test case 16 and WebCrypto on the Architecture page.</p>'
    },
    entropy: {
      title: "Miller-Madow entropy anomaly detection",
      body: "<p>A hijacked sensor sends frames that are correctly encrypted and signed, so cryptography cannot see the attack. Stage 3 looks at the meaning instead: the temperature deltas of each node are binned into 64 symbols over a sliding window of 256 samples, and the Shannon entropy is estimated with the Miller-Madow correction, Ĥ = Ĥ<sub>plug-in</sub> + (k̂ − 1) / (2N ln 2), which removes most of the small-sample bias.</p>" +
        table("Thresholds", ["Ĥ (bits)", "Meaning", "Action"], [
          ["below 0.35", "Stuck sensor or replayed constant", "ANOMALY_STUCK_REPLAY alert"],
          ["1.40 – 3.20", "Normal physical process", "None"],
          ["above 5.00", "Near-uniform noise: fuzzing or spoofing", "ANOMALY_FUZZING_SPOOF alert"],
          ["other", "Unusual but not proven", "DRIFT_WATCH"]
        ]) +
        '<p class="verdict">Verdict: a few kilobytes of counters per node catch attacks that pass every cryptographic check. The cost is detection delay: the window must fill with bad samples first.</p>'
    },
    sis: {
      title: "Edge safety instrumented system (SIS)",
      body: "<p>Every downlink command is checked on the RTU itself, after its AES-GCM tag verifies and its sequence number passes the replay window, and before anything moves. The verdict comes back in a signed ACK; a lost ACK is re-sent with a fresh frame up to four times.</p>" +
        table("Interlocks, in the order they are checked", ["Check", "Verdict", "Example"], [
          ["Role is at least OPERATOR (ADMIN for chaos commands)", "REJECT_UNAUTHORIZED_ROLE", "A VIEWER tries to stop S1"],
          ["Node not under lockout-tagout or maintenance", "REJECT_MAINTENANCE_LOTO", "Starting F2"],
          ["Battery floor never below 20 % SoC (80 % depth of discharge)", "REJECT_BATTERY_DOD_LIMIT", "B1 floor 15 %"],
          ["Node below its maximum temperature", "REJECT_THERMAL_OVERLOAD", "Actuating a solar bank above 68 °C"]
        ]) +
        '<p class="verdict">Verdict: safety does not depend on the network, the gateway or the database being honest. Lockout-tagout in particular can only be cleared on site, never remotely.</p>'
    }
  };

  // ------------------------------------------------------------------------------------------ dialog
  var dialog = null, opener = null;
  function ensureDialog() {
    if (dialog) return dialog;
    dialog = doc.createElement("dialog");
    dialog.className = "modal";
    dialog.id = "tradeoff-dialog";
    dialog.setAttribute("aria-labelledby", "tradeoff-title");
    var head = doc.createElement("div");
    head.className = "modal-head";
    var h = doc.createElement("h2");
    h.id = "tradeoff-title";
    var close = doc.createElement("button");
    close.type = "button";
    close.className = "btn btn--ghost modal-close";
    close.textContent = "Close";
    close.addEventListener("click", function () { dialog.close(); });
    head.appendChild(h);
    head.appendChild(close);
    var body = doc.createElement("div");
    body.className = "modal-body";
    body.id = "tradeoff-body";
    dialog.appendChild(head);
    dialog.appendChild(body);
    dialog.addEventListener("click", function (e) { if (e.target === dialog) dialog.close(); });   // backdrop click
    dialog.addEventListener("close", function () { if (opener && opener.focus) opener.focus(); });
    doc.body.appendChild(dialog);
    return dialog;
  }
  function openModal(key, trigger) {
    var m = MODALS[key];
    if (!m) return;
    var d = ensureDialog();
    opener = trigger || null;
    byId("tradeoff-title").textContent = m.title;
    byId("tradeoff-body").innerHTML = m.body;   // static, trusted strings defined above
    if (typeof d.showModal === "function") d.showModal();
    else d.setAttribute("open", "");
    d.querySelector(".modal-close").focus();
  }
  doc.addEventListener("click", function (e) {
    var el = /** @type {Element} */ (e.target);
    var t = el && el.closest ? el.closest("[data-modal]") : null;
    if (t) { e.preventDefault(); openModal(t.getAttribute("data-modal"), t); }
  });
  Array.prototype.forEach.call(doc.querySelectorAll("[data-modal]"), function (b) { b.setAttribute("aria-haspopup", "dialog"); });

  // ------------------------------------------------------------------------------------------ chaos bar
  var dustBtn = byId("chaos-dust");
  if (!dustBtn) {
    global.EcoGridChaos = { open: openModal, modals: Object.keys(MODALS) };
    return;
  }
  var berRange = /** @type {HTMLInputElement} */ (byId("chaos-ber")), berOut = byId("chaos-ber-out"), berApply = byId("chaos-ber-apply");
  var floodBtn = byId("chaos-flood"), dbBtn = byId("chaos-db");
  var berDirty = false, berSynced = false;

  function syncBerLabel() {
    var v = Number(berRange.value).toFixed(1);
    berOut.textContent = v + " %";
    berRange.setAttribute("aria-valuetext", v + " %");
  }
  berRange.addEventListener("input", function () { berDirty = true; syncBerLabel(); });

  function report(label, r) {
    var msg;
    if (!r) msg = label + ": no answer.";
    else if (r.verdict === "LOCAL" || (r.ok && r.verdict === undefined)) msg = label + ": done.";
    else msg = label + ": " + NOC.describeResult(r) + (r.note ? " " + r.note + "." : "");
    NOC.announce("chaos-log", msg);
  }
  function busy(btn, on) { btn.disabled = on; }

  dustBtn.addEventListener("click", function () {
    var on = dustBtn.getAttribute("aria-pressed") !== "true";
    busy(dustBtn, true);
    NOC.source.chaos("dust", { enabled: on }).then(function (r) { if (r && r.approved) press(dustBtn, on, "End dust storm", "Start dust storm"); report(on ? "Dust storm on" : "Dust storm off", r); })
      .catch(function (e) { report("Dust storm", { ok: false, error: e.message }); })
      .then(function () { busy(dustBtn, false); });
  });
  berApply.addEventListener("click", function () {
    var pct = Number(berRange.value);
    busy(berApply, true);
    NOC.source.chaos("ber", { percent: pct }).then(function (r) { berDirty = false; report("Bit-error rate " + pct.toFixed(1) + " %", r); })
      .catch(function (e) { report("Bit-error rate", { ok: false, error: e.message }); })
      .then(function () { busy(berApply, false); });
  });
  floodBtn.addEventListener("click", function () {
    var on = floodBtn.getAttribute("aria-pressed") !== "true";
    busy(floodBtn, true);
    NOC.source.chaos("flood", { enabled: on, seconds: 30 }).then(function (r) { if (r && r.approved) press(floodBtn, on, "Stop the flood", "Launch 30 s flood"); report(on ? "Flood started (30 s)" : "Flood stopped", r); })
      .catch(function (e) { report("Flood", { ok: false, error: e.message }); })
      .then(function () { busy(floodBtn, false); });
  });
  dbBtn.addEventListener("click", function () {
    var on = dbBtn.getAttribute("aria-pressed") !== "true";
    busy(dbBtn, true);
    NOC.source.chaos("db", { enabled: on }).then(function (r) { if (r && r.ok !== false) press(dbBtn, on, "Restore the database", "Cut the database"); report(on ? "Database blackout started" : "Database restored", r); })
      .catch(function (e) { report("Database blackout", { ok: false, error: e.message }); })
      .then(function () { busy(dbBtn, false); });
  });

  function press(btn, on, onText, offText) {
    btn.setAttribute("aria-pressed", on ? "true" : "false");
    var want = on ? onText : offText;
    if (btn.textContent !== want) btn.textContent = want;
  }

  NOC.source.onMode(function (mode) {
    var t = byId("chaos-source");
    if (t) t.textContent = mode === "live" ? "Commands go to the live RTU daemon as signed ADMIN downlink frames through the gateway." :
      "Gateway offline: commands go to the Digital Twin RTU as signed ADMIN downlink frames, encrypted in this browser.";
  });

  NOC.source.subscribe(function (s) {
    var c = s.chaos, r = s.resilience;
    press(dustBtn, c.dustStorm, "End dust storm", "Start dust storm");
    byId("chaos-dust-state").textContent = c.dustStorm ? "Dust storm blowing: solar at a quarter, PM2.5 above 180 µg/m³" : "Clear sky";
    if (!berSynced || (!berDirty && doc.activeElement !== berRange)) {
      berRange.value = String(c.berPercent);
      syncBerLabel();
      berSynced = true;
    }
    byId("chaos-ber-state").textContent = "Set " + fmt(c.berPercent, 1) + " % · measured " + fmt(c.measuredBerPercent, 2) +
      " % · frames surviving " + (s.pipeline.frameSurvivalPct === null || s.pipeline.frameSurvivalPct === undefined ? "--" : fmt(s.pipeline.frameSurvivalPct, 1) + " %");
    press(floodBtn, c.flood, "Stop the flood", "Launch 30 s flood");
    byId("chaos-flood-state").textContent = c.flood ? "Attack running, " + c.floodRemainingS + " s left · " + fmt(s.pipeline.rateLimitedPerSec, 0) + " msg/s shed by the token bucket" :
      (s.pipeline.rateLimited ? "No attack running · " + fmt(s.pipeline.rateLimited, 0) + " datagrams shed so far" : "No attack running");
    press(dbBtn, c.dbBlackout, "Restore the database", "Cut the database");
    byId("chaos-db-state").textContent = (c.dbBlackout ? "Database down · " : "Database writes healthy · ") + "breaker " + r.circuitBreaker +
      (r.walPending ? " · " + fmt(r.walPending, 0) + " frames waiting in the WAL" : "");
  });

  global.EcoGridChaos = { open: openModal, modals: Object.keys(MODALS) };
})(window);
