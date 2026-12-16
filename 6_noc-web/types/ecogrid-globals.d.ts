/* EcoGrid Sentinel v2.1 - ambient types for the NOC's classic scripts (checked by `tsc -p 6_noc-web/tsconfig.json`).
   The pages load plain <script> files (no modules, so they also work from file://); each one attaches its API to
   window. These declarations describe those globals so `checkJs` can verify every cross-file call. */

/** One field node of the 12-node campus manifest (generated from campus_microgrid.xml). */
interface EcoGridNodeSpec {
  id: number; code: string; name: string; sector: "SOLAR_BANK" | "BATTERY_VAULT" | "FILTRATION_BAY";
  capacity: number; unit: string; state: string; locked: boolean; maxTempC: number;
  maxDodPct?: number; minSocPct?: number; [extra: string]: any;
}

interface EcoGridTopology {
  metadata: { SystemName: string; [k: string]: string };
  zones: Array<{ id: string; vlan: number; ipv4_cidr: string; ipv6_cidr: string; iec62443_level: string; [k: string]: any }>;
  nodes: EcoGridNodeSpec[];
  [k: string]: any;
}

/** Result shape of a reservation check / gateway /api/reserve call. */
interface EcoGridReserveResult { ok: boolean; code?: string; error?: string; receipt?: any; stored?: string; note?: string; [k: string]: any }

/** A running browser twin (js/codec-twin.js Twin): same JSON contract as the Java gateway's REST API. */
interface EcoGridTwin {
  /** Builds the same ecogrid.state.v2 JSON that GET /api/state returns. */
  state(): any;
  /** Advances the 12 RTUs, the RF channel and the gateway pipeline to wall-clock time `now` (ms). */
  tick(now: number): void;
  /** Sends one signed downlink command through the Edge SIS; returns the verdict record. */
  command(target: number, opcode: number, argX10: number, role: number): any;
  /** Same contract as POST /api/chaos. */
  chaos(type: "dust" | "ber" | "flood" | "db" | string, body?: any): any;
  [k: string]: any;
}

/** window.EcoGridDigitalTwin - byte-exact JavaScript port of the RTU/gateway wire codec. */
interface EcoGridDigitalTwinApi {
  version: string;
  constants: Record<string, number>;
  sisVerdicts: string[];
  stateNames: string[];
  codec: Record<string, any>;
  entropy: { symbol(delta: number): number; ofSymbols(symbols: number[]): any; classify(hmm: number, n: number): string };
  evaluateEdgeSis(cmd: any, locked: boolean, maintenance: boolean, tempC: number, sector: string, minSocPct: number, maxTempC: number): string;
  checkReservation(req: any, bookings: any[], runtimeNode?: any): any;
  nodeByCode(code: string): EcoGridNodeSpec | null;
  ceilingFor(n: EcoGridNodeSpec): number;
  runGoldenVectors(): { frames: any[]; entropy: any[]; checks: Array<{ ok: boolean; what: string }>; passed: number; failed: number; [k: string]: any };
  crossCheckWebCrypto(): Promise<any>;
  createTwin(options?: any): EcoGridTwin;
}

/** window.EcoGridNOC - shared helpers exported by js/app.js for js/chaos-and-modals.js. */
interface EcoGridNocApi {
  source: any;
  store: { read(key: string, fallback: any): any; write(key: string, value: any): void };
  describeResult(r: any): string;
  announce(regionId: string, message: string): void;
  fmt(v: any, digits?: number): string;
  byId(id: string): HTMLElement;
  makeEl<K extends keyof HTMLElementTagNameMap>(tag: K, className?: string | null, text?: any): HTMLElementTagNameMap[K];
}

interface Window {
  ECOGRID_TOPOLOGY: EcoGridTopology;
  ECOGRID_CODEBOOK: { version: string; keyframeInterval: number; bitLengths: number[]; books: number[][]; [k: string]: any };
  ECOGRID_TEST_VECTORS: any;
  EcoGridDigitalTwin: EcoGridDigitalTwinApi;
  EcoGridNOC: EcoGridNocApi;
  EcoGridChaos: { open(id: string, opener?: Element): void; modals: string[]; [k: string]: any };
  /** Set by the architecture page's in-browser golden-vector self-test (read by tools/verify_noc_web.py). */
  __egSelfTest: { result: any; webcrypto: any };
}
