// EcoGrid Sentinel v2.1 - `tsc --noEmit -p <tsconfig>` through the TypeScript compiler API (node tools/tscheck.cjs <typescript.js> <tsconfig.json>).
// Used by tools/check_js_types.py so the check also runs where only an Electron app (VS Code) ships a TypeScript copy.
const ts = require(process.argv[2]);
const cfgPath = process.argv[3];
const cfg = ts.readConfigFile(cfgPath, ts.sys.readFile);
if (cfg.error) { console.error(ts.flattenDiagnosticMessageText(cfg.error.messageText, "\n")); process.exit(2); }
const parsed = ts.parseJsonConfigFileContent(cfg.config, ts.sys, require("path").dirname(cfgPath));
const program = ts.createProgram(parsed.fileNames, parsed.options);
const diags = ts.getPreEmitDiagnostics(program);
for (const d of diags) {
  const msg = ts.flattenDiagnosticMessageText(d.messageText, "\n");
  if (d.file) { const p = d.file.getLineAndCharacterOfPosition(d.start); console.log(`${d.file.fileName.split("/").slice(-2).join("/")}:${p.line + 1}:${p.character + 1} TS${d.code} ${msg}`); }
  else console.log(`TS${d.code} ${msg}`);
}
console.log(`typescript ${ts.version}: ${parsed.fileNames.length} files, ${diags.length} diagnostics`);
process.exit(diags.length ? 1 : 0);
