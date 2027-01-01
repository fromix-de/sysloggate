// Takes the screenshots of the manual from the demo (internal/web/demo_test.go).
// Needs Go, Node.js and Chrome; the shots are described in release/capture.mjs of libgate.
//
//   node docs/images/capture.mjs [name ...]
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const libgate = execFileSync("go", ["list", "-m", "-f", "{{.Dir}}", "github.com/fromix-de/libgate"], { cwd: root, encoding: "utf8" }).trim();
const { capture } = await import(pathToFileURL(join(libgate, "release", "capture.mjs")));

const shots = [
  ["setup", "/", { fresh: true }],
  ["overview", "/", {}],
  ["overview-dark", "/", { dark: true }],
  ["anomalies", "/", { run: `document.querySelectorAll("details.finding-group").forEach((d, i) => { d.open = i < 2 })` }],
  ["log", "/log?show=all", { height: 1000 }],
  ["log-open", "/log/open", { height: 900 }],
  ["approve", "", { from: ["/log/open", `a[href^="/approve/"]`] }],
  ["hosts", "/clients", {}],
  ["host", "", { from: ["/clients?q=app01", `td a[href^="/clients/"]`] }],
  ["groups", "/groups", {}],
  ["group", "/groups/1", {}],
  ["profiles", "/profiles", { height: 1100 }],
  ["stats", "/stats", { height: 1200 }],
  ["audit", "/audit", {}],
  ["settings", "/settings", {}],
  ["listeners", "/settings?tab=listeners", {}],
  ["targets", "/settings?tab=targets", {}],
  ["certificates", "/settings?tab=certificates", {}],
  ["thresholds", "/settings?tab=anomalies", {}],
  ["notifications", "/settings?tab=notifications", {}],
  ["backup", "/settings?tab=backup", {}],
  ["network", "/modules/system/", {}],
  ["access", "/modules/system/access", {}],
  ["status", "/modules/system/status", {}],
  ["updates", "/modules/system/updates", {}],
  ["pair", "/modules/system/pair", {}],
  ["snmp", "/modules/system/snmp", {}],
  ["users", "/users", {}],
  ["changes", "", { form: ["/settings?tab=display", "product_footer", "IT-Betrieb, 0000"], path: "/settings/review" }],
  ["search", "/", { run: `document.dispatchEvent(new KeyboardEvent("keydown", { key: "k", ctrlKey: true, bubbles: true })); const i = document.activeElement; i.value = "zert"; i.dispatchEvent(new Event("input", { bubbles: true }))`, height: 700 }],
  ["pdf-cover", "/documentation", { pdf: "/Title", width: 900 }],
  ["pdf-grundschutz", "/documentation", { pdf: "OPS.1.1.5.A3", width: 900 }],
  ["documentation", "/documentation", {}],
];

await capture({ root, address: "127.0.0.1:19012", shots });
