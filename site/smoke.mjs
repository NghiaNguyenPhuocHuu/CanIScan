// Runs the built site's Python in Node: node site/smoke.mjs [_site]. Fails if the demo's findings are missing.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

// Without this, Node prints Pyodide's minified source (1 MB) instead of the error.
process.on("uncaughtException", (e) => {
  console.error(String(e.message).slice(-2000));
  process.exit(1);
});

const site = resolve(process.argv[2] ?? "_site");
const { loadPyodide } = await import(pathToFileURL(`${site}/pyodide/pyodide.mjs`));
const py = await loadPyodide({ indexURL: `${site}/pyodide/` });
const read = (name) => new Uint8Array(readFileSync(`${site}/${name}`));
py.unpackArchive(read("caniscan.zip"), "zip", { extractDir: "/app" });
for (const name of ["scan_web.py", "make_demo.py"]) py.FS.writeFile(`/app/${name}`, read(name));
py.runPython("import sys; sys.path.insert(0, '/app')");

const rules = new Set(JSON.parse(py.pyimport("scan_web").demo()).findings.map((f) => f.rule_id));
const missing = ["CS001", "CS003", "CS009", "CS010", "CS013"].filter((r) => !rules.has(r));
if (missing.length) {
  console.error(`demo scan did not report ${missing.join(", ")}`);
  process.exit(1);
}
console.log(`ok: the demo reports ${[...rules].sort().join(", ")}`);
