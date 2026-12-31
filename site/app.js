// Downloads a repository's agent files from GitHub and scans them here, in the browser.
// Text from the scanned files is hostile: it only ever reaches the page through textContent (see el()).

const HOME = "https://github.com/NghiaNguyenPhuocHuu/CanIScan";
const API = "https://api.github.com/repos";
const RAW = "https://raw.githubusercontent.com";
const PARALLEL = 8;
const $ = (id) => document.getElementById(id);

class ScanError extends Error {}

function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children); // strings become text nodes
  return node;
}

const say = (text) => { $("status").textContent = text; };
const encodePath = (path) => path.split("/").map(encodeURIComponent).join("/");

// ---------------------------------------------------------------- scanner

let loading;
function scanner() {
  loading ??= loadScanner().catch((e) => {
    loading = undefined; // let the next click try again
    throw new ScanError(`The scanner could not be loaded: ${e.message}`);
  });
  return loading;
}

async function loadScanner() {
  const { loadPyodide } = await import("./pyodide/pyodide.mjs");
  const get = async (name) => {
    const r = await fetch(name);
    if (!r.ok) throw new Error(`${name}: HTTP ${r.status}`);
    return new Uint8Array(await r.arrayBuffer());
  };
  const [py, zip, web, demo] = await Promise.all([
    loadPyodide({ indexURL: new URL("pyodide/", document.baseURI).href }),
    get("caniscan.zip"), get("scan_web.py"), get("make_demo.py"),
  ]);
  py.unpackArchive(zip, "zip", { extractDir: "/app" });
  py.FS.writeFile("/app/scan_web.py", web);
  py.FS.writeFile("/app/make_demo.py", demo);
  py.runPython("import sys; sys.path.insert(0, '/app')");
  return { py, web: py.pyimport("scan_web") };
}

// Our own Python errors are written for people. Anything else is a bug.
function explain(e) {
  if (e instanceof ScanError) return e.message;
  const last = String(e.message ?? e).trim().split("\n").pop();
  const text = last.replace(/^[\w.]+: /, "");
  if (["SiteError", "RemoteError"].includes(e.type)) return text[0].toUpperCase() + text.slice(1) + ".";
  return `The scan stopped because of a bug in CanIScan: ${last}`;
}

// ---------------------------------------------------------------- GitHub

async function download(url, options = {}) {
  try {
    const r = await fetch(url, { ...options, credentials: "omit", signal: AbortSignal.timeout(60000) });
    return { r, body: new Uint8Array(await r.arrayBuffer()) };
  } catch {
    throw new ScanError("GitHub could not be reached. Check your connection and scan again.");
  }
}

async function api(path, repo, accept) {
  const { r, body } = await download(`${API}/${repo}/${path}`, { headers: { Accept: accept } });
  if (r.ok) return new TextDecoder().decode(body);
  if (r.status === 429 || (r.status === 403 && r.headers.get("x-ratelimit-remaining") === "0")) {
    const reset = Number(r.headers.get("x-ratelimit-reset"));
    const when = reset ? `after ${new Date(reset * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}` : "in an hour";
    throw new ScanError(`GitHub allows about 60 lookups an hour from your network, and they are used up. Scan again ${when}, or scan on your computer.`);
  }
  if (r.status === 404 || r.status === 422) {
    throw new ScanError(`${repo} can't be scanned here for privacy reasons: it is private, or the repository or branch doesn't exist. If it is yours, scan it on your computer.`);
  }
  if (r.status === 409) throw new ScanError(`${repo} is empty.`);
  throw new ScanError(`GitHub answered with an error (HTTP ${r.status}). Scan again in a minute.`);
}

async function scanRepo({ py, web }, repo, ref) {
  say(`Listing the files in ${repo}`);
  const sha = await api(`commits/${encodePath(ref)}`, repo, "application/vnd.github.sha");
  const tree = await api(`git/trees/${sha}?recursive=1`, repo, "application/vnd.github+json");
  const files = web.Repo(tree);
  try {
    // Several rounds: an @import or a symlink can point to another file.
    for (let queue; (queue = JSON.parse(files.needed())).length;) {
      say(`Downloading ${queue.length} agent ${queue.length === 1 ? "file" : "files"} from ${repo}`);
      await Promise.all(Array.from({ length: PARALLEL }, async () => {
        for (let path; (path = queue.shift()) !== undefined;) {
          const { r, body } = await download(`${RAW}/${repo}/${sha}/${encodePath(path)}`);
          if (!r.ok) throw new ScanError(`GitHub did not send ${path} (HTTP ${r.status}), so the scan would be incomplete.`);
          files.add(path, py.toPy(body));
        }
      }));
    }
    return { report: JSON.parse(files.report()), sha };
  } finally {
    files.close();
    files.destroy();
  }
}

// ---------------------------------------------------------------- page

const SEVERITIES = ["critical", "high", "medium", "low"];

function finding(f, link) {
  const box = el("article", { className: `finding ${f.severity}` });
  box.append(el("p", { className: "what" }, f.message));
  const meta = el("p", { className: "meta" }, el("span", { className: "sev" }, f.severity), ", ",
    el("a", { href: `${HOME}#${f.rule_id.toLowerCase()}` }, `${f.rule_id} ${f.rule}`));
  if (f.line) meta.append(", ", link ? el("a", { href: link(f) }, `line\u00a0${f.line}`) : `line\u00a0${f.line}`);
  box.append(meta);
  if (f.evidence) box.append(el("pre", {}, f.evidence));
  box.append(el("p", { className: "fix" }, f.remediation));
  return box;
}

function show({ report, sha }, title, repo) {
  const { summary, findings, errors } = report;
  const files = `${summary.files} agent ${summary.files === 1 ? "file" : "files"}`;
  const out = [el("h2", {}, title)];
  if (sha) {
    out.push(el("p", { className: "meta" }, `${files} at commit `,
      el("a", { href: `https://github.com/${repo}/tree/${sha}` }, sha.slice(0, 7))));
  }
  if (findings.length) {
    const counts = SEVERITIES.filter((s) => summary[s]).map((s) => el("b", { className: `sev ${s}` }, `${summary[s]} ${s}`));
    out.push(el("p", { className: "counts" }, ...counts));
  } else if (!summary.files) {
    out.push(el("p", {}, "No agent files found, so there was nothing to check."));
  } else {
    out.push(el("p", {}, `No issues found in ${files}. This doesn't cover the rest of the code.`));
  }
  if (errors.length) {
    out.push(el("details", { open: !findings.length }, el("summary", {}, `Not checked, or checked in part (${errors.length})`),
      el("ul", {}, ...errors.map((e) => el("li", {}, e)))));
  }
  const link = sha && ((f) => `https://github.com/${repo}/blob/${sha}/${encodePath(f.path)}?plain=1#L${f.line}`);
  let path;
  for (const f of findings) {
    if (f.path !== path) out.push(el("h3", { className: "path" }, path = f.path));
    out.push(finding(f, link));
  }
  $("results").replaceChildren(...out);
}

function showProblem(message, url) {
  const box = el("div", { className: "problem" }, el("p", {}, message));
  if (url) box.append(el("pre", {}, `pipx install caniscan\ncaniscan ${url}`));
  $("results").replaceChildren(el("h2", {}, "Not scanned"), box);
}

function showSnippets(repo, url) {
  const page = new URL("./", document.baseURI).href;
  // The demo has no address of its own: the badge and command then show where the repository goes.
  $("share").textContent = repo ? location.href : page;
  $("badge").textContent = "[![Scan with CanIScan](https://img.shields.io/badge/scan_with-CanIScan-ffc72c)]"
    + `(${page}?repo=${repo ?? "OWNER/REPO"})`;
  $("cli").textContent = `pipx install caniscan\ncaniscan ${url ?? "https://github.com/OWNER/REPO"}`;
  $("use").hidden = false;
}

let busy = false;
async function run(work) {
  if (busy) return;
  busy = true;
  $("scan").disabled = $("demo").disabled = true;
  $("results").hidden = $("use").hidden = true;
  let url;
  try {
    say("Loading the scanner (about 7 MB the first time)");
    await work(await scanner(), (u) => { url = u; });
    $("xray").hidden = true;
  } catch (e) {
    showProblem(explain(e), url);
  } finally {
    busy = false;
    $("scan").disabled = $("demo").disabled = false;
    say("");
    $("results").hidden = false;
    $("results").focus();
  }
}

function scanUrl(text) {
  return run(async (scan, setUrl) => {
    const [repo, ref] = JSON.parse(scan.web.target(text));
    const url = `https://github.com/${repo}${ref === "HEAD" ? "" : `/tree/${encodePath(ref)}`}`;
    setUrl(url);
    const query = `?repo=${repo}${ref === "HEAD" ? "" : `&ref=${encodeURIComponent(ref)}`}`;
    history.replaceState(null, "", query);
    show(await scanRepo(scan, repo, ref), repo, repo);
    showSnippets(repo, url);
  });
}

function setView(agent) {
  document.querySelector(".hidden-text").hidden = !agent;
  $("view-agent").setAttribute("aria-pressed", agent);
  $("view-you").setAttribute("aria-pressed", !agent);
}

$("view-you").addEventListener("click", () => setView(false));
$("view-agent").addEventListener("click", () => setView(true));
$("form").addEventListener("submit", (event) => {
  event.preventDefault();
  scanUrl($("url").value);
});
$("demo").addEventListener("click", () => run(async ({ web }) => {
  history.replaceState(null, "", "./");
  show({ report: JSON.parse(web.demo()) }, "Vulnerable example");
  showSnippets();
}));

for (const pre of document.querySelectorAll(".snippet > pre")) {
  const button = el("button", { type: "button", className: "link" }, "Copy");
  const heading = pre.parentElement.querySelector("h3");
  button.setAttribute("aria-label", `Copy: ${heading.textContent}`);
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(pre.textContent.trim());
      button.textContent = "Copied";
    } catch {
      getSelection().selectAllChildren(pre);
      button.textContent = "Selected, press Ctrl or Cmd + C";
    }
    setTimeout(() => { button.textContent = "Copy"; }, 2000);
  });
  const row = el("div");
  heading.replaceWith(row);
  row.append(heading, button);
}

const params = new URLSearchParams(location.search);
if (params.get("repo")) {
  const ref = params.get("ref");
  $("url").value = `https://github.com/${params.get("repo")}${ref ? `/tree/${encodePath(ref)}` : ""}`;
  scanUrl($("url").value);
}
