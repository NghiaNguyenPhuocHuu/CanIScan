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

// With a total, the bar fills up as tick() is called. Without one, it only shows that work goes on.
function say(text, total) {
  $("status").textContent = text;
  $("count").textContent = "";
  $("meter").hidden = !text;
  $("meter").removeAttribute("value");
  if (total) Object.assign($("meter"), { max: total, value: 0 });
}

function tick() {
  const meter = $("meter");
  meter.value += 1;
  $("count").textContent = `${meter.value} of ${meter.max}`;
}

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const encodePath = (path) => path.split("/").map(encodeURIComponent).join("/");

// ---------------------------------------------------------------- scanner

let reveal; // timer for the example on the front page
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
      say(`Downloading ${plural(queue.length, "agent file")} from ${repo}`, queue.length);
      await Promise.all(Array.from({ length: PARALLEL }, async () => {
        for (let path; (path = queue.shift()) !== undefined;) {
          const { r, body } = await download(`${RAW}/${repo}/${sha}/${encodePath(path)}`);
          if (!r.ok) throw new ScanError(`GitHub did not send ${path} (HTTP ${r.status}), so the scan would be incomplete.`);
          files.add(path, py.toPy(body));
          tick();
        }
      }));
    }
    say("Checking the files");
    await new Promise((done) => setTimeout(done, 30)); // the scan blocks the page, so let it paint first
    return { report: JSON.parse(files.report()), sha };
  } finally {
    files.close();
    files.destroy();
  }
}

// ---------------------------------------------------------------- page

const SEVERITIES = ["critical", "high", "medium", "low"];

function groupBy(list, key) {
  const groups = new Map();
  for (const item of list) groups.set(key(item), [...(groups.get(key(item)) ?? []), item]);
  return [...groups.values()];
}

function finding(f, link) {
  const line = f.line && `line\u00a0${f.line}`;
  const what = el("div", {}, el("p", { className: "what" }, f.message));
  if (f.evidence) what.append(el("pre", {}, f.evidence));
  return el("li", { className: `finding ${f.severity}` }, el("span", { className: "sev" }, f.severity), what,
    line ? el("span", { className: "line" }, link ? el("a", { href: link(f) }, line) : line) : "");
}

// One panel per file. Findings with the same fix share it, so it is only written once.
function filePanel(findings, link) {
  const groups = groupBy(findings, (f) => f.rule_id + f.remediation).map((group) => {
    const [{ rule_id, rule, remediation }] = group;
    return el("div", { className: "group" }, el("ul", {}, ...group.map((f) => finding(f, link))),
      el("p", { className: "fix" }, el("b", {}, "Fix: "), remediation, " ",
        el("a", { href: `${HOME}#${rule_id.toLowerCase()}` }, `${rule_id} ${rule}`)));
  });
  return el("details", { className: "tray", open: true },
    el("summary", {}, el("h3", {}, findings[0].path), " ", el("span", {}, plural(findings.length, "issue"))), ...groups);
}

function severityFilter(findings, summary, draw) {
  const button = (text, severity) => {
    const node = el("button", { type: "button", className: `filter ${severity ?? ""}` }, text);
    node.setAttribute("aria-pressed", !severity);
    node.addEventListener("click", () => {
      for (const other of bar.children) other.setAttribute("aria-pressed", other === node);
      draw(findings.filter((f) => !severity || f.severity === severity));
    });
    return node;
  };
  const bar = el("div", { className: "filters", role: "group", ariaLabel: "Show by severity" }, button(`All ${findings.length}`),
    ...SEVERITIES.filter((s) => summary[s]).map((s) => button(`${summary[s]} ${s}`, s)));
  return bar;
}

function verdict({ files }, { findings, errors }) {
  if (findings.length) return `${plural(findings.length, "issue")} found`;
  if (errors.length) return "No issues found, but not everything was checked";
  return files ? "No issues found" : "No agent files found";
}

function show({ report, sha }, title, repo) {
  const { summary, errors } = report;
  // Worst first: the files, and the findings in each file.
  const findings = report.findings.toSorted((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  const heading = verdict(summary, report);
  const where = el("p", {}, el("b", {}, title), `, ${plural(summary.files, "agent file")}`);
  const sign = el("div", { className: `sign ${findings.length ? "found" : ""}` }, el("h2", {}, heading), where);
  if (sha) where.append(" at commit ", el("a", { href: `https://github.com/${repo}/tree/${sha}` }, sha.slice(0, 7)));
  if (!findings.length) {
    sign.append(el("p", {}, summary.files ? "This covers the agent files, not the rest of the code." : "There was nothing to check in this repository."));
  } else if (repo) {
    sign.append(el("p", {}, "Not your repository? Tell the owner privately before you post about it. ",
      el("a", { href: `https://github.com/${repo}/security` }, "Open its security page")));
  } else {
    sign.append(el("p", {}, "This repository is made up, and so are its tokens. Paste a real one above to scan it."));
  }
  const share = el("button", { type: "button", className: "quiet" }, "Copy link to this scan");
  share.addEventListener("click", () => copy(share, location.href));
  sign.append(share);
  const out = [sign];

  if (errors.length) {
    out.push(el("details", { className: "skipped", open: !findings.length }, el("summary", {}, `Not checked, or checked in part (${errors.length})`),
      el("ul", {}, ...errors.map((e) => el("li", {}, e)))));
  }
  if (findings.length) {
    const link = sha && ((f) => `https://github.com/${repo}/blob/${sha}/${encodePath(f.path)}?plain=1#L${f.line}`);
    const list = el("div");
    const draw = (some) => list.replaceChildren(...groupBy(some, (f) => f.path).map((group) => filePanel(group, link)));
    draw(findings);
    out.push(severityFilter(findings, summary, draw), list);
  }
  $("results").replaceChildren(...out);
  document.title = `${heading}: ${title} | CanIScan`;
}

function showProblem(message, url) {
  const box = el("div", { className: "problem" }, el("h2", {}, "Not scanned"), el("p", {}, message));
  if (url) box.append(el("p", {}, "To scan on your computer:"), el("pre", {}, `pipx install caniscan\ncaniscan ${url}`));
  $("results").replaceChildren(box);
  document.title = "Not scanned | CanIScan";
}

function showSnippets(repo, url) {
  const page = new URL("./", document.baseURI).href;
  // After the demo, the badge and command show where the repository goes.
  $("badge").textContent = "[![Scan with CanIScan](https://img.shields.io/badge/scan_with-CanIScan-ffc72c)]"
    + `(${page}?repo=${repo ?? "OWNER/REPO"})`;
  $("cli").textContent = `pipx install caniscan\ncaniscan ${url ?? "https://github.com/OWNER/REPO"}`;
  $("use").hidden = false;
}

async function copy(button, text, source) {
  const label = button.textContent;
  button.disabled = true; // a second click would save "Copied" as the label
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = "Copied";
  } catch {
    if (source) getSelection().selectAllChildren(source);
    button.textContent = source ? "Selected, press Ctrl or Cmd + C" : "Copy it from the address bar";
  }
  setTimeout(() => { button.textContent = label; button.disabled = false; }, 2000);
}

// Every scan gets its own address, so Back returns to the page before it.
function setAddress(query) {
  if (location.search !== query) history.pushState(null, "", query);
}
addEventListener("popstate", () => location.reload());

let busy = false;
async function run(work) {
  if (busy) return;
  busy = true;
  $("scan").disabled = $("demo").disabled = true;
  $("results").hidden = $("use").hidden = true;
  clearTimeout(reveal);
  document.body.classList.add("compact");
  scrollTo(0, 0);
  let url;
  try {
    say("Loading the scanner (about 7 MB the first time)");
    await work(await scanner(), (u) => { url = u; });
  } catch (e) {
    showProblem(explain(e), url);
  } finally {
    busy = false;
    $("scan").disabled = $("demo").disabled = false;
    say("");
    $("results").hidden = false;
    $("results").focus({ preventScroll: true });
  }
}

function scanUrl(text) {
  return run(async (scan, setUrl) => {
    const [repo, ref] = JSON.parse(scan.web.target(text));
    const url = `https://github.com/${repo}${ref === "HEAD" ? "" : `/tree/${encodePath(ref)}`}`;
    setUrl(url);
    const query = `?repo=${repo}${ref === "HEAD" ? "" : `&ref=${encodeURIComponent(ref)}`}`;
    setAddress(query);
    show(await scanRepo(scan, repo, ref), repo, repo);
    showSnippets(repo, url);
  });
}

function scanDemo() {
  return run(async ({ web }) => {
    setAddress("?demo");
    show({ report: JSON.parse(web.demo()) }, "Vulnerable example");
    showSnippets();
  });
}

function setView(agent) {
  clearTimeout(reveal);
  $("file").classList.toggle("agent", agent);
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
$("demo").addEventListener("click", scanDemo);
// Someone who types a repository will scan it, so load the scanner in the meantime.
$("url").addEventListener("input", () => scanner().catch(() => {}), { once: true });

for (const pre of document.querySelectorAll(".snippet pre")) {
  const button = el("button", { type: "button", className: "link" }, "Copy");
  const heading = pre.closest(".snippet").querySelector("h3");
  button.setAttribute("aria-label", `Copy: ${heading.textContent}`);
  button.addEventListener("click", () => copy(button, pre.textContent.trim(), pre));
  const row = el("div", { className: "head" });
  heading.replaceWith(row);
  row.append(heading, button);
}

const params = new URLSearchParams(location.search);
if (params.get("repo")) {
  const ref = params.get("ref");
  $("url").value = `https://github.com/${params.get("repo")}${ref ? `/tree/${encodePath(ref)}` : ""}`;
  scanUrl($("url").value);
} else if (params.has("demo")) {
  scanDemo();
} else if (!matchMedia("(prefers-reduced-motion: reduce)").matches) {
  reveal = setTimeout(() => setView(true), 1800); // show the hidden text once, unless the visitor acts first
}
