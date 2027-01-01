// The lab: talks to the worker that runs Case Zero, and shows its report in a sandboxed frame.
const $ = (id) => document.getElementById(id);
const worker = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
const status = $("status");
const buttons = [$("run-demo"), $("pick-folder")];
let started = 0;
let busy = true;
let urls = [];
let pendingReport = null;

// The viewer page says when it's listening; then it gets the report, once.
window.addEventListener("message", (event) => {
  const frame = $("report");
  if (event.source !== frame.contentWindow || event.data !== "case-zero-viewer-ready" || pendingReport === null) return;
  frame.contentWindow.postMessage(pendingReport, "*");
  pendingReport = null;
});

function setStatus(text, working = false) {
  status.textContent = text;
  status.classList.toggle("busy", working);
}

function setBusy(value) {
  busy = value;
  for (const button of buttons) button.disabled = value;
}

const VERDICTS = {
  confirmed: ["Compromised (confirmed)", "bad"], likely: ["Likely compromised", "bad"],
  possible: ["Possible: worth a look", "warn"], no_evidence: ["No evidence of compromise", "ok"],
};

function text(tag, value, className) {
  const node = document.createElement(tag);
  node.textContent = value;
  if (className) node.className = className;
  return node;
}

function showVerdict(caseJson) {
  const box = $("verdict");
  box.replaceChildren();
  const accounts = (caseJson.accounts || []).filter((a) => a.verdict !== "no_evidence" && a.user);
  const worst = ["confirmed", "likely", "possible"].find((v) => accounts.some((a) => a.verdict === v)) || "no_evidence";
  const [label, tone] = VERDICTS[worst];
  box.append(text("span", label, `v ${tone}`));
  if (accounts.length) {
    const list = document.createElement("ul");
    for (const account of accounts.slice(0, 6)) list.append(text("li", `${account.user}: ${(VERDICTS[account.verdict] || [account.verdict])[0]}`));
    box.append(list);
  }
  const findings = (caseJson.findings || []).filter((f) => f.severity === "high" || f.severity === "medium").length;
  box.append(text("span", `${findings} medium or high findings`, "fp"));
  box.append(text("span", `case fingerprint ${caseJson.case_sha256 || "?"}`, "fp hash"));
  box.hidden = false;
}

function showReport(report, caseText) {
  for (const url of urls) URL.revokeObjectURL(url);
  const reportUrl = URL.createObjectURL(new Blob([report], { type: "text/html" }));
  const caseUrl = URL.createObjectURL(new Blob([caseText], { type: "application/json" }));
  urls = [reportUrl, caseUrl];
  const frame = $("report");
  pendingReport = report;
  frame.src = "viewer.html?" + Date.now();
  $("dl-report").href = reportUrl;
  $("dl-case").href = caseUrl;
  $("downloads").hidden = false;
  document.querySelector(".viewer").classList.add("has-report");
}

worker.onmessage = ({ data }) => {
  if (data.type === "ready") {
    setBusy(false);
    setStatus(`Ready. Case Zero ${data.version} is running in this tab.`);
    if (location.hash === "#demo") runDemo();
    return;
  }
  setBusy(false);
  if (data.type === "error") {
    setStatus(`Something went wrong: ${data.message}`);
    return;
  }
  const seconds = ((performance.now() - started) / 1000).toFixed(1);
  if (!data.report || !data.case) {
    const last = (data.log || "").trim().split("\n").slice(-2).join(" ");
    setStatus(`No report: ${last || "the evidence could not be read."}`);
    return;
  }
  setStatus(`Done in ${seconds} s, all of it in this browser tab.`);
  showVerdict(JSON.parse(data.case));
  showReport(data.report, data.case);
};

function runDemo() {
  if (busy) return;
  setBusy(true);
  started = performance.now();
  const option = $("scenario").selectedOptions[0];
  $("viewer-title").textContent = `demo: ${option.textContent}`;
  setStatus("Generating two weeks of a synthetic tenant, then triaging it…", true);
  worker.postMessage({ type: "demo", scenario: option.value, seed: 7 });
}

async function runFiles(entries) {
  if (busy || !entries.length) return;
  setBusy(true);
  started = performance.now();
  setStatus(`Reading ${entries.length} file(s) into memory…`, true);
  const files = [];
  let total = 0;
  for (const { file, path } of entries) {
    total += file.size;
    if (total > 1.5 * 1024 ** 3) {
      setBusy(false);
      setStatus("That is more than 1.5 GB. Use the command line version for exports this large.");
      return;
    }
    files.push({ path, bytes: await file.arrayBuffer() });
  }
  $("viewer-title").textContent = entries.length === 1 ? entries[0].path : `${entries.length} files`;
  setStatus("Triaging…", true);
  worker.postMessage({ type: "triage", files }, files.map((f) => f.bytes));
}

$("run-demo").addEventListener("click", runDemo);
document.querySelectorAll("[data-run-demo]").forEach((link) => link.addEventListener("click", () => setTimeout(runDemo, 300)));
$("files").addEventListener("change", (event) =>
  runFiles([...event.target.files].map((file) => ({ file, path: file.webkitRelativePath || file.name }))));
$("pick-folder").addEventListener("click", () => {
  const input = $("files");
  input.webkitdirectory = true;
  input.click();
  setTimeout(() => { input.webkitdirectory = false; }, 1000);
});

// Drag and drop, folders included.
async function walk(entry, prefix = "") {
  if (entry.isFile) return [{ file: await new Promise((ok, fail) => entry.file(ok, fail)), path: prefix + entry.name }];
  const reader = entry.createReader();
  const children = [];
  for (;;) {
    const batch = await new Promise((ok, fail) => reader.readEntries(ok, fail));
    if (!batch.length) break;
    children.push(...batch);
  }
  return (await Promise.all(children.map((child) => walk(child, `${prefix}${entry.name}/`)))).flat();
}
const drop = $("drop");
drop.addEventListener("dragover", (event) => { event.preventDefault(); drop.classList.add("over"); });
drop.addEventListener("dragleave", () => drop.classList.remove("over"));
drop.addEventListener("drop", async (event) => {
  event.preventDefault();
  drop.classList.remove("over");
  const items = [...event.dataTransfer.items].map((item) => item.webkitGetAsEntry && item.webkitGetAsEntry()).filter(Boolean);
  runFiles(items.length ? (await Promise.all(items.map((entry) => walk(entry)))).flat()
    : [...event.dataTransfer.files].map((file) => ({ file, path: file.name })));
});

// Tabs, with arrow-key support.
const tabs = [$("tab-demo"), $("tab-own")];
function select(tab) {
  for (const other of tabs) {
    const on = other === tab;
    other.setAttribute("aria-selected", String(on));
    other.tabIndex = on ? 0 : -1;
    $(other.getAttribute("aria-controls")).hidden = !on;
  }
  tab.focus();
}
tabs.forEach((tab, index) => {
  tab.addEventListener("click", () => select(tab));
  tab.addEventListener("keydown", (event) => {
    if (event.key === "ArrowRight" || event.key === "ArrowLeft") select(tabs[(index + (event.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length]);
  });
});

setBusy(true);
setStatus("Loading the analysis engine (about 12 MB, once)…", true);
worker.postMessage({ type: "boot" });
