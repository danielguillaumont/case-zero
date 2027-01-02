// The landing page. Everything it shows first was written by Case Zero when the site was built (data/*.json).
// The engine itself (about 12 MB) loads only when someone checks their own email or payment.
const $ = (id) => document.getElementById(id);
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
const load = async (name) => (await fetch(`data/${name}.json`)).json();
function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

// ---------------------------------------------------------------- every record in the case, one at a time
const plot = $("plot");
if (plot) {
  const resting = $("readout").textContent;
  let field = null;
  plot.addEventListener("pointerenter", async () => { field ??= await load("field").catch(() => null); });
  plot.addEventListener("pointermove", (event) => {
    if (!field) return;
    const box = plot.getBoundingClientRect();
    const lane = Math.min(field.people.length - 1, Math.max(0, Math.floor(((event.clientY - box.top) / box.height) * field.people.length)));
    const minute = ((event.clientX - box.left) / box.width) * field.minutes;
    let near = null;
    for (const mark of field.marks) if (mark[1] === lane && (!near || Math.abs(mark[0] - minute) < Math.abs(near[0] - minute))) near = mark;
    if (!near) return;
    const at = new Date(Date.parse(field.start) + near[0] * 60e3);
    const when = at.toLocaleString("en-GB", { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", timeZone: "UTC" });
    $("readout").textContent = `${when}. ${near[3] ? `The intruder, as ${field.people[lane]},` : field.people[lane]} ${field.verbs[near[2]]}`.replace(/(\S+ \S+) email delivered/, "$1: email delivered").replace(/(\S+ \S+) mailbox/, "$1: mailbox");
    $("readout").classList.toggle("bad", Boolean(near[3]));
    $("cursor").style.cssText = `opacity:.5;left:${(near[0] / field.minutes) * 100}%`;
  });
  plot.addEventListener("pointerleave", () => { $("readout").textContent = resting; $("readout").classList.remove("bad"); $("cursor").style.opacity = 0; });
}

// ---------------------------------------------------------------- one case, solved
const wait = (ms) => new Promise((done) => setTimeout(done, ms));
let solving = false;
// Light up the intruder's lines in the log, and bring the first one into view without moving the page.
function find() {
  const first = $("raw").querySelector(".hit");
  $("raw-box").classList.add("found");
  if (first) $("raw").scrollTo({ top: first.offsetTop - $("raw").offsetTop - 70, behavior: calm ? "auto" : "smooth" });
}
async function solve() {
  if (solving) return;
  solving = true;
  const steps = [...document.querySelectorAll("#answer-body .step")];
  if (!calm) {
    steps.forEach((s) => s.classList.add("wait"));
    $("raw-box").classList.remove("found");
    $("raw").scrollTop = 0;
    await wait(700);
    find();
    await wait(600);
    for (const step of steps) { step.classList.remove("wait"); await wait(160); }
  }
  solving = false;
}
load("demo").then((demo) => {
  $("n-events").textContent = demo.events.toLocaleString("en-US");
  $("raw").replaceChildren(...demo.raw.map((line) => el("span", line.text, line.bad ? "hit" : undefined)));
  const body = $("answer-body");
  const person = demo.plain.people[0];
  const list = el("ol");
  for (const s of person.story) { const li = el("li", undefined, "step"); li.append(el("time", s.at.slice(11, 16)), el("span", s.text)); list.append(li); }
  const todo = el("ol", undefined, "todo");
  for (const s of demo.plain.steps.slice(0, 4)) { const li = el("li", undefined, "step"); li.append(el("span", s.do)); todo.append(li); }
  body.replaceChildren(el("p", demo.plain.headline, "big step"), el("h3", "What happened", "step"), list, el("h3", "Do this now", "step"), todo);
  if (calm) find();
  $("solve-again").addEventListener("click", solve);
  new IntersectionObserver((seen, watcher) => {
    if (!seen.some((s) => s.isIntersecting)) return;
    watcher.disconnect();
    solve();
  }, { threshold: 0.35 }).observe($("answer"));
}).catch(() => { $("answer-body").replaceChildren(el("p", "The sample case did not load. Please refresh the page.", "waiting")); });

// ---------------------------------------------------------------- spot the hacker
let cases = [], current = null, number = 0, daily = true, clock = 0, timer = null;
const today = new Date();
const dayNumber = Math.round((Date.UTC(today.getFullYear(), today.getMonth(), today.getDate()) - Date.UTC(2027, 0, 1)) / 864e5);
const shown = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;

function deal(index, isDaily) {
  number = index; daily = isDaily; current = cases[index]; clock = 0;
  clearInterval(timer); timer = null;
  $("game-clock").textContent = "0:00";
  $("game-label").textContent = isDaily ? `Case of the day, ${today.toLocaleDateString("en-US", { month: "long", day: "numeric" })}` : "Practice case";
  $("game-intro").textContent = `${current.who} ${current.job}. Someone else was in the account this week. Tap the three things ${current.first} did not do.`;
  $("game-result").textContent = "";
  $("after").hidden = true;
  $("check").hidden = false;
  $("rows").replaceChildren(...current.rows.map((row) => {
    const button = el("button");
    button.type = "button";
    button.setAttribute("aria-pressed", "false");
    button.append(el("span", "", "tick"), el("span", row.when, "when"), el("span", row.what, "what"));
    button.addEventListener("click", () => {
      if (button.getAttribute("aria-disabled") === "true") return;
      timer ??= setInterval(() => { $("game-clock").textContent = shown(++clock); }, 1000);
      const on = button.getAttribute("aria-pressed") !== "true";
      if (on && picks().length >= current.bad) return;
      button.setAttribute("aria-pressed", String(on));
      button.firstChild.textContent = on ? "✓" : "";
      ready();
    });
    const li = el("li");
    li.append(button);
    return li;
  }));
  ready();
}
const buttons = () => [...$("rows").querySelectorAll("button")];
const picks = () => buttons().flatMap((b, i) => (b.getAttribute("aria-pressed") === "true" ? [i] : []));
function ready() {
  const left = current.bad - picks().length;
  $("check").disabled = left > 0;
  $("check").textContent = left > 0 ? (left === current.bad ? "Pick three" : `Pick ${left} more`) : "Check my answer";
}
$("check").addEventListener("click", () => {
  clearInterval(timer);
  const chosen = picks();
  const found = chosen.filter((i) => current.rows[i].bad).length;
  buttons().forEach((button, i) => {
    const row = current.rows[i];
    button.setAttribute("aria-disabled", "true");
    if (!row.bad && !chosen.includes(i)) return;
    button.classList.toggle("was-bad", row.bad);
    const because = el("span", undefined, "because");
    because.append(el("span", row.bad ? "Hacker. " : "Not the hacker. ", row.bad ? "tag-bad" : "tag-ok"), row.why);
    button.append(because);
  });
  $("game-result").textContent = found === current.bad ? `All ${found}, in ${shown(clock)}. Case closed.` : `You found ${found} of ${current.bad}. The red ones were the hacker.`;
  $("lesson").textContent = current.lesson;
  $("check").hidden = true;
  $("after").hidden = false;
  $("share").dataset.text = `Case Zero, ${daily ? $("game-label").textContent.replace("Case of the day, ", "") : "practice case"}: found ${found} of ${current.bad} hacker moves in ${shown(clock)}. ${location.origin}${location.pathname}#game`;
  $("share").textContent = "Copy my result";
});
$("share").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText($("share").dataset.text); $("share").textContent = "Copied"; } catch { $("share").textContent = "Could not copy"; }
});
$("another").addEventListener("click", () => { deal((number + 1 + Math.floor(Math.random() * (cases.length - 1))) % cases.length, false); buttons()[0].focus(); });
load("cases").then((all) => { cases = all; deal(((dayNumber % all.length) + all.length) % all.length, true); })
  .catch(() => { $("game-intro").textContent = "Today's case did not load. Please refresh the page."; });

// ---------------------------------------------------------------- the engine, only when needed
let worker = null;
const waiting = {};
function engine(type, payload, transfer = []) {
  worker ??= Object.assign(new Worker(new URL("./worker.js", import.meta.url), { type: "module" }), {
    onmessage: ({ data }) => {
      for (const kind of data.type === "error" ? Object.keys(waiting) : [data.type]) {
        waiting[kind]?.(data.type === "error" ? { error: data.message } : data.result);
        delete waiting[kind];
      }
    },
    onerror: () => { for (const kind of Object.keys(waiting)) { waiting[kind]({ error: "The engine did not load." }); delete waiting[kind]; } worker = null; },
  });
  return new Promise((done) => { waiting[type] = done; worker.postMessage({ type, ...payload }, transfer); });
}
const LOADING = "Checking. The first time takes a few seconds while the engine loads (about 12 MB)…";

// ---------------------------------------------------------------- is this email real?
function rule(result) {
  const box = $("ruling");
  if (result.error) { box.className = "ruling"; box.replaceChildren(el("p", result.error, "waiting")); return; }
  box.className = `ruling ${result.verdict}`;
  const parts = [el("p", result.headline, "big"), el("p", result.summary)];
  const list = (title, items, tag, className) => { if (items.length) { const l = el(tag, undefined, className); l.append(...items); parts.push(el("h3", title), l); } };
  list("Why", result.reasons.map((r) => { const li = el("li"); li.append(el("b", r.title), r.why); return li; }), "ul");
  list("What to do", result.do.map((s) => el("li", s)), "ol");
  list("What this can't see", result.limits.map((s) => el("li", s)), "ul", "lim");
  box.replaceChildren(...parts);
}
async function judge(bytes) {
  $("ruling").className = "ruling";
  $("ruling").replaceChildren(el("p", LOADING, "waiting"));
  rule(await engine("email", { bytes }, [bytes]));
}
load("emails").then((samples) => {
  const show = (sample, button) => {
    for (const other of $("samples").children) other.setAttribute("aria-pressed", String(other === button));
    $("paste").value = `From: ${sample.from}\nSubject: ${sample.subject}\n\n${sample.body.replaceAll("\r", "")}${sample.attachments.length ? `\n\n[Attached: ${sample.attachments.join(", ")}]` : ""}`;
    rule(sample.result);
  };
  $("samples").replaceChildren(...samples.map((sample) => {
    const button = el("button");
    button.type = "button";
    button.append(el("b", sample.label), el("span", sample.subject));
    button.addEventListener("click", () => show(sample, button));
    return button;
  }));
  show(samples[0], $("samples").firstChild);
});
const unpick = () => { for (const other of $("samples").children) other.setAttribute("aria-pressed", "false"); };
$("paste").addEventListener("input", unpick);
$("check-email").addEventListener("click", () => {
  if ([...$("samples").children].some((b) => b.getAttribute("aria-pressed") === "true")) return [...$("samples").children].find((b) => b.getAttribute("aria-pressed") === "true").click();
  const text = $("paste").value.trim();
  if (text) judge(new TextEncoder().encode(text).buffer);
  else $("paste").focus();
});
$("eml").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  event.target.value = "";
  if (!file) return;
  unpick();
  $("paste").value = `[${file.name}]`;
  if (file.size > 25 * 1024 ** 2) return rule({ error: "That file is over 25 MB." });
  judge(await file.arrayBuffer());
});

// ---------------------------------------------------------------- already paid?
$("r-example").addEventListener("click", () => {
  const ago = new Date(Date.now() - 3 * 3600e3); // three hours ago, as this computer's clock writes it
  $("r-amount").value = "48200.00";
  $("r-sent").value = new Date(ago - ago.getTimezoneOffset() * 60e3).toISOString().slice(0, 16);
  $("r-payee").value = "Lab Partners";
  $("recall").requestSubmit();
});
function show(pack, note) {
  const steps = el("ol");
  for (const s of pack.script) steps.append(el("li", s));
  const letter = el("details");
  letter.append(el("summary", "The same request in writing, to email or print"), el("pre", pack.request));
  $("script").replaceChildren(...(note ? [el("p", note, "eg")] : []), el("p", pack.clock.text, pack.clock.urgent ? "big" : "big late"), steps, letter);
}
load("recall").then((pack) => show(pack, "An example: $48,200 sent three hours ago.")).catch(() => {});
$("recall").addEventListener("submit", async (event) => {
  event.preventDefault();
  const sent = new Date($("r-sent").value);
  const box = $("script");
  box.replaceChildren(el("p", LOADING, "waiting"));
  const minutes = -sent.getTimezoneOffset();
  const two = (n) => String(n).padStart(2, "0");
  const zone = `${minutes < 0 ? "-" : "+"}${two(Math.floor(Math.abs(minutes) / 60))}:${two(Math.abs(minutes) % 60)}`;
  const pack = await engine("recall", { fields: { amount: $("r-amount").value, sent: $("r-sent").value, zone, currency: $("r-currency").value, country: $("r-country").value, bank: $("r-bank").value, payee: $("r-payee").value } });
  if (pack.error) { box.replaceChildren(el("p", pack.error, "waiting")); return; }
  show(pack);
});
