// Header Doctor web UI. All analysis happens in rules.js, in the browser; nothing is sent anywhere.
import { parseHeaders, analyze, fixSnippet } from "./rules.js";
import { SAMPLES } from "./samples.js";

const $ = (id) => document.getElementById(id);
const raw = $("raw");
const ORDER = { fail: 0, warn: 1, info: 2, pass: 3 };
const ICON = { fail: "✖", warn: "!", info: "i", pass: "✔" };
const VERDICT = {
  "A+": "Excellent. This is about as good as headers get.",
  A: "Strong. A couple of small things left to tighten.",
  B: "Decent, with a few gaps worth fixing.",
  C: "Some protection is missing.",
  D: "Most protections are missing.",
  F: "Wide open. Start with the fixes below.",
};
let flavour = "headers";
let lastReport = null;

const esc = (s) => String(s).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch]);

function render() {
  const text = raw.value.trim();
  const headers = parseHeaders(text);
  const hasHeaders = Object.keys(headers).length > 0;
  $("empty").hidden = hasHeaders;
  $("report").hidden = !hasHeaders;
  if (!hasHeaders) { lastReport = null; return; }

  const report = analyze(headers);
  lastReport = report;
  const tone = report.grade.startsWith("A") ? "good" : report.grade === "B" || report.grade === "C" ? "mid" : "bad";
  document.querySelector(".score").dataset.tone = tone;
  $("grade").textContent = report.grade;
  $("score").textContent = `${report.score}/100`;
  $("arc").style.strokeDashoffset = String(100 - report.score);
  $("verdict").textContent = VERDICT[report.grade];
  const count = (s) => report.results.filter((r) => r.status === s).length;
  $("n-fail").textContent = count("fail");
  $("n-warn").textContent = count("warn");
  $("n-pass").textContent = count("pass");

  $("results").innerHTML = [...report.results]
    .sort((a, b) => ORDER[a.status] - ORDER[b.status])
    .map((r, i) => `
      <li class="result is-${r.status}">
        <span class="icon" aria-label="${r.status}">${ICON[r.status]}</span>
        <div>
          <h3>${esc(r.title)}</h3>
          <p>${esc(r.message)}</p>
          ${r.fix && r.status !== "pass" ? `<div class="code-wrap small"><pre><code id="fix-${i}">${esc(r.fix)}</code></pre><button type="button" class="copy" data-copy="fix-${i}">Copy</button></div>` : ""}
        </div>
      </li>`)
    .join("");
  renderFix();
}

function renderFix() {
  if (!lastReport) return;
  const code = fixSnippet(lastReport, flavour);
  $("fixes").hidden = !code;
  $("fix-code").textContent = code;
}

let timer;
raw.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(render, 150); });

document.querySelectorAll("[data-sample]").forEach((b) =>
  b.addEventListener("click", () => { raw.value = SAMPLES[b.dataset.sample]; render(); }));

$("clear").addEventListener("click", () => { raw.value = ""; render(); raw.focus(); });

document.querySelectorAll("[data-flavour]").forEach((tab) =>
  tab.addEventListener("click", () => {
    flavour = tab.dataset.flavour;
    document.querySelectorAll("[data-flavour]").forEach((t) => t.setAttribute("aria-selected", String(t === tab)));
    renderFix();
  }));

// Copy buttons (event delegation, since result rows are re-rendered)
document.addEventListener("click", async (e) => {
  const btn = e.target.closest(".copy");
  if (!btn) return;
  const text = $(btn.dataset.copy).textContent;
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = "Copied";
  } catch {
    btn.textContent = "Press Ctrl+C";
    getSelection().selectAllChildren($(btn.dataset.copy));
  }
  setTimeout(() => (btn.textContent = "Copy"), 1500);
});

render();
