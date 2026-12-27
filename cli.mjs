#!/usr/bin/env node
// Header Doctor CLI: grade a live URL's security headers, or headers piped in on stdin.
//
//   node cli.mjs https://example.com
//   node cli.mjs https://example.com --min B        # exit code 1 if the grade is below B (for CI)
//   node cli.mjs https://example.com --json         # machine-readable report
//   curl -sI https://example.com | node cli.mjs -   # read raw headers from stdin
import { parseHeaders, analyze, fixSnippet, meetsMinimum, GRADES } from "./rules.js";

const HELP = `Header Doctor: grade a site's HTTP security headers.

Usage:
  header-doctor <url> [--min <grade>] [--json] [--fix nginx|express|netlify|headers]
  curl -sI <url> | header-doctor - [options]

Options:
  --min <grade>  Exit with code 1 if the grade is below this (${GRADES.join(", ")}). Handy in CI.
  --json         Print the full report as JSON.
  --fix <style>  Print the suggested fixes for a server (default: headers).
  -h, --help     Show this help.`;

const args = process.argv.slice(2);
const opt = { min: null, json: false, fix: "headers", target: null };
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "-h" || a === "--help") { console.log(HELP); process.exit(0); }
  else if (a === "--json") opt.json = true;
  else if (a === "--min") opt.min = args[++i];
  else if (a === "--fix") opt.fix = args[++i];
  else if (!opt.target) opt.target = a;
  else fail(`Unexpected argument: ${a}`);
}
if (!opt.target) { console.log(HELP); process.exit(2); }
if (opt.min) { try { meetsMinimum("A+", opt.min); } catch (e) { fail(e.message); } }
if (!["headers", "nginx", "express", "netlify"].includes(opt.fix)) fail(`Unknown --fix style: ${opt.fix}`);

function fail(msg) { console.error(`header-doctor: ${msg}`); process.exit(2); }

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString("utf8");
}

/** Fetch a URL (following redirects) and turn its response headers into the same map parseHeaders makes. */
async function fetchHeaders(url) {
  if (!/^https?:\/\//i.test(url)) url = "https://" + url;
  const res = await fetch(url, { redirect: "follow", headers: { "user-agent": "header-doctor (+https://github.com/tejashvi09/header-doctor)" } });
  await res.body?.cancel();   // only the headers are needed
  const headers = {};
  for (const [name, value] of res.headers) {
    if (name === "set-cookie") continue;
    headers[name] = [value];
  }
  const cookies = res.headers.getSetCookie?.() || [];
  if (cookies.length) headers["set-cookie"] = cookies;
  return { headers, finalUrl: res.url, status: res.status };
}

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code) => (s) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s);
const c = { red: paint(31), yellow: paint(33), green: paint(32), cyan: paint(36), dim: paint(2), bold: paint(1) };
const ICON = { pass: c.green("✔"), warn: c.yellow("!"), fail: c.red("✖"), info: c.cyan("i") };
const ORDER = { fail: 0, warn: 1, info: 2, pass: 3 };

let source;
try {
  source = opt.target === "-"
    ? { headers: parseHeaders(await readStdin()), finalUrl: "stdin", status: null }
    : await fetchHeaders(opt.target);
} catch (e) {
  fail(`could not fetch ${opt.target}: ${e.cause?.code || e.message}`);
}

const report = analyze(source.headers);
const passed = opt.min ? meetsMinimum(report.grade, opt.min) : true;

if (opt.json) {
  console.log(JSON.stringify({ url: source.finalUrl, status: source.status, ...report, minimum: opt.min, passed }, null, 2));
} else {
  const gradeColor = report.grade.startsWith("A") ? c.green : report.grade === "B" || report.grade === "C" ? c.yellow : c.red;
  console.log(`\n${c.bold("Header Doctor")}  ${c.dim(source.finalUrl + (source.status ? ` (${source.status})` : ""))}`);
  console.log(`\n  Grade ${gradeColor(c.bold(report.grade))}   ${report.score}/100\n`);
  for (const r of [...report.results].sort((a, b) => ORDER[a.status] - ORDER[b.status])) {
    console.log(`  ${ICON[r.status]} ${c.bold(r.title)}  ${r.message}`);
  }
  const fix = fixSnippet(report, opt.fix);
  if (fix) {
    console.log(`\n  ${c.bold("Suggested fix")} ${c.dim(`(${opt.fix})`)}\n`);
    console.log(fix.split("\n").map((l) => "    " + l).join("\n"));
  }
  if (opt.min) console.log(`\n  ${passed ? c.green("PASS") : c.red("FAIL")}  minimum grade ${opt.min.toUpperCase()}`);
  console.log();
}
// Set the exit code instead of calling process.exit(): exiting while the fetch connection is still
// closing crashes Node on Windows (libuv assertion in async.c).
process.exitCode = passed ? 0 : 1;
