// Run with: node --test
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseHeaders, parseCsp, analyze, fixSnippet, meetsMinimum } from "./rules.js";
import { SAMPLES } from "./samples.js";

const byId = (report, id) => report.results.find((r) => r.id === id);

test("parses curl output, skips the status line, keeps repeated headers", () => {
  const h = parseHeaders("HTTP/2 200\nSet-Cookie: a=1\nset-cookie: b=2\nX-Test:  spaced \nnot a header\n");
  assert.deepEqual(h["set-cookie"], ["a=1", "b=2"]);
  assert.deepEqual(h["x-test"], ["spaced"]);
  assert.equal(h["http/2 200"], undefined);
});

test("parses a CSP into directives", () => {
  const csp = parseCsp("default-src 'self'; script-src 'self' 'unsafe-inline' ;");
  assert.deepEqual(csp["script-src"], ["'self'", "'unsafe-inline'"]);
});

test("leaky sample fails hard", () => {
  const r = analyze(parseHeaders(SAMPLES.leaky));
  assert.equal(r.grade, "F");
  assert.equal(byId(r, "hsts").status, "fail");
  assert.equal(byId(r, "leaks").status, "warn");
  assert.equal(byId(r, "cors").status, "fail");
  assert.equal(byId(r, "cookies").status, "fail");
  assert.equal(byId(r, "xxss").status, "info");
});

test("halfway sample lands in the middle", () => {
  const r = analyze(parseHeaders(SAMPLES.halfway));
  assert.ok(r.score > 40 && r.score < 85, `score ${r.score}`);
  assert.equal(byId(r, "hsts").status, "warn");
  assert.match(byId(r, "csp").message, /unsafe-inline/);
  assert.equal(byId(r, "framing").status, "pass");
});

test("solid sample gets an A+", () => {
  const r = analyze(parseHeaders(SAMPLES.solid));
  assert.equal(r.grade, "A+");
  assert.ok(r.results.every((x) => x.status === "pass"), JSON.stringify(r.results.filter((x) => x.status !== "pass")));
});

test("a nonce makes unsafe-inline acceptable (CSP3 ignores it then)", () => {
  const r = analyze(parseHeaders("Content-Security-Policy: script-src 'self' 'unsafe-inline' 'nonce-x'; object-src 'none'; base-uri 'none'"));
  assert.equal(byId(r, "csp").status, "pass");
});

test("SameSite=None without Secure is flagged", () => {
  const r = analyze(parseHeaders("Set-Cookie: id=1; HttpOnly; SameSite=None"));
  assert.match(byId(r, "cookies").message, /SameSite=None without Secure/);
});

test("fix snippet has one line per header and no Set-Cookie", () => {
  const r = analyze(parseHeaders(SAMPLES.leaky));
  const plain = fixSnippet(r);
  assert.equal((plain.match(/^Content-Security-Policy:/gm) || []).length, 1);
  assert.doesNotMatch(plain, /Set-Cookie/);
  assert.match(fixSnippet(r, "nginx"), /^add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;$/m);
  assert.match(fixSnippet(r, "express"), /res\.setHeader\("X-Content-Type-Options", "nosniff"\);/);
  assert.equal(fixSnippet(analyze(parseHeaders(SAMPLES.solid))), "");
});

test("empty input scores zero without crashing", () => {
  const r = analyze(parseHeaders(""));
  assert.equal(r.headerCount, 0);
  assert.equal(r.grade, "F");
});

test("minimum grade comparison for CI", () => {
  assert.equal(meetsMinimum("A", "B"), true);
  assert.equal(meetsMinimum("B", "B"), true);
  assert.equal(meetsMinimum("C", "B"), false);
  assert.equal(meetsMinimum("A+", "a+"), true);
  assert.throws(() => meetsMinimum("A", "Z"), /Unknown grade/);
});

test("Strict CSP with a wildcard script source is flagged", () => {
  const r = analyze(parseHeaders("Content-Security-Policy: default-src 'self'; script-src *; object-src 'none'; base-uri 'self'"));
  assert.match(byId(r, "csp").message, /wildcard/);
});
