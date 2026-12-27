// Header Doctor rules engine.
// Pure functions, no DOM and no network, so the same file runs in the browser, the CLI and the tests.

/**
 * Parse raw response headers into a lowercase map.
 * Accepts `curl -I` output, DevTools "raw" headers, or plain "Name: value" lines.
 * Repeated headers are kept as arrays (Set-Cookie is the common case).
 */
export function parseHeaders(raw) {
  const headers = {};
  for (const line of String(raw).split(/\r?\n/)) {
    const text = line.trim();
    if (!text || /^HTTP\/\d/i.test(text)) continue; // status line
    const i = text.indexOf(":");
    if (i <= 0) continue;
    const name = text.slice(0, i).trim().toLowerCase();
    const value = text.slice(i + 1).trim();
    if (!/^[a-z0-9!#$%&'*+.^_`|~-]+$/.test(name)) continue; // not a header name
    (headers[name] ||= []).push(value);
  }
  return headers;
}

const first = (h, name) => (h[name] ? h[name][0] : undefined);
const all = (h, name) => h[name] || [];

/** Split a CSP into { directive: [sources] }. */
export function parseCsp(value) {
  const out = {};
  for (const part of String(value || "").split(";")) {
    const [name, ...sources] = part.trim().split(/\s+/);
    if (name) out[name.toLowerCase()] ||= sources.map((s) => s.toLowerCase());
  }
  return out;
}

const HALF_YEAR = 15552000;

// Each rule: { id, title, max, check(headers) -> { earned, status, message, fix? } }
// status is "pass" | "warn" | "fail" | "info".
export const RULES = [
  {
    id: "hsts",
    title: "Strict-Transport-Security",
    max: 20,
    check(h) {
      const v = first(h, "strict-transport-security");
      const fix = "Strict-Transport-Security: max-age=31536000; includeSubDomains";
      if (!v) return { earned: 0, status: "fail", message: "Missing. Browsers can be downgraded to plain HTTP on the first visit.", fix };
      const age = Number((/max-age\s*=\s*"?(\d+)/i.exec(v) || [])[1] || 0);
      if (age === 0) return { earned: 0, status: "fail", message: "max-age is 0, which switches HSTS off.", fix };
      if (age < HALF_YEAR) return { earned: 12, status: "warn", message: `max-age is ${age}s; use at least 6 months (${HALF_YEAR}s).`, fix };
      const sub = /includesubdomains/i.test(v);
      return sub
        ? { earned: 20, status: "pass", message: `Enabled for ${Math.round(age / 86400)} days, including subdomains.` }
        : { earned: 17, status: "warn", message: "Enabled, but subdomains are not covered.", fix };
    },
  },
  {
    id: "csp",
    title: "Content-Security-Policy",
    max: 25,
    check(h) {
      const fix = "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";
      const v = first(h, "content-security-policy");
      if (!v) {
        if (first(h, "content-security-policy-report-only"))
          return { earned: 5, status: "warn", message: "Only a Report-Only policy is set, so nothing is enforced yet.", fix };
        return { earned: 0, status: "fail", message: "Missing. Nothing limits where scripts can load from, so an XSS bug is easier to exploit.", fix };
      }
      const csp = parseCsp(v);
      const scripts = csp["script-src"] || csp["default-src"];
      const problems = [];
      let earned = 25;
      if (!scripts) {
        problems.push("no script-src or default-src, so scripts are unrestricted");
        earned -= 15;
      } else {
        const strict = scripts.some((s) => s.startsWith("'nonce-") || s.startsWith("'sha") || s === "'strict-dynamic'");
        if (scripts.includes("'unsafe-inline'") && !strict) { problems.push("'unsafe-inline' allows injected inline scripts"); earned -= 8; }
        if (scripts.includes("'unsafe-eval'")) { problems.push("'unsafe-eval' allows eval()"); earned -= 5; }
        if (scripts.some((s) => s === "*" || s === "http:" || s === "https:" || s === "data:")) { problems.push("a wildcard or scheme source lets scripts load from anywhere"); earned -= 8; }
      }
      if (!csp["object-src"] && !(csp["default-src"] || []).includes("'none'")) { problems.push("no object-src 'none'"); earned -= 2; }
      if (!csp["base-uri"]) { problems.push("no base-uri"); earned -= 1; }
      earned = Math.max(earned, 3);
      if (!problems.length) return { earned, status: "pass", message: "Present and restricts script sources." };
      return { earned, status: earned >= 18 ? "warn" : "fail", message: `Present, but: ${problems.join("; ")}.`, fix };
    },
  },
  {
    id: "framing",
    title: "Clickjacking protection",
    max: 15,
    check(h) {
      const fix = "Content-Security-Policy: frame-ancestors 'none'   (or X-Frame-Options: DENY)";
      const ancestors = parseCsp(first(h, "content-security-policy"))["frame-ancestors"];
      if (ancestors) {
        return ancestors.includes("*")
          ? { earned: 3, status: "fail", message: "frame-ancestors allows any site to frame this page.", fix }
          : { earned: 15, status: "pass", message: `CSP frame-ancestors is ${ancestors.join(" ")}.` };
      }
      const xfo = (first(h, "x-frame-options") || "").toUpperCase();
      if (xfo === "DENY" || xfo === "SAMEORIGIN") return { earned: 15, status: "pass", message: `X-Frame-Options is ${xfo}.` };
      if (xfo.startsWith("ALLOW-FROM")) return { earned: 5, status: "warn", message: "ALLOW-FROM is ignored by modern browsers.", fix };
      return { earned: 0, status: "fail", message: "Missing. Other sites can load this page in an invisible frame and trick clicks.", fix };
    },
  },
  {
    id: "nosniff",
    title: "X-Content-Type-Options",
    max: 10,
    check(h) {
      const v = (first(h, "x-content-type-options") || "").toLowerCase();
      if (v === "nosniff") return { earned: 10, status: "pass", message: "nosniff is set." };
      return { earned: 0, status: "fail", message: "Missing nosniff, so browsers may guess file types and run an upload as a script.", fix: "X-Content-Type-Options: nosniff" };
    },
  },
  {
    id: "referrer",
    title: "Referrer-Policy",
    max: 10,
    check(h) {
      const fix = "Referrer-Policy: strict-origin-when-cross-origin";
      const v = (first(h, "referrer-policy") || "").toLowerCase();
      if (!v) return { earned: 4, status: "warn", message: "Missing. Browsers fall back to their default, which differs between browsers.", fix };
      const last = v.split(",").map((s) => s.trim()).pop();
      if (last === "unsafe-url" || last === "no-referrer-when-downgrade")
        return { earned: 2, status: "fail", message: `${last} sends full URLs, including paths and query strings, to other sites.`, fix };
      return { earned: 10, status: "pass", message: `${last}.` };
    },
  },
  {
    id: "permissions",
    title: "Permissions-Policy",
    max: 10,
    check(h) {
      if (first(h, "permissions-policy")) return { earned: 10, status: "pass", message: "Present: browser features are restricted." };
      return { earned: 3, status: "warn", message: "Missing. Any script on the page can ask for camera, microphone or location.", fix: "Permissions-Policy: camera=(), microphone=(), geolocation=()" };
    },
  },
  {
    id: "coop",
    title: "Cross-Origin-Opener-Policy",
    max: 5,
    check(h) {
      const v = (first(h, "cross-origin-opener-policy") || "").toLowerCase();
      if (v.startsWith("same-origin")) return { earned: 5, status: "pass", message: `${v}.` };
      return { earned: 1, status: "warn", message: "Missing or unsafe-none. Pages you open in a popup keep a handle to this window.", fix: "Cross-Origin-Opener-Policy: same-origin" };
    },
  },
  {
    id: "leaks",
    title: "Version leaks",
    max: 5,
    check(h) {
      const leaks = [];
      const server = first(h, "server");
      if (server && /\d/.test(server)) leaks.push(`Server: ${server}`);
      for (const name of ["x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"]) {
        if (first(h, name)) leaks.push(`${name}: ${first(h, name)}`);
      }
      if (!leaks.length) return { earned: 5, status: "pass", message: "No software versions exposed." };
      return { earned: 0, status: "warn", message: `Tells attackers what to look up: ${leaks.join(", ")}.`, fix: "Remove X-Powered-By and strip the version from Server" };
    },
  },
];

// Extra checks that only deduct points, because a site without cookies or CORS shouldn't lose anything.
export const PENALTIES = [
  {
    id: "cookies",
    title: "Cookies",
    check(h) {
      const cookies = all(h, "set-cookie");
      if (!cookies.length) return null;
      const issues = [];
      let deduct = 0;
      for (const c of cookies) {
        const name = c.split("=")[0].trim();
        const attrs = c.toLowerCase();
        const miss = [];
        if (!/;\s*secure/.test(attrs)) miss.push("Secure");
        if (!/;\s*httponly/.test(attrs)) miss.push("HttpOnly");
        if (!/;\s*samesite/.test(attrs)) miss.push("SameSite");
        if (/samesite\s*=\s*none/.test(attrs) && !/;\s*secure/.test(attrs)) { issues.push(`${name}: SameSite=None without Secure is rejected by browsers`); deduct += 5; }
        if (miss.length) { issues.push(`${name}: missing ${miss.join(", ")}`); deduct += miss.length * 2; }
      }
      if (!issues.length) return { deduct: 0, status: "pass", message: `${cookies.length} cookie(s), all Secure, HttpOnly and SameSite.` };
      return { deduct: Math.min(deduct, 15), status: deduct >= 6 ? "fail" : "warn", message: issues.join("; ") + ".", fix: "Set-Cookie: name=value; Secure; HttpOnly; SameSite=Lax; Path=/" };
    },
  },
  {
    id: "cors",
    title: "CORS",
    check(h) {
      const origin = first(h, "access-control-allow-origin");
      if (!origin) return null;
      const creds = (first(h, "access-control-allow-credentials") || "").toLowerCase() === "true";
      if (origin === "*" && creds) return { deduct: 10, status: "fail", message: "Wildcard origin with credentials. Browsers block it, and it usually means the server reflects any origin instead.", fix: "Access-Control-Allow-Origin: https://your-frontend.example" };
      if (origin === "*") return { deduct: 0, status: "info", message: "Any site can read these responses. Fine for public APIs and assets, not for private data." };
      if (origin === "null") return { deduct: 8, status: "fail", message: "Allowing origin null lets sandboxed iframes and local files read responses.", fix: "Access-Control-Allow-Origin: https://your-frontend.example" };
      return { deduct: 0, status: "pass", message: `Restricted to ${origin}.` };
    },
  },
  {
    id: "xxss",
    title: "X-XSS-Protection",
    check(h) {
      const v = first(h, "x-xss-protection");
      if (!v || v.trim().startsWith("0")) return null;
      return { deduct: 0, status: "info", message: "The browser XSS filter is gone and could cause leaks. Set it to 0 or remove it and rely on CSP.", fix: "X-XSS-Protection: 0" };
    },
  },
];

export const MAX_SCORE = RULES.reduce((n, r) => n + r.max, 0);

export function grade(score) {
  if (score >= 95) return "A+";
  if (score >= 85) return "A";
  if (score >= 70) return "B";
  if (score >= 55) return "C";
  if (score >= 40) return "D";
  return "F";
}

export const GRADES = ["F", "D", "C", "B", "A", "A+"];

/** True when `grade` is at least `min` (e.g. meetsMinimum("A", "B") === true). */
export function meetsMinimum(grade, min) {
  const g = GRADES.indexOf(grade), m = GRADES.indexOf(String(min).toUpperCase());
  if (m < 0) throw new Error(`Unknown grade "${min}". Use one of: ${GRADES.join(", ")}`);
  return g >= m;
}

/** Analyse a headers map (from parseHeaders) and return a full report. */
export function analyze(headers) {
  const results = [];
  let score = 0;
  for (const rule of RULES) {
    const r = rule.check(headers);
    score += r.earned;
    results.push({ id: rule.id, title: rule.title, max: rule.max, ...r });
  }
  for (const p of PENALTIES) {
    const r = p.check(headers);
    if (!r) continue;
    score -= r.deduct;
    results.push({ id: p.id, title: p.title, ...r });
  }
  score = Math.max(0, Math.min(MAX_SCORE, score));
  const pct = Math.round((score / MAX_SCORE) * 100);
  return { score: pct, grade: grade(pct), results, headerCount: Object.keys(headers).length };
}

/** A copy-paste block of recommended headers for every failed or weak check, in a few server flavours. */
export function fixSnippet(report, flavour = "headers") {
  // One line per header name (the CSP fix already carries frame-ancestors), and never Set-Cookie:
  // cookies are fixed where the app sets them, not with a static header.
  const byName = new Map();
  for (const r of report.results) {
    if (!r.fix || r.status === "pass" || !/^[A-Za-z-]+: /.test(r.fix)) continue;
    const line = r.fix.split("   ")[0];
    const name = line.slice(0, line.indexOf(": "));
    if (name.toLowerCase() !== "set-cookie" && !byName.has(name.toLowerCase())) byName.set(name.toLowerCase(), line);
  }
  const lines = [...byName.values()];
  if (!lines.length) return "";
  const pairs = lines.map((l) => { const i = l.indexOf(": "); return [l.slice(0, i), l.slice(i + 2)]; });
  if (flavour === "nginx") return pairs.map(([n, v]) => `add_header ${n} "${v.replace(/"/g, '\\"')}" always;`).join("\n");
  if (flavour === "express")
    return "app.use((req, res, next) => {\n" + pairs.map(([n, v]) => `  res.setHeader(${JSON.stringify(n)}, ${JSON.stringify(v)});`).join("\n") + "\n  next();\n});";
  if (flavour === "netlify") return "/*\n" + pairs.map(([n, v]) => `  ${n}: ${v}`).join("\n");
  return lines.join("\n");
}
