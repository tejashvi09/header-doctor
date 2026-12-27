# Header Doctor

> **Build #001 of [100 Builds](https://tejashvitiwari.com/builds/)**: one working project every weekday.

[![tests](https://github.com/tejashvi09/header-doctor/actions/workflows/test.yml/badge.svg)](https://github.com/tejashvi09/header-doctor/actions/workflows/test.yml)

**Grade a website's HTTP security headers, find out in plain English what each problem means, and get the exact lines to fix it.**

**[Try it live →](https://tejashvi09.github.io/header-doctor/)** It runs entirely in your browser. Nothing you paste is sent anywhere.

![Header Doctor grading a set of headers: a C grade, the list of problems and a copy-paste fix](images/screenshot.jpg)

## Why

Every web page arrives with invisible instructions called **response headers**. A few of them act like a seatbelt for your users:

| Header | In plain words | What goes wrong without it |
|---|---|---|
| `Strict-Transport-Security` | "Only ever talk to me over HTTPS." | Someone on café Wi-Fi can downgrade the first visit to plain HTTP. |
| `Content-Security-Policy` | "Only run scripts from these places." | One XSS bug lets an attacker run any script they like. |
| `frame-ancestors` / `X-Frame-Options` | "Don't show me inside other sites." | Clickjacking: your page hidden in an invisible frame, tricking clicks. |
| `X-Content-Type-Options: nosniff` | "Trust the file type I told you." | An uploaded "image" can be run as a script. |
| `Set-Cookie: …; Secure; HttpOnly; SameSite` | "Keep the login cookie safe." | Session cookies readable by scripts or sent from other sites. |

Many sites miss some of these, or set them in ways that look right but aren't, such as a CSP that still allows `'unsafe-inline'`. Header Doctor checks for all of it and explains each finding.

## What it checks

| Check | Points | Notes |
|---|---|---|
| Strict-Transport-Security | 20 | Present, `max-age` of at least 6 months, `includeSubDomains` |
| Content-Security-Policy | 25 | Script sources restricted. Flags `'unsafe-inline'` (unless a nonce or hash is used), `'unsafe-eval'`, wildcards, missing `object-src` and `base-uri`. A Report-Only policy is a warning |
| Clickjacking protection | 15 | CSP `frame-ancestors`, or `X-Frame-Options: DENY / SAMEORIGIN` |
| X-Content-Type-Options | 10 | `nosniff` |
| Referrer-Policy | 10 | Flags `unsafe-url` and `no-referrer-when-downgrade` |
| Permissions-Policy | 10 | Present |
| Cross-Origin-Opener-Policy | 5 | `same-origin` |
| Version leaks | 5 | `Server` with a version number, `X-Powered-By` and similar |
| Cookies | penalty | Each cookie needs `Secure`, `HttpOnly` and `SameSite`. `SameSite=None` without `Secure` is rejected by browsers |
| CORS | penalty | `*` with credentials, or `null` as an allowed origin |
| X-XSS-Protection | info | The old browser filter is gone. Set it to `0` or remove it |

The score becomes a grade: **A+** 95+, **A** 85+, **B** 70+, **C** 55+, **D** 40+, **F** below that.

## Use it

### In the browser

Open the **[live demo](https://tejashvi09.github.io/header-doctor/)**. Paste the output of `curl -sI https://your-site.com`, or copy the raw response headers from DevTools (Network tab → first request → Headers). You can also click a sample.

### From the command line

Needs Node 20 or newer. There are no dependencies.

```bash
git clone https://github.com/tejashvi09/header-doctor && cd header-doctor
node cli.mjs https://example.com
```

```
Header Doctor  https://example.com/ (200)

  Grade F   13/100

  ✖ Strict-Transport-Security  Missing. Browsers can be downgraded to plain HTTP on the first visit.
  ✖ Content-Security-Policy  Missing. Nothing limits where scripts can load from, so an XSS bug is easier to exploit.
  ...
  Suggested fix (headers)

    Strict-Transport-Security: max-age=31536000; includeSubDomains
    ...
```

| Option | What it does |
|---|---|
| `--min B` | Exit with code `1` if the grade is below B, so a CI pipeline fails when headers get worse |
| `--json` | Print the full report as JSON |
| `--fix nginx` | Print the fix for `nginx`, `express`, `netlify` or plain `headers` |
| `-` instead of a URL | Read raw headers from stdin: `curl -sI https://example.com \| node cli.mjs -` |

**In CI** (for example, GitHub Actions after a deploy):

```yaml
- run: node header-doctor/cli.mjs https://staging.example.com --min B
```

## How it's built

```
rules.js         the engine: parse headers, run each check, score, grade, build fixes (pure functions)
app.js           the web UI: renders the report, tabs, copy buttons
cli.mjs          the command line: fetches a URL (or reads stdin) and prints the report
samples.js       example header sets for the demo and the tests
rules.test.mjs   tests (node --test)
```

The engine in `rules.js` has no DOM and no network code, so **the same file** runs in the browser, in the CLI and in the tests. Each check is a small object with a `max` score and a `check(headers)` function that returns points earned, a status and a fix. Adding a new check means adding one object.

The page also practises what it preaches. It sets its own Content-Security-Policy and Referrer-Policy (through `<meta>` tags, since GitHub Pages can't set headers), and it loads no third-party scripts.

```bash
npm test    # 11 tests, Node's built-in test runner, no dependencies
```

## What I learned

- **Where you host decides which headers you can have.** GitHub Pages doesn't let you set response headers at all. That includes my own portfolio, which this tool grades F. A `<meta http-equiv>` tag can deliver a CSP and a referrer policy, but not `frame-ancestors`, `X-Frame-Options` or HSTS. For those you need control of the server, or a proxy such as a CDN in front of it.
- **A CSP can look strict and still not protect you.** `script-src 'self' 'unsafe-inline'` allows exactly the injected inline scripts a CSP exists to block. But since CSP Level 2, `'unsafe-inline'` is ignored when a nonce or hash is present, so the same keyword can be harmless or fatal depending on its neighbours. The rule had to read the whole directive, not just look for one word.
- **`Set-Cookie` is the odd one out.** Every other repeated header can be joined with commas, but cookie values can contain commas, so the parser keeps them as a list. Node's `fetch` provides `headers.getSetCookie()` for exactly this reason.
- **Keep the engine pure.** Because `rules.js` doesn't touch the DOM or the network, the browser, the CLI and the tests all share one source of truth. Testing it took no browser and no mocks.
- **A small Windows surprise.** Calling `process.exit()` right after a `fetch` crashed Node on Windows with a libuv assertion while the connection was still closing. Setting `process.exitCode` and letting the process end on its own fixed it.

## Limits

Header Doctor grades headers, which is one layer of a site's security, not a full audit. A site can score A+ and still have broken access control. Grades are a starting point for a conversation, not a certificate.

## License

[MIT](LICENSE)
