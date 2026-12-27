// Example header sets for the "Try a sample" buttons and the tests. They are made up, not copied from real sites.

export const SAMPLES = {
  leaky: `HTTP/1.1 200 OK
Server: Apache/2.4.41 (Ubuntu)
X-Powered-By: PHP/7.4.3
Content-Type: text/html; charset=UTF-8
X-XSS-Protection: 1; mode=block
Set-Cookie: PHPSESSID=8f2a1c; path=/
Access-Control-Allow-Origin: *
Access-Control-Allow-Credentials: true`,

  halfway: `HTTP/2 200
server: nginx
content-type: text/html; charset=utf-8
strict-transport-security: max-age=86400
x-frame-options: SAMEORIGIN
x-content-type-options: nosniff
content-security-policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.example.com
set-cookie: session=abc123; Path=/; Secure; HttpOnly`,

  solid: `HTTP/2 200
content-type: text/html; charset=utf-8
strict-transport-security: max-age=63072000; includeSubDomains; preload
content-security-policy: default-src 'self'; script-src 'self' 'nonce-r4nd0m'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'
x-content-type-options: nosniff
referrer-policy: strict-origin-when-cross-origin
permissions-policy: camera=(), microphone=(), geolocation=()
cross-origin-opener-policy: same-origin
set-cookie: session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax`,
};
