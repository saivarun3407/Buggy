# Browsing through Buggy (`buggy record`)

Use any browser, driven by you, by Claude in Chrome or by Playwright, and
keep every guard Buggy has. The browser talks to Buggy's proxy; the proxy
sends each request through the capture gateway.

```
Browser ──> buggy record (127.0.0.1:8899) ──> capture gateway ──> target
                                                │
                                                ├─ off scope?        refused
                                                ├─ rate limit         applied
                                                ├─ changes state?     waits for your approval
                                                └─ every exchange     recorded (captures + ledger)
```

## 1. Start the proxy

The engagement must exist (`buggy hunt <target>` creates it and enforces its
scope).

```bash
buggy record shop-example
```

It prints the Chrome command to use, with the hash Chrome needs to accept the
proxy's HTTPS certificates. Ctrl-C stops it.

## 2. Start a Chrome that uses it

Use a separate Chrome with its own profile folder. Chrome ignores
`--proxy-server` when a Chrome with the same folder is already running, and it
accepts the certificate hash only together with `--user-data-dir`:

```bash
open -na "Google Chrome" --args --user-data-dir="$HOME/.buggy/chrome" --proxy-server="http://127.0.0.1:8899" --ignore-certificate-errors-spki-list="<hash printed by buggy record>"
```

Install the Claude extension in that Chrome if you want Claude in Chrome to
drive it. It has none of your own logins; sign in only with test accounts.

The hash is also in `~/.buggy/audit/proxy/spki.txt`, and the proxy's CA
certificate in `~/.buggy/audit/proxy/ca.pem` (for Playwright or another
client: trust that file, or use `ignore_https_errors` with the proxy set).

## 3. Browse

Do what a user does: sign up, search, add to cart, change settings.

- A host outside the scope is refused before anything is sent.
- A POST, PUT, PATCH or DELETE waits. The proxy prints:

  ```
  HELD     POST https://shop.example/account/email
           approve: buggy-cli approvals allow shop-example apr-1a2b3c4d5e6f
  ```

  Approve it and the browser's request goes through. If you take longer than
  two minutes (`--approval-wait` on the proxy), the browser shows a page with
  the same command; approve, then submit again.
- WebSockets are not proxied.

## 4. Test what you browsed

```bash
buggy hunt --resume shop-example
```

Recon reads what you browsed (`~/.buggy/browsed/<engagement>/browsed.jsonl`)
and adds it to the recon data:

| Browsed | Becomes |
|---|---|
| `GET` page or API call | `url` record; its query names become parameters |
| script | `js_file` record; its endpoints and routes are read |
| `POST`/`PUT`/`PATCH`/`DELETE` | `api_operation` record; its query, form and JSON field names become parameters |

The probe sweep then tests those parameters like any other. Only the hosts you
browsed are re-processed.

## What is kept

- **Captures** (gateway store): the full request and response, with the usual
  redaction of credentials, so a finding can cite what the browser did.
- **Browsed file**: method, URL, status, content type, and field names. The
  value of any field or query parameter whose name looks like a credential
  (`password`, `token`, `csrf`, `session`, ...) is never written, and cookies
  and headers are not written at all.

## Without the launcher

```bash
docker compose --profile proxy run --rm --service-ports capture-proxy shop-example
```
