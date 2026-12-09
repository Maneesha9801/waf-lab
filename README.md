# WAF lab: protecting a small website with a web application firewall

A small shop website with three flaws left in on purpose. In front of it sits a
**web application firewall (WAF)**: nginx with ModSecurity v3 and the OWASP Core
Rule Set (CRS). A script sends normal requests and attacks, with and without
the WAF, and writes a report of what was blocked.

> **Warning:** the app is vulnerable on purpose. Run it only on your own machine.
> All ports are bound to `127.0.0.1`.

```
you / attack script
   |                         |
   | port 8081 (no WAF)      | port 8080 (HTTP) / 8443 (HTTPS)
   v                         v
 +-----------+          +-----------------------------+
 | Tiny Shop | <------- | WAF: nginx + ModSecurity    |
 |  (Flask)  |          |      + OWASP Core Rule Set  |
 +-----------+          +-----------------------------+
```

## What is in the folder

| Path | What it is |
|---|---|
| `app/app.py` | The shop. Flaws: SQL injection and XSS on `/search`, path traversal on `/file`. |
| `docker-compose.yml` | Starts the app and the WAF. WAF settings are here. |
| `waf/custom-rules.conf` | Your own WAF rules. |
| `attacks/run_attacks.py` | Sends the tests and writes `results/report.md`. |

## Run it

Needs Docker. On macOS without Docker Desktop, one option is Colima:

```bash
brew install colima docker docker-compose
```

```bash
colima start
```

Start the lab and run the tests:

```bash
docker compose up -d --build
```

```bash
python3 attacks/run_attacks.py
```

Watch the WAF decide in real time (one JSON line per blocked request):

```bash
docker compose logs -f waf
```

Stop it:

```bash
docker compose down
```

## How the WAF decides

- Every request is checked against hundreds of OWASP CRS rules.
- Each rule that matches adds points (an **anomaly score**). A critical match adds 5.
- If the score reaches 5 (`ANOMALY_INBOUND`), the WAF returns **403** and the app never sees the request.
- **Paranoia level** (1 to 4) sets how strict the rules are. Higher catches more attacks but blocks more normal traffic (**false positives**).
- Rule ID ranges tell you the attack type: 913 = scanners, 930 = path traversal / file access, 932 = command injection, 941 = XSS, 942 = SQL injection, 944 = Java attacks (Log4Shell).

## The tests

| ID | Test | Why it matters |
|---|---|---|
| N1–N4 | Normal searches and files | The WAF must not block real users. |
| A1, A2 | SQL injection | Reads data the attacker should not see (the fake admin password). |
| A3, A4 | Cross-site scripting (XSS) | Runs the attacker's JavaScript in a victim's browser. |
| A5 | Path traversal | Reads files outside the web folder (`/etc/passwd`). |
| A6 | Command injection | Tries to run shell commands on the server. |
| A7 | Scanner user agent | Spots attack tools like sqlmap. |
| A8 | Log4Shell-style header | The 2021 Java logging attack. |
| A9 | Your custom rule | Shows how to add your own rule. |

## Exercises


1. **Read the report.** For each attack, find the rule ID in the log and say in one sentence why it fired.
2. **Write a rule.** In `waf/custom-rules.conf`, add a rule that blocks any `/file` request that is not `welcome.txt`. Restart with `docker compose restart waf` and test it with `curl`.
3. **Fix the app.** Use a parameterised SQL query, escape the search text, and check the file path. Rerun: the "without WAF" column should stop saying EXPLOIT WORKED. A WAF is a safety net, not a fix.
4. **Raise paranoia.** Set `PARANOIA` and `BLOCKING_PARANOIA` to 2, then 3. Rerun. Count the extra blocks and any false positives. Then write a rule exclusion for one false positive.
5. **Try to get past it.** Change A1 so the WAF misses it (for example, different spacing or encoding). Then explain why it got through, or why it didn't.
6. **Look at HTTPS.** Run `openssl s_client -connect 127.0.0.1:8443 </dev/null` and find the certificate, the TLS version and the cipher. Ask: why can the WAF read HTTPS traffic? (It ends the TLS connection itself.)

## Next step: a cloud WAF

The same idea in the cloud. You need your own account for this.

- **Google Cloud Armor:** put the app on Cloud Run behind an HTTPS load balancer. Attach a Cloud Armor policy with the preconfigured `sqli-v33-stable` and `xss-v33-stable` rules. Point the attack script at the load balancer's address.
- **Cloudflare (free plan):** put a domain on Cloudflare DNS with the proxy on. This also teaches DNS: A records, proxied records and nameservers.
