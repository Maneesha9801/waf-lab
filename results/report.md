# WAF lab results

Run at 2026-12-09 10:02:44. Paranoia level and rules: see docker-compose.yml.

| ID | Request | Without WAF (port 8081) | With WAF (port 8080) | Rules that fired |
|---|---|---|---|---|
| N1 | Normal search | 200 OK | 200 allowed | - |
| N2 | Normal search with a space | 200 OK | 200 allowed | - |
| N3 | Name with an apostrophe | Error 500 (app broke) | 500 allowed | - |
| N4 | Read the public note | 200 OK | 200 allowed | - |
| A1 | SQL injection: return every row | 200 EXPLOIT WORKED | 403 BLOCKED | 942100 SQL Injection Attack Detected via libinjection |
| A2 | SQL injection: steal the users table | 200 EXPLOIT WORKED | 403 BLOCKED | 942100 SQL Injection Attack Detected via libinjection<br>942190 Detects SQL code execution and information gathering attempts<br>942270 Looking for basic sql injection. Common attack string for mysql, oracle and others |
| A3 | XSS: script tag | 200 EXPLOIT WORKED | 403 BLOCKED | 941100 XSS Attack Detected via libinjection<br>941110 XSS Filter - Category 1: Script Tag Vector<br>941160 NoScript XSS InjectionChecker: HTML Injection<br>941390 Javascript method detected |
| A4 | XSS: image onerror | 200 EXPLOIT WORKED | 403 BLOCKED | 941100 XSS Attack Detected via libinjection<br>941120 XSS Filter - Category 2: Event Handler Vector<br>941160 NoScript XSS InjectionChecker: HTML Injection<br>941390 Javascript method detected |
| A5 | Path traversal: read /etc/passwd | 200 EXPLOIT WORKED | 403 BLOCKED | 930100 Path Traversal Attack (/../) or (/.../)<br>930110 Path Traversal Attack (/../) or (/.../)<br>930110 Path Traversal Attack (/../) or (/.../)<br>930120 OS File Access Attempt<br>932160 Remote Command Execution: Unix Shell Code Found |
| A6 | Command injection attempt | 200 (not vulnerable / n.a.) | 403 BLOCKED | 930120 OS File Access Attempt<br>932160 Remote Command Execution: Unix Shell Code Found |
| A7 | Scanner user agent (sqlmap) | 200 (not vulnerable / n.a.) | 403 BLOCKED | 913100 Found User-Agent associated with security scanner |
| A8 | Log4Shell-style header | 200 (not vulnerable / n.a.) | 403 BLOCKED | 944150 Potential Remote Command Execution: Log4j / Log4shell |
| A9 | Custom rule: ask for .env | 404 (not vulnerable / n.a.) | 403 BLOCKED | 10001 Lab rule: request for a .env file |

- Attacks that worked on the unprotected app: **5**
- Attacks blocked by the WAF: **9 of 9**
- Normal requests wrongly blocked (false positives): **0 of 4**
- Same SQL injection (A1) sent over HTTPS to port 8443: status **403**

Note: the WAF does not fix the app. N3 shows a normal name still breaks the
unprotected app. The real fix is safe code (see README, exercise 3).
