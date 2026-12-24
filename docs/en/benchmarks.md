# Benchmarks

[Français](../fr/benchmarks.md) · [Back to README](../../README.md)

Everything was measured on a local test bench: Apache 2.4.58, 2 vCPU, a deliberately vulnerable PHP application. Your figures will differ. Each section states the version measured, and says so when it has not been run again since.

## Detection and false positives (v0.4.23)

223 attack requests, 4 of them POST, and 156 legitimate ones: accented searches, payment returns, REST API, Gutenberg, common browsers, look-alike paths.

| Variant | Attacks blocked | Legitimate blocked | Added latency, with parameters | Throughput, 8 clients |
|---|---|---|---|---|
| No protection | 2 | 0 | — | 9,144 req/s |
| SmallGuard, default | 217 | 0 | 0.35 ms | 4,599 req/s |
| SmallGuard, all options | 218 | 2 (Apache Decode) | 0.40 ms | 3,720 req/s |
| ModSecurity + OWASP CRS 3.3.5, PL1 | 138 | 7 | 1.52 ms | 907 req/s |
| SmallGuard + CRS | 221 | 7 | 1.76 ms | 794 req/s |

- The corpus was built while writing SmallGuard, so it favours SmallGuard.
- CRS covers POST bodies (4 of 4); SmallGuard does not (0 of 4).
- Replayed on v0.4.40 without the POST requests: 217 of 219, and 0 of 156. Not replayed since.

## OWASP CRS 4.32 official tests (v0.4.48)

The CRS paranoia level 1 tests, replayed as GET requests. Of the 938 that concern PHP on Linux, SmallGuard refuses **522** (371 before 0.4.48). CRS is therefore broader, at a higher cost and with more false positives in the comparison above.

## False positives at scale

- **101,809 sentences in nine languages** sent as searches (v0.4.48): 145 refused by the SmallGuard rules, mostly command lines, code and system paths.
- **900,000 random payment-style tokens** (base64, base64url, hexadecimal, JWT, HMAC), used to choose the default signatures.
- **Known case**: `8G-QS-040` refuses 16 of 40 French searches containing an apostrophe followed by *set*, *alter*, *cast* or *script*.

## Offensive tools (v0.4.23)

| Tool | No protection | SmallGuard, default | ModSecurity CRS |
|---|---|---|---|
| sqlmap 1.10, GET parameters | 2 of 2 injectable | 0 of 2 | 1 of 2 |
| sqlmap, POST form | injectable | injectable (body not inspected) | blocked |
| Wapiti 3 | SQL in GET and POST, XSS, commands, traversal | SQL in POST, HTML without script | commands, HTML |
| Nikto 2.6 | 18 findings | 11 | 17 |

Three bypasses found by Wapiti in 0.4.22 were fixed and are covered by tests.

## Cost per request (v0.4.49)

Apache CPU time, best of four runs of 10,000 requests for a static file:

| Rules | Plain page | With parameters | Encoded parameters |
|---|---|---|---|
| None | 49 µs | 49 µs | 50 µs |
| 8G only | 102 µs | 115 µs | 126 µs |
| Default, without `sg_injections` | 155 µs | 174 µs | 181 µs |
| Default | 197 µs | 321 µs | 265 µs |

That is 0.15 to 0.27 ms added, against 50 to 300 ms for a PHP page. Behind Nginx, static files never reach Apache and cost nothing.

Memory: about 0.4 MB per protected virtual host, shared between Apache processes. `configtest`: 0.5 to 0.75 s for 200 protected hosts.
