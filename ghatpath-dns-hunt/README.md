# Task 3: Threat Hunt in DNS Logs

**Ghatpath Coach Lines (fictional) — Q3 2026-27 DNS Threat Hunt (16–22 Nov 2026)**  
**Prepared by:** Lakshit Bansal

---

## Quick Summary (START-HERE.md)

1. **Log Format (`starter/first_look.py`):** Each HQ JSON line contains a UTC timestamp (`ts`), client IP (`client`), queried name (`qname`), record type (`qtype`), response code (`rcode`), `answers`, and `resp_len` (82,834 valid lines, 3 damaged). Depot logs use `key=value` format in IST (37,771 clean lines after removing 2 damaged lines and 57 exact duplicates).
2. **Top 20 Queried Registered Domains (all 120,605 clean queries):**
   `ghatpath.example` (24,650), `gcl.internal` (21,992), `fastcdn.example` (17,479), `avshield.example` (10,326), `officecloud.example` (8,642), `jobsbatmya360.example` (4,232), `typeface.example` (3,705), `gaonportal.example` (2,000), `osvendor.example` (1,564), `cdn-mirror-sync.example` (1,562), `browsercorp.example` (1,549), `camvault.example` (1,456), `hoteltools.example` (1,351), `osupdates.example` (1,115), `cloudsync-backup.example` (1,063), `lodgestore.example` (991), `rasoi-club.example` (782), `sahyapay.example` (744), `yogakatta.example` (661), `paysetu.example` (600).
3. **Top 10 Querying Devices:**
   `BGM-CTR-02` (3,123), `HQ-LT-ACC07` (2,812), `HQ-CC-11` (2,121), `HQ-SRV-BKG01` (2,118), `HQ-SRV-BKG02` (2,108), `HQ-CC-20` (2,060), `HQ-CC-17` (2,035), `HQ-CC-13` (2,021), `HQ-CC-08` (1,995), `HQ-CC-02` (1,994).
4. **After Removing `network/known_services.csv`:** The top unknown domains are normal staff browsing sites (`jobsbatmya360.example`, `gaonportal.example`, `hoteltools.example`), `sahyapay.example` (authorised in `CHG-2026-118`), and two standout single-host anomalies: **`cdn-mirror-sync.example`** (1,562 queries from `BGM-CTR-02`) and **`cloudsync-backup.example`** (1,063 queries from `HQ-SRV-RPT01`), plus DGA `NXDOMAIN` bursts on **`HQ-LT-ACC07`**.
5. **Key Finding (6–8 sentences):**
   On **17 November 2026 at 14:18:52 IST**, Belagavi depot counter PC **`BGM-CTR-02`** (mapped via `network/dhcp_leases.csv` and `network/assets.csv`) queried a typosquatted look-alike domain **`ghatpaht-refunds.example`**, followed by **`quickfile-share.example`** at **14:20:31 IST**. Four and a half minutes later at **14:25:07 IST**, **`BGM-CTR-02`** began querying **`status.cdn-mirror-sync.example`** every ~5 minutes (median gap 297.1 s) for the rest of the week—1,562 queries total across 130 hours, including 364 overnight queries when the depot is closed. This is abnormal because `cdn-mirror-sync.example` is not in `known_services.csv`, no other device on the network queries it, and the regular 5-minute interval persisted even after depot staff restarted the "very slow" PC on 20 November (`CHG-2026-121`). This strongly indicates command-and-control (C2) beaconing malware installed via the fake refund/file-share domains. Next, I would isolate `BGM-CTR-02` from the network immediately, block `cdn-mirror-sync.example`, `ghatpaht-refunds.example`, and `quickfile-share.example` at both DNS resolvers, preserve forensic logs/disk image, and re-image the PC. (Two additional compromises were also found and documented in `HUNT-REPORT.md`: DGA activity on `HQ-LT-ACC07` and Base32 DNS tunnelling of 72,590 bytes of booking data from `HQ-SRV-RPT01`.)

---

## Full Project Deliverables

- [`starter/dnshunt.py`](starter/dnshunt.py) — Completed helper module (all 8 unit tests pass).
- [`run_hunt.py`](run_hunt.py) — Reproducible hunt script generating `findings.csv` and `blocklist.txt`.
- [`findings.csv`](findings.csv) — 13 findings across H1–H4 (8 `malicious`, 5 `benign` look-alikes).
- [`blocklist.txt`](blocklist.txt) — 8 malicious registered domains to block at both resolvers.
- [`detections.md`](detections.md) — Daily detection rules for H1, H2, and H3 with alert/false-alarm counts.
- [`HUNT-REPORT.md`](HUNT-REPORT.md) — Full threat hunt report with timelines, decoded exfiltration summary, and log-quality analysis.

## How to Run from a Fresh Copy

```bash
python3 starter/test_dnshunt.py -v
python3 run_hunt.py
python3 tools/check_hunt.py findings.csv blocklist.txt
```

## Verification Output

### `python3 starter/test_dnshunt.py -v`

```text
test_entropy (__main__.TestComplete.test_entropy) ... ok
test_parse_hq_damaged (__main__.TestComplete.test_parse_hq_damaged) ... ok
test_parse_hq_ok (__main__.TestComplete.test_parse_hq_ok) ... ok
test_registered_domain (__main__.TestComplete.test_registered_domain) ... ok
test_host_at (__main__.TestYours.test_host_at) ... ok
test_normalise (__main__.TestYours.test_normalise) ... ok
test_parse_depot_damaged (__main__.TestYours.test_parse_depot_damaged) ... ok
test_parse_depot_ok (__main__.TestYours.test_parse_depot_ok) ... ok

----------------------------------------------------------------------
Ran 8 tests in 0.006s

OK
```

### `python3 tools/check_hunt.py findings.csv blocklist.txt`

```text
PASS  findings.csv header is exactly: finding_id,hypothesis,verdict,hostname,domain,first_seen_ist,last_seen_ist,query_count,key_metric,evidence
PASS  every row has 10 columns
PASS  finding_id values look like H-01 and are unique
PASS  hypothesis is H1, H2, H3 or H4
PASS  every hypothesis has at least one row
PASS  verdict is malicious, benign or needs_follow_up
PASS  at least four benign rows (you have 5)
PASS  every hostname is in assets.csv (or a pattern/ALL that matches one)
PASS  domain is a registered domain such as fastcdn.example
PASS  first/last seen are YYYY-MM-DD HH:MM:SS, inside the hunt window, first <= last
PASS  query_count is a whole number above 0
PASS  key_metric looks like name=value
PASS  every row has evidence (20+ characters)
PASS  blocklist.txt has domains (8)
PASS  blocklist lines are lower-case registered domains ending in .example, no wildcards
PASS  blocklist has no duplicates
PASS  blocklist does not block a company or known-vendor domain
PASS  every blocked domain appears in the logs

18 PASS, 0 FAIL
```
