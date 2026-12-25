# DNS Threat Hunt Report — Ghatpath Coach Lines (16–22 Nov 2026)

**Prepared by:** Lakshit Bansal · **Hunt Window:** 2026-11-16 00:00 IST to 2026-11-22 23:59 IST

## 1. Summary

We hunted across 120,605 clean DNS queries (HQ + 4 depots) and **confirmed all four hypotheses (H1–H4)** across three compromised devices: **`BGM-CTR-02`** (phishing/typosquat download followed by 5-minute C2 beaconing), **`HQ-LT-ACC07`** (trojanized download followed by 3 days of DGA bursts), and **`HQ-SRV-RPT01`** (Base32 DNS tunnelling that exfiltrated 72,590 bytes of booking data). Five benign look-alikes were investigated and dismissed using `known_services.csv` and `change_log.csv`. Immediate containment is required to isolate the three hosts and block all 8 malicious domains in `blocklist.txt`.

---

## 2. Hypothesis Results & Evidence

### H1 — Beaconing (**Confirmed**)
- **What we looked for:** High query counts per `(host, domain)` spread across >= 24 hours with low interval variance (`CV = stdev / median < 0.25`).
- **Confirmed finding:** **`BGM-CTR-02`** queried `status.cdn-mirror-sync.example` **1,562 times** from `2026-11-17 14:25:07 IST` to `2026-11-22 23:59:12 IST` across 130 distinct hours (including 364 night queries) with a median interval of **297.1 s** (~5 min, `CV = 0.092`). Even after the depot reboot (`CHG-2026-121` on 20 Nov `06:10 IST`), beaconing resumed.

### H2 — Domain Generation / DGA (**Confirmed**)
- **What we looked for:** Daily bursts of >= 10 unique high-entropy `NXDOMAIN` domains from a single host, plus any DGA domain that resolved (`NOERROR`).
- **Confirmed finding:** **`HQ-LT-ACC07`** (the one Accounts laptop not yet re-imaged in `CHG-2026-119`) generated DGA `NXDOMAIN` bursts on three consecutive days, with one domain resolving each day:
  - `2026-11-19`: 22 unique `NXDOMAIN`s; **`bzd4oepvbncride.example`** resolved to `198.51.100.201` (25 queries, `10:02:06–18:01:50 IST`) — matching the ISP's 19 Nov threat-list warning.
  - `2026-11-20`: 32 unique `NXDOMAIN`s; **`vxecauqwrzert.example`** resolved to `198.51.100.202` (27 queries, `09:49:04–18:28:19 IST`).
  - `2026-11-21`: 17 unique `NXDOMAIN`s; **`ijskfrgluefp.example`** resolved to `198.51.100.203` (13 queries, `09:53:50–13:55:35 IST`).

### H3 — DNS Tunnelling (**Confirmed**)
- **What we looked for:** Non-allow-listed domains with many unique subdomains, long labels (`>= 80` chars), and unusual `TXT` volume.
- **Confirmed finding:** **`HQ-SRV-RPT01`** sent **1,063 queries** (`1 A`, `1,062 TXT`, `1,041` unique qnames, max length `151` chars) to **`cloudsync-backup.example`** on `2026-11-21` between `01:11:41` and `02:35:17 IST` (minutes after the `00:30–00:58 IST` server patch window `CHG-2026-123`).

### H4 — Rare & New Domains (**Confirmed**)
- **What we looked for:** Domains queried by a single host, look-alikes of `ghatpath.example`, or rare domains immediately preceding H1/H2/H3 activity.
- **Confirmed findings:**
  - `BGM-CTR-02` visited typosquat **`ghatpaht-refunds.example`** (`2026-11-17 14:18:52 IST`) and **`quickfile-share.example`** (`14:20:31 IST`) minutes before H1 beaconing began (`14:25:07 IST`).
  - `HQ-LT-ACC07` visited **`invoice-viewer-pro.example`** (`2026-11-19 09:58:14 IST`) 3m 49s before H2 DGA bursts began (`10:02:03 IST`).

---

## 3. Compromised Device Timelines (IST)

| Device | Time (IST) | Event |
| --- | --- | --- |
| `BGM-CTR-02` | `2026-11-17 14:18:52` | Queries typosquat `ghatpaht-refunds.example` (`NOERROR`) |
| `BGM-CTR-02` | `2026-11-17 14:20:31` | Queries `quickfile-share.example` (`NOERROR`) |
| `BGM-CTR-02` | `2026-11-17 14:25:07` | C2 beaconing to `status.cdn-mirror-sync.example` begins (every ~5 min) |
| `BGM-CTR-02` | `2026-11-20 06:10:00` | Rebooted by depot staff (`CHG-2026-121`); beaconing resumes |
| `HQ-LT-ACC07` | `2026-11-19 09:58:14` | Queries `invoice-viewer-pro.example` & `cdn.invoice-viewer-pro.example` |
| `HQ-LT-ACC07` | `2026-11-19 10:02:03` | DGA `NXDOMAIN` bursts start; `bzd4oepvbncride.example` resolves (`198.51.100.201`) |
| `HQ-LT-ACC07` | `2026-11-20 09:49:01` | Day-2 DGA bursts; `vxecauqwrzert.example` resolves (`198.51.100.202`) |
| `HQ-LT-ACC07` | `2026-11-21 09:53:48` | Day-3 DGA bursts; `ijskfrgluefp.example` resolves (`198.51.100.203`) |
| `HQ-SRV-RPT01` | `2026-11-21 00:30–00:58` | Monthly server patching (`CHG-2026-123`) |
| `HQ-SRV-RPT01` | `2026-11-21 01:11:41` | `A` lookup for `cloudsync-backup.example`, followed by 1,062 `TXT` tunnel queries until `02:35:17` |

---

## 4. Data Exfiltration Analysis (H3)

- **Device & Window:** `HQ-SRV-RPT01` (`10.10.5.x`), `2026-11-21 01:11:41` to `02:35:17 IST`.
- **Encoding:** Lowercase Base32 chunks in `<chunk1>.<chunk2>.<seq>.k7q2.t.cloudsync-backup.example` (`seq 00000` = filename `bookings_nov2026.csv`, `00001–01037` = CSV body, `01038` = `END`).
- **Volume & Content:** **72,590 bytes** decoded (**1,200 lines**: 1 header + **1,199 passenger booking records**). First 3 lines:
  ```text
  booking_id,travel_date,route,coach,seat,fare_inr,channel,passenger_ref
  GB-2611001,2026-11-02,KLP-BGM,GC-120,L6,990,callcentre,P-348759
  GB-2611002,2026-11-09,KLP-BOM,GC-111,U2,799,web,P-142804
  ```

---

## 5. Benign Look-Alikes Ruled Out

1. **`*-PRN-01` → `wpad.gcl.internal` (H1/H2 look-alike):** 672 `NXDOMAIN` queries/printer at 900 s intervals; documented WPAD misconfiguration (`INC-2291` in `known_services.csv`).
2. **`*-NVR-01` → `camvault.example` (H1 look-alike):** 364 queries/NVR at ~1,798 s intervals; documented CCTV check-in (`known_services.csv`).
3. **`*-KSK-01` → `api.ghatpath.example` (H1 look-alike):** 5-min heartbeats 05:00–23:30 IST; documented kiosk rollout (`CHG-2026-109`).
4. **`ALL` → `rep.avshield.example` (H3 look-alike):** 32-char hex `TXT` queries; documented AV file-reputation checks (`known_services.csv`).
5. **`HQ-SRV-BKG01/02` → `api.sahyapay.example` (H4 look-alike):** New domain on 18 Nov 11:00 IST; documented payment partner cutover (`CHG-2026-118`).

---

## 6. Log Quality Issues & Handling

- **Time zones:** `dns-hq.jsonl.gz` and `dhcp_leases.csv` use UTC, whereas `dns-depots.log.gz` uses local IST with no zone marker. Attached `IST` in `parse_depot_line()` and converted all records to IST.
- **Damaged lines:** 3 truncated JSON lines in HQ and 2 incomplete `key=value` lines in Depots were counted and skipped.
- **Exact duplicates:** 57 exact duplicate lines in `dns-depots.log.gz` (0 in HQ) were deduplicated before counting.
- **Time gap:** A 25.7-minute gap in `dns-hq.jsonl.gz` on `2026-11-20` (`01:59:48–02:25:29 IST`), likely due to log rotation or collector pause.
- **Name normalisation & DHCP:** Normalised mixed case and trailing dots (`normalise_qname()`), and attributed all 120,605 clean queries to exact hostnames via `Leases.host_at()` (0 unmapped).

---

## 7. Recommendations

1. **Contain immediately:** Isolate `BGM-CTR-02`, `HQ-LT-ACC07`, and `HQ-SRV-RPT01` from the network; preserve memory/disk images; re-image `HQ-LT-ACC07` (`CHG-2026-119`) and `BGM-CTR-02`; audit `HQ-SRV-RPT01` for persistence after the 21 Nov patch window.
2. **Block & monitor:** Deploy `blocklist.txt` to both DNS resolvers and enable the 3 daily detection rules in `detections.md`.
3. **Logging improvements:** Standardise `dns-depots` to UTC ISO-8601 with answer logging enabled, fix printer WPAD (`INC-2291`), and add endpoint EDR + egress firewall logging.
