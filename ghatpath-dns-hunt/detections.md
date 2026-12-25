# DNS Threat Detection Rules (Q3 2026-27 Hunt)

All three rules run daily over deduplicated, normalised DNS query logs mapped to hostnames via `Leases.host_at()`, using `network/known_services.csv` as the allow-list.

---

## Rule 1 (H1): Regular C2 Beaconing

- **Logic (plain words):** Alert when a single device queries the same non-allow-listed registered domain at least 50 times across at least 24 distinct hours, with highly regular intervals between queries (`stdev / median < 0.25`).
- **Thresholds:** `query_count >= 50`, `distinct_hours >= 24`, `CV = stdev(gaps) / median(gaps) < 0.25`.
- **Allow-list:** Exclude domains in `network/known_services.csv` (which removes `gcl.internal` printer WPAD, `camvault.example` NVR check-ins, `ghatpath.example` kiosk heartbeats, and `vaultbox.example` backup checks).
- **Python snippet:**
  ```python
  if domain not in known_services and len(ts_list) >= 50:
      gaps = [t2 - t1 for t1, t2 in zip(ts_list, ts_list[1:]) if t2 > t1]
      if len(gaps) >= 30 and (stdev(gaps) / median(gaps)) < 0.25 and distinct_hours >= 24:
          alert(host, domain)
  ```
- **Results on this week's data (16–22 Nov 2026):**
  - **Alerts fired:** **1** (`BGM-CTR-02` → `cdn-mirror-sync.example`, 1,562 queries, `CV = 0.092`)
  - **False alarms:** **0** (with `known_services.csv` allow-listed; without the allow-list, 7 printers, 4 NVRs, and 4 kiosks would also trigger).

---

## Rule 2 (H2): DGA High-Entropy `NXDOMAIN` Bursts

- **Logic (plain words):** Alert when a single device generates 10 or more distinct non-allow-listed `NXDOMAIN` registered domains in a day whose second-level label has high Shannon entropy (`> 2.8` bits/char).
- **Thresholds:** `distinct_nxdomain_domains >= 10` per `(host, day)` with `shannon_entropy(label) > 2.8`.
- **Allow-list:** Exclude domains in `network/known_services.csv`.
- **Python snippet:**
  ```python
  if rcode == "NXDOMAIN" and domain not in known_services:
      if shannon_entropy(domain.split(".")[0]) > 2.8:
          nx_domains[(host, day)].add(domain)
  # Alert if len(nx_domains[(host, day)]) >= 10
  ```
- **Results on this week's data (16–22 Nov 2026):**
  - **Alerts fired:** **3** (all on `HQ-LT-ACC07`: 22 unique DGA `NXDOMAIN`s on `2026-11-19`, 32 on `2026-11-20`, and 17 on `2026-11-21`).
  - **False alarms:** **0** (single-character typos from staff are filtered out by both the `>= 10` count threshold and `> 2.8` entropy threshold).

---

## Rule 3 (H3): DNS Tunnelling / Data Exfiltration

- **Logic (plain words):** Alert when a single device queries at least 50 unique subdomains under the same non-allow-listed registered domain and the longest query name reaches at least 80 characters.
- **Thresholds:** `unique_qnames >= 50` and `max(len(qname)) >= 80` per `(host, domain)`.
- **Allow-list:** Exclude domains in `network/known_services.csv` (which removes `rep.avshield.example` 32-char hex AV reputation lookups and `img.fastcdn.example` 8-char hex CDN hashes).
- **Python snippet:**
  ```python
  if domain not in known_services:
      qnames_by_hd[(host, domain)].add(qname_norm)
  # Alert if len(qs) >= 50 and max(len(q) for q in qs) >= 80
  ```
- **Results on this week's data (16–22 Nov 2026):**
  - **Alerts fired:** **1** (`HQ-SRV-RPT01` → `cloudsync-backup.example`, 1,041 unique qnames, max length `151` chars).
  - **False alarms:** **0**.
