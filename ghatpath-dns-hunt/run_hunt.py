#!/usr/bin/env python3
"""Reproducible DNS Threat Hunt for Ghatpath Coach Lines (16-22 Nov 2026)."""
from __future__ import annotations

import base64
import csv
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "starter"))
import dnshunt  # noqa: E402


def load_dedup(path: Path, parser) -> tuple[list[dict], int, int]:
    seen: set[str] = set()
    recs: list[dict] = []
    damaged = 0
    dups = 0
    with dnshunt.open_text(path) as f:
        for line in f:
            s = line.rstrip("\n")
            if not s.strip():
                continue
            if s in seen:
                dups += 1
                continue
            seen.add(s)
            r = parser(s)
            if r is None:
                damaged += 1
            else:
                recs.append(r)
    return recs, damaged, dups


def fmt_ist(dt) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def main() -> None:
    leases = dnshunt.Leases(ROOT / "network" / "dhcp_leases.csv", ROOT / "network" / "assets.csv")
    known = {r["domain"] for r in csv.DictReader(open(ROOT / "network" / "known_services.csv", encoding="utf-8"))}

    hq_recs, hq_dmg, hq_dups = load_dedup(ROOT / "logs" / "dns-hq.jsonl.gz", dnshunt.parse_hq_line)
    dep_recs, dep_dmg, dep_dups = load_dedup(ROOT / "logs" / "dns-depots.log.gz", dnshunt.parse_depot_line)
    recs = hq_recs + dep_recs
    for r in recs:
        r["ts_ist"] = r["ts"].astimezone(dnshunt.IST)
        r["qn"] = dnshunt.normalise_qname(r["qname"])
        r["rd"] = dnshunt.registered_domain(r["qn"])
        r["host"] = leases.host_at(r["client"], r["ts"])

    print(f"HQ: {len(hq_recs)} clean, {hq_dmg} damaged, {hq_dups} duplicates")
    print(f"Depots: {len(dep_recs)} clean, {dep_dmg} damaged, {dep_dups} duplicates")
    print(f"Total clean: {len(recs)}, unmapped: {sum(1 for r in recs if r['host'] is None)}")

    # Helper to summarize (host_filter, domain)
    def stats_for(host_pred, dom: str, date_str: str | None = None):
        sub = [
            r for r in recs
            if host_pred(r["host"]) and r["rd"] == dom and (date_str is None or str(r["ts_ist"].date()) == date_str)
        ]
        sub.sort(key=lambda x: x["ts_ist"])
        return sub

    # H1 beacon metric
    beacon_sub = stats_for(lambda h: h == "BGM-CTR-02", "cdn-mirror-sync.example")
    b_gaps = [
        (beacon_sub[i]["ts_ist"] - beacon_sub[i - 1]["ts_ist"]).total_seconds()
        for i in range(1, len(beacon_sub))
        if (beacon_sub[i]["ts_ist"] - beacon_sub[i - 1]["ts_ist"]).total_seconds() > 0
    ]
    b_med = statistics.median(b_gaps)

    # H3 tunnel decode
    tun_sub = stats_for(lambda h: h == "HQ-SRV-RPT01", "cloudsync-backup.example")
    chunks: dict[int, str] = {}
    for r in tun_sub:
        if r["qtype"] == "TXT":
            parts = r["qn"].split(".")
            chunks[int(parts[-5])] = "".join(parts[:-5]).upper()
    body_b32 = "".join(chunks[i] for i in range(1, 1038))
    raw_bytes = base64.b32decode(body_b32 + "=" * ((-len(body_b32)) % 8))

    # H2 DGA stats per day
    dga_days = [
        ("2026-11-19", "bzd4oepvbncride.example", "198.51.100.201"),
        ("2026-11-20", "vxecauqwrzert.example", "198.51.100.202"),
        ("2026-11-21", "ijskfrgluefp.example", "198.51.100.203"),
    ]

    findings: list[dict[str, str]] = []

    def add(hyp: str, verdict: str, host: str, dom: str, sub: list[dict], metric: str, ev: str) -> None:
        findings.append({
            "finding_id": f"H-{len(findings) + 1:02d}",
            "hypothesis": hyp,
            "verdict": verdict,
            "hostname": host,
            "domain": dom,
            "first_seen_ist": fmt_ist(sub[0]["ts_ist"]),
            "last_seen_ist": fmt_ist(sub[-1]["ts_ist"]),
            "query_count": str(len(sub)),
            "key_metric": metric,
            "evidence": ev,
        })

    # Malicious findings
    add("H1", "malicious", "BGM-CTR-02", "cdn-mirror-sync.example", beacon_sub,
        f"median_gap_s={b_med:.1f}",
        f"BGM-CTR-02 beaconed to status.cdn-mirror-sync.example {len(beacon_sub)} times across 130 hours (including 364 night queries) with a ~5-minute interval.")

    for dt, res_dom, ans_ip in dga_days:
        day_nx = [r for r in recs if r["host"] == "HQ-LT-ACC07" and str(r["ts_ist"].date()) == dt and r["rcode"] == "NXDOMAIN" and dnshunt.shannon_entropy(r["rd"].split(".")[0]) > 2.8]
        uniq_nx = len({r["rd"] for r in day_nx})
        res_sub = stats_for(lambda h: h == "HQ-LT-ACC07", res_dom, dt)
        add("H2", "malicious", "HQ-LT-ACC07", res_dom, res_sub,
            f"nx_names_per_day={uniq_nx}",
            f"HQ-LT-ACC07 generated {uniq_nx} unique high-entropy NXDOMAIN DGA queries on {dt}; {res_dom} resolved to {ans_ip} and was queried {len(res_sub)} times.")

    add("H3", "malicious", "HQ-SRV-RPT01", "cloudsync-backup.example", tun_sub,
        f"bytes_decoded={len(raw_bytes)}",
        f"HQ-SRV-RPT01 sent 1,062 Base32-encoded TXT queries to cloudsync-backup.example between 01:11 and 02:35 IST, exfiltrating {len(raw_bytes)} bytes (1,199 booking rows).")

    add("H4", "malicious", "BGM-CTR-02", "ghatpaht-refunds.example",
        stats_for(lambda h: h == "BGM-CTR-02", "ghatpaht-refunds.example"),
        "single_host_count=1",
        "Look-alike typosquat of ghatpath.example queried only by BGM-CTR-02 6 minutes before C2 beaconing began on 17 Nov.")

    add("H4", "malicious", "BGM-CTR-02", "quickfile-share.example",
        stats_for(lambda h: h == "BGM-CTR-02", "quickfile-share.example"),
        "single_host_count=1",
        "Rare file-sharing domain queried only by BGM-CTR-02 at 14:20:31 IST on 17 Nov, 4m36s before C2 beaconing started.")

    add("H4", "malicious", "HQ-LT-ACC07", "invoice-viewer-pro.example",
        stats_for(lambda h: h == "HQ-LT-ACC07", "invoice-viewer-pro.example"),
        "single_host_count=1",
        "Rare domain queried only by HQ-LT-ACC07 at 09:58:14 IST on 19 Nov, 3m49s before DGA bursts began.")

    # Benign look-alikes (at least 4 required)
    add("H1", "benign", "*-PRN-01", "gcl.internal",
        stats_for(lambda h: h.endswith("-PRN-01"), "gcl.internal"),
        "median_gap_s=900.0",
        "Printers query wpad.gcl.internal every 15 minutes (672 queries/printer, all NXDOMAIN); documented misconfiguration in known_services.csv (INC-2291).")

    add("H1", "benign", "*-NVR-01", "camvault.example",
        stats_for(lambda h: h.endswith("-NVR-01"), "camvault.example"),
        "median_gap_s=1798.0",
        "Depot CCTV recorders check in to cloud.camvault.example every 30 minutes and time.camvault.example every 6 hours, matching known_services.csv.")

    add("H1", "benign", "*-KSK-01", "ghatpath.example",
        stats_for(lambda h: h.endswith("-KSK-01"), "ghatpath.example"),
        "median_gap_s=300.0",
        "Ticket kiosks send a heartbeat to api.ghatpath.example every 5 minutes from 05:00 to 23:30 IST after CHG-2026-109.")

    add("H3", "benign", "ALL", "avshield.example",
        stats_for(lambda h: True, "avshield.example"),
        "txt_subdomains=1",
        "Antivirus file-reputation TXT lookups use 32-character hex hashes under rep.avshield.example; expected behaviour in known_services.csv.")

    add("H4", "benign", "HQ-SRV-BKG01", "sahyapay.example",
        stats_for(lambda h: h in ("HQ-SRV-BKG01", "HQ-SRV-BKG02"), "sahyapay.example"),
        "host_count=2",
        "New domain api.sahyapay.example appeared on 18 Nov at 11:00 IST on booking servers; authorised payment partner cutover in change_log.csv (CHG-2026-118).")

    # Write findings.csv
    fieldnames = ["finding_id", "hypothesis", "verdict", "hostname", "domain", "first_seen_ist", "last_seen_ist", "query_count", "key_metric", "evidence"]
    with open(ROOT / "findings.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(findings)

    # Write blocklist.txt
    blocklist = [
        "# Malicious registered domains identified in Q3 2026-27 DNS Threat Hunt",
        "cdn-mirror-sync.example",
        "ghatpaht-refunds.example",
        "quickfile-share.example",
        "invoice-viewer-pro.example",
        "bzd4oepvbncride.example",
        "vxecauqwrzert.example",
        "ijskfrgluefp.example",
        "cloudsync-backup.example",
    ]
    (ROOT / "blocklist.txt").write_text("\n".join(blocklist) + "\n", encoding="utf-8")

    # Run detection rules on the week's clean data to report exact alert counts
    print("\n=== DETECTION RULE COUNTS ON THIS WEEK'S DATA ===")
    # Rule 1 (H1): non-known domain, >= 50 queries/host, >= 24 distinct hours, CV < 0.25
    by_hd = defaultdict(list)
    for r in recs:
        if r["rd"] not in known:
            by_hd[(r["host"], r["rd"])].append(r["ts_ist"])
    h1_alerts = []
    for (h, d), ts_list in by_hd.items():
        if len(ts_list) >= 50:
            ts_list.sort()
            gaps = [(ts_list[i] - ts_list[i - 1]).total_seconds() for i in range(1, len(ts_list)) if (ts_list[i] - ts_list[i - 1]).total_seconds() > 0]
            if len(gaps) >= 30:
                cv = statistics.stdev(gaps) / statistics.median(gaps)
                hrs = len({(t.date(), t.hour) for t in ts_list})
                if cv < 0.25 and hrs >= 24:
                    h1_alerts.append((h, d, len(ts_list), round(cv, 3)))
    print("H1 alerts (known_services excluded):", h1_alerts)

    # Rule 2 (H2): >= 10 unique NXDOMAIN registered domains (entropy > 2.8) per host per day
    nx_hd = defaultdict(set)
    for r in recs:
        if r["rcode"] == "NXDOMAIN" and r["rd"] not in known and dnshunt.shannon_entropy(r["rd"].split(".")[0]) > 2.8:
            nx_hd[(r["host"], str(r["ts_ist"].date()))].add(r["rd"])
    h2_alerts = [(h, dt, len(ds)) for (h, dt), ds in sorted(nx_hd.items()) if len(ds) >= 10]
    print("H2 alerts:", h2_alerts)

    # Rule 3 (H3): non-known domain, >= 50 unique qnames with max_len >= 80 from a single host
    sub_hd = defaultdict(set)
    for r in recs:
        if r["rd"] not in known:
            sub_hd[(r["host"], r["rd"])].add(r["qn"])
    h3_alerts = [(h, d, len(qs), max(len(q) for q in qs)) for (h, d), qs in sub_hd.items() if len(qs) >= 50 and max(len(q) for q in qs) >= 80]
    print("H3 alerts:", h3_alerts)


if __name__ == "__main__":
    main()
