# Exercise PT-002 — Network Recon Detection (2026-12-22)

## Objectives

1. Prove a loud scan hits our new Suricata rules, with correct source, destination and signature.
2. Measure coverage across different scan types — stealth vs loud with different flags like `-sS`, `-T1`, `-D`.
3. Classify every result as alerted or missed, and report each miss as a gap to be engineered later. Gaps are categorized as a visibility gap (no data) or a detection gap (data, no rule).
4. Produce a GitHub-ready write-up. This is our first published exercise, so it needs to run cleanly and be fully documented.

## Hypothesis

We expect to detect TCP port scanning from Nmap on ATTACKER to the CORP-WS01 machine. We expect network scanning alerts through Suricata's ET Open rules, more specifically the emerging-scan.rules.

**ATT&CK techniques in scope:** T1046 - Network Service Discovery; touches T1595 - Active Scanning (Recon)

**Systems:** attacker KALI-LAB (red machine), target CORP-WS01 → Suricata on pfSense CORP interface

**Success criteria:** loud scans are alerting correctly; at least 2 stealthy/timing variants tested; every run classified with a rule ID, severity, and time to detect; coverage table + write-up produced.

## Scope deviation (documented)

SOP-02 assumes the blue team investigates cold from Wazuh. Suricata-to-Wazuh forwarding is not yet implemented, so this exercise's blue-team data source is the pfSense Suricata Alerts console. Cold-investigation discipline is retained: the attack log is sealed after Phase 3 and a 15-minute break is taken before Phase 5. Network exercises fold into the unified Wazuh workflow once SIEM integration is complete (planned next session).

## Attack Log (red)

All scans run from KALI-LAB (10.10.99.100) against CORP-WS01 (10.10.10.50). Technique for all three: T1046 — Network Service Discovery, varying only in timing and evasion. Attack log sealed at end of Phase 3; detection (Phase 5) performed cold from the Suricata Alerts console.

| # | Start (CST) | Scan | Command | Scope | Outcome |
| --- | --- | --- | --- | --- | --- |
| 1 | 17:40:00 | Loud version | `sudo nmap -Pn -sV -T4 10.10.10.50` | top 1000 ports | Completed in 102s; all 1000 ports filtered |
| 2 | 17:43:00 | Stealth SYN, polite | `sudo nmap -Pn -sS -T2 10.10.10.50` | top 1000 ports | Canceled after 25 minutes; all probed ports filtered |
| 3 | 18:09:00 | Low and slow SYN | `sudo nmap -Pn -sS -T1 -p 21,22,23,25,80,135,139,443,445,3389 10.10.10.50` | 11 ports | Completed in 317s; all 11 ports filtered |

Attacker-side note: CORP-WS01's host firewall dropped every probe (all ports filtered), so the attacker gained no port or service visibility. The scans still pushed probe traffic across the CORP interface for the network sensor to observe.

## Detection and Investigation (blue)

| Time (CST) | Src | Dst : port | Pri | GID:SID | Signature | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| 17:06:47 | 10.10.10.50 : 59700 | 23.213.232.205 : 80 | 3 | 1:2031071 | ET INFO Microsoft Connection Test | Benign — Windows connectivity check |
| 16:32:48 | 10.10.10.50 : 62396 | 23.53.127.174 : 80 | 3 | 1:2031071 | ET INFO Microsoft Connection Test | Benign — Windows connectivity check |

These are not the attacker because the Src IP is our CORP host and it predates our scan. The scan appears in no alert within the Suricata interface. The alerts do confirm Suricata is live and inspecting the CORP segment.

### Root cause reasoning

Suricata sits on top of the CORP interface, upstream of the CORP-WS01 Windows host firewall, so it observed the scan traffic before the firewall dropped it and filtered the port scans. Sensor placement rules out that the Windows firewall hid the scan from the sensor — but it did blind the attacker.

ET Open is signature based and doesn't ship an enabled threshold-based port scanner, so raw scans match no rule. This is the primary cause.

The all-filtered target returned no responses, leaving response-based signatures nothing to match.

**Detection Engineering and Validation** will run a re-run and confirm. We will add a detection rule to prove Suricata had the traffic all along, pointing to a detection gap, not a visibility gap.

## Coverage Analysis

| # | Technique | Scan | Alerted? | Rule | Time to detect | Gap type |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | T1046 | Loud -sV -T4 | No | — | — | Detection gap |
| 2 | T1046 | Stealth SYN -T2 | No | — | — | Detection gap |
| 3 | T1046 | Low-and-slow -T1 | No | — | — | Detection gap |

## Detection Engineering

Root problem: ET Open ships no enabled threshold-based port scan detector for raw scans.

Fix: Added a custom threshold rule to the Suricata CORP interface (Custom rules category).

```
alert tcp any any -> 10.10.10.0/24 any (msg:"LOCAL Possible TCP SYN port scan toward CORP"; flow:to_server; flags:S; threshold:type both, track by_src, count 30, seconds 10; classtype:attempted-recon; sid:1000001; rev:1;)
```

Logic: counts inbound SYN packets (connection attempts) toward the CORP subnet, grouped by source address; alerts once per 10-second window when a single source exceeds 30 attempts. sid:1000001 sits in Suricata's local rule range.

Known limitation (by design): a rate threshold cannot catch a scan slow enough to stay beneath it. The -T2 and -T1 scans from Phase 3 fall below 30-in-10s and will continue to evade this rule — recorded as a residual gap, not a defect.

## Validation

Re-ran the loud scan (`sudo nmap -Pn -sV -T4 10.10.10.50`) at 17:45 CST. Rule sid:1000001 fired.

| Field | Value |
| --- | --- |
| Rule | 1:1000001 — LOCAL Possible TCP SYN port scan toward CORP |
| Source | 10.10.99.100 (KALI-LAB — the attacker) |
| Destination | 10.10.10.50 (CORP-WS01) |
| Priority / class | 2 / attempted-recon ("Attempted Information Leak") |
| First alert | 17:45:36 CST |
| Volume | ~10 alerts, one per 10-second threshold window across the scan |
| Time to detect | within the first 10-second window (near-immediate) |

### Outcomes

- Loud-scan detection gap closed and validated.
- Confirmed detection gap, not visibility gap: the attacker source 10.10.99.100 now appears in alerts, proving Suricata saw the scan traffic all along — before the fix, the only thing missing was a matching rule.
- No regression: the benign Microsoft Connection Test alerts are unaffected and normal traffic produced no false positives.

Note: `type both ... seconds 10` yields one alert per 10-second window (~10 for a 100-second scan), which reads as sustained scanning. For a single consolidated alert per scan, widen the window or switch to `type limit`.

Residual gaps (open): the -T2 and -T1 slow scans remain undetected by the threshold rule; catching them needs flow/anomaly analysis over longer windows — carried forward as future work.

## Report & Recommendations

I ran three recon scans (T1046) at CORP-WS01 and checked whether Suricata on the CORP interface caught any of them. It missed all three — a full blind spot for port scanning. So I wrote a threshold rule, re-ran the loud scan, and watched it fire. That closes the gap for fast scans. The slow scans are still open, and I call that out below.

What I took away:

1. ET Open by itself won't catch a plain port scan — nothing scan- or anomaly-based is on out of the box. You have to add it yourself.
2. Where you put the sensor is everything. Suricata sits in front of the endpoint firewall, so it saw the whole scan even though the firewall dropped every packet. The host firewall protected the box; it did nothing for detection.
3. A threshold rule nails the fast scan, but a low-and-slow scan walks right under it. That's not a bug — it's the trade-off I'm taking for now.

What I'd do next:

- Keep sid:1000001 and build on it — a track by_src/by_dst variant for spread-out scans, and a longer-window rule to reach the slow ones.
- Add flow/anomaly detection to actually catch low-and-slow. That's its own exercise.
- Pipe Suricata alerts into Wazuh so my network and endpoint detections live in one place (next session).
- Treat the host firewall as backup, never as my detection layer.

Up next:

- PT-003: catch the low-and-slow scan with flow analysis.
- Wire Suricata EVE JSON into Wazuh.
- Re-test once it's all in the SIEM so I can investigate cold from one console, the way SOP-02 wants.
