# Purple Team Home Lab

A self-built, segmented purple-team lab for practicing detection engineering end to end: run an attack, check whether the sensors catch it, close the gap, and document the result.

Every exercise follows the same loop: **attack → detect → gap → rule → validate → document.**

> **Scope:** All testing is performed in an isolated, self-owned virtual lab against machines I control. Nothing here targets third parties or production systems.

## Architecture

Four isolated zones behind a pfSense firewall, default-deny between zones. Full topology and traffic policy: [docs/architecture.md](docs/architecture.md).

| Zone | Subnet | Contents |
| --- | --- | --- |
| SOC / management | 10.10.20.0/24 | Wazuh SIEM (all-in-one) |
| CORP | 10.10.10.0/24 | Windows 11 workstation (victim), Sysmon + Wazuh agent |
| ATTACKER | 10.10.99.0/24 | Kali Linux |
| WAN | — | NAT to the internet |

**Sensors and tooling:** pfSense (firewall + Suricata IDS), Wazuh (SIEM and endpoint telemetry), Sysmon with custom detection rules, Suricata ET Open plus custom rules.

All addresses are private lab ranges. No production or personal network details are included.

## Repository layout

- `exercises/` — one write-up per purple-team exercise, following the engagement cycle (plan → prepare → execute → seal → detect → analyze → engineer → validate → report).
- `detections/` — the detection content the exercises produced (Suricata rules today; Wazuh rules as the lab grows).
- `docs/` — lab architecture and reference material.

## Exercises

| ID | Title | Technique | Outcome |
| --- | --- | --- | --- |
| [PT-002](exercises/PT-002-network-recon-detection.md) | Network Recon Detection | T1046 | Port scans slipped past the IDS until a custom threshold rule was written and validated. |

> PT-001 was an earlier endpoint-detection exercise (Windows discovery commands caught via Sysmon and Wazuh), run privately — this is the first published write-up.

## Methodology

Each exercise separates red and blue work in time: the attack log is sealed, the alerts are investigated "cold," then gaps are engineered and re-validated. The goal is not to prove the lab works — it is to find where detection fails and fix it.
