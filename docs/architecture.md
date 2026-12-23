# Lab Architecture

A segmented virtual lab (VMware Workstation) with four zones isolated behind a pfSense firewall running **default-deny** between zones. Suricata runs as an IDS on the CORP interface; Wazuh collects endpoint telemetry from the CORP workstation. The lab is fully isolated from any production or home network.

```mermaid
flowchart TB
    WAN["WAN / Internet (NAT)"]
    FW["pfSense firewall<br/>Suricata IDS"]
    WAN --- FW

    subgraph SOCZONE["SOC / Management — 10.10.20.0/24"]
        WZ["Wazuh SIEM<br/>10.10.20.20"]
    end
    subgraph CORPZONE["CORP — 10.10.10.0/24"]
        WS["CORP-WS01 — Windows 11<br/>Sysmon + Wazuh agent<br/>10.10.10.50"]
    end
    subgraph ATTZONE["ATTACKER — 10.10.99.0/24"]
        KALI["KALI-LAB<br/>10.10.99.100"]
    end

    FW --- SOCZONE
    FW --- CORPZONE
    FW --- ATTZONE

    KALI -. "attack path" .-> WS
    WS -. "telemetry" .-> WZ
```

## Zones

| Zone | Subnet | Role |
| --- | --- | --- |
| SOC / management | 10.10.20.0/24 | Wazuh SIEM and analyst workstation |
| CORP | 10.10.10.0/24 | Windows 11 victim (Sysmon + Wazuh agent) |
| ATTACKER | 10.10.99.0/24 | Kali Linux |
| WAN | — | Internet via NAT |

## Traffic policy (default-deny)

- **ATTACKER** can reach **CORP** (the intended attack path) and the internet, but **not** the SOC/SIEM zone.
- **CORP** can reach the internet and send telemetry to the **SOC** zone.
- **SOC** accepts telemetry but is not reachable from the other zones.
- The firewall's own interfaces are blocked from the ATTACKER zone.

All addresses are private lab ranges. No production, corporate, or home network is connected to this environment.
