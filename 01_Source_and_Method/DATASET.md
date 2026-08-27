# Dataset Source and Integrity

This investigation uses the **OTRF Security-Datasets APT29 Day 1 host dataset** supplied as:

`apt29_evals_day1_manual.zip`

The raw dataset is intentionally **not committed to this repository** because the uncompressed JSON file is approximately 385 MB.

## Integrity

- ZIP SHA-256: `98a073140860560d70080ace9142961be4f64b4862bae892d62d0f254d0fdbe5`
- Extracted JSON SHA-256: `dce651806007a20f6f4bac806dd6054e3361e0dd57a74ddd2f7cb5665d98c954`
- Extracted JSON lines/events: `196,081`
- First observed event timestamp: `2020-05-02 02:55:23.551 UTC`
- Last observed event timestamp: `2020-05-02T03:28:11.112Z`

## Host distribution in the supplied file

| Host | Events |
|---|---:|
| SCRANTON.dmevals.local | 131,119 |
| NASHUA.dmevals.local | 29,056 |
| NEWYORK.dmevals.local | 23,935 |
| UTICA.dmevals.local | 11,971 |

## Major telemetry providers

- Microsoft-Windows-Sysmon
- Microsoft-Windows-Security-Auditing
- Microsoft-Windows-PowerShell
- Windows PowerShell
- Service Control Manager
- WMI Activity
- Terminal Services

## Upstream sources

- OTRF Security-Datasets: https://github.com/OTRF/Security-Datasets
- APT29 Day 1 dataset directory: https://github.com/OTRF/Security-Datasets/tree/master/datasets/compound/apt29/day1
- OTRF APT29 detection hackathon: https://github.com/OTRF/detection-hackathon-apt29

This repository contains **derived investigation notes, detections, and response recommendations**, not the upstream raw dataset.
