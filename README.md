# APT29 Windows Incident Investigation

Evidence-driven investigation of a **public APT29 adversary-emulation dataset** using Windows Security logs, Sysmon, PowerShell telemetry, service events, file/registry artifacts, and network events.

The case reconstructs a multi-stage compromise across `SCRANTON` and `NASHUA`, including privilege escalation, persistence, private-key collection, WebDAV transfer, WinRM/PsExec lateral movement, data staging, and anti-forensic cleanup.

> **Integrity note:** This is a public adversary-emulation dataset investigation, not a production incident. Conclusions are constrained to evidence visible in the supplied dataset.
>
> **Filename note:** `[RLO]cod.3aka3.scr` is a normalized display label for a source filename containing a right-to-left override / Unicode rendering artifact in the telemetry.

## Verdict

**Confirmed multi-host compromise**

**Technical severity:** Critical

### Confirmed scope

- Compromised identity: `DMEVALS\pbeesly`
- Confirmed affected hosts:
  - `SCRANTON.dmevals.local`
  - `NASHUA.dmevals.local`
- Infrastructure / remote endpoint observed:
  - `192.168.0.4`

`NEWYORK` and `UTICA` contain telemetry in the source dataset but are not labeled compromised in this case without a correlated malicious execution chain.

## Attack chain

```mermaid
flowchart TD
    A["Suspicious .scr execution<br/>SCRANTON"] --> B["sdclt / control<br/>UAC-bypass-style elevation"]
    B --> C["High-integrity hidden PowerShell<br/>monkey.png -> decoded IEX"]
    C --> D["Persistence<br/>javamtsup service + hostui.lnk"]
    D --> E["Private-key collection<br/>Export-PfxCertificate"]
    E --> F["Archive + WebDAV transfer<br/>OfficeSupplies.7z"]
    F --> G["WinRM / Invoke-Command<br/>to NASHUA"]
    G --> H["PsExec lateral movement<br/>PSEXESVC -> python.exe"]
    H --> I["Collection / staging<br/>working.zip"]
    I --> J["Password-protected RAR"]
    J --> K["SDelete cleanup"]
```

## High-value evidence

| UTC | Host | Evidence | Interpretation |
|---|---|---|---|
| 02:55:56 | SCRANTON | `.scr` from `ProgramData\victim` launched by `explorer.exe` | suspicious initial execution |
| 02:58:44 | SCRANTON | `control.exe -> PowerShell`, hidden/bypass flags, image-byte decoding + `IEX` | elevated PowerShell payload execution |
| 03:04:16 | SCRANTON | Event 7045 auto-start LocalSystem `javamtsup.exe` service | service persistence |
| 03:04:23 | SCRANTON | `hostui.lnk` created in all-users Startup folder | logon persistence |
| 03:04:57 | SCRANTON | `Export-PfxCertificate` + `.pfx` file creation | private-key collection |
| 03:08:52 | SCRANTON | archive copied to `WebDavShare:` | transfer/exfiltration |
| 03:09:24 | SCRANTON | `Invoke-Command -ComputerName NASHUA` | WinRM lateral movement |
| 03:11:40 | NASHUA | `PSEXESVC.exe -> Windows\Temp\python.exe` | remote execution |
| 03:16:00 | NASHUA | recursive sensitive-file search + `Compress-Archive` | collection/staging |
| 03:16:19 | NASHUA | password-protected `Rar.exe` archive | protected staging |
| 03:16:52+ | NASHUA | SDelete removes tooling and staged archives | indicator removal |

Full chronology: [`02_Investigation/master_timeline.csv`](02_Investigation/master_timeline.csv)

## MITRE ATT&CK

The case maps evidence to techniques including:

- `T1204.002` - User Execution: Malicious File
- `T1548.002` - Bypass User Account Control
- `T1059.001` - PowerShell
- `T1543.003` - Windows Service
- `T1547.001` - Registry Run Keys / Startup Folder
- `T1552.004` - Private Keys
- `T1021.006` - Windows Remote Management
- `T1021.002` - SMB / Windows Admin Shares
- `T1569.002` - Service Execution
- `T1083` - File and Directory Discovery
- `T1560.001` - Archive via Utility
- `T1074.001` - Local Data Staging
- `T1070.004` - File Deletion

See [`03_ATTACK/attack_mapping.md`](03_ATTACK/attack_mapping.md).

## Detection engineering

Six experimental Sigma detections are included:

1. Elevated `control.exe -> PowerShell` with hidden/bypass indicators.
2. PowerShell certificate/private-key export.
3. PsExec remote execution with explicit credentials.
4. `PSEXESVC.exe` spawning a payload from `Windows\Temp`.
5. Password-protected RAR staging.
6. SDelete cleanup of archive/tooling artifacts.

Each rule documents log source, logic, false-positive risk, and validation requirements.

## Repository structure

```text
apt29-windows-incident-investigation/
├── 01_Source_and_Method/
│   ├── DATASET.md
│   └── METHOD.md
├── 02_Investigation/
│   ├── evidence_catalog.csv
│   ├── findings.md
│   ├── master_timeline.csv
│   └── scope.md
├── 03_ATTACK/
│   ├── attack_mapping.csv
│   └── attack_mapping.md
├── 04_Detection/
│   ├── README.md
│   └── *.yml
├── 05_Response/
│   ├── hunting_plan.md
│   └── response_plan.md
├── 06_Report/
│   └── incident_report.pdf
├── tools/
│   └── triage_apt29_json.ps1
└── README.md
```

## Reproducibility

The raw dataset is not stored in this repository.

For the analyzed archive:

- ZIP SHA-256: `98a073140860560d70080ace9142961be4f64b4862bae892d62d0f254d0fdbe5`
- JSON SHA-256: `dce651806007a20f6f4bac806dd6054e3361e0dd57a74ddd2f7cb5665d98c954`
- JSON events: `196,081`

Use:

```powershell
.\tools\triage_apt29_json.ps1 -Path "C:\path\to\apt29_evals_day1_manual_2020-05-01225525.json"
```

## Evidence limitations

- The dataset is an adversary emulation, not a live enterprise breach.
- Business impact and asset criticality are not available.
- A matching tool or IOC alone is not treated as proof of compromise.
- Application-layer protocol is not inferred from TCP port numbers alone.
- Response actions in this repository are recommendations; they were not executed against the emulation environment.

## Sources

- OTRF Security-Datasets: https://github.com/OTRF/Security-Datasets
- OTRF APT29 detection hackathon: https://github.com/OTRF/detection-hackathon-apt29
- MITRE ATT&CK: https://attack.mitre.org/
