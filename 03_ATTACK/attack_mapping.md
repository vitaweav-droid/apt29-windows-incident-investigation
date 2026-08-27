# MITRE ATT&CK Mapping

Only behaviors supported by the analyzed telemetry are included.

| ID | Technique | Tactic | Evidence |
|---|---|---|---|
| `T1204.002` | User Execution: Malicious File | Execution | Suspicious .scr launched by explorer.exe under pbeesly |
| `T1548.002` | Abuse Elevation Control Mechanism: Bypass User Account Control | Privilege Escalation | sdclt.exe integrity transition and elevated control.exe/PowerShell chain |
| `T1059.001` | Command and Scripting Interpreter: PowerShell | Execution | Hidden PowerShell, script block execution, remote PowerShell |
| `T1543.003` | Create or Modify System Process: Windows Service | Persistence / Privilege Escalation | javamtsup auto-start LocalSystem service |
| `T1547.001` | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Persistence | hostui.lnk in all-users Startup folder |
| `T1552.004` | Unsecured Credentials: Private Keys | Credential Access | Certificate enumeration and .pfx export |
| `T1021.006` | Remote Services: Windows Remote Management | Lateral Movement | Invoke-Command to NASHUA and wsmprovhost.exe |
| `T1021.002` | Remote Services: SMB/Windows Admin Shares | Lateral Movement | PsExec remote target and Windows service mechanism |
| `T1569.002` | System Services: Service Execution | Execution | PSEXESVC remote service launches python.exe |
| `T1083` | File and Directory Discovery | Discovery | Recursive search for documents and sensitive filenames |
| `T1560.001` | Archive Collected Data: Archive via Utility | Collection | 7Zip/WinRAR archive creation and password protection |
| `T1074.001` | Data Staged: Local Data Staging | Collection | OfficeSupplies.7z and working.zip staged locally |
| `T1070.004` | Indicator Removal: File Deletion | Defense Evasion | SDelete and PowerShell cleanup of payloads/archives |

## Mapping notes

- Destination port `8443` is **not** used by itself to claim a specific application-layer C2 technique.
- The upstream emulation context is useful for validation, but the table above is constrained to evidence visible in the analyzed dataset.

## Current MITRE references

- https://attack.mitre.org/techniques/T1548/002/
- https://attack.mitre.org/techniques/T1543/003/
- https://attack.mitre.org/techniques/T1547/001/
- https://attack.mitre.org/techniques/T1552/004/
- https://attack.mitre.org/techniques/T1021/006/
- https://attack.mitre.org/techniques/T1021/002/
- https://attack.mitre.org/techniques/T1569/002/
- https://attack.mitre.org/techniques/T1083/
- https://attack.mitre.org/techniques/T1560/001/
- https://attack.mitre.org/techniques/T1074/
- https://attack.mitre.org/techniques/T1070/004/