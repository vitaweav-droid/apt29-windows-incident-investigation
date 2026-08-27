# Scope Assessment

## Confirmed compromised identity

- `DMEVALS\pbeesly`

## Confirmed affected hosts

1. `SCRANTON.dmevals.local`
2. `NASHUA.dmevals.local`

## Observed but not confirmed compromised from this investigation

- `NEWYORK.dmevals.local`
- `UTICA.dmevals.local`

Events exist for these hosts in the dataset, but this case does not label them as compromised without a correlated malicious execution chain.

## External / infrastructure endpoint observed

- `192.168.0.4`
  - WebDAV activity from SCRANTON
  - Repeated TCP connections from `C:\Windows\Temp\python.exe` on NASHUA to destination port `8443`

## Confidence

**High confidence** in compromise of SCRANTON and NASHUA because execution, persistence, lateral movement, collection/staging, and cleanup are supported by correlated host telemetry.

## Severity assessment

**Technical severity: Critical**

Rationale:
- multi-host compromise;
- privilege escalation;
- persistent execution mechanisms;
- credential/private-key access;
- WinRM and PsExec lateral movement;
- collection and staging of potentially sensitive files;
- transfer to a WebDAV share;
- anti-forensic cleanup.

A production organization would still need asset criticality, data classification, and business impact to determine the final enterprise priority.
