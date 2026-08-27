# Investigation Method

The investigation follows an evidence-first workflow:

1. Establish dataset scope, hostnames, timestamps, and telemetry sources.
2. Pivot on process creation (`Sysmon Event ID 1`) and PowerShell script blocks (`4104`).
3. Reconstruct parent/child process chains and integrity-level changes.
4. Correlate file, registry, service, authentication, and network telemetry.
5. Separate:
   - **Indicator** - a suspicious observable that requires context.
   - **Evidence** - a log/artifact directly present in the dataset.
   - **Hypothesis** - an interpretation that still requires validation.
   - **Confirmed finding** - a conclusion supported by correlated evidence.
6. Build the timeline before assigning an incident verdict.
7. Map only evidence-supported behaviors to MITRE ATT&CK.
8. Derive detections from confirmed behaviors, then document false-positive risks and validation needs.
9. Separate recommended response actions from actions actually observed in the dataset.

## Important boundary

This is an investigation of a **public adversary-emulation dataset**. It is not presented as production incident experience. No containment or remediation action is claimed as executed unless the dataset itself contains that action.
