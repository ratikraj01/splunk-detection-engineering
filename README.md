# Splunk Detection Engineering

A defensive security portfolio for developing, documenting and validating Splunk SPL detections in a personal lab.

## Detection coverage roadmap

| Detection | Telemetry | ATT&CK | Status |
| --- | --- | --- | --- |
| Repeated failed logons | Windows 4625 | T1110 | Draft |
| New local or domain user | Windows 4720 | T1136 | Draft |
| Special privileges assigned | Windows 4672 | Context-dependent | Draft |
| Suspicious PowerShell | Process events / Sysmon | T1059.001 | Draft |

## Starter SPL example

```spl
index=wineventlog EventCode=4625
| bin _time span=5m
| stats count as failures by _time, host, user
| where failures >= 10
```

Illustrative query only: adapt index, fields and threshold to your environment. Unvalidated in this repository; account for service accounts and normal user mistakes.

## Validation workflow

Define hypothesis → confirm telemetry → write SPL → test in isolated lab → tune false positives → document expected evidence and limitations.

Only sanitized lab results will be published.

## Reproducible offline demo

[View the implementation and self-tests](demo.py). Requires Python 3.10+; no third-party packages, external services or API keys.

```bash
python demo.py
python demo.py --self-test
```

**Observed result:** The synthetic dataset produces one candidate alert with 12 failed logons within a five-minute bucket; a single failure for another account does not alert. The Python model was tested locally, not against a live Splunk instance.

**Validation:** 4 automated self-tests passed locally using Python 3.12 with synthetic fixtures. The demo also ran successfully.

**Scope:** AI-assisted educational implementation. Review before operational use; the broader portfolio roadmap remains in progress.
