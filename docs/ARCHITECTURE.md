
# Security Auditor Architecture

## Project Overview

The Python Security Configuration Auditor is a modular
security automation project designed to assess selected
Windows security configurations.

The auditor collects security information, evaluates
potential weaknesses, calculates risk scores, and
generates JSON and Markdown reports.

## Architecture Components

### 1. Windows Firewall Assessment

File: `windows_security.py`

- Retrieves Windows Firewall profile information.
- Identifies disabled firewall profiles.
- Classifies identified weaknesses as security findings.

### 2. Microsoft Defender Assessment

File: `defender_security.py`

- Retrieves Microsoft Defender security information.
- Checks antivirus and real-time protection status.
- Evaluates antivirus signature age.

### 3. Windows Update Assessment

File: `windows_update_security.py`

- Reviews Windows hotfix installation history.
- Identifies potentially outdated update history.
- Flags conditions requiring further investigation.

### 4. Security Risk Scoring

File: `risk_scoring.py`

Assigns risk points based on finding severity:

| Severity | Points |
| -------- | ------ |
| HIGH     | 10     |
| MEDIUM   | 5      |
| LOW      | 1      |

### 5. Security Reporting

Files:

- `full_security_audit.py`
- `report_generator.py`
- `run_full_audit.py`

These components combine security findings,
calculate the overall risk classification,
and generate assessment reports.

## Security Assessment Workflow

1. Execute `run_full_audit.py`.
2. Collect Windows security configuration data.
3. Evaluate firewall, antivirus, and update history.
4. Combine security findings.
5. Calculate the overall risk score.
6. Generate JSON and Markdown reports.

## Automated Testing

Pytest validates security assessment logic
using controlled test data.

The project includes unit and integration tests.

## CI/CD

GitHub Actions executes automated tests
and the simulated configuration audit.

Live Windows security collection runs locally
and is not performed by the Linux CI runner.

## Security Considerations

- Windows security collection uses read-only commands.
- The auditor does not automatically change settings.
- Reports may contain system security information.
- Actual security reports should not be committed publicly.
- Results represent selected checks, not a complete
  vulnerability assessment.
