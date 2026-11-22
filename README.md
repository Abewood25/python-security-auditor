# Python Security Configuration Auditor

A Python-based security automation tool that assesses selected
Windows security configurations, identifies potential weaknesses,
calculates risk scores, and generates security assessment reports.

This project demonstrates hands-on experience with Python,
PowerShell, security auditing, automated testing, and CI/CD.

## Features# Python Security Configuration Auditor

A Python-based security automation tool that assesses selected

Windows security configurations, identifies potential weaknesses,

calculates risk scores, and generates security assessment reports.

This project demonstrates hands-on experience with Python,

PowerShell, security auditing, automated testing, and CI/CD.

## Features

- Windows Firewall configuration auditing
- Microsoft Defender security status checks
- Windows Update hotfix history assessment
- Security finding classification by severity
- Automated risk scoring
- JSON security reporting
- Professional Markdown security reports
- Automated testing using Pytest
- GitHub Actions CI/CD integration

## Technologies Used

- Python
- PowerShell
- Windows 11
- Pytest
- Git and GitHub
- GitHub Actions
- JSON
- Markdown

## Security Assessment Modules

### 1. Windows Firewall Security

Evaluates Windows Firewall profiles and identifies disabled

profiles that may expose systems to unnecessary network risks.

### 2. Microsoft Defender Security

Reviews Microsoft Defender Antivirus status, real-time

protection, and antivirus signature information.

### 3. Windows Update Security

Reviews installed Windows hotfix records and identifies

potential update-history gaps requiring further investigation.

Hotfix history alone does not establish whether all security

updates have been installed.

## Risk Scoring

The auditor assigns weights to security findings.

| Severity | Risk Points |

|----------|-------------|

| HIGH | 10 |

| MEDIUM | 5 |

| LOW | 1 |

Risk levels are determined by the accumulated score.

| Risk Score | Risk Level |

|------------|------------|

| 0–9 | LOW |

| 10–19 | MEDIUM |

| 20–29 | HIGH |

| 30+ | CRITICAL |

These thresholds are project-defined and are not an

industry-standard vulnerability scoring system.

## Project Architecture

```text

Windows Security Configuration

            |

            v

    PowerShell Collection

            |

            v

    Python Security Modules

            |

            v

    Security Findings

            |

            v

       Risk Scoring

            |

            v

    Consolidated Report

            |

       +----+----+

       |         |

       v         v

      JSON    Markdown
```

## Installation

### Requirements

- Windows with Windows PowerShell
- Python 3
- Git

Clone the repository:

```bash

git clone https://github.com/Abewood25/python-security-auditor.git

```

Navigate into the project:

```bash

cd python-security-auditor

```

Install project dependencies:

```bash

python -m pip install -r requirements.txt
```

## Running the Security Auditor

Execute the consolidated Windows security assessment:

```bash

python run_full_audit.py
```

The auditor collects available security information and

generates the following files:

- `full_security_report.json`
- `full_security_report.md`

These generated reports are excluded from version control

because they may contain information about the scanned system.

## Automated Testing

Run the complete test suite:

```bash

python -m pytest -v

```

At the completion of Lab 9, the project contained

31 passing automated tests.

Tests cover security configuration analysis, risk scoring,

report generation, and combined security assessments.

## CI/CD Integration

GitHub Actions runs automated checks to help detect

regressions when code changes are pushed.

The CI workflow validates the project's cross-platform

testable components.

Live Windows security collection is performed locally

on Windows and is not validated by the Linux CI runner.

## Security and Privacy

- Security collection is designed to be read-only.
- The auditor does not automatically remediate findings.
- Generated local security reports are excluded from Git.
- Synthetic test data is used for automated tests.
- Findings should be reviewed before remediation.

## Limitations

This tool is an educational security automation project.

It is not a comprehensive vulnerability scanner or

a replacement for enterprise endpoint security tools.

Windows Update hotfix history is incomplete evidence

of patch compliance.

A LOW risk score does not guarantee that a system is secure.

## Future Enhancements

- Linux security auditing
- Docker container security checks
- Kubernetes configuration auditing
- AWS cloud security assessment
- Additional security automation and reporting
- Expanded CI/CD security testing

## Project Purpose

This project was developed to demonstrate practical

security automation, Python engineering, Windows security

assessment, automated testing, and CI/CD skills relevant

to DevSecOps and cybersecurity engineering roles.

- Windows Firewall configuration auditing# Python Security Configuration Auditor

A Python-based security automation tool that assesses selected

Windows security configurations, identifies potential weaknesses,

calculates risk scores, and generates security assessment reports.

This project demonstrates hands-on experience with Python,

PowerShell, security auditing, automated testing, and CI/CD.

## Features

- Windows Firewall configuration auditing
- Microsoft Defender security status checks
- Windows Update hotfix history assessment
- Security finding classification by severity
- Automated risk scoring
- JSON security reporting
- Professional Markdown security reports
- Automated testing using Pytest
- GitHub Actions CI/CD integration

## Technologies Used

- Python
- PowerShell
- Windows 11
- Pytest
- Git and GitHub
- GitHub Actions
- JSON
- Markdown

## Security Assessment Modules

### 1. Windows Firewall Security

Evaluates Windows Firewall profiles and identifies disabled

profiles that may expose systems to unnecessary network risks.

### 2. Microsoft Defender Security

Reviews Microsoft Defender Antivirus status, real-time

protection, and antivirus signature information.

### 3. Windows Update Security

Reviews installed Windows hotfix records and identifies

potential update-history gaps requiring further investigation.

Hotfix history alone does not establish whether all security

updates have been installed.

## Risk Scoring

The auditor assigns weights to security findings.

| Severity | Risk Points |

|----------|-------------|

| HIGH | 10 |

| MEDIUM | 5 |

| LOW | 1 |

Risk levels are determined by the accumulated score.

| Risk Score | Risk Level |

|------------|------------|

| 0–9 | LOW |

| 10–19 | MEDIUM |

| 20–29 | HIGH |

| 30+ | CRITICAL |

These thresholds are project-defined and are not an

industry-standard vulnerability scoring system.

## Project Architecture

```text

Windows Security Configuration

            |

            v

    PowerShell Collection

            |

            v

    Python Security Modules

            |

            v

    Security Findings

            |

            v

       Risk Scoring

            |

            v

    Consolidated Report

            |

       +----+----+

       |         |

       v         v

      JSON    Markdown
```

## Installation

### Requirements

- Windows with Windows PowerShell
- Python 3
- Git

Clone the repository:

```bash

git clone https://github.com/Abewood25/python-security-auditor.git
```

Navigate into the project:

```bash

cd python-security-auditor
```

Install project dependencies:

```bash

python -m pip install -r requirements.txt
```

## Running the Security Auditor

Execute the consolidated Windows security assessment:

```bash

python run_full_audit.py
```

The auditor collects available security information and

generates the following files:

- `full_security_report.json`
- `full_security_report.md`

These generated reports are excluded from version control

because they may contain information about the scanned system.

## Automated Testing

Run the complete test suite:

```bash

python -m pytest -v

```

At the completion of Lab 9, the project contained

31 passing automated tests.

Tests cover security configuration analysis, risk scoring,

report generation, and combined security assessments.

## CI/CD Integration

GitHub Actions runs automated checks to help detect

regressions when code changes are pushed.

The CI workflow validates the project's cross-platform

testable components.

Live Windows security collection is performed locally

on Windows and is not validated by the Linux CI runner.

## Security and Privacy

- Security collection is designed to be read-only.
- The auditor does not automatically remediate findings.
- Generated local security reports are excluded from Git.
- Synthetic test data is used for automated tests.
- Findings should be reviewed before remediation.

## Limitations

This tool is an educational security automation project.

It is not a comprehensive vulnerability scanner or

a replacement for enterprise endpoint security tools.

Windows Update hotfix history is incomplete evidence

of patch compliance.

A LOW risk score does not guarantee that a system is secure.

## Future Enhancements

- Linux security auditing
- Docker container security checks
- Kubernetes configuration auditing
- AWS cloud security assessment
- Additional security automation and reporting
- Expanded CI/CD security testing

## Project Purpose

This project was developed to demonstrate practical

security automation, Python engineering, Windows security

assessment, automated testing, and CI/CD skills relevant

to DevSecOps and cybersecurity engineering roles.

- Microsoft Defender security status checks
- Windows Update hotfix history assessment
- Security finding classification by severity
- Automated risk scoring
- JSON security reporting
- Professional Markdown security reports
- Automated testing using Pytest
- GitHub Actions CI/CD integration

## Technologies Used

- Python
- PowerShell
- Windows 11
- Pytest
- Git and GitHub
- GitHub Actions
- JSON
- Markdown

## Security Assessment Modules

### 1. Windows Firewall Security

Evaluates Windows Firewall profiles and identifies disabled
profiles that may expose systems to unnecessary network risks.

### 2. Microsoft Defender Security

Reviews Microsoft Defender Antivirus status, real-time
protection, and antivirus signature information.

### 3. Windows Update Security

Reviews installed Windows hotfix records and identifies
potential update-history gaps requiring further investigation.

Hotfix history alone does not establish whether all security
updates have been installed.

## Risk Scoring

The auditor assigns weights to security findings.

| Severity | Risk Points |
| -------- | ----------- |
| HIGH     | 10          |
| MEDIUM   | 5           |
| LOW      | 1           |

Risk levels are determined by the accumulated score.

| Risk Score | Risk Level |
| ---------- | ---------- |
| 0–9       | LOW        |
| 10–19     | MEDIUM     |
| 20–29     | HIGH       |
| 30+        | CRITICAL   |

These thresholds are project-defined and are not an
industry-standard vulnerability scoring system.

## Project Architecture

```text
Windows Security Configuration
            |
            v
    PowerShell Collection
            |
            v
    Python Security Modules
            |
            v
    Security Findings
            |
            v
       Risk Scoring
            |
            v
    Consolidated Report
            |
       +----+----+
       |         |
       v         v
      JSON    Markdown
```

## Installation

### Requirements

- Windows with Windows PowerShell
- Python 3
- Git

Clone the repository:

```bash
git clone https://github.com/Abewood25/python-security-auditor.git
```

Navigate into the project:

```bash
cd python-security-auditor
```

Install project dependencies:

```bash
python -m pip install -r requirements.txt
```

## Running the Security Auditor

Execute the consolidated Windows security assessment:

```bash
python run_full_audit.py
```

The auditor collects available security information and
generates the following files:

- `full_security_report.json`
- `full_security_report.md`

These generated reports are excluded from version control
because they may contain information about the scanned system.


## Example Security Report

This project includes a fictional security assessment
demonstrating how the auditor presents findings and recommendations.

[View Sample Security Report](examples/sample_security_report.md)

## Automated Testing

Run the complete test suite:

```bash
python -m pytest -v
```

At the completion of Lab 9, the project contained
31 passing automated tests.

Tests cover security configuration analysis, risk scoring,
report generation, and combined security assessments.

## CI/CD Integration

GitHub Actions runs automated checks to help detect
regressions when code changes are pushed.

The CI workflow validates the project's cross-platform
testable components.

Live Windows security collection is performed locally
on Windows and is not validated by the Linux CI runner.

## Security and Privacy

- Security collection is designed to be read-only.
- The auditor does not automatically remediate findings.
- Generated local security reports are excluded from Git.
- Synthetic test data is used for automated tests.
- Findings should be reviewed before remediation.

## Limitations

This tool is an educational security automation project.

It is not a comprehensive vulnerability scanner or
a replacement for enterprise endpoint security tools.

Windows Update hotfix history is incomplete evidence
of patch compliance.

A LOW risk score does not guarantee that a system is secure.

## Future Enhancements

- Linux security auditing
- Docker container security checks
- Kubernetes configuration auditing
- AWS cloud security assessment
- Additional security automation and reporting
- Expanded CI/CD security testing

## Project Purpose

This project was developed to demonstrate practical
security automation, Python engineering, Windows security
assessment, automated testing, and CI/CD skills relevant
to DevSecOps and cybersecurity engineering roles.
