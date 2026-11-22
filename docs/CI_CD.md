
# CI/CD Pipeline Documentation

## Overview

The Python Security Configuration Auditor uses
GitHub Actions to automate testing and validate
the simulated security auditing workflow.

## Technologies

- GitHub Actions
- Python
- Pytest
- GitHub
- YAML

## Workflow Configuration

Workflow file:

`.github/workflows/security-audit.yml`

## Pipeline Execution

The GitHub Actions workflow runs on an Ubuntu
runner and performs the following operations:

1. Checks out the GitHub repository.
2. Sets up the Python environment.
3. Installs project dependencies.
4. Runs automated tests using Pytest.
5. Executes the simulated security configuration audit.
6. Uploads the generated JSON security report
   as a workflow artifact.

## Automated Testing

The project has 31 automated tests covering:

- Security configuration auditing
- Risk scoring and reporting
- Windows Firewall assessment logic
- Microsoft Defender assessment logic
- Windows Update assessment logic
- Security report generation
- Integration between security modules

Tests can be executed locally with:

    python -m pytest -v

## Security Audit Execution

The simulated configuration audit runs with:

    python main.py

The full Windows security assessment can be
executed locally on a Windows computer with:

    python run_full_audit.py

## CI/CD Limitations

The GitHub Actions workflow runs on Ubuntu.

It validates Python logic and simulated security
configuration auditing but does not perform
live Windows Firewall, Defender, or Windows
Update collection.

Live Windows assessment requires Windows
and access to the relevant PowerShell commands.

## Benefits

This CI/CD implementation demonstrates:

- Automated software testing
- Continuous integration
- Security automation
- Workflow configuration
- Automated report artifact generation
- Reproducible testing
