
from types import SimpleNamespace
from unittest.mock import patch

from linux_accounts import (
    audit_root_accounts,
    get_sudo_users
)


def test_authorized_root_account():
    accounts = [
        SimpleNamespace(pw_name="root", pw_uid=0),
        SimpleNamespace(pw_name="testuser", pw_uid=1000)
    ]

    with patch(
        "linux_accounts.pwd.getpwall",
        return_value=accounts
    ):
        findings = audit_root_accounts()

    assert len(findings) == 0


def test_unauthorized_root_account():
    accounts = [
        SimpleNamespace(pw_name="root", pw_uid=0),
        SimpleNamespace(pw_name="unknown_admin", pw_uid=0)
    ]

    with patch(
        "linux_accounts.pwd.getpwall",
        return_value=accounts
    ):
        findings = audit_root_accounts()

    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["username"] == "unknown_admin"
    assert findings[0]["uid"] == 0


def test_multiple_unauthorized_root_accounts():
    accounts = [
        SimpleNamespace(pw_name="root", pw_uid=0),
        SimpleNamespace(pw_name="unknown_admin1", pw_uid=0),
        SimpleNamespace(pw_name="unknown_admin2", pw_uid=0)
    ]

    with patch(
        "linux_accounts.pwd.getpwall",
        return_value=accounts
    ):
        findings = audit_root_accounts()

    assert len(findings) == 2

    assert all(
        finding["severity"] == "HIGH"
        for finding in findings
    )


def test_sudo_group_members():
    sudo_group = SimpleNamespace(
        gr_mem=["adminuser", "securityuser"],
        gr_gid=27
    )

    accounts = [
        SimpleNamespace(
            pw_name="adminuser",
            pw_gid=1000
        ),
        SimpleNamespace(
            pw_name="securityuser",
            pw_gid=1001
        ),
        SimpleNamespace(
            pw_name="primaryadmin",
            pw_gid=27
        )
    ]

    with patch(
        "linux_accounts.grp.getgrnam",
        return_value=sudo_group
    ):
        with patch(
            "linux_accounts.pwd.getpwall",
            return_value=accounts
        ):
            users = get_sudo_users()

    assert users == [
        "adminuser",
        "primaryadmin",
        "securityuser"
    ]
