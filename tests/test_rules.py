from netops_config_guard.rules import redact_config, scan_config


def test_scan_detects_common_risks():
    content = "\n".join(
        [
            "username admin password admin123",
            "snmp-server community public RO",
            "access-list 100 permit ip any any",
        ]
    )

    findings = scan_config(content)
    names = {finding.rule for finding in findings}

    assert "plaintext-password" in names
    assert "snmp-community" in names
    assert "permit-any-any" in names


def test_redact_hides_password_and_snmp_community():
    content = "username admin password admin123\nsnmp-server community public RO\n"

    redacted = redact_config(content)

    assert "admin123" not in redacted
    assert "community public" not in redacted
    assert "<redacted>" in redacted
