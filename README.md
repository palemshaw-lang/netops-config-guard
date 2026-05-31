# netops-config-guard

`netops-config-guard` is a small open source CLI tool for network engineers who need to review device configuration backups before sharing, archiving, or committing them.

It can:

- redact common secrets from network configuration files
- detect risky configuration patterns
- generate a Markdown audit report
- compare two configuration files and summarize changes

The project is designed for lightweight NetOps workflows where teams back up router, switch, firewall, or load balancer configurations into Git.

## Install

```bash
python -m pip install -e .
```

## Usage

Scan one file:

```bash
netops-config-guard scan examples/sample_config.txt
```

Write a redacted copy:

```bash
netops-config-guard redact examples/sample_config.txt --output redacted.txt
```

Generate a Markdown report:

```bash
netops-config-guard report examples/sample_config.txt --output report.md
```

Compare two configs:

```bash
netops-config-guard diff old.txt new.txt
```

## Checks

Current checks include:

- plaintext password-like lines
- SNMP community strings
- weak SSH/Telnet exposure indicators
- insecure HTTP service indicators
- overly broad ACL rules
- common private key markers

## Why this exists

Network configuration backups often contain sensitive credentials and operational details. Before committing them to Git, sending them to vendors, or attaching them to tickets, engineers need a fast way to redact obvious secrets and spot risky patterns.

## Roadmap

- vendor-specific rules for Cisco, Huawei, H3C, Juniper, Fortinet, and Linux
- SARIF/JSON output for CI pipelines
- Git pre-commit hook examples
- web UI for batch review

## License

MIT
