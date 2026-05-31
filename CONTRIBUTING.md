# Contributing

Thanks for considering a contribution to `netops-config-guard`.

Useful contributions include:

- vendor-specific detection rules
- safer redaction patterns
- sample configurations with fake data
- tests for edge cases
- documentation improvements

Please avoid submitting real production configuration files, credentials, public IP addresses, internal hostnames, or customer data.

## Development

```bash
python -m pip install -e .
python -m pytest tests
```

Run the CLI locally:

```bash
netops-config-guard scan examples/sample_config.txt
```
