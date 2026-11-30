# Security Policy

agentca is security-sensitive: it issues short-lived SSH certificates and the signing
host holds the CA private key. Treat a bug in policy, approval, or certificate parsing
as a potential authentication bypass.

## Reporting a vulnerability

Do not open a public issue for a vulnerability.

Use GitHub's **private vulnerability reporting** for this repository. If that is not
available, contact the maintainer through the address on the repository profile.

Please include:

- affected version or commit
- a minimal reproduction
- whether the CA private key or an issued certificate can be exposed/forged
- any known exploitation in the wild

## Scope

- `agentca.py`: CA/signing service, approval, ledger, revocation, HTTP API
- `agent-cert`: client-side request, key/cert handling, generated SSH config
- `server-setup.sh`: server-side CA trust and principal configuration

## Status

This project has not received an independent security audit. Do not describe it as
production-ready, and do not expose the signing service to the public Internet without
TLS, an API token, and a separate low-privilege service account.
