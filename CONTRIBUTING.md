# Contributing

agentca is security-sensitive. Changes to approval, certificate parsing, principals, KRL, or
authentication are reviewed as security changes, not only as code changes.

## Setup

No third-party Python packages are required.

```bash
python -m py_compile agentca.py agent-cert
python -m unittest discover -s tests -v
bash -n server-setup.sh
```

For changes that touch a trust boundary, also run a manual end-to-end test:

1. request a certificate
2. approve it via the terminal or phone/ntfy
3. use it over SSH
4. revoke it and confirm the client can no longer authenticate

## Pull requests

- Keep the change focused; explain the threat model or behavior change.
- Add tests for pure parsing/validation logic where possible.
- Do not commit real hostnames, IPs, API tokens, ntfy topics, CA keys, private keys, or ledgers.
- Do not weaken `StrictHostKeyChecking` or add permanent keys as a fallback for certificate login.
- Update both `README.md` and `README.en.md` for user-visible behavior.

## Reporting security issues

Do not open a public issue. See [SECURITY.md](SECURITY.md).
