# agentca: short-lived SSH certificates for AI agents

[中文说明](README.md)

> **This English README is incomplete and may lag behind [`README.md`](README.md).**
> Use the Chinese README as the source of truth for current per-agent tokens,
> host CA, one-time server invites, and `~/.agent-cert/server` / `token` files.
>
> **Status: experimental. No independent security audit and no complete automated test suite.**
> Use it in isolated environments first; review the signer, approval path, and server sshd
> configuration before trusting it in production.

## What it does

Instead of adding a permanent public key to every server's `authorized_keys`, an agent asks
agentca for a short-lived SSH user certificate:

```text
Agent generates a temporary key pair
        │ public key + requested hosts/groups
        ▼
agentca signer ── approval (manual, phone/ntfy, or pre-authorized grant)
        │ short-lived certificate
        ▼
Agent ── ssh ──> server: CA signature / validity / principal / KRL
```

- **No per-session server edits**: each server trusts the CA once.
- **Server-enforced scope**: a certificate for `host-web-01:deploy` cannot log in as `web-02` or as another Unix user.
- **Automatic expiry**: default 2 hours.
- **Audit trail**: signer ledger + sshd certificate key IDs such as `agent:deploy:sess-a:#12`.
- **Optional host certificates** so clients can verify servers without manual `known_hosts`.

## Files

| File | Runs on | Purpose |
|---|---|---|
| `agentca.py` | signer host (dedicated user) | signing service, approvals, ledger, grants, revocation, server inventory. Python 3.11+ |
| `agent-cert` | agent host | request certificate, SSH/scp helper. Python 3.8+ |
| `server-setup.sh` | every target server (root) | trust the CA, write principals, reload sshd |
| `cloud-init.example.yaml` | new servers | example first-boot registration |
| `skills/agentca/SKILL.md` | agent host | instructions for an agent |

Only the Python standard library and OpenSSH `ssh-keygen` are required.

## Quick start

### 1. Signer

```bash
sudo useradd -r -m -d /var/lib/agentca -s /usr/sbin/nologin agentca
sudo install -d /opt/agentca
sudo cp agentca.py server-setup.sh /opt/agentca/
sudo chmod 755 /opt/agentca/agentca.py

alias agentca='sudo -u agentca env AGENTCA_HOME=/var/lib/agentca /opt/agentca/agentca.py'
agentca init
```

`init` prints:

- CA public key
- agent API token (`AGENT_CERT_TOKEN`)
- server registration token (`server-setup.sh --register-token`)

Run `agentca serve` under systemd. See the Chinese README for a unit file and approval setup.

### 2. Server

```bash
sudo bash server-setup.sh \
  --server https://cca.example.com \
  --ca-fingerprint "SHA256:..." \
  --register-token "$AGENTCA_REGISTER_TOKEN" \
  --user deploy --create-user \
  --name web-01 --group web
```

`--server` fetches the CA from `GET /v1/ca` and requires the
`agentca ca-pubkey --fingerprint` value. `--register-token` only records
`name/groups/users` in the signer's `servers` inventory. **No IP, port, or address is stored.**
Omit `--register-token` if you do not want inventory registration.

Principals are user-bound (`host-web-01:deploy`). After upgrading, rerun
`server-setup.sh` on every server and always pass `--user` to `agent-cert request`.

### 3. Agent

Preferred setup uses two files and no environment variables:

```bash
# Create a per-agent token on the signer first:
# agentca tokens --create agent-a
mkdir -p ~/.agent-cert && chmod 700 ~/.agent-cert
printf '%s\n' 'https://cca.example.com' > ~/.agent-cert/server
printf '%s\n' '<token>' > ~/.agent-cert/token
chmod 600 ~/.agent-cert/token

agent-cert request --host web-01 --user deploy --reason "deploy v2.3"
# Phone/keyboard approval; then:
agent-cert ssh -- web-01 'hostname'
```

`AGENT_CERT_SERVER` / `AGENT_CERT_TOKEN` still override the files when set.
See [`README.md`](README.md) for the current host CA, invite, and revocation workflow.

A single-host request can omit `--session`; the host name is used. If exactly one local session
exists, `ssh`/`config` can also omit `--session`. Use explicit session names for concurrent tasks.

`scp`/`sftp`/`rsync` use the same standard OpenSSH config:

```bash
CFG="$(agent-cert config --session web-01)"
scp -F "$CFG" ./file deploy@web-01:/tmp/
rsync -e "ssh -F $CFG" -av ./dir/ deploy@web-01:/tmp/dir/
```

### 4. Server inventory

```bash
agentca servers                 # name, groups, users, last_seen; no IPs
agentca servers --json
agentca servers --token         # registration token for server-setup

agent-cert servers              # same inventory through the API
```

The inventory is a convenience directory, **not an authorization boundary**. Certificate
principals and server-side `AuthorizedPrincipalsFile` decide access.

### One-file server bootstrap

The signer can embed its public URL, the registration-only token, and the current
`server-setup.sh` into one script:

```bash
agentca servers --script --out /var/lib/agentca/register-agentca.sh
# or: agentca servers --script --server https://cca.example.com --out /var/lib/agentca/register-agentca.sh
```

Copy it to a new server and run as root:

```bash
chmod 700 register-agentca.sh
./register-agentca.sh --user deploy --create-user --name web-01 --group web
```

The generated file contains the registration token, is mode 0700, and must never be
committed or pasted into logs. `server-setup.sh` must sit next to `agentca.py`
(default `/opt/agentca/server-setup.sh`), or point `AGENTCA_SERVER_SETUP` at it.

## Security model

- The CA private key is the key to every server. Keep it on a dedicated signer user/host.
- The agent must not be able to read the CA key, ledger, API token, or server registration token.
- Prefer TLS for the signer API. Never expose an unauthenticated signer to the Internet.
- Public `ntfy.sh` approval topics are readable by anyone who knows the topic; use a private ntfy
  server and tokens for sensitive hostnames.
- A compromised agent with its own permanent SSH key can bypass agentca. Run agents in a separate
  account/container if you need full containment.
- This project has not been audited. Read [SECURITY.md](SECURITY.md) before reporting or deploying.

## Development

```bash
python -m py_compile agentca.py agent-cert
python -m unittest discover -s tests -v
bash -n server-setup.sh
```

Security-sensitive changes also need a manual end-to-end check: request → approve → SSH → revoke.

## License

MIT. See [LICENSE](LICENSE).
