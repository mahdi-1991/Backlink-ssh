# Backlink-SSH v2.0

An **encrypted, authenticated, multiplexed** reverse SSH tunnel built with Python `asyncio` (standard library only), TLS 1.2+/1.3 with SHA-256 certificate pinning, and HMAC-SHA256 challenge-response authentication.

## Key Features

- **TLS + Certificate Pinning:** Control and tunneled traffic are wrapped in TLS using an auto-generated ECDSA/RSA server certificate. Clients verify the exact SHA-256 certificate fingerprint (`--pin` / Join Token) to block MITM attacks.
- **HMAC-SHA256 Challenge-Response Auth:** Agents prove possession of a 256-bit shared secret bound to their UUID and dual nonces — the secret is never transmitted over the wire.
- **On-Demand Multiplexed Streams:** Unlike single-socket tunnels, the client opens connections to local `sshd` (`127.0.0.1:22`) **only when an admin actually connects** — avoiding OpenSSH `LoginGraceTime` timeouts and supporting multiple concurrent `ssh` / `scp` / `sftp` sessions over one persistent outbound connection.
- **Persistent Collision-Free Ports:** Each agent UUID receives a stable port stored atomically in `ports.json`. Reconnecting agents cleanly replace stale sessions and keep their assigned port.
- **Keepalive & Exponential Reconnect:** Application heartbeats + TCP keepalives detect dead links quickly and reconnect with jittered backoff.
- **Hardened Systemd Service:** Runs under a dedicated unprivileged `backlink` user with `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, and `0600` secret files (no secrets exposed in `ps aux`).

## Requirements

- Linux host with `systemd` (Ubuntu, Debian, RHEL/Rocky/Alma, Fedora, Alpine, Arch)
- Python **3.8+**
- `openssl` and `curl`
- OpenSSH server (`sshd`) running on target machine (default port `22`)

## Quick Start

Run on both the **VPS (Server)** and **Target machine (Client)**:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/mahdi-1991/Backlink-ssh/main/install.sh)
```

1. **On the VPS (Server):**
   - Select `1` (Install / Reconfigure) -> `1` (Server Mode).
   - Choose control port (default `8000`) and bind mode:
     - `127.0.0.1` **(Recommended):** tunnel ports stay private on the VPS; connect via `ssh -J root@<VPS_IP> <user>@127.0.0.1 -p <PORT>`.
     - `0.0.0.0`: tunnel ports listen publicly on `<VPS_IP>:<PORT>`.
   - Copy the generated **Join Token** (`bl1_...`).

2. **On the Target (Client):**
   - Select `1` (Install / Reconfigure) -> `2` (Client Mode) -> `1` (Paste Join Token).
   - Paste the `bl1_...` token from the server.

3. **Connect:**
   - Run `backlink` on either machine and select `5` (**Show Active Sessions & Ports**) to view active tunnels and ready-to-run SSH commands.

## Firewall Notes (VPS)

- **Always open:** TCP control port (default `8000`) for incoming agent connections.
- **Only if binding to `0.0.0.0`:** open TCP `10000-60000` (or your configured `--min-port`..`--max-port` range). When using the default `127.0.0.1` bind with `ProxyJump`, no extra ports need to be exposed publicly.

## Manual CLI Usage

```bash
# Generate a shared secret
python3 app.py --gen-secret

# Run server manually
python3 app.py --mode server --control-port 8000 --bind 127.0.0.1 --secret-file /usr/local/backlink/secret.key

# Run client manually with join token
python3 app.py --mode client --join-token "bl1_..." --target-port 22
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
