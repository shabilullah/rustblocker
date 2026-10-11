# RustBlocker

A DNS blocker written in Rust, similar to Pi-hole but simpler. It intercepts DNS queries, applies blocklist, allowlist, and rewrite rules, then forwards unblocked queries to upstream resolvers.

For build, test, REST API, SQLite, architecture, source import, and API setup details, see [TECHNICAL.md](TECHNICAL.md).

## Installation Quick Start

Tested manual smoke target: Alpine Linux `x86_64`.

Installer supports Linux `x86_64`/`aarch64` with systemd or OpenRC:

```bash
curl -sSL https://raw.githubusercontent.com/shabilullah/rustblocker/main/scripts/install.sh | sudo sh
```

This installs the binary, sets up an OpenRC or systemd service, and starts RustBlocker. Re-run the same command to update.

Uninstall:

```bash
curl -sSL https://raw.githubusercontent.com/shabilullah/rustblocker/main/scripts/install.sh | sudo sh -s -- --uninstall
```

Defaults after installation:

- DNS listens on `0.0.0.0:53`
- Web UI listens on `http://<server-ip>:54`
- HTTPS listens on `https://<domain>` automatically after a valid certificate exists
- Default upstream is Google DNS (`8.8.8.8:53`)
- SQLite database lives at `/var/lib/rustblocker/rustblocker.db`

Generate or reset the Web UI admin password:

```bash
sudo rustblocker --genpass
```

Open the Web UI, log in with the generated password, then configure upstreams, lists, sync, HTTPS, and access control.

`--genpass` saves and verifies the password hash before printing the password. Version `0.1.16` fixes a bug that skipped the database write and reported `Password hash was not persisted` even under `sudo`. If you encounter this bug, install a build containing the fix, then rerun the command. Changing permissions or deleting the database does not fix it.

## CLI Options

```bash
rustblocker                                      # Default: DNS 53, web 54
rustblocker --dns-port 5353 --web-port 8080      # Custom ports
sudo rustblocker --genpass                       # Generate/reset admin password
rustblocker --genpass --db-path /path/to/db      # Use an explicit database path
rustblocker --https-port 8443                    # Custom HTTPS port when a valid cert exists
rustblocker --force-http                         # Force HTTP-only even if HTTPS is configured
rustblocker --dns-max-in-flight 1024             # DNS concurrency cap; excess gets SERVFAIL
```

Installed wrapper uses `/var/lib/rustblocker/rustblocker.db`; raw binary auto-detects that service database when it exists. When `--genpass` runs as root, it restarts the `rustblocker` service so existing Web UI sessions are invalidated immediately.

Replica sync CLI overrides:

```bash
rustblocker --sync-master http://192.168.1.1:54 \
             --sync-password <master-admin-password> \
             --sync-interval 30
```

CLI flags take precedence over the stored database config.

## Replica Sync

RustBlocker supports a master/replica setup where a second instance mirrors configuration from a primary instance. The replica polls the master and only fetches categories whose content hash changed, so large blocklists are not re-downloaded unnecessarily.

### Setup

On the replica instance:

1. Open the Web UI.
2. Go to **Settings** -> **Sync (Replica Mode)**.
3. Enable sync.
4. Enter the master URL, for example `http://192.168.1.1:54`.
5. Enter the master's admin password.
6. Set the poll interval, default `30` seconds.
7. Save and restart when prompted.

After restart, the replica begins syncing. The password is stored locally in the replica SQLite database and is never returned by the API.

### What Syncs

| Category | Synced | Notes |
|----------|--------|-------|
| Blocklist | Yes | Full replace on change |
| Allowlist | Yes | Full replace on change |
| Rewrites | Yes | Full replace on change |
| Upstreams | Yes | Hot-reloads forwarder |
| Sources | Yes | URL list only, not fetched domain contents |
| Settings | Partial | Node-local settings are preserved |
| Listen address / port | No | Replica keeps its own |
| Allowed networks | No | Replica keeps its own |
| Admin password | No | Never synced |
| HTTPS certificate settings | No | Each node keeps its own domain, token, and certificate |

Settings that could lock out the replica admin or compromise credentials are never overwritten by sync.

## HTTPS & ACME

RustBlocker supports automatic HTTPS via Let's Encrypt using ACME DNS-01 challenges through Cloudflare. Certificates are stored in SQLite and auto-renewed when 7 days or less remain.

### Prerequisites

- A domain managed by Cloudflare, for example `dns.example.com`
- A Cloudflare API token with `Zone.DNS: Edit`
- An email address for Let's Encrypt notifications

### Setup

1. Open the Web UI.
2. Go to the **HTTPS** tab.
3. Enter the domain.
4. Enter the ACME email.
5. Enter the Cloudflare API token.
6. Click **Test Connection**.
7. Optionally enable a wildcard certificate.
8. Click **Save Settings**.
9. Click **Request Certificate**.

Real-time progress appears in the Activity Log. After the certificate is verified and stored, RustBlocker automatically restarts so the supervised service comes back with HTTPS enabled.

### Runtime Behavior

By default, RustBlocker starts HTTP and then checks for a valid stored certificate. If a valid certificate exists, it also binds HTTPS on port `443`. No `--https` flag is required.

Use `--https-port` to choose a different HTTPS port, or `--force-http` to disable HTTPS even when a certificate exists.

### Auto-Renewal

A background task checks every 24 hours for certificates expiring within 7 days and renews them automatically. The HTTPS tab shows whether auto-renewal is enabled, the check interval, and the renewal threshold.

### HTTPS Settings

| Setting | Description |
|---------|-------------|
| `domain` | Primary domain for the certificate |
| `acme_email` | Contact email for Let's Encrypt |
| `cloudflare_api_token` | Cloudflare API token with `Zone.DNS:Edit` permission |
| `wildcard_cert` | Request `*.domain.com + domain.com` when enabled |
| `acme_directory_url` | Optional Let's Encrypt directory URL override |

## DNS Hardening

Queries in any class other than `IN` are answered `REFUSED` locally and are never forwarded. This blocks the standard `version.bind` / `version.server` / `id.server` / `hostname.bind` CHAOS-class probes that DNS auditors use to fingerprint resolvers, which would otherwise return the upstream resolver's identity string.

EDNS (RFC 6891) is handled locally rather than relayed. A query whose OPT advertises a version above 0 is answered `BADVERS` (full rcode 16) by RustBlocker itself, so the verdict cannot depend on which upstream wins the forward race — Cloudflare ignores an unknown version and answers normally, Quad9 returns BADVERS. Every locally generated response (rewrite, sinkhole, `REFUSED`, `FORMERR`, `SERVFAIL`, `BADVERS`) echoes an OPT with version 0, the client's advertised payload (minimum 512) and the DO bit copied back, as §6.1.1 and §6.2.6 require.

Upstream queries always advertise RustBlocker's own 1232 byte buffer, never the client's, so an upstream never truncates on a client's behalf: the whole answer comes back and RustBlocker truncates per client. A 512 byte client gets `TC=1` within 512 bytes and the full answer when it retries over TCP, while a client that sends no OPT at all gets the RFC 1035 cap of 512 bytes and no OPT back.

Answers that carry no zone SOA are not trusted as negatives. A resolver that answers NXDOMAIN or NODATA without the SOA that would let anyone cache it (RFC 2308 §2.2) is either stale or filtering, so RustBlocker asks another upstream instead of letting the emptiest answer win the race — a LAN router that answers in a millisecond would otherwise beat a public resolver that answers with addresses in five. An extended DNS error of Blocked, Censored or Filtered counts as a deliberate policy answer and is passed through.

Forwarded answers are cached for the TTL the upstream published, up to one day for a positive answer and one hour for a negative one, and replayed with the TTL that is left. The cache only short-circuits the upstream leg: rewrites, the allowlist and the blocklist are checked first, so a list edit still takes effect on the next query, and it is emptied whenever the upstream list changes. **Settings → DNS Cache** shows entries, hits, misses and hit ratio, and flushes the cache when a zone was corrected upstream and clients are still being served the old answer.

## Network Access Control

RustBlocker has two layers of network access control:

| Setting | Controls | Default |
|---------|----------|---------|
| `listen_address` | OS-level bind restriction | `0.0.0.0` |
| `allowed_networks` | Application-level ACL | empty, allow all |

Both layers must allow a client for the request to succeed.

| `listen_address` | `allowed_networks` | Result |
|---|---|---|
| `127.0.0.1` | empty | Only localhost |
| `0.0.0.0` | empty | Anyone on the network |
| `0.0.0.0` | `192.168.0.0/24` | Binds everywhere, rejects non-matching clients |
| `127.0.0.1` | `192.168.0.0/24` | Only localhost, ACL is effectively irrelevant |

The ACL applies to both DNS and Web UI requests. It is independent of the admin password: `allowed_networks` controls which client IPs may connect, while the password controls Web UI access after connecting.

Set `allowed_networks` from the Web UI **Settings** tab. Changes take effect immediately.

## License

RustBlocker is licensed under the [MIT License](LICENSE).
