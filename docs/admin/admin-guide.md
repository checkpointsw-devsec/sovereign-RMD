# Gateway Access – Administrator guide

This guide is for the administrators who install, configure and operate the Gateway Access portal. The deployment team's guide is [deployment-guide.md](deployment-guide.md).

Gateway Access gives a second, independent way to reach gateways. Each gateway opens an outbound SSH tunnel to a relay, and authorized staff open the gateway's web UI or an SSH terminal through the portal. The portal runs on **Linux, as a Docker container**.

```text
Browser ──HTTPS──► reverse proxy ──► portal container (127.0.0.1:8080) ──► relay loopback ports ──► gateway HTTPS / SSH
                                                                              ▲
                                            gateway ──outbound SSH───────────┘   (enrolls over HTTPS once)
```

## 1. Plan the installation

| Component | What it does | Requirements |
| --- | --- | --- |
| Portal server | Runs the portal container, its database and the enrollment listener | Linux server, always on, with Docker Engine 24 or newer and the Compose plugin. Python 3.9+ for the installer. |
| SSH relay | Receives the gateways' outbound tunnels | OpenSSH server. Recommended: the portal server itself, dedicated to Gateway Access. |
| Reverse proxy | Publishes the portal to remote staff over HTTPS | Included: the `proxy` container (nginx, port 443), set up by the installer in remote mode. Port 443 must be free on the host. |
| DNS and certificates | Browser access and gateway enrollment | Optional `portal.<domain>` (an IP address also works; gateways need no DNS records), a certificate for it, and one for the enrollment URL (the installer creates self-signed ones) |

The container uses **host networking**. The portal binds only to the host's `127.0.0.1`, and it reaches the gateway tunnel ports that the relay's sshd opens on the host's loopback interface. Docker publishes no ports. The listeners on network interfaces are the enrollment listener and, in remote mode, the HTTPS proxy on port 443 with the gateway browser ports redirected to it.

Network flows to open (scope each rule to the listed sources only):

| From | To | Port | Purpose |
| --- | --- | --- | --- |
| Gateways | Portal server | Enrollment port, for example TCP 18444 (HTTPS) | Enrollment and lease checks |
| Gateways | Relay | TCP 22 (SSH) | The tunnel |
| Staff networks | Reverse proxy | TCP 443 | Portal |
| Staff networks | Reverse proxy | Gateway browser ports, for example TCP 20000–32000 | Gateway web UIs (`https://<portal host>:<browser port>`) |
| Portal server | Relay | TCP 22 | Installing and removing gateway keys (only when the relay is a separate host) |

The portal listener (`8080`), the provisioning API port and the address-report port are bound to `127.0.0.1` and must never be opened in a firewall.

Choose a port range for automatic enrollment; the installer suggests `20000`–`32000` (4,000 gateways). Each gateway reserves three ports from it. Keep the range free of other services and, where possible, away from the ephemeral port range (`cat /proc/sys/net/ipv4/ip_local_port_range`).

## 2. Install the portal

1. Install Docker Engine and the Compose plugin from your distribution or Docker's repository. Check with `docker compose version`.
2. Copy the project folder to the server, for example to `/opt/gateway-access`. Copy only the program files; runtime data comes later.
3. Run the installer as root from that folder:

   ```sh
   cd /opt/gateway-access
   sudo python3 install-portal.py --dry-run     # preview the plan, change nothing
   sudo python3 install-portal.py               # interactive
   ```

   Or without questions:

   ```sh
   sudo python3 install-portal.py --public-origin https://portal.example.com --api-port 8081 --require-mfa --yes
   ```

The installer:

1. checks Docker and Compose;
2. writes the non-secret settings to `portal.env`;
3. makes `data/` private to the container account (UID 10001; folders `0700`, files `0600`);
4. creates the read-only `config/` folder for certificates;
5. in remote mode, enables the HTTPS proxy container and creates a self-signed certificate in `certs/` if none exists (see [section 6](#6-remote-access-through-a-reverse-proxy));
6. sets up gateway enrollment until it is configured: the enrollment TLS files in `data/tls/`, the local relay account and tunnel port firewall, and the settings in the portal (see [section 5](#5-configure-enrollment));
7. builds the image (or pulls a prebuilt one, see [section 8](#prebuilt-image-from-a-registry)) and starts the containers;
8. in remote mode, redirects the gateway browser ports to the proxy (`gateway-browser-ports.service`);
9. tells you how to read the setup token.

The project contains no keys, certificates, passwords or database. Everything secret is created on the server during installation and first start. The server needs `openssl`, `iptables` and `openssh-server` (for the local relay).

The container runs as an unprivileged user with a read-only file system, no Linux capabilities and `no-new-privileges`. It restarts automatically.

Running the installer again upgrades the image and keeps `data/` and the settings. To move an existing installation, stop the old portal and copy its whole `data/` folder into the project folder before running the installer.

Manual alternative: copy `portal.env.example` to `portal.env` and edit it. Then run `sudo chown -R 10001:10001 data && sudo chmod 700 data`, and start with `docker compose up -d --build`.

> **Keep `data/` private and out of file synchronization.** The database, encryption key, setup token and enrollment bundles are in `data/`. Do not put the project folder in a synced or shared location.

Everyday commands, run in the project folder:

| Task | Command |
| --- | --- |
| Status and health | `docker compose ps` |
| Logs | `docker compose logs -f portal` |
| Restart (for example after enrollment setting changes) | `docker compose restart portal` |
| Proxy logs / apply a new HTTPS certificate | `docker compose logs -f proxy` / `docker compose restart proxy` |
| Apply `portal.env` changes | `docker compose up -d` |
| Stop / start | `docker compose stop` / `docker compose start` |

## 3. First start and the administrator account

1. On first start the portal writes a one-time setup token to `data/setup-token.txt`. The file is readable only by the container account and root, and the token is not printed to the logs. Read it with `sudo cat data/setup-token.txt`.
2. Open the portal URL the installer shows (for example `https://portal.example.com`; see [section 6](#6-remote-access-through-a-reverse-proxy)), accept the self-signed certificate warning until you install your own certificate, and enter the token in the setup dialog.
3. Create the `admin` password (at least 12 characters). The token file is deleted automatically.
4. Sign in, open **Account** and turn on **Two-step verification** with Microsoft Authenticator or another authenticator app.

## 4. Prepare the SSH relay

These steps assume the recommended layout: the relay is the portal server itself. For a separate relay host, run them there.

> **Done by the installer.** Unless you answer no to "Set up the SSH relay on this server" (or pass `--no-relay-setup`), `install-portal.py` does steps 1–4 on the portal server. It creates the account, writes the restrictions to `/etc/ssh/sshd_config.d/gateway-tunnel.conf` with `PasswordAuthentication no`, and checks that sshd settings for other accounts stay unchanged. It copies the host key to `config/relay-host-key.pub`. The firewall rules go in the `GATEWAY-TUNNELS` iptables chain, reapplied at boot by `gateway-tunnel-firewall.service`. Accounts listed with `--firewall-allow-users` (default: the account that ran `sudo`) may also reach the tunnel ports. The rules affect only new loopback connections to the tunnel port range, not SSH or other ports. Remove them with `sudo systemctl disable --now gateway-tunnel-firewall`.

1. Create a dedicated account named `tunnel`, with a home directory and `~/.ssh/authorized_keys`:

   ```sh
   sudo useradd --create-home --shell /bin/sh tunnel
   sudo install -d -m 700 -o tunnel -g tunnel ~tunnel/.ssh
   sudo install -m 600 -o tunnel -g tunnel /dev/null ~tunnel/.ssh/authorized_keys
   ```

2. Restrict it in `/etc/ssh/sshd_config`:

   ```text
   Match User tunnel
       GatewayPorts no
       AllowStreamLocalForwarding no
       ClientAliveInterval 20
       ClientAliveCountMax 3
   ```

   Check the file with `sudo sshd -t` and restart sshd.
3. Copy the relay's public host key into the portal's config folder. The portal pins this key:

   ```sh
   sudo cp /etc/ssh/ssh_host_ed25519_key.pub /opt/gateway-access/config/relay-host-key.pub
   ```

4. Allow new connections to the tunnel port range only from the expected accounts. These are the tunnel account (forwards arrive through its sshd) and the portal container (UID 10001):

   ```sh
   iptables -A OUTPUT -o lo -p tcp --syn --dport 20000:32000 -m owner --uid-owner tunnel -j ACCEPT
   iptables -A OUTPUT -o lo -p tcp --syn --dport 20000:32000 -m owner --uid-owner 10001 -j ACCEPT
   iptables -A OUTPUT -o lo -p tcp --syn --dport 20000:32000 -j REJECT
   ```

   Use your tunnel port range and make the rules persistent with your distribution's firewall service.

The portal signs in to the relay with its own SSH key; you install that key in [section 5](#5-configure-enrollment).

## 5. Configure enrollment

### Enrollment listener and relay

**Done by the installer.** On the first run (or with `--reconfigure-enrollment`) `install-portal.py` asks for the enrollment parameters and stores them in the portal. You can then generate bundles right away:

| Question / option | Default | Stored as |
| --- | --- | --- |
| Enrollment listen IP, `--enrollment-ip` | the server's primary IPv4 address | **Listen IP** |
| Enrollment HTTPS port, `--enrollment-port` | `18444` | **HTTPS port** |
| Tunnel port range, `--tunnel-ports` | `20000-32000` (keep it outside `ip_local_port_range`) | **Port allocation** |
| Global reusable enrollment, `--[no-]global-enrollment` | on | **Enable global reusable enrollment** |
| Gateway identity interface, `--gateway-interface` | `Mgmt` (MAC address identity) | **Interface name** |

The installer also sets up these files and settings:

- **TLS** in `data/tls/`: a private CA `enrollment-ca.crt` (10 years) and the listener certificate `enrollment.crt` with key `enrollment.key` (825 days, issued for the listen IP). The portal uses `/app/data/tls/enrollment.crt`, `/app/data/tls/enrollment.key`, and `/app/data/tls/enrollment-ca.crt` as the **Enrollment CA** included in bundles. The CA key `enrollment-ca.key` stays readable by root only.
- **Relay**: `tunnel@<listen IP>`, Linux, host key `/app/config/relay-host-key.pub`, sign-in with the **Portal SSH key**. The key is added to `~tunnel/.ssh/authorized_keys` with `from="127.0.0.1,<listen IP>"`, and the installer tests the sign-in. For a relay on another server, use `--no-relay-setup --relay-account tunnel@relay.example.com`.

> **The relay account is also the address gateways connect to.** Bundles and enrollment answers give it to the gateways, so it must be an address they can reach, never `127.0.0.1` or `localhost`. Otherwise each gateway connects to its own SSH server and fails with "REMOTE HOST IDENTIFICATION HAS CHANGED". If you correct the address and the relay host key stays the same, run `sudo python3 install-portal.py --reconfigure-enrollment`. It moves existing gateways to the new address; then rerun the enrollment script on each affected gateway.

The listener starts right away. Later reruns keep the stored settings. Change them in **Enrollment → Settings**, or rerun with `--reconfigure-enrollment`. Existing files in `data/tls/` are never overwritten.

To use your own enrollment certificate, replace `data/tls/enrollment.crt` (full chain) and `data/tls/enrollment.key`. If it comes from a public CA, clear **Enrollment CA path**. Then run `sudo python3 install-portal.py --yes` to reset the file permissions, and `docker compose restart portal`. To renew the self-signed certificate (for example for a new listen IP), delete `enrollment.crt` and `enrollment.key` and rerun the installer with `--reconfigure-enrollment`. It issues a new certificate from the same CA, so existing bundles stay valid.

**Manual setup** (separate relay, or after `--no-enrollment`):

1. Obtain a TLS certificate for the enrollment URL the gateways will use, for example `https://enroll.example.com:18444`. Its subject alternative name must match that host name or IP. Put the certificate, its private key and any private CA certificate in `data/tls/`, then rerun `sudo python3 install-portal.py --yes` to set their permissions (owner 10001, mode `0600`).
2. In the portal open **Enrollment → Settings** and fill in. Paths are inside the container, so they start with `/app/data/tls/` or `/app/config/`:
   - **HTTPS enrollment listener**:
     - **Listen IP**: the server address that gateways reach.
     - **HTTPS port**: for example `18444`.
     - **TLS certificate path**: `/app/data/tls/enrollment.crt`
     - **TLS private key path**: `/app/data/tls/enrollment.key`
     - **Enrollment CA path**: only if the certificate is issued by a private CA, for example `/app/data/tls/enrollment-ca.crt`.
   - **SSH relay**:
     - **Relay platform**: Linux.
     - **Relay account**: `tunnel@<server IP or name the gateways reach>`, for example `tunnel@relay.example.com`. Never use `127.0.0.1` or `localhost`: gateways connect to this address.
     - **Relay host public key path**: `/app/config/relay-host-key.pub`
3. Under **Portal SSH key**, copy the displayed line and add it to `~tunnel/.ssh/authorized_keys` on the relay. Restrict it to the portal's address: the portal server's IP. When the relay is this server, also allow `127.0.0.1`, for example `from="127.0.0.1,192.168.10.5"`.

   ```text
   from="127.0.0.1,192.168.10.5" ssh-ed25519 AAAA… gateway-access-portal
   ```

4. Set **Sign-in method** to **Portal SSH key (recommended)** and click **Save settings**.
5. Run `docker compose restart portal`. The settings page then shows **Enrollment listener running**.
6. On the relay, turn off password sign-in for the tunnel account by adding `PasswordAuthentication no` under `Match User tunnel`, then restart sshd.

### Global (reusable) enrollment: recommended for large rollouts

1. On **Enrollment → Settings**, under **Global reusable enrollment**:
   - Turn on **Enable global reusable enrollment**.
   - Choose the **Identity source**. The default is the MAC address of the `Mgmt` interface, which gives IDs such as `gw7FCBF460`.
   - Set the **Gateway web UI defaults** (HTTPS host name and port, normally `443`).
   - Set the **Port allocation** range.
   - Leave **Allow global re-enrollment of revoked gateways** off unless you want the deployment team to restore revoked gateways without you.
2. Save.
3. Open **Enrollment → Global bundle**:
   - Click **Generate** for a new secret.
   - Enter the enrollment HTTPS URL.
   - Choose **Bundle valid for** (1, 7, 30 or 90 days).
   - Confirm, then click **Save reusable bundle**.
4. Click **Download bundle** and hand the file to the deployment team over an approved, encrypted channel. Then click **Delete from server**.

Each gateway creates its own SSH key and device credential on first contact. The bundle secret is used only to enroll. When the rollout is done or a copy may have leaked, click **Revoke reusable bundle now**. Enrolled gateways keep working.

**Running the bundle again is always safe**, so the deployment team can rerun it to fix a gateway:

- It reuses the saved key and returns the same gateway ID; no duplicate is created.
- A connector still running from an earlier run (for example in another shell) is stopped and replaced.
- A gateway that lost its saved key (`~/.ssh/gateway-access-*` deleted, or reinstalled with the same SSH host key) keeps its ID and ports. The old registration must be offline: tunnel down and no lease for 2 minutes. The portal removes the old relay key, installs the new one, and logs and alerts `gateway_rekeyed`.
- While the old registration is still online, the run fails with "still connected with its previous key" (HTTP 409). Stop the other connector, wait 2 minutes, run it again.
- A gateway you unregistered is only restored when **Allow global re-enrollment of revoked gateways** is on.

### Individual enrollment: one gateway with an administrator-chosen ID

1. Under **Enrollment → Gateway profiles**, create a profile: gateway ID, display name, HTTPS host name and port, three unique local ports, and the address-report port.
2. Under **Enrollment → Individual tokens**:
   - Click **Set token**, then **Generate** for a new secret.
   - Click **Set enrollment token**.
   - Download the bundle and hand it over the same way.

To generate an individual bundle from the command line instead:

```sh
# New token for a profile that has none yet:
docker compose exec -T portal node Generate-GatewayBootstrap.js lab https://enroll.example.com:18444 \
    /app/data/enrollments/lab-enroll.sh </dev/null
```

For a profile that already has a token, pass the current secret on standard input without echoing it:

```sh
read -rs SECRET && printf '%s' "$SECRET" | docker compose exec -T portal node Generate-GatewayBootstrap.js \
    lab https://enroll.example.com:18444 /app/data/enrollments/lab-enroll-2.sh; unset SECRET
```

The bundle appears in **Enrollment → Bundle files**.

**Enrollment → Bundle files** lists every bundle stored on the server. Delete bundles you no longer need.

## 6. Remote access through a reverse proxy

In remote mode the installer runs the HTTPS reverse proxy as a second container, `proxy` (nginx, host networking, TLS on port 443). It forwards every request to the portal on `127.0.0.1:PORTAL_PORT` and keeps the original `Host` header. It also supports WebSockets, overwrites `X-Forwarded-Proto` with `https` and appends the client address to `X-Forwarded-For`. Its log contains no query strings, cookies or `Authorization` headers. The configuration is in `proxy/`. The installer enables the container with `COMPOSE_PROFILES=proxy` in `.env`, so `docker compose up -d` starts it too.

**Gateway web UIs without DNS.** Each gateway opens at `https://<portal host>:<browser port>`, for example `https://portal.example.com:20006`. The browser port is assigned at enrollment from the tunnel port range. The installer installs `gateway-browser-ports.service`. It redirects that range on the server's own addresses (IPv4 and IPv6, not loopback) to the proxy on port 443, except the enrollment port. nginx forwards `Host` with the port (`$http_host`), and the portal picks the gateway from it. Ports without an active gateway answer 421. Browsers share cookies across ports, so the portal gives each gateway's cookies the prefix `gw<browser port>_` and forwards only a gateway's own cookies to it (see the README, "Local and remote mode").

1. Set `PORTAL_PUBLIC_ORIGIN` in `portal.env` (the installer asks for it). Use a DNS name such as `https://portal.example.com`, with A and AAAA records for IPv4 and IPv6, or an IP address such as `https://192.0.2.10`. Gateways need no DNS records.
2. Make sure nothing else on the host uses port 443 or the tunnel port range.
3. Open TCP 443 and the tunnel port range (for example 20000–32000) to staff networks.
4. Profiles created by hand (**Enrollment → Gateway profiles**) must use a browser port inside the tunnel port range, otherwise their web UI is not reachable.
5. After changing the tunnel port range in **Enrollment → Settings**, rerun `sudo python3 install-portal.py --yes` to update the redirect.

**Certificate.** The proxy uses `certs/portal.crt` (server certificate followed by any intermediate certificates) and `certs/portal.key` (unencrypted private key). If neither file exists, the installer creates a self-signed certificate for the portal host name or IP address, valid for 825 days. A certificate is valid on every port, so it also covers the gateway web UIs. Browsers warn about it until you replace it. The installer never overwrites existing files.

To replace the certificate with one for the portal host name or IP address:

```sh
cd /opt/gateway-access
sudo cp /path/to/fullchain.pem certs/portal.crt
sudo cp /path/to/private-key.pem certs/portal.key
sudo chown root:root certs/portal.crt certs/portal.key
sudo chmod 644 certs/portal.crt && sudo chmod 600 certs/portal.key
sudo docker compose restart proxy
```

To get a new self-signed certificate (for example after changing the portal URL), delete both files and run the installer again.

**Your own proxy instead.** To use an existing proxy, remove the `COMPOSE_PROFILES=proxy` line from `.env` and run `docker compose --profile proxy rm --stop --force proxy`. The proxy must meet the requirements above, accept the browser ports and pass `Host` with the port. Caddy example:

```caddyfile
portal.example.com {
    tls /etc/caddy/portal-cert.pem /etc/caddy/portal-key.pem
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Forwarded-Proto https
    }
}
```

Caddy forwards the client's `Host` header unchanged, including the browser port. The browser ports reach it through the same firewall redirect to port 443 (`gateway-browser-ports.service`, set up by the installer in remote mode).

In remote mode the portal refuses provisioning API calls that arrive through the proxy. Automation runs on the portal server against `http://localhost:8081` (`GATEWAY_API_PORT`).

## 7. Users, roles and access

| Role | Can do |
| --- | --- |
| **Administrator** | Everything: enrollment, users, API tokens, certificates, unregistering gateways, audit log |
| **Operator** | Open gateway web UIs and SSH terminals |

- Create accounts in **Users → Add user**. Give the deployment team the **Operator** role; keep administrators to a small group.
- Set `PORTAL_REQUIRE_MFA=true` (the installer default) so every user must set up two-step verification at first sign-in.
- If a user loses their device: **Users → Manage → Reset two-step verification**.
- If an account may be compromised: **Users → Manage → Sign out everywhere**, then **Disable user** or **Reset password**.
- Sessions end after 15 minutes without activity and 8 hours at most.
- Sign-in is throttled per user (10 failures) and per source address (30 failures) for 5 minutes.

## 8. Operations

### Automation (API tokens)

Create tokens in **Enrollment → API tokens**:

- Give each token a name, only the scopes it needs (`register`, `unregister` and/or `status`) and a validity period.
- The token is shown once. Store it in the team vault (HashiCorp Vault or Azure Key Vault), not in a file.
- Revoke unused tokens.

Example, with the token read from the vault into the shell session only:

```sh
read -rs GATEWAY_API_TOKEN && export GATEWAY_API_TOKEN
curl --fail -H "Authorization: Bearer $GATEWAY_API_TOKEN" -H 'Content-Type: application/json' \
     --data @new-gateway.json http://localhost:8081/api/gateways
curl --fail -X DELETE -H "Authorization: Bearer $GATEWAY_API_TOKEN" http://localhost:8081/api/gateways/lab
curl --fail -H "Authorization: Bearer $GATEWAY_API_TOKEN" http://localhost:8081/api/gateways/status   # scope status
```

### Gateway status

The gateway list is a table. Its **Status** column shows **Connector online** or **Last seen …** (lease checks) and **Tunnel up**, or **Tunnel down** with its duration. The badge turns red once the tunnel has been down longer than the alert delay. Clicking the label opens **Manage gateway**, which adds:

- the latest enrollment outcome with time (including the error of a failed attempt);
- the last lease;
- the tunnel state since its last change.

The portal checks every 30 seconds whether the relay holds both of the gateway's tunnel ports. It reads the host's listening sockets and never connects through the tunnel. Lease and tunnel history survive portal restarts. For monitoring tools, `GET /api/gateways/status` returns the same data as JSON (token scope `status`).

### Alerts

Open **Alerts** (administrators) to forward events:

| Channel | Format | Settings |
| --- | --- | --- |
| Webhook | JSON POST per event (`event`, `severity`, `timestamp`, `gatewayId`, `actor`, `detail`, `text`) | URL, optional bearer token |
| Syslog / SIEM | RFC 5424, facility local0 (warning or notice); TCP and TLS with octet counting | Host, port, UDP/TCP/TLS |
| Email | Plain text, subject `[Gateway Access] <event> - <gateway>` | SMTP host, port, STARTTLS/TLS/none, optional user and password, from, up to 20 recipients |

For each channel, choose **Tunnel alerts only** or **All audit events and tunnel alerts**. Tunnel alerts are:

- `gateway_tunnel_down`: once, after the tunnel has been down for the configured delay (default 10 minutes; 0 turns tunnel alerts off);
- `gateway_tunnel_up`: when such a tunnel is back;
- `gateway_rekeyed`: a gateway re-enrolled with a new key.

The webhook token and SMTP password are stored encrypted with `data/enrollment.key` and are never shown again. Leave the field blank to keep the stored value. **Save and send test alert** sends `alert_test` to every configured channel and shows the result per channel. Delivery runs in the background with three attempts per event. Failures appear in `docker compose logs portal` as `alert_delivery` with only an error code or HTTP status.

### Audit log

**Audit log** shows sign-ins, two-step verification events, user changes, enrollment, bundle downloads, API token use, gateway registration and unregistration, web UI launches and SSH sessions, with user, gateway and source address. Entries are kept 400 days. The same events are written to the container log as JSON lines. Forward them to your SIEM with a Docker logging driver or your log collector.

### Backup and restore

1. `docker compose stop`
2. Copy the whole `data/` folder: `portal.sqlite3`, `portal.sqlite3-wal`, `portal.sqlite3-shm` and `enrollment.key` together. Also back up `config/`, `certs/`, `portal.env` and `.env`.
3. `docker compose start`

Store the backup encrypted and with the same access restrictions as the live folder. Both the database and the key are needed to restore. To restore, put the folders back and rerun the installer to reset their ownership.

### Upgrade

1. Back up as above.
2. Replace the program files in the project folder, keeping `data/`, `config/`, `certs/`, `portal.env` and `.env`.
3. Run `sudo python3 install-portal.py --yes`. It rebuilds the image with the latest base image (or pulls the configured prebuilt image, see below), pulls the latest proxy image, and database upgrades run automatically when the container starts.
4. Download the global bundle again so gateways get the latest connector scripts.

### Prebuilt image from a registry

Build the portal image once, push it to your registry, and let portal servers pull it instead of building on every host. That makes installs and upgrades quick, repeatable and identical everywhere.

1. On a build machine with the project folder and `docker login` to your registry:

   ```sh
   sudo python3 install-portal.py --publish-image registry.example.com/gateway-access-portal:1.5.0
   ```

   It builds from the folder, pushes the tag and prints the digest-pinned reference, for example `registry.example.com/gateway-access-portal@sha256:…`.
2. On each portal server (after `docker login` if the registry needs credentials):

   ```sh
   sudo python3 install-portal.py --image registry.example.com/gateway-access-portal@sha256:… --yes
   ```

   Use the digest rather than the tag so every server runs exactly the tested build. The reference is saved as `PORTAL_IMAGE` in `.env`, so later runs and `docker compose up -d` use it too. To upgrade, publish a new tag and run the installer with the new digest.
3. To build from the folder again, run the installer with `--image local`.

The portal servers still need the project folder for `install-portal.py`, `docker-compose.yml`, `proxy/`, `portal.env`, `data/`, `config/` and `certs/`. They don't need the source to build. Without registry access, transfer the image with `docker save` / `docker load` and use the same `--image` reference.

### Gateway HTTPS certificates

The portal automatically trusts a gateway's self-signed certificate when it matches the fingerprint the gateway reported at enrollment. For other gateways, open **Manage gateway → HTTPS certificate** and compare the fingerprint with one read on the gateway console:

```sh
openssl s_client -connect 127.0.0.1:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

## 9. Settings reference (`portal.env`)

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORTAL_PORT` | `8080` | Portal listener on the host's `127.0.0.1` |
| `PORTAL_PUBLIC_ORIGIN` | unset | Remote mode behind the reverse proxy. Gateway web UIs open at `<origin>:<browser port>`. (`GATEWAY_PUBLIC_DOMAIN` is no longer used.) |
| `GATEWAY_API_PORT` | unset | Loopback-only provisioning API (needed for automation in remote mode) |
| `PORTAL_REQUIRE_MFA` | `false` (installer: `true`) | Require two-step verification for everyone |
| `PORTAL_IDLE_TIMEOUT_MINUTES` | `15` | Inactivity sign-out (1–15) |
| `PORTAL_SESSION_HOURS` | `8` | Maximum session length (1–12) |
| `GATEWAY_MAX_TERMINALS`, `GATEWAY_MAX_TERMINALS_PER_USER` | `100`, `10` | Browser SSH sessions overall and per user |
| `GATEWAY_ADDRESS_PORT` | unset | Loopback listener for private gateway address reports |
| `GATEWAY_ENROLLMENT_DISABLED` | unset | `true` turns off the enrollment listener |

Never put secrets in `portal.env`. Apply changes with `docker compose up -d`.

## 10. Troubleshooting

| Symptom | Check |
| --- | --- |
| Container restarts or is unhealthy | `docker compose logs portal`. Common causes: a port already in use on the host, or `data/` not owned by UID 10001 (rerun the installer). |
| "Restrict portal.sqlite3 permissions" | Files in `data/` must be mode `0600`. Rerun the installer to fix ownership and modes. |
| "Enrollment listener is not running" | Save **Enrollment → Settings**, then `docker compose restart portal`. Check that the `/app/data/tls/...` files exist and are owned by UID 10001 (rerun the installer), and that `/app/config/relay-host-key.pub` is readable (group 10001). |
| Gateways get "Relay key installation failed" | The portal cannot sign in to the relay. Check the portal key line in `authorized_keys`, the `from=` address and the pinned relay host key. |
| A gateway shows **Unregistered · key removal pending** | Fix relay access, then open **Manage gateway → Retry relay key removal**. |
| Several registrations of one gateway (`gwXXXXXXXX`, `gwXXXXXXXX-1a2b3c4d`) | Click **Clean up N older** in the gateway list on the current registration. Unregistered and offline older registrations are removed with their profiles. |
| Web UI shows "Gateway HTTPS unavailable" | The connector is offline, or the certificate changed. Open **Manage gateway → HTTPS certificate**. |
| Remote users get HTTP 400 "HTTPS reverse proxy required" | The proxy is not setting `X-Forwarded-Proto: https`. |
| Gateway web UI: "connection refused" or timeout on `https://<portal>:<port>` | Open the tunnel port range to staff networks, check `systemctl status gateway-browser-ports` (rerun the installer after changing the port range), and that the gateway's tunnel is up. |
| Rerunning the bundle fails with "still connected with its previous key" (409) | The gateway lost its saved key while its old registration is still online. Stop the other connector (or wait for the old tunnel to drop), wait 2 minutes, run the bundle again. |
| Alerts do not arrive | **Alerts → Save and send test alert** shows the result per channel. `docker compose logs portal` shows `alert_delivery` errors with a code or HTTP status. |
| Gateway web UI answers 421 | No active gateway uses that browser port. Open the gateway from the portal again. |
| Browser shows "connection refused" for the portal URL | The proxy is not running: `docker compose ps` should list `gateway-portal-proxy`. Check `docker compose logs proxy`, that `certs/portal.crt` and `certs/portal.key` exist, and that nothing else uses port 443. In local mode there is no proxy; use `http://localhost:8080` on the server. |
| Installer: "Port 443 is already used by another program" | Another web server (for example nginx or Apache installed on the host) owns port 443. Remove its HTTPS site or stop it. |
