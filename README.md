# sovereign-RMD

<a href="https://checkpointsw-devsec.github.io/sovereign-RMD/" target="_blank" rel="noopener noreferrer">Open HTML Version (open in a new Tab)</a>

Guides: [Administrator guide](docs/admin/admin-guide.md) (install and prepare the portal) · [Deployment team guide](docs/deployment/deployment-guide.md) (use the portal and deploy gateways). This README is the full technical reference.

Gateway Access is a second, independent way to reach gateways. Each gateway keeps an outbound SSH tunnel to a relay. Authorized staff select a gateway in Chrome, Edge or Firefox and open its HTTPS web UI or an interactive SSH terminal through the portal. Browser SSH uses the gateway's Linux account and verifies the gateway's SSH host key. The portal runs on **Linux as a Docker container**.

```text
Browser ──HTTPS──► reverse proxy ──► portal container (127.0.0.1:8080) ──► relay loopback ports ──► gateway HTTPS / SSH
                                                                              ▲
                                            gateway ──outbound SSH───────────┘   (enrolls over HTTPS once)
```

## how to install docker

```sh
sudo apt update
sudo apt install -y docker.io docker-compose-v2
sudo systemctl enable --now docker
```

## Install

Requirements: a Linux server with Docker Engine 24 or newer, the Compose plugin and Python 3.9+. Run as root from the project folder:

```sh
sudo python3 install-portal.py --dry-run   # preview
sudo python3 install-portal.py             # install or upgrade
```

The installer:

1. writes the non-secret settings to `portal.env` (and the Compose selections to `.env`);
2. makes `data/` private to the container account (UID 10001) and prepares the read-only `config/` folder;
3. in remote mode, enables the HTTPS proxy container (nginx on port 443) with a self-signed certificate in `certs/`;
4. on the first run, sets up gateway enrollment: a private enrollment CA and listener certificate in `data/tls/`, the local SSH relay account `tunnel` with its sshd restrictions and tunnel-port firewall, and the enrollment settings in the portal;
5. builds the image, or pulls a prebuilt one (`--image registry.example.com/gateway-access-portal@sha256:…`), and starts the containers with `docker compose`;
6. in remote mode, redirects the gateway browser ports to the proxy (`gateway-browser-ports.service`).

Nothing secret ships with the project: keys, certificates, the database and the admin password are created on the target server. The installer needs `openssl`, `iptables` and, for the local relay, `openssh-server`.

To build once and install everywhere from a registry, publish with `sudo python3 install-portal.py --publish-image registry.example.com/gateway-access-portal:<version>` and install the servers with the printed `--image` digest ([docs/admin-guide.md, section 8](docs/admin-guide.md#prebuilt-image-from-a-registry)).

See [docs/admin-guide.md](docs/admin-guide.md) for the full procedure, the relay, enrollment and the reverse proxy.

| File | Purpose |
| --- | --- |
| `Dockerfile` | Image: `node:24-bookworm-slim`, production dependencies, unprivileged UID 10001, health check |
| `docker-compose.yml` | Containers: the portal (host networking, read-only root file system, all capabilities dropped, `no-new-privileges`, `./data` and `./config` mounts) and the optional `proxy` (nginx, `./proxy` and `./certs` mounts) |
| `proxy/` | nginx configuration for the HTTPS proxy |
| `portal.env.example` | Settings template; the installer writes `portal.env` |
| `install-portal.py` | Installer and upgrader |

**Host networking** is required by the design: the portal binds only to `127.0.0.1` on the host, and it connects to the gateway tunnel ports that the relay's sshd opens on the host's loopback interface. Docker publishes no ports.

On first start the portal writes a one-time setup token to `data/setup-token.txt` (mode `0600`). Read it with `sudo cat data/setup-token.txt`, open the portal, enter the token and create the `admin` password (at least 12 characters). The token is not printed to the logs. The file is deleted when setup succeeds; a restart before setup writes a new token.

The portal refuses to start on other operating systems. `GATEWAY_DEVELOPMENT_PLATFORM=true` overrides this for the test suite on a development machine only, because the file permission protections the portal relies on are Linux-specific.

### Data

User password hashes, two-step verification secrets, enrollment settings, the gateway registry, certificate trust, revocations, API token digests, the audit log and last reported addresses are stored in SQLite in `data/portal.sqlite3`. The relay password (when used), the portal's relay SSH key, the two-step verification secrets, the alert webhook token and the SMTP password are encrypted with AES-256-GCM using `data/enrollment.key`.

`data/` is mounted from the project folder into the container at `/app/data`. It is excluded from Git and from the image. It must be owned by UID 10001 with mode `0700`, and its files must be `0600`; the portal refuses to open a database or key that others can read. The container's `umask 077` keeps new files private. Do not put the project folder in a synced or shared location.

Back up by stopping the container and copying `data/` (database, `-wal`, `-shm`, `enrollment.key` and the enrollment TLS files in `data/tls/` together), `config/`, `certs/`, `portal.env` and `.env`. Database schema upgrades run automatically at start-up through numbered migrations.

### Upgrading from an earlier version

- **Data from an older installation:** stop the old portal, copy its whole data folder into the project's `data/`, then run the installer. That includes the database with its `-wal`/`-shm` files and `enrollment.key`. Older Windows-based versions kept data in `%LOCALAPPDATA%\GatewayAccess\Portal`.
- **Legacy `gateways.json` registry:** copy it to `data/gateways.json` and add `GATEWAYS_FILE=/app/data/gateways.json` to `portal.env` for the first start. The portal imports it once in a single transaction, together with `gateways.json.addresses.json` if present. Remove the setting and the file afterwards. Invalid records, conflicting ports or malformed address data fail the whole import.
- **Legacy enrollment JSON:** import it once with the container stopped:

  ```sh
  docker compose run --rm -v "$PWD/GatewayAccess:/import:ro" portal node Import-Enrollment.js /import/enrollment.json
  ```

  Relative paths in the JSON resolve inside `/import`. After the import, copy the certificates and relay host key into `config/` and update their paths in **Enrollment → Settings** to `/app/config/...`. The original JSON contains the relay password in plain text. Delete it securely after verifying the import.

### Project layout

| Path | Purpose |
| --- | --- |
| `server.js`, `lib/` | Portal server; browser scripts in `lib/browser/` |
| `portal.css` | Portal stylesheet |
| `connector.sh`, `gateway-enrollment.sh`, `gateway-bootstrap.sh.in` | Gateway-side scripts, embedded in enrollment bundles |
| `Generate-GatewayBootstrap.js`, `Import-Enrollment.js`, `Configure-Enrollment.js` | Command-line bundle generator, one-time enrollment import, and the installer's enrollment setup helper (run inside the container) |
| `gateway-connector.service` | Example systemd unit for a manually configured gateway connector |
| `gateways.example.json` | Reference for registry fields |
| `docs/` | Administrator and deployment team guides |
| `test/` | `npm test` (development only; not in the image) |

## Gateway registry fields

Gateways are added by enrollment or the registration API and stored in SQLite. `gateways.example.json` documents the fields:

| Field | Meaning |
| --- | --- |
| `id`, `name` | Unique lowercase ID and display name |
| `webHost` | Host name or IPv4 address on the gateway's HTTPS certificate, also sent as the upstream `Host` header |
| `webPort` | Gateway HTTPS port, such as 443 or 4434 |
| `browserPort` | Per-gateway browser port: `https://<portal host>:<browserPort>` in remote mode, a loopback listener in local mode |
| `webTunnelPort`, `sshTunnelPort` | Unique relay loopback ports for the tunnel. All three ports must differ from each other and from the portal ports. |
| `addressTokenHash` | Optional SHA-256 digest of a per-gateway token for private address reports |
| `sshFingerprint` | The gateway SSH host key's SHA256 fingerprint |
| `webCaFile` | PEM certificate of the issuing CA or the self-signed server certificate (path inside the container, `/app/config/...`) |

## Enroll gateways

The gateway generates its own Ed25519 tunnel key, reads its SSH host fingerprint and sends a JSON enrollment request over HTTPS. The portal installs a restricted public key on the SSH relay and returns the relay's verified host key and the assigned tunnel ports. The gateway saves this invitation and opens the reverse tunnel. Its private key never leaves the gateway account's `~/.ssh` directory. Global reusable bundles and individual bundles can be used at the same time.

### Enrollment listener and relay

The installer configures them on first run (TLS files in `data/tls/`, local relay `tunnel@<enrollment IP>`; see [docs/admin-guide.md, section 5](docs/admin-guide.md#5-configure-enrollment)). Change them later in **Enrollment → Settings**:

- the listener IP and port;
- the TLS certificate and key (`/app/data/tls/...` or `/app/config/...` paths);
- an optional enrollment CA;
- the relay platform, account and pinned host key;
- the relay sign-in method.

Restart the container (`docker compose restart portal`) to start or reconfigure the listener.

- **Certificate:** the listener certificate's subject alternative name must match the host or IP in the gateways' enrollment URL. For a private CA, set the CA path so bundles include it.
- **Disabling:** set `GATEWAY_ENROLLMENT_DISABLED=true` to turn off the listener.
- **Tunnel account:** use a dedicated standard `tunnel` account on the relay with `GatewayPorts no` and `AllowStreamLocalForwarding no`.
- **Portal sign-in to the relay:** use the portal's SSH key (recommended; see [Relay hardening](#relay-hardening)) or a password.
- **Gateway keys:** each gateway key is restricted to that gateway's two loopback listeners and its report port. The Linux relay key installer uses `flock`, `base64` and `awk`. Enrollment uses SSH port 22. [OpenSSH key restrictions](https://man.openbsd.org/sshd.8#AUTHORIZED_KEYS_FILE_FORMAT)
- **Separate relay host:** the recommended layout runs the relay on the portal host, so tunnel ports appear on the portal's loopback interface. With a relay on another host, the tunnel ports must also be forwarded to the portal host's loopback, for example with a supervised `ssh -N -L 127.0.0.1:<port>:127.0.0.1:<port> …` connection per gateway.

### Global reusable enrollment for many gateways

1. In **Enrollment → Settings**:
   - Enable **Enable global reusable enrollment**.
   - Select the identity source and the interface name (default `Mgmt`; names such as `eth1` also work).
   - To let the same bundle restore revoked gateways, also enable **Allow global re-enrollment of revoked gateways**. It is off by default.

   | Identity source | Example value | Gateway ID and initial display name |
   | --- | --- | --- |
   | MAC address of selected interface (default) | `00:1C:7F:CB:F4:60` | `gw7FCBF460` |
   | IPv4 address of selected interface | `192.168.10.82` | `gw192-168-10-82` |
   | Public IPv4 address | `8.8.8.8` | `gw8-8-8-8` |

2. Set the default gateway HTTPS host and port and the automatic port range. Each gateway reserves three ports (browser, HTTPS tunnel, SSH tunnel); the installer default `20000`–`32000` supports 4,000 gateways. Keep the range outside the ephemeral port range (`/proc/sys/net/ipv4/ip_local_port_range`) and free of other services; in remote mode it is also opened to staff networks for the gateway web UIs. Registration capacity is not proof of simultaneous tunnel capacity.
3. In **Enrollment → Global bundle**:
   - Generate a fresh secret, enter the reachable enrollment HTTPS URL and choose the validity (1–90 days).
   - Save. The bundle is written to `data/enrollments/`.
   - **Download bundle**, then **Delete from server**.
4. Transfer the bundle securely to each gateway and run `sh automatic-enroll.sh` (`--once` for one connection). Both `ip` and Gaia-style `ifconfig` output are supported.

**How identities are assigned:**

- **Collisions:** when another device already uses an identity, for example gateways sharing a public IPv4 behind NAT, the portal appends a key-derived suffix. The MAC format uses the last four bytes, so collisions are possible and handled the same way.
- **Missing addresses:** a missing or invalid address stops enrollment with an error. The gateway never silently chooses another interface.
- **Stability:** identities and ports persist across retries and portal restarts. Later IP changes do not rename a registered gateway.
- **Credentials:** each gateway generates a separate random device credential, and only its digest is stored. One device's credential cannot lease or unregister another. The global credential cannot be used for device operations.
- **Load:** when many gateways enroll together, the connector retries temporary HTTP 503 responses with bounded delays.

**Security:** anyone holding a current global bundle can enroll new gateways until the bundle expires or is revoked (**Revoke reusable bundle now**). With global re-enrollment enabled, they can also restore revoked gateways. Revoking a bundle does not disconnect enrolled gateways.

The reusable installer stores its files in `~/.gateway-access/automatic` and keeps the assigned ID, private key and device token under `~/.ssh/gateway-access-automatic*`. Keep them private and persistent, and never copy them to another gateway. Re-running the bundle on an active gateway reuses its ID and credential. Regenerate and redistribute the global bundle after upgrading the portal (bundles embed the connector scripts), when rotating the secret, or when changing the identity source.

### Individual enrollment

1. Create a profile in **Enrollment → Gateway profiles**: ID, HTTPS host and port, unique browser and tunnel ports, report port and optional CA path.
2. In **Enrollment → Individual tokens**, set a token (**Generate** or your own 64-character hexadecimal secret).
3. The portal writes the bundle to `data/enrollments/`. Download it, transfer it and delete it from the server.

From the command line (inside the container):

```sh
docker compose exec -T portal node Generate-GatewayBootstrap.js lab https://enroll.example.com:18444 \
    /app/data/enrollments/lab-enroll.sh </dev/null
```

An empty standard input creates a token for a profile without one. For an existing token, pipe the current secret on standard input (`read -rs SECRET && printf '%s' "$SECRET" | docker compose exec -T …`). Options: `--ca /app/config/ca.pem` and `--host-key /path/on/gateway/ssh_host_key.pub`. Replacing a token disconnects the old connector at its next lease check.

### Run the bundle on the gateway

The bundle contains the enrollment secret. Transfer it over a trusted channel (SCP/SFTP) into a private directory, and run it as the account that will own the tunnel:

```sh
sh ~/lab-enroll.sh --once      # one connection, for testing
sh ~/lab-enroll.sh             # keeps reconnecting
```

The bundle installs the scripts, the profile, the token and any CA under `~/.gateway-access/<id>`, generates the gateway key under `~/.ssh`, enrolls and starts the tunnel.

**Running the bundle again is safe.** It reuses the saved key and device credential and returns the same gateway ID. If a connector from an earlier run is still running, the new run stops it and takes over (lock file `~/.gateway-access/<id>/enrollment.profile.pid`). If the gateway lost its saved key, a global bundle re-enrolls it under its existing ID and ports, without creating a suffixed duplicate. This needs the same interface identity (for example the `Mgmt` MAC address) and the same SSH host key as the registration, and the old registration must be offline: tunnel down and no lease for 2 minutes. The portal then removes the old relay key, installs the new one, and records `gateway_rekeyed` in the audit log, which is also sent as an alert. While the old registration is still online, the request is refused with HTTP 409 rather than creating a second gateway. The gateway needs `ssh`, `ssh-keygen`, `base64` and `curl` (or Gaia's `curl_cli`). To keep it running, start `~/.gateway-access/<id>/gateway-enrollment.sh enroll --once ~/.gateway-access/<id>/enrollment.profile` from a supervisor such as systemd ([docs/deployment-guide.md](docs/deployment-guide.md#5-keep-the-tunnel-running)). The connector checks its lease about every 15 seconds and pauses the tunnel after three failed checks.

Other provisioning clients can call the HTTPS endpoint directly, with the gateway's secret as bearer token:

- `POST /api/enroll` takes `{"id":"lab","sshFingerprint":"SHA256:...","tunnelPublicKey":"ssh-ed25519 ..."}` and returns the invitation as plain text.
- `POST /api/enroll/lease` and `POST /api/enroll/unregister` take `{"id":"lab"}`.

### Unregister and re-enroll

Unregister in the portal (**Manage gateway** (click the label) → **Unregister…**), on the gateway, or with the API (`DELETE /api/gateways/{id}` with an `unregister` token). On the gateway:

```sh
sh ~/.gateway-access/<id>/gateway-enrollment.sh unregister ~/.gateway-access/<id>/enrollment.profile
```

Unregistering:

- disables portal access immediately;
- closes web and SSH sessions;
- removes the tunnel key from the relay;
- stops the connector at its next lease check.

If relay key removal fails, retry from **Manage gateway** after fixing relay access. The gateway ID and ports stay reserved, and a revoked credential never works again.

To free them, **Remove** the unregistered gateway (on **Manage gateway** or in **Enrollment → Individual tokens**). This permanently deletes the record, its reserved ports, its enrollment profile and token, and its automatic device binding. It is possible only after the relay key was removed.

To re-enroll:

- **Global:** with **Allow global re-enrollment** on, rerun a current global bundle on the gateway. The ID and ports are kept, even if the gateway lost its saved key.
- **Individual:** after unregistering, the dashboard links to **Prepare re-enrollment**. Enter a fresh secret, then transfer and run the new bundle.

Every unregister, re-enrollment and token change is recorded in **Audit log**.

## Trust a gateway HTTPS certificate

The connector reports the gateway's HTTPS port and the SHA-256 fingerprint of its certificate (on Gaia the configured web server port, normally `443`). The portal automatically trusts a self-signed certificate when the certificate on the live tunnel matches that fingerprint and is valid, even without a host name or IP in the certificate. Certificates trusted through a CA (`webCaFile`) or manually continue to work.

For gateways that do not report a fingerprint, open **Manage gateway** (click the label) → **HTTPS certificate**. Read the fingerprint on the gateway's trusted console, for example:

```sh
openssl s_client -connect 127.0.0.1:4434 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

Enter that verified fingerprint and a host name or IPv4 address on the certificate, then **Trust certificate**. The portal pins the certificate and still checks its name and validity. [Configuring the Gaia Portal web server](https://sc1.checkpoint.com/documents/R82.20/WebAdminGuides/EN/CP_R82.20_Gaia_AdminGuide/Content/Topics-GAG/Advanced-Gaia-Configuration-Gaia-Portal-Web-Server.htm)

## Find a gateway

The dashboard is a table with 50 gateways per page, sorted by ID. Its columns are **Label**, **Status** (connector and tunnel), **Hostname**, **Public IPv4**, **Public IPv6**, **Interface IP**, **Open web UI** and **Open SSH**.

- For administrators the label opens **Manage gateway**. It shows the status (enrollment, last lease, tunnel), the display label, **HTTPS certificate**, and **Unregister…** or **Remove…**.
- **Clean up N older** appears next to the current registration of a device that enrolled more than once (same SSH host key and base ID, for example `gw7FCBF460` and `gw7FCBF460-591ea1e4`). It removes the older registrations with their profiles. Older registrations that are still active but offline are unregistered first; ones that are still connected are skipped.
- **Search** matches label, host name, ID or address across the whole registry. It is case-insensitive, treats wildcards literally, recognizes equivalent IPv6 spellings and works without JavaScript.

The connector reports its host name at enrollment and updates its public addresses on lease renewal by querying ipify over HTTPS (without the enrollment token). Behind CGNAT the public IPv4 is the shared egress address. Set `GATEWAY_PUBLIC_IP_LOOKUP=off` for the connector to disable the lookup. [ipify API](https://www.ipify.org/#api-usage)

## Local and remote mode

**Remote mode** (recommended) serves remote staff through an HTTPS reverse proxy on the same host. Set `PORTAL_PUBLIC_ORIGIN` in `portal.env`, for example `https://portal.example.com`, or an IP address such as `https://192.168.10.5`.

Each gateway web UI opens on the portal host with the gateway's own **browser port**, for example `https://portal.example.com:20006`. No DNS records are needed for gateways; the browser certificate only has to cover the portal host name or IP address, which is valid on every port. The browser ports come from the automatic enrollment port range. The installer redirects that range on the server's addresses to the proxy on port 443 (`gateway-browser-ports.service`), and the proxy forwards `Host` with the port, from which the portal picks the gateway.

- **Separate origins:** a different port is a different browser origin, so a gateway page cannot script the portal or another gateway.
- **Cookies:** browsers share cookies across ports. The portal therefore never forwards portal cookies to a gateway and drops portal-named cookies a gateway tries to set. Each gateway's own cookies get a per-gateway prefix (`gw<browser port>_`), and a gateway receives only its own cookies. Residual risk: script in a compromised gateway web UI could read other gateways' cookies that are not `HttpOnly`, and could set cookies for the portal host.
- **Headers:** responses carry `Strict-Transport-Security`, and forms may only submit to the portal host.
- **Gateway web proxies** are created on demand. No per-gateway listener is opened.

The proxy must:

- preserve `Host` **including the port** (nginx: `$http_host`, not `$host`);
- support WebSockets;
- **overwrite** `X-Forwarded-Proto` with `https`;
- append the client address to `X-Forwarded-For`, which the portal uses for per-source throttling and the audit log.

The portal trusts these headers only because it listens on `127.0.0.1`. Never expose port 8080. The proxy must not log `Authorization` headers, cookies or query strings, because one-time launch tickets travel in URLs.

The Docker installation includes such a proxy: in remote mode `install-portal.py` starts the `proxy` container (nginx on port 443, configuration in `proxy/`). It uses `certs/portal.crt` and `certs/portal.key`, and creates a self-signed pair if they are missing. Replace both files with your own certificate and run `docker compose restart proxy`. See [docs/admin-guide.md, section 6](docs/admin-guide.md#6-remote-access-through-a-reverse-proxy). For your own proxy instead, it must also accept the browser ports. Caddy example:

```caddyfile
portal.example.com {
    tls /etc/caddy/portal-cert.pem /etc/caddy/portal-key.pem
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Forwarded-Proto https
    }
}
```

Caddy forwards the client's `Host` header unchanged, including the browser port. The browser ports reach it through the same firewall redirect to port 443 (`gateway-browser-ports.service`, set up by the installer in remote mode).

In remote mode the portal refuses `/api/*` on its proxied listener. Set `GATEWAY_API_PORT` (for example `8081`) to serve the provisioning API on `127.0.0.1` only.

**Local mode** (no public origin settings) serves the browser on the portal host itself, `http://localhost:8080`. It is mainly for labs.

- **Per-gateway addresses:** each gateway's web UI opens on its own loopback address `127.1.x.y`, derived from its browser port. Gateway pages therefore cannot share or plant cookies. Set `GATEWAY_LOOPBACK_ISOLATION=false` to use the shared `127.0.0.1`.
- **App limitations:** apps that need a browser-facing HTTPS origin, absolute internal URLs or secure cookies may need remote mode.

### Capacity, operations and logging

- **Tested scale:** the integration test exercises 10,000 synthetic registry entries, 10,000 TLS lease requests, and 100 concurrent SSH plus 100 HTTPS gateway sessions (`npm test`). It does not create 10,000 real tunnels.
- **Before 10,000 simultaneous gateways:**
  - load-test the server, relay, proxy, network and storage together;
  - plan port ranges around the ephemeral range;
  - size file descriptors, sshd resources, memory and monitoring.
- **One container per registry:** SQLite has a single writer, and active connections and sessions live in the container's memory.
- **Limits:**
  - **Terminals:** 100 browser SSH sessions overall and 10 per user (`GATEWAY_MAX_TERMINALS`, `GATEWAY_MAX_TERMINALS_PER_USER`).
  - **Requests:** portal control requests are limited to 4096 bytes, and header and request timeouts are set on every listener.

Security events go to the **Audit log** (kept 400 days) and to the container log as JSON lines:

- sign-in, two-step verification and logout;
- user and enrollment changes, and bundle downloads;
- API token use;
- gateway registration and unregistration;
- web UI launches and terminal sessions.

Unexpected errors go to stderr. Request bodies, passwords, cookies, tokens and URLs are not logged. The Compose file rotates container logs (10 × 20 MB); forward them to your SIEM.

**Gateway status.** The **Status** column shows a tunnel badge (**Tunnel up**, or **Tunnel down** with its duration). **Manage gateway** shows:

- **Enrollment:** the outcome of the latest enrollment (enrolled, re-enrolled, re-enrolled with a new tunnel key, or the last failure with its HTTP status), with its time.
- **Last lease:** the connector's most recent lease check, kept across portal restarts.
- **Tunnel:** whether the relay currently holds both of the gateway's tunnel ports, and since when.

The tunnel state is checked every 30 seconds from the host's listening sockets (`/proc/net/tcp`), without connecting through the tunnel. Scripts read the same data from `GET /api/gateways/status` (token scope `status`).

**Alerts** (admin menu **Alerts**) forward events to a webhook (JSON POST with optional bearer token), syslog/SIEM (RFC 5424 over UDP, TCP or TLS) and/or email (SMTP with STARTTLS or TLS). For each channel, choose **Tunnel alerts only** or **All audit events and tunnel alerts**.

- **Tunnel alerts:** `gateway_tunnel_down` when a tunnel has been down longer than the configured delay (default 10 minutes, 0 = off), `gateway_tunnel_up` when it is back, and `gateway_rekeyed`.
- **Secrets:** the webhook token and SMTP password are stored encrypted with `data/enrollment.key`.
- **Delivery:** asynchronous, with three attempts per event, and never blocks portal actions. **Save and send test alert** shows the result per channel.

## Register gateways with the API

Create a token in **Enrollment → API tokens** with the scopes it needs (`register`, `unregister`, `status`) and a validity of 30, 90 or 365 days. `GET /api/gateways/status` (scope `status`) returns every gateway's state, enrollment outcome, last lease, connector and tunnel status as JSON.

- The token (`gwa_…`) is shown once; the portal stores only its digest and records its last use.
- Keep tokens in your vault (HashiCorp Vault or Azure Key Vault) and load them into the shell session only for the run. Never write them to files.
- The deprecated `GATEWAY_REGISTRATION_TOKEN` environment token still works but cannot be scoped, rotated without a restart or told apart in the audit log.

The API listens only on loopback. In remote mode it uses `GATEWAY_API_PORT` (`http://localhost:8081`); in local mode it is also served on the portal port.

The request uses the registry fields above except `webCaFile`, plus optional `addressTokenHash`. To enroll a connector key, add both `tunnelPublicKey` and `reportRelayPort`. The response includes the restricted `tunnelAuthorizedKey` line for the relay.

- An identical request is safe to retry.
- A different configuration for an existing ID, or a duplicate port, returns HTTP 409.
- `reportRelayPort` must not be any gateway's browser or tunnel port, because the key may open it.
- `GATEWAY_REGISTRATION_CA_FILE` sets a CA bundle for newly registered gateways.

Manual registration of a gateway with its own key:

1. On the gateway, prepare the request:

   ```sh
   sh gateway-enrollment.sh prepare lab > lab-request.json
   ```

   It contains the ID, the SSH host fingerprint and a dedicated Ed25519 tunnel key. Pass a different public host key path as the second argument if needed.
2. On the portal server, add the remaining fields and register:

   ```sh
   read -rs GATEWAY_API_TOKEN && export GATEWAY_API_TOKEN
   jq '. + {name:"Lab", webHost:"gateway.example.internal", webPort:4434, browserPort:20100,
            webTunnelPort:20101, sshTunnelPort:20102, reportRelayPort:18082}' lab-request.json > lab-register.json
   curl --fail -H "Authorization: Bearer $GATEWAY_API_TOKEN" -H 'Content-Type: application/json' \
        --data @lab-register.json http://localhost:8081/api/gateways | jq -r .tunnelAuthorizedKey \
        | sudo tee -a ~tunnel/.ssh/authorized_keys
   ```

3. Create the invitation and transfer it to the gateway. It holds seven lines: format, ID, relay account, relay host key, web tunnel port, SSH tunnel port and gateway HTTPS port.

   ```sh
   printf '%s\n' gateway-access-v1 lab tunnel@relay.example.com \
       "$(cut -d' ' -f1,2 config/relay-host-key.pub)" 20101 20102 4434 > lab.invite
   ```

4. On the gateway:

   ```sh
   sh gateway-enrollment.sh connect --once lab.invite
   ```

   For a permanent service, run that command with `--once` from systemd under the account that owns the key.

## Private gateway IP mapping

Gateways can report their interface address over the tunnel:

1. Generate a per-gateway token and include its SHA-256 digest as `addressTokenHash` at registration:

   ```sh
   token=$(openssl rand -hex 32); printf '%s' "$token" | sha256sum | cut -d' ' -f1
   ```

2. Store the token on the gateway as the only line of `/etc/gateway-access/address.token`, readable only by the connector account.
3. Enable the portal's loopback report listener with `GATEWAY_ADDRESS_PORT=18082` in `portal.env` (`docker compose up -d`). With the relay on the portal host, this port is directly the gateways' `reportRelayPort`.
4. On the gateway, set the following in `/etc/gateway-access/connector.env` and restart the connector:

   ```sh
   GATEWAY_ID=lab
   GATEWAY_ADDRESS_TOKEN_FILE=/etc/gateway-access/address.token
   GATEWAY_UPDATE_RELAY_PORT=18082
   GATEWAY_ROUTE_PROBE=203.0.113.10
   ```

   `GATEWAY_ROUTE_PROBE` is the relay's numeric address. The connector also needs `curl` (or `curl_cli`) and `ip`.

The connector reports about every 15 seconds through a private Unix socket and the tunnel (`POST /api/gateways/{id}/address` with `{"ip":"…"}` and its token). The **Interface IP** column shows the address, marked **(last known)** when the latest report is older than a minute, for example after a restart.

## Keep a manually configured connector running

On a gateway with systemd, install `connector.sh` and `gateway-connector.service`. Set `User=` to the dedicated account and the relay and ports in `ExecStart=`, then enable it:

```sh
sudo install -D -m 0755 connector.sh /usr/local/lib/gateway-access/connector.sh
sudo install -m 0644 gateway-connector.service /etc/systemd/system/gateway-connector.service
sudo systemctl daemon-reload && sudo systemctl enable --now gateway-connector.service
```

- **Reconnecting:** with `--once`, systemd restarts SSH 10 seconds after it exits. SSH detects a silent connection loss within about a minute.
- **Relay side:** set `ClientAliveInterval 20` and `ClientAliveCountMax 3` for the tunnel account so stale forwards are released. Validate sshd changes with `sshd -t`.
- **Testing recovery:** reboot the gateway, interrupt its network and restart the relay sshd in a lab. Then check both services through the portal.

## Security model and hardening

### Two-step verification

Users turn on time-based one-time codes on the **Account** page; Microsoft Authenticator and other standard apps work.

- The secret is encrypted with `data/enrollment.key`, and each code works only once.
- `PORTAL_REQUIRE_MFA=true` (the installer default) requires it. Users without it can reach only the Account page until they set it up.
- Administrators reset a lost device in **Users → Manage**.
- For single sign-on (SAML or OIDC), put an authenticating reverse proxy in front of the portal; native SSO is not implemented.

### Sessions and sign-in

- **Generic errors:** sign-in failures show one generic message.
- **Throttling:** sign-in is throttled after 10 failures per user and 30 per source address within 5 minutes. The limits are held in memory and reset on restart.
- **Timeouts:** sessions end after 15 minutes idle (`PORTAL_IDLE_TIMEOUT_MINUTES`, 1–15) and after 8 hours (`PORTAL_SESSION_HOURS`, up to 12). Work in a gateway web UI or terminal counts as activity.
- **Managing sessions:** users can sign out their other sessions. Administrators can sign a user out everywhere.

### Enrollment, re-enrollment and revocation

| Task | Easiest secure path |
| --- | --- |
| Roll out many gateways | **Global bundle** with a validity of 1–90 days. Each gateway creates its own key and device credential. Delete or revoke the bundle when done. |
| Enroll one gateway | **Gateway profiles**, then **Individual tokens**. Download, transfer, delete from the server. |
| Revoke a gateway | **Manage gateway** (click the label) → **Unregister…**, the gateway's `unregister` command, or `DELETE /api/gateways/{id}` |
| Re-enroll a revoked gateway | **Prepare re-enrollment** with a fresh secret, or a current global bundle if global re-enrollment is allowed |
| Remove an unregistered gateway | **Manage gateway → Remove…** or **Enrollment → Individual tokens → Remove** (also deletes its profile and frees its ports) |
| Old registrations after re-enrollment | **Clean up N older** in the gateway list |
| A gateway lost its saved key | Run a current global bundle again once the old registration is offline. Same ID and ports; the old relay key is removed (`gateway_rekeyed`). |
| A bundle leaked | Global: **Revoke reusable bundle now**. Individual: **Replace token**. Check **Audit log**. |

### Relay hardening

- **Portal sign-in by key:**
  1. In **Enrollment → Settings → SSH relay**, choose **Portal SSH key**.
  2. Add the displayed key, prefixed with `from="<portal address>"`, to the tunnel account's `authorized_keys`.
  3. Turn off password authentication for that account (`Match User tunnel` + `PasswordAuthentication no`).

  The stored relay password is discarded.
- **Tunnel ports are reachable by local processes on the relay host.** Use a host dedicated to Gateway Access. Allow new loopback connections to the tunnel port range only from the tunnel account and the portal container (UID 10001):

  ```sh
  iptables -A OUTPUT -o lo -p tcp --syn --dport 10000:65000 -m owner --uid-owner tunnel -j ACCEPT
  iptables -A OUTPUT -o lo -p tcp --syn --dport 10000:65000 -m owner --uid-owner 10001 -j ACCEPT
  iptables -A OUTPUT -o lo -p tcp --syn --dport 10000:65000 -j REJECT
  ```

  Use the automatic enrollment range. The installer sets this up as `gateway-tunnel-firewall.service` (persistent across reboots) when it configures the local relay.
- Keep `GatewayPorts no` and `AllowStreamLocalForwarding no` for the tunnel account.

### Container hardening

The container runs as UID 10001 with a read-only root file system, a small `/tmp` tmpfs and all Linux capabilities dropped. It also sets `no-new-privileges` and uses `init` for signal handling. For production, pin the base image by digest in the `Dockerfile` and rebuild regularly (`install-portal.py` pulls the latest base image).

### Settings (`portal.env`)

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORTAL_PORT` | `8080` | Portal listener on the host's `127.0.0.1` |
| `PORTAL_PUBLIC_ORIGIN` | unset | Remote mode behind the HTTPS reverse proxy; gateway web UIs open at `<origin>:<browser port>` |
| `GATEWAY_API_PORT` | unset | Loopback-only provisioning API (required for the API in remote mode) |
| `PORTAL_IDLE_TIMEOUT_MINUTES` | `15` | Sign-out after inactivity (1–15) |
| `PORTAL_SESSION_HOURS` | `8` | Maximum session length (1–12) |
| `PORTAL_REQUIRE_MFA` | `false` (installer: `true`) | Require two-step verification for every user |
| `GATEWAY_MAX_TERMINALS`, `GATEWAY_MAX_TERMINALS_PER_USER` | `100`, `10` | Concurrent browser SSH sessions overall and per user |
| `GATEWAY_ADDRESS_PORT` | unset | Loopback listener for private address reports |
| `GATEWAY_LOOPBACK_ISOLATION` | `true` | Per-gateway loopback address in local mode |
| `GATEWAY_ENROLLMENT_DISABLED` | unset | `true` turns off the enrollment listener |
| `GATEWAY_REGISTRATION_TOKEN` | unset | Deprecated full-power provisioning token |

Only non-secret settings belong in `portal.env`. `.env` holds the Compose selections the installer writes: `COMPOSE_PROFILES=proxy` in remote mode and `PORTAL_IMAGE` for a prebuilt image.

### Development

```sh
npm ci
npm test
```

On a non-Linux development machine the test suite sets `GATEWAY_DEVELOPMENT_PLATFORM=true` itself. The gateway-script tests also need `curl`, `ssh-keygen` and a POSIX shell. Without a local Node.js, run the suite in the base image:

```sh
docker run --rm -v "$PWD":/src:ro node:24-bookworm-slim sh -c \
  'apt-get update -qq && apt-get install -y -qq curl openssh-client >/dev/null && cp -r /src /work && cd /work && npm ci && npm test'
```

### Publishing the source to GitHub

`.gitignore` excludes `data/`, `config/`, `certs/`, `portal.env`, `.env`, databases, keys, certificates, bundles (`*-enroll.sh`), `gateways.json`, `GatewayAccess/` and `archive/`. Before the first push:

1. Push only to a repository your organization has approved, and get approval to publish this source.
2. Run `git status --ignored` and confirm that no file under `data/`, `config/`, `certs/`, `GatewayAccess/` or `archive/`, and no `*.pem`, `*.key` or `*-enroll.sh`, is staged.
3. Enable secret scanning and push protection on the repository.
4. Rotate any secret that was ever outside `data/` (for example lab relay passwords or tokens in `archive/`) before or right after the first push.
