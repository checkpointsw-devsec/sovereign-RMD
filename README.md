# sovereign-RMD

<a href="https://checkpointsw-devsec.github.io/sovereign-RMD/" target="_blank" rel="noopener noreferrer">Open HTML Version (open in a new Tab)</a>

Guides: [Administrator guide](docs/admin/admin-guide.md) (install and prepare the portal) · [Deployment team guide](docs/deployment/deployment-guide.md) (use the portal and deploy gateways). This README is the full technical reference.

Gateway Access is a second, independent way to reach gateways. Each gateway keeps an outbound SSH tunnel to a relay. Authorized staff select a gateway in Chrome, Edge or Firefox and open its HTTPS web UI or an interactive SSH terminal through the portal. Browser SSH uses the gateway's Linux account and verifies the gateway's SSH host key. The portal runs on **Linux as a Docker container**.

## Features

### Gateway access and inventory

- **Browser Web UI and SSH.** Open a gateway’s HTTPS interface or interactive SSH terminal through its outbound tunnel. The terminal requires JavaScript, uses the gateway’s own credentials, and verifies its host key. [Open a gateway](docs/deployment/deployment-guide.md#2-find-and-open-a-gateway)
- **Search and inventory.** Find gateways by label, ID, hostname, IP address, enrollment tag, or access tag. See hostname, public IPv4 and IPv6, interface IP, and separate connector and tunnel status indicators. Address reports show when a value is last known. [Find a gateway](#find-a-gateway)
- **Gateway details and tags.** Administrators can edit a gateway’s label and current access tags and see the original enrollment tags under **Manage gateway → Gateway access**. The original tags record how the gateway enrolled. Current tags determine operator access.
- **Gateway HTTPS trust.** Validate certificates through a CA, an automatically reported fingerprint, or a fingerprint verified and pinned by an administrator. [Trust a gateway HTTPS certificate](#trust-a-gateway-https-certificate)

### Enrollment and gateway lifecycle

- **Global enrollment.** Use one expiring reusable bundle across a rollout. Assign gateway IDs by a selected interface’s MAC or IPv4, or by public IPv4. The portal handles identity collisions and allocates ports. Each gateway generates its own tunnel key and gets its own device credential.
- **Individual enrollment.** Prepare a gateway profile with a chosen ID, ports, HTTPS settings, access tags, and its own enrollment token. Save the bundle in the portal or generate it from the command line.
- **Rollout tags.** Set access tags on the global bundle or individual profiles before enrolling. Rerunning a freshly generated, valid global bundle on an automatically enrolled gateway with its saved device credential adds the bundle’s tags to its current access tags. [Enroll gateways](#enroll-gateways)
- **Connector startup.** Run the bundle once to validate a connection or run the installed connector with automatic reconnect. Use systemd, a Gaia startup job, or per-user cron for persistent operation. [Tunnel startup](docs/deployment/deployment-guide.md#5-keep-the-tunnel-running)
- **Revoke and recover.** Revoke a reusable bundle or unregister one gateway. Gateway unregistration ends active web UI and SSH sessions for that device and removes its relay key. Re-enroll a revoked gateway, recover a lost tunnel key with the saved device credential when permitted, or remove old registrations and release ports. [Unregister and re-enroll](#unregister-and-re-enroll)

### Check Point Management deployment

- **Bundle download from Expert mode.** Download the saved global or individual bundle over HTTPS using an interactive portal administrator sign-in with two-step verification when enabled, or an existing administrator session. Use a local Management API login or a saved session, with private CA files when needed.
- **Encrypted delivery over SIC.** Select one managed Gaia gateway by Management object name or UID. The helper uses Management `run-script` to send encrypted parts and verifies the assembled bundle’s SHA-256 checksum on Gaia.
- **Connector and startup job.** Start the connector as Gaia `admin`, wait for a successful enrollment lease, and verify the saved `GatewayAccessTunnel` startup job. The job starts the installed profile after reboot. Use one profile per target. The helper checks for conflicting job commands or profiles.
- **Deployment results.** The helper prints Management task IDs and, on success, the enrolled gateway ID and connector log path. Check **Connector online** and **Tunnel up** in the portal. [Deployment script and instructions](docs/deployment/deployment-guide.md#deploy-from-a-check-point-management-server)

### Users, groups and sign-in

- **Administrator and Operator roles.** Administrators manage the portal and all gateways. Operators can list and open gateways that share at least one current access tag with their effective tags.
- **Shared and individual grants.** Add and remove group members, assign a group role, and add or remove group, direct user, and gateway access tags. Users can belong to multiple groups. An Administrator group grants portal-wide administrator access. Tag matches are case-sensitive, and changes apply to active sessions. [User and group access](#user-and-group-access)
- **Account security.** Support optional or required authenticator-based two-step verification, password changes and resets, account disabling, session review and sign-out, idle and absolute session expiry, and sign-in throttling. [Security model and hardening](#security-model-and-hardening)

### Monitoring, alerts and audit

- **Gateway health.** Track the latest enrollment outcome, last connector lease, and relay tunnel state and duration. Read the same status through the monitoring API.
- **Alerts.** Notify webhook, syslog or SIEM, and email destinations about tunnel downtime, recovery, and rekeying. Choose which channels also receive audit events, tune the downtime threshold, and test delivery. Events are sent in the background with retries. [Alert setup](docs/admin/admin-guide.md#alerts)
- **Audit trail.** Review sign-ins, access and account activity, policy changes, registration, bundle downloads, and API use. Filter the audit API by actor, gateway, or event. The portal retains audit events for 400 days and emits JSON container logs. [Audit log](docs/admin/admin-guide.md#audit-log)

### Provisioning and administration APIs

- **Gateway and enrollment automation.** Register and unregister devices, read status, manage registry entries, labels and access tags, manage profiles and enrollment settings, and save or revoke the global bundle. Download saved individual bundles with the curl helper. [Provisioning API](#register-gateways-with-the-api) · [Individual bundle download](docs/download-enrollment-bundle.sh)
- **Administrative automation.** Manage users, groups, roles, membership, tags, API tokens, alerts, and audit queries using scoped credentials. The provisioning and administration API runs on loopback. API token digests and usage are recorded by the portal. [Portal management API](#manage-the-portal-with-the-api)
- **Connector API.** Gateways use the HTTPS enrollment listener to register and renew leases. Manually configured connectors can use a separate token to report their private interface address through the tunnel. [Private gateway IP mapping](#private-gateway-ip-mapping)

### Hosting, networking and maintenance

- **Linux installation.** Install or upgrade with Docker Compose from source or a registry image. The installer configures the enrollment TLS listener, OpenSSH relay and tunnel firewall, and optional Nginx HTTPS proxy. A separate relay is also supported. [Administrator guide](docs/admin/admin-guide.md)
- **Fleet Web UI addressing.** In remote mode, use explicit per-gateway HTTPS hostnames or one wildcard DNS record and certificate. Gateway origins isolate browser cookies. Use per-gateway loopback addresses for local testing. [DNS and TLS setup](docs/admin/admin-guide.md#6-remote-access-through-a-reverse-proxy)
- **Fleet sizing.** The default automatic port pool supports 4,000 registrations at three reserved ports per gateway. The test suite covers 10,000 synthetic registry entries and TLS lease requests, and up to 100 concurrent browser SSH and 100 HTTPS gateway sessions. [Capacity and operations](#capacity-operations-and-logging)
- **State and upgrades.** Keep registry, settings, and audit data in SQLite with encrypted storage for sensitive credentials. Back up or restore the database and keys, import legacy configurations, and apply schema migrations at startup. [Backup and restore](docs/admin/admin-guide.md#backup-and-restore)

## how to install docker

```sh
sudo apt update
sudo apt install -y docker.io docker-compose-v2
sudo systemctl enable --now docker
```

## Install

Use a Linux server with Python 3.9+, the Compose plugin and Docker Engine 24 or newer with host networking. To install from source, run as root from the project folder.

```text
Browser ──HTTPS──► reverse proxy ──► portal container (127.0.0.1:8080) ──► relay loopback ports ──► gateway HTTPS / SSH
                                                                              ▲
                                            gateway ──outbound SSH───────────┘   (enrolls over HTTPS once)
```

> **Plan fleet Web UI access before installing.** Wildcard mode gives every enrolled gateway its own hostname through one DNS record. Set `GATEWAY_PUBLIC_DOMAIN` to a suffix you control that meets the Public Suffix List requirements, point `*.<suffix>` at the reverse proxy in the DNS used by operators, and use a browser-trusted certificate covering the wildcard and portal address. [Wildcard DNS and TLS setup](docs/admin/admin-guide.md#6-remote-access-through-a-reverse-proxy)

```sh
sudo python3 install-portal.py --dry-run   # preview
sudo python3 install-portal.py             # install or upgrade
```

The installer:

1. writes the non-secret settings to `portal.env` (and the Compose selections to `.env`);
2. makes `data/` private to the container account (UID 10001) and prepares the read-only `config/` folder;
3. in remote mode, enables the HTTPS proxy container (nginx on port 443) with a self-signed certificate in `certs/`;
4. on the first run, sets up gateway enrollment on HTTPS port `8443` by default, creates the enrollment CA certificate and listener pair in `data/tls/`, stores the root-only CA key in `config/enrollment-ca.key`, and configures the local SSH relay account `tunnel` with its sshd restrictions and tunnel-port firewall;
5. builds the image, or pulls a prebuilt one (`--image registry.example.com/gateway-access-portal@sha256:…`), and starts the containers with `docker compose`;
6. removes the old gateway browser-port redirect on an upgrade.

Nothing secret ships with the project: keys, certificates, the database and the admin password are created on the target server. The installer uses OpenSSL for TLS. The default local relay setup requires an OpenSSH server, systemd to reload `sshd`, and iptables for the tunnel firewall.

For a GitHub release, download its `install-portal.py` into a dedicated installation directory. Run it there with the release's container image digest and your portal hostname.

```sh
sudo python3 install-portal.py --image 'ghcr.io/your-org/gateway-access-portal@sha256:…' \
  --public-origin https://portal.example.com --yes
```

The installer pulls the image and creates missing Compose and nginx files. The source checkout is needed on the build machine to publish the image. [Publish or install from a registry](docs/admin/admin-guide.md#prebuilt-image-from-a-registry)

See [docs/admin/admin-guide.md](docs/admin/admin-guide.md) for the full procedure, the relay, enrollment and the reverse proxy.

| File | Purpose |
| --- | --- |
| `Dockerfile` | Image built from an explicit application file list with `node:24-bookworm-slim`, production dependencies, unprivileged UID 10001 and a health check |
| `docker-compose.yml` | Containers: the portal (host networking, read-only root file system, all capabilities dropped, `no-new-privileges`, `./data` and `./config` mounts) and the optional `proxy` (nginx, `./proxy` and `./certs` mounts) |
| `proxy/` | nginx configuration for the HTTPS proxy |
| `examples/portal.env.example` | Settings template; the installer writes `portal.env` |
| `install-portal.py` | Installer and upgrader |

**Host networking** is required by the design: the portal binds only to `127.0.0.1` on the host, and it connects to the gateway tunnel ports that the relay's sshd opens on the host's loopback interface. Docker publishes no ports.

On first start the portal writes a one-time setup token to `data/setup-token.txt` (mode `0600`). Read it with `sudo cat data/setup-token.txt`, open the portal, enter the token and create the `admin` password (at least 12 characters). The token is not printed to the logs. The file is deleted when setup succeeds; a restart before setup writes a new token.

The portal refuses to start on other operating systems. `GATEWAY_DEVELOPMENT_PLATFORM=true` overrides this for the test suite on a development machine only, because the file permission protections the portal relies on are Linux-specific.

### Data

User password hashes, two-step verification secrets, enrollment settings, the gateway registry, certificate trust, revocations, API token digests, the audit log and last reported addresses are stored in SQLite in `data/portal.sqlite3`. The relay password (when used), the portal's relay SSH key, the two-step verification secrets, the alert webhook token and the SMTP password are encrypted with AES-256-GCM using `data/enrollment.key`.

`data/` is mounted from the project folder into the container at `/app/data`. It is excluded from Git and from the image. It must be owned by UID 10001 with mode `0700`, and its files must be `0600`; the portal refuses to open a database or key that others can read. The container's `umask 077` keeps new files private. Do not put the project folder in a synced or shared location.

The installer checks `data/` and `config/` using open directory descriptors and applies ownership and modes to validated open files. Restore these folders using directories and regular files. The installer rejects symbolic links, hard-linked files and special files in these folders.

Back up by stopping the container and copying `data/` (database, `-wal`, `-shm`, `enrollment.key` and the enrollment TLS files in `data/tls/` together), `config/` (including `enrollment-ca.key` if present), `certs/`, `portal.env` and `.env`. Database schema upgrades run automatically at start-up through numbered migrations.

### Upgrading from an earlier version

- To move an older installation, stop the old portal and restore its backup before running the installer. Include the database with its `-wal`/`-shm` files, `enrollment.key` and the enrollment TLS files. Older Windows-based versions kept data in `%LOCALAPPDATA%\GatewayAccess\Portal`. [Backup and restore](docs/admin/admin-guide.md#backup-and-restore)
- **Remote gateway web UIs** now use dedicated HTTPS hostnames. Configure DNS, certificate coverage and hostname settings before upgrading. [Remote access setup](docs/admin/admin-guide.md#6-remote-access-through-a-reverse-proxy)
- **Gateway access roles** now use Administrator and Operator. Former Viewers become Operators and keep their tags and memberships. The migration adds existing unrestricted Operators to the `legacy-operator-access` group and tags existing gateway records to preserve their access. The migration uses an available suffix if the name is already in use. Set rollout tags on future enrollments and review the migrated group to narrow access where needed. [User and group access](docs/admin/admin-guide.md#7-users-roles-and-access)
- **Legacy `gateways.json` registry:** copy it to `data/gateways.json` and add `GATEWAYS_FILE=/app/data/gateways.json` to `portal.env` for the first start. The portal imports it once in a single transaction, together with `gateways.json.addresses.json` if present. Remove the setting and the file afterwards. Invalid records, conflicting ports or malformed address data fail the whole import.
- **Legacy enrollment JSON:** import it once with the container stopped:

  ```sh
  docker compose run --rm -v "$PWD/GatewayAccess:/import:ro" portal node Import-Enrollment.js /import/enrollment.json
  ```

  Relative paths in the JSON resolve inside `/import`. After the import, copy the certificates and relay host key into `config/` and update their paths in **Enrollment → Settings** to `/app/config/...`. The original JSON contains the relay password in plain text. Delete it securely after verifying the import.

### Project layout

| Path | Purpose |
| --- | --- |
| `server.js`, `lib/server.js` | Portal entry point, request handling, authentication, and access checks |
| `lib/views/` | Shared `layout.html` shell and server-rendered page views, packaged at `/app/lib/views/` |
| `lib/browser/`, `public/portal.css` | Browser scripts and the stylesheet served at `/portal.css` |
| `index.html`, `docs/*/index.html` | Published HTML documentation |
| `gateway/connector.sh`, `gateway/gateway-enrollment.sh`, `gateway/gateway-bootstrap.sh.in` | Gateway-side scripts and enrollment bundle template |
| `Generate-GatewayBootstrap.js`, `Import-Enrollment.js`, `Configure-Enrollment.js` | Command-line bundle generator, one-time enrollment import, and the installer's enrollment setup helper (run inside the container) |
| `gateway/gateway-connector.service` | Example systemd unit for a manually configured gateway connector |
| `examples/gateways.example.json` | Reference for registry fields |
| `docs/`, `docs/deployment/cron.md` | Administrator, deployment, and gateway startup guides |
| `test/` | `npm test` (development only; not in the image) |

The request handler passes authorized page data to a view in `lib/views/`. The view renders the page inside the shared layout. Edit the view source and rebuild the portal image to apply markup changes. [Inspect or rebuild the portal views](docs/admin/admin-guide.md#2-install-the-portal)

## Gateway registry fields

Gateways are added by enrollment or the registration API and stored in SQLite. `examples/gateways.example.json` documents the fields:

| Field | Meaning |
| --- | --- |
| `id`, `name` | Unique ID and display name. New automatically assigned IDs are lowercase. Existing IDs keep their stored spelling. |
| `webHost` | Host name or IPv4 address on the gateway's HTTPS certificate, also sent as the upstream `Host` header |
| `webPort` | Gateway HTTPS port, such as 443 or 4434 |
| `browserPort` | Loopback listener port in local mode. Used as part of the gateway hostname when remote mode uses a wildcard suffix. |
| `webTunnelPort`, `sshTunnelPort` | Unique relay loopback ports for the tunnel. All three ports must differ from each other and from the portal ports. |
| `addressTokenHash` | Optional SHA-256 digest of a per-gateway token for private address reports |
| `sshFingerprint` | The gateway SSH host key's SHA256 fingerprint |
| `webCaFile` | PEM certificate of the issuing CA or the self-signed server certificate (path inside the container, `/app/config/...`) |

## Enroll gateways

The gateway generates its own Ed25519 tunnel key, reads its SSH host fingerprint and sends a JSON enrollment request over HTTPS. The portal installs a restricted public key on the SSH relay and returns the relay's verified host key and the assigned tunnel ports. The gateway saves this invitation and opens the reverse tunnel. Its private key never leaves the gateway account's `~/.ssh` directory. Global reusable bundles and individual bundles can be used at the same time.

### Enrollment listener and relay

The installer configures them on first run (TLS files in `data/tls/`, local relay `tunnel@<enrollment IP>`; see [docs/admin/admin-guide.md, section 5](docs/admin/admin-guide.md#5-configure-enrollment)). Change them later in **Enrollment → Settings**:

- the listener IP and port;
- the TLS certificate and key (`/app/data/tls/...` or `/app/config/...` paths);
- an optional enrollment CA;
- the relay platform, account and pinned host key;
- the relay sign-in method.

Restart the container (`docker compose restart portal`) to start or reconfigure the listener.

- **Certificate:** the listener certificate's subject alternative name must match the host or IP in the gateways' enrollment URL. For a private CA, set the CA path so bundles include it.
- **Disabling:** set `GATEWAY_ENROLLMENT_DISABLED=true` to turn off the listener. Installer reruns preserve this setting and administrator-managed settings such as `GATEWAY_REGISTRATION_CA_FILE`.
- **Tunnel account:** use a dedicated standard `tunnel` account on the relay with `GatewayPorts no` and `AllowStreamLocalForwarding no`.
- **Portal sign-in to the relay:** use the portal's SSH key (recommended; see [Relay hardening](#relay-hardening)) or a password.
- **Gateway keys:** each gateway key is restricted to that gateway's two loopback listeners and its report port. The Linux relay key installer uses `flock`, `base64` and `awk`. Enrollment uses SSH port 22. [OpenSSH key restrictions](https://man.openbsd.org/sshd.8#AUTHORIZED_KEYS_FILE_FORMAT)
- **Separate relay host:** the recommended layout runs the relay on the portal host, so tunnel ports appear on the portal's loopback interface. With a relay on another host, the tunnel ports must also be forwarded to the portal host's loopback, for example with a supervised `ssh -N -L 127.0.0.1:<port>:127.0.0.1:<port> …` connection per gateway.

### Global reusable enrollment for many gateways

1. In **Enrollment → Settings**:
   - Enable **Enable global reusable enrollment**.
   - Select the identity source and the interface name (default `Mgmt`; names such as `eth1` also work).
   - To let gateways with their saved device credential use the bundle after revocation, enable **Allow global re-enrollment of revoked gateways**. It is off by default.

   | Identity source | Example value | Gateway ID and initial display name |
   | --- | --- | --- |
   | MAC address of selected interface (default) | `00:1C:7F:CB:F4:60` | `gw7fcbf460` |
   | IPv4 address of selected interface | `192.168.10.82` | `gw192-168-10-82` |
   | Public IPv4 address | `8.8.8.8` | `gw8-8-8-8` |

2. Set the default gateway HTTPS host and port and the automatic port range. Each gateway reserves three ports (browser, HTTPS tunnel, SSH tunnel). The installer default `20000`–`32000` supports 4,000 registrations. Keep the range outside the ephemeral port range (`/proc/sys/net/ipv4/ip_local_port_range`) and free of other services.
3. In **Enrollment → Global bundle**:
   - Generate a fresh secret, enter the reachable enrollment HTTPS URL and choose the validity (1–90 days).
   - Enter **Access tags** for gateways registered through this bundle. Separate tags with commas.
   - Save. The bundle is written to `data/enrollments/`.
   - Download the bundle for manual transfer, or keep it in **Bundle files** for the Check Point Management Server script. Delete the saved file once your rollout no longer needs it.
4. Transfer the bundle securely to each gateway and run `sh automatic-enroll.sh` (`--once` for one connection). Both `ip` and Gaia-style `ifconfig` output are supported.

   For a managed Gaia gateway, the deployment script can download the bundle, start the tunnel and save a startup job. [Deploy from a Check Point Management Server](docs/deployment/deployment-guide.md#deploy-from-a-check-point-management-server)

**How identities are assigned:**

- **Collisions:** when another device already uses an identity, for example gateways sharing a public IPv4 behind NAT, the portal appends a key-derived suffix. The MAC format uses the last four bytes, so collisions are possible and handled the same way.
- **Missing addresses:** a missing or invalid address stops enrollment with an error. The gateway never silently chooses another interface.
- **Stability:** identities and ports persist across retries and portal restarts. Later IP changes do not rename a registered gateway.
- **Credentials:** each gateway generates a separate random device credential, and only its digest is stored. One device's credential cannot lease or unregister another. The global credential cannot be used for device operations.
- **Load:** when many gateways enroll together, the connector retries temporary HTTP 503 responses with bounded delays.

Anyone holding a current global bundle can enroll new gateways until the bundle expires or an administrator clicks **Revoke reusable bundle now**. Existing gateways require their own credential for recovery. Enrolled gateways keep working after the bundle is revoked.

The portal supports one active global bundle. For successive rollouts, save a new bundle with each rollout’s tags once the previous wave has enrolled. Use individual profiles and tokens when different tag sets must enroll at the same time.

The reusable installer stores its files in `~/.gateway-access/automatic` and keeps the assigned ID, private key and device token under `~/.ssh/gateway-access-automatic*`. Keep them private and persistent, and never copy them to another gateway. Re-running the bundle on an active gateway reuses its ID and credential. Regenerate and redistribute the global bundle after upgrading the portal (bundles embed the connector scripts), when rotating the secret, or when changing the identity source.

### Individual enrollment

1. Create a profile in **Enrollment → Gateway profiles** with the ID, **Access tags**, HTTPS host and port, unique browser and tunnel ports, report port and optional CA path.
2. In **Enrollment → Individual tokens**, set a token (**Generate** or your own 64-character hexadecimal secret).
3. The portal writes the bundle to `data/enrollments/`. Download it, transfer it and delete it from the server.

From the command line (inside the container):

```sh
docker compose exec -T portal node Generate-GatewayBootstrap.js lab https://enroll.example.com:8443 \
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

Rerunning the bundle with the saved tunnel key and device credential keeps the gateway ID and ports. The new run stops a connector from an earlier run using the lock file `~/.gateway-access/<id>/enrollment.profile.pid`.

A current global bundle can replace a lost tunnel key when the gateway still has `~/.ssh/gateway-access-automatic.token` and its identity and SSH host fingerprint still match the registration. Stop the old connector and wait until the tunnel is down and at least two minutes have passed since its last lease. The portal keeps the ID and ports, replaces the relay key, and records `gateway_rekeyed` for the audit log and alerts. If the device credential was also lost, ask an administrator for an individual replacement bundle.

The gateway needs `ssh`, `ssh-keygen`, `base64` and `curl` (or Gaia's `curl_cli`). Run `~/.gateway-access/<id>/gateway-enrollment.sh enroll --once ~/.gateway-access/<id>/enrollment.profile` under a supervisor such as systemd. The connector checks its lease about every 15 seconds and pauses the tunnel after three failed checks. [Keep the tunnel running](docs/deployment/deployment-guide.md#5-keep-the-tunnel-running)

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

If relay key removal fails, retry from **Manage gateway** after fixing relay access. The gateway ID and ports stay reserved. The revoked connector cannot renew its lease.

To free them, **Remove** the unregistered gateway (on **Manage gateway** or in **Enrollment → Individual tokens**). This permanently deletes the record, its reserved ports, its enrollment profile and token, and its automatic device binding. It is possible only after the relay key was removed.

To re-enroll:

- **Global:** with **Allow global re-enrollment** on, rerun a current global bundle on the gateway that retains its saved device credential. The ID and ports are kept, even if the gateway lost its tunnel key.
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

The dashboard lists 50 gateways per page, sorted by ID. Its columns are **Status**, **Label**, **Hostname**, **Public IPv4**, **Public IPv6**, **Interface IP**, **Web UI** and **SSH**. Hover over the two icons in **Status** to read the connector and tunnel states.

- For administrators, the label opens **Manage gateway** for tags, status (enrollment, last lease, tunnel), the display label, **HTTPS certificate**, and **Unregister…** or **Remove…**.
- Under **Gateway access**, **Enrollment tags** shows the tags assigned at first enrollment. **None** means the gateway enrolled with zero tags. **Not recorded** indicates the portal has no enrollment snapshot.
- Administrators can view and edit the gateway’s current access tags under **Gateway access → Access tags**. Running a freshly generated, valid global bundle adds its tags at first registration or when rerun on an automatically enrolled gateway with its saved device credential.
- **Clean up N older** appears next to the current registration of a device that enrolled more than once (same SSH host key and base ID, for example `gw7FCBF460` and `gw7FCBF460-591ea1e4`). It removes the older registrations with their profiles. Older registrations that are still active but offline are unregistered first; ones that are still connected are skipped.
- **Search gateways** matches the label, host name, ID, address, enrollment tags and access tags of gateways visible to the signed-in user. Search is case-insensitive, treats wildcards literally, recognizes equivalent IPv6 spellings and works without JavaScript.

The enrolled connector reports the local source address for its route to the relay with each lease. The dashboard shows it under **Interface IP** and marks reports older than a minute as **(last known)**.

The connector reports its host name at enrollment and updates its public addresses on lease renewal. It queries ipify over HTTPS every five minutes. A confirmed reconnect can bring the next lookup forward, with at least 30 seconds between attempts for each address family. Failed lookups retry after 30 seconds and keep the last successful address. The dashboard marks public addresses **(last known)** after 10 minutes without a new observation, or when the connector supplied no observation time. Behind CGNAT the public IPv4 is the shared egress address. Set `GATEWAY_PUBLIC_IP_LOOKUP=off` for the connector to disable the lookup. [ipify API](https://www.ipify.org/#api-usage)

## Local and remote mode

**Remote mode** (recommended) serves remote staff through an HTTPS reverse proxy on the same host. Set `PORTAL_PUBLIC_ORIGIN` in `portal.env`, for example `https://portal.example.com`, or an IP address such as `https://192.168.10.5`.

Each gateway web UI opens on its own HTTPS hostname at the portal's public HTTPS port. Use `GATEWAY_PUBLIC_HOSTS_FILE` to assign hostnames with distinct registrable domains, or `GATEWAY_PUBLIC_DOMAIN` for a wildcard suffix recognized by supported browsers. Configure DNS and TLS for the assigned names. Remote gateway web access requires this configuration. The portal and browser SSH are available while gateway web hostnames are being configured. [Remote access setup](docs/admin/admin-guide.md#6-remote-access-through-a-reverse-proxy)

Browser cookie isolation follows the gateway hostnames. The proxy makes upstream cookies host-only and preserves their names so gateway JavaScript can read and write its own cookies. The administrative hostname has its own cookies. The portal creates gateway web proxies on demand on its existing listener.

The proxy must:

- preserve the full `Host` header including any explicit port (nginx uses `$http_host`);
- support WebSockets;
- **overwrite** `X-Forwarded-Proto` with `https`;
- append the client address to `X-Forwarded-For`, which the portal uses for per-source throttling and the audit log.

The portal trusts these headers only because it listens on `127.0.0.1`. Never expose port 8080. The proxy must not log `Authorization` headers, cookies or query strings, because one-time launch tickets travel in URLs.

In remote mode, `install-portal.py` starts the included `proxy` container (nginx on port 443, configured in `proxy/`). Its `certs/portal.crt` and `certs/portal.key` must cover the portal and gateway hostnames. Restart the proxy with `docker compose restart proxy` after replacing the certificate and key. [Certificate and proxy setup](docs/admin/admin-guide.md#6-remote-access-through-a-reverse-proxy)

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

Open **Manage gateway → Status** from the gateway’s label to see the details behind the dashboard’s connector and tunnel icons.

- **Enrollment:** the outcome of the latest enrollment (enrolled, re-enrolled, re-enrolled with a new tunnel key, or the last failure with its HTTP status), with its time.
- **Last lease:** the connector's most recent lease check, kept across portal restarts.
- **Tunnel:** whether the relay currently holds both of the gateway's tunnel ports, and since when.

The tunnel state is checked every 30 seconds from the host's listening sockets (`/proc/net/tcp`), without connecting through the tunnel. Scripts read the same data from `GET /api/gateways/status` (token scope `status`).

**Alerts** (admin menu **Alerts**) forward events to a webhook (JSON POST with optional bearer token), syslog/SIEM (RFC 5424 over UDP, TCP or TLS) and/or email (SMTP with STARTTLS or TLS). For each channel, choose **Tunnel alerts only** or **All audit events and tunnel alerts**.

- **Tunnel alerts:** `gateway_tunnel_down` when a tunnel has been down longer than the configured delay (default 10 minutes, 0 = off), `gateway_tunnel_up` when it is back, and `gateway_rekeyed`.
- **Secrets:** the webhook token and SMTP password are stored encrypted with `data/enrollment.key`.
- **Delivery:** asynchronous, with three attempts per event, and never blocks portal actions. **Save and send test alert** shows the result per channel.

## Register gateways with the API

Create a token in **Enrollment → API tokens** with the scopes it needs (`register`, `unregister`, `status`, or the management scopes in [Manage the portal with the API](#manage-the-portal-with-the-api)) and a validity of 30, 90 or 365 days. `GET /api/gateways/status` (scope `status`) returns every gateway's state, enrollment outcome, last lease, connector and tunnel status as JSON.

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

1. Copy `gateway/gateway-enrollment.sh` and `gateway/connector.sh` from the repository to the same directory on the gateway. From that directory, prepare the request:

   ```sh
   sh gateway-enrollment.sh prepare lab > lab-request.json
   ```

   It contains the ID, the SSH host fingerprint and a dedicated Ed25519 tunnel key. Pass a different public host key path as the second argument if needed.
2. Copy the request to the portal server, add the remaining fields and register:

   ```sh
   read -rs GATEWAY_API_TOKEN && export GATEWAY_API_TOKEN
   jq '. + {name:"Lab", webHost:"gateway.example.internal", webPort:4434, browserPort:20100,
            webTunnelPort:20101, sshTunnelPort:20102, reportRelayPort:18082}' lab-request.json > lab-register.json
   curl --fail -H "Authorization: Bearer $GATEWAY_API_TOKEN" -H 'Content-Type: application/json' \
        --data @lab-register.json http://localhost:8081/api/gateways | jq -r .tunnelAuthorizedKey \
        | sudo -u tunnel tee -a ~tunnel/.ssh/authorized_keys
   ```

3. Create the invitation and transfer it to the directory holding the gateway scripts. It holds seven lines: format, ID, relay account, relay host key, web tunnel port, SSH tunnel port and gateway HTTPS port.

   ```sh
   printf '%s\n' gateway-access-v1 lab tunnel@relay.example.com \
       "$(cut -d' ' -f1,2 config/relay-host-key.pub)" 20101 20102 4434 > lab.invite
   ```

4. On the gateway, run the connector from that directory:

   ```sh
   sh gateway-enrollment.sh connect --once lab.invite
   ```

   For a permanent service, run that command with `--once` from systemd under the account that owns the key.

## Manage the portal with the API

The administrator pages are also available as JSON endpoints on the same loopback API (`http://localhost:8081`). Each area has its own token scope. Choose them in **Enrollment → API tokens** like the provisioning scopes.

| Scope | Endpoints |
| --- | --- |
| `gateways` | `GET /api/gateways` (`?q=` search, including enrollment and access tags, `?page=`), `GET`/`PATCH /api/gateways/{id}` (`{"label":"…"}`), `POST`/`DELETE /api/gateways/{id}/access-tags`, `POST /api/gateways/{id}/remove` (unregistered gateways only), `POST /api/gateways/{id}/cleanup` (older registrations of the device) |
| `unregister` | `DELETE /api/gateways/{id}` |
| `profiles` | `GET /api/enrollment/profiles` (`?page=`), `GET`/`PUT`/`DELETE /api/enrollment/profiles/{id}` |
| `enrollment` | `GET`/`PATCH /api/enrollment/settings`, `POST /api/enrollment/automatic/bundle`, `POST /api/enrollment/automatic/revoke` |
| `bundles` | `GET /api/enrollment/bundles/{filename}` downloads a saved individual enrollment bundle |
| `alerts` | `GET`/`PATCH /api/alerts`, `POST /api/alerts/test` |
| `audit` | `GET /api/audit` (`?actor=`, `?gateway=`, `?event=` prefix, `?page=`) |
| `tokens` | `GET`/`POST /api/tokens` (`{"name":"…","scopes":["…"],"validityDays":30}`), `DELETE /api/tokens/{id}` |
| `users` | `GET`/`POST /api/users` (`{"username":"…","password":"…","role":"operator"}`), `GET`/`PATCH`/`DELETE /api/users/{username}` (`{"role":"admin","enabled":false}` for PATCH), `POST`/`DELETE /api/users/{username}/access-tags`, `PUT /api/users/{username}/password` (`{"password":"…"}`), `DELETE /api/users/{username}/mfa`, `DELETE /api/users/{username}/sessions` |
| `groups` | `GET`/`POST /api/groups`, `GET`/`PATCH`/`DELETE /api/groups/{group}`, `POST`/`DELETE /api/groups/{group}/access-tags`, `GET`/`POST`/`DELETE /api/groups/{group}/members` |

- **Requests:** JSON bodies with `Content-Type: application/json` and no `Origin` header. Unknown fields return HTTP 400. Validation and conflicts match the portal pages, for example 409 for a port in use, the last enabled administrator or removing a gateway that is still registered.
- **Access tags.** Send `accessTags` when creating or updating a user or group, saving an enrollment profile, or patching a gateway. Send an empty array on an update to clear its assigned tags. Use an `/access-tags` endpoint with a body such as `{"accessTags":["north","field"]}` to add tags with `POST` or remove them with `DELETE`. Both methods are safe to retry and return the updated gateway, user, or group. Tag matching is case sensitive.
- **Enrollment tags.** `GET /api/gateways` and `GET /api/gateways/{id}` return the read-only `enrollmentTags` array for tags assigned at first enrollment. An empty array records an enrollment with zero tags. A `null` value indicates the original tags were never recorded.
- **Updates:** `PATCH` changes only the fields you send. Send the editable fields for the endpoint and leave out read-only fields from `GET` responses. `PUT` on a profile creates it (201) or updates it (200).
- **Secrets:** the relay password, webhook token (`webhook.token`) and SMTP password (`email.password`) are write-only. Responses show only `tokenSet` and `passwordSet`. Send `null` to remove a stored alert secret. A request that moves the webhook URL, or the SMTP host, port, security or user, must send the secret again (or `null`), so a stored secret is never sent to a new destination.
- **Pages:** lists return 100 entries per page with `page` and `more`, starting at `?page=0`.
- **Audit:** every change is in the **Audit log** with the token as the user (`api-token:<name>`). Label changes through the API are logged as `gateway_label_changed`.
- **Privilege:** a `tokens` token only creates tokens with a subset of its own scopes that expire no later than itself. The `users` scope can create administrators, so treat it like an administrator account.
- **Restart:** enrollment listener and relay changes apply after a portal restart, as on the settings page.
- Use the admin UI to issue enrollment tokens, generate or delete bundles, manage HTTPS certificate trust, and change your own account and two-step settings.

`GET /api/gateways/status` takes precedence over the details route, so a gateway with the ID `status` is read from the list.

Use `POST /api/enrollment/automatic/bundle` with the `enrollment` scope to save a new global bundle. Send a fresh 64-character hexadecimal `secret`, a `filename` ending in `-enroll.sh` and an enrollment HTTPS `origin`. Optionally send `validityDays` (1, 7, 30 or 90, default 7) and an `accessTags` array for the new gateways. The response is HTTP 201 with `filename`, `expiresAt` and `accessTags`. The current bundle and its tags are visible in `GET /api/enrollment/settings`. Use **Enrollment → Bundle files** to download the saved global bundle.

After saving an individual bundle, create a named API token with the `bundles` scope in **Enrollment → API tokens**. The download endpoint returns JSON with `filename`, `encoding` set to `base64`, and `content` containing the encoded script. Run the [curl example](docs/download-enrollment-bundle.sh) on the portal host with `curl`, `jq`, and `base64` installed. It decodes the bundle into a mode `0600` file in the current directory.

```sh
sh docs/download-enrollment-bundle.sh lab-enroll.sh 8081 < /path/to/bundle-api.token
```

To start a Gaia gateway's tunnel through a Check Point Management Server, use the deployment script. It downloads either saved bundle type, deploys to the managed gateway over SIC and saves a Gaia startup job. [Deploy from a Check Point Management Server](docs/deployment/deployment-guide.md#deploy-from-a-check-point-management-server)

```sh
read -rs GATEWAY_API_TOKEN && export GATEWAY_API_TOKEN
api() { curl --fail-with-body -sS -H "Authorization: Bearer $GATEWAY_API_TOKEN" -H 'Content-Type: application/json' "$@"; }
api -X PATCH --data '{"label":"Lab North"}' http://localhost:8081/api/gateways/lab
api -X PATCH --data '{"tunnelDownMinutes":5,"webhook":{"url":"https://hooks.example.com/ga","events":"tunnel"}}' \
    http://localhost:8081/api/alerts
api 'http://localhost:8081/api/audit?event=portal_login_failed' | jq '.entries[] | {at, actor, source}'
```

### Group access

Create a group with `POST /api/groups` and a body such as `{"name":"north-ops","role":"operator","accessTags":["north"]}`. A name has 3–64 characters and starts with a letter or digit. It can contain letters, digits, dots, underscores and dashes. Names are stored in lowercase, and lookups are case insensitive. Group records contain `name`, `role` (`operator` or `admin`) and `accessTags`. The default group role is `operator`. Use `PATCH /api/groups/{group}` with `name`, `role` or `accessTags` to update the group. Use `POST` or `DELETE` on `/api/groups/{group}/access-tags` to add or remove individual tags.

Add members with `POST /api/groups/{group}/members` or remove them with `DELETE`. Both accept a JSON body such as `{"members":["alice","bob"]}` and return the first page of members. Deleting a group removes its shared access grants.

User records from `GET /api/users/{username}` include their account `role`, `effectiveRole` after applying memberships, the names of their `groups`, and their direct `accessTags`. Use `PATCH /api/users/{username}` to set the account role or replace direct tags. Use `POST` or `DELETE` on `/api/users/{username}/access-tags` to add or remove individual direct tags.

List groups with `GET /api/groups?page=0`, which returns `groups`, `page`, and `more`. List a group's members with `GET /api/groups/{group}/members?page=0`, which returns `members`, `page`, and `more`.

For example, use the `api` shell function above with a token scoped for `gateways`, `users`, and `groups`.

```sh
api -X POST --data '{"accessTags":["north"]}' http://localhost:8081/api/gateways/lab/access-tags
api -X DELETE --data '{"accessTags":["temporary"]}' http://localhost:8081/api/users/alice/access-tags
api -X POST --data '{"name":"north-ops","role":"operator","accessTags":["north"]}' http://localhost:8081/api/groups
api -X POST --data '{"members":["alice"]}' http://localhost:8081/api/groups/north-ops/members
```

Group operations require a named token with the `groups` scope. Changes involving an Administrator group also require the `users` scope. Group roles, membership and tag changes take effect during active sessions.

## Private gateway IP mapping

Manually registered gateways can report their interface address over the tunnel by configuring a reporting token and port.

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

On a gateway with systemd, copy the repository’s `gateway/` directory to the gateway. Set `User=` to the dedicated account and the relay and ports in `ExecStart=` in `gateway/gateway-connector.service`. From the directory containing `gateway/`, install and enable the connector:

```sh
sudo install -D -m 0755 gateway/connector.sh /usr/local/lib/gateway-access/connector.sh
sudo install -m 0644 gateway/gateway-connector.service /etc/systemd/system/gateway-connector.service
sudo systemctl daemon-reload && sudo systemctl enable --now gateway-connector.service
```

- **Reconnecting:** with `--once`, systemd restarts SSH 10 seconds after it exits. SSH detects a silent connection loss within about a minute.
- **Relay side:** set `ClientAliveInterval 20` and `ClientAliveCountMax 3` for the tunnel account so stale forwards are released. Validate sshd changes with `sshd -t`.
- **Testing recovery:** reboot the gateway, interrupt its network and restart the relay sshd in a lab. Then check both services through the portal.

For Gaia startup jobs and manual cron, see [Gateway tunnel startup](docs/deployment/cron.md).

## Security model and hardening

### User and group access

The portal has two roles. **Administrators** manage the portal and can open every available gateway. **Operators** can list and open a gateway’s web UI and SSH terminal when one of their direct or group tags matches a gateway tag exactly, including case.

Open **Groups** to create a group, set its role and shared access tags, and add or remove users. An Administrator group grants its members portal-wide administrative access. In **Users → Manage → Direct access tags**, assign additional tags to an individual. Set gateway tags on a rollout bundle or individual enrollment profile before registration, or edit them in **Manage gateway → Gateway access**. [Administrator guide](docs/admin/admin-guide.md#7-users-roles-and-access)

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
- **Managing sessions:** users can sign out their other sessions. Administrators can sign a user out everywhere. Password changes, resets and account-wide or other-session sign-out also cancel pending two-step sign-ins.

### Enrollment, re-enrollment and revocation

| Task | Easiest secure path |
| --- | --- |
| Roll out many gateways | **Global bundle** with a validity of 1–90 days. Each gateway creates its own key and device credential. Delete or revoke the bundle when done. |
| Enroll one gateway | **Gateway profiles**, then **Individual tokens**. Download, transfer, delete from the server. |
| Revoke a gateway | **Manage gateway** (click the label) → **Unregister…**, the gateway's `unregister` command, or `DELETE /api/gateways/{id}` |
| Re-enroll a revoked gateway | **Prepare re-enrollment** with a fresh secret, or use a current global bundle with the saved device credential when global re-enrollment is allowed |
| Remove an unregistered gateway | **Manage gateway → Remove…** or **Enrollment → Individual tokens → Remove** (also deletes its profile and frees its ports) |
| Old registrations after re-enrollment | **Clean up N older** in the gateway list |
| A gateway lost its saved key | Rerun a current global bundle after the old registration is offline if the gateway still has its saved device credential. Otherwise, ask an administrator for an individual replacement bundle. |
| A bundle leaked | Global: **Revoke reusable bundle now**. Individual: **Replace token**. Check **Audit log**. |

### Relay hardening

- **Portal sign-in by key:**
  1. In **Enrollment → Settings → SSH relay**, choose **Portal SSH key**.
  2. As the `tunnel` account, add the displayed key, prefixed with `from="<portal address>"`, to its `authorized_keys`.
  3. Turn off password authentication for that account (`Match User tunnel` + `PasswordAuthentication no`).

  The stored relay password is discarded.

  A malformed stored key requires an explicit repair and a replacement key entry on the relay. [Repair a malformed portal relay key](docs/admin/admin-guide.md#repair-a-malformed-portal-relay-key)

  For a local relay, the installer validates the SSH directory, `authorized_keys` and its lock file without following symbolic links.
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
| `PORTAL_PUBLIC_ORIGIN` | unset | Administrative origin in remote mode behind the HTTPS reverse proxy |
| `GATEWAY_PUBLIC_HOSTS_FILE` | unset | Path inside the container to a JSON map of gateway IDs to dedicated public hostnames |
| `GATEWAY_PUBLIC_DOMAIN` | unset | Public Suffix List suffix for generating gateway hostnames, used as an alternative to the hostname map |
| `GATEWAY_API_PORT` | unset | Loopback-only provisioning API (required for the API in remote mode) |
| `PORTAL_IDLE_TIMEOUT_MINUTES` | `15` | Sign-out after inactivity (1–15) |
| `PORTAL_SESSION_HOURS` | `8` | Maximum session length (1–12) |
| `PORTAL_REQUIRE_MFA` | `false` (installer: `true`) | Require two-step verification for every user |
| `GATEWAY_MAX_TERMINALS`, `GATEWAY_MAX_TERMINALS_PER_USER` | `100`, `10` | Concurrent browser SSH sessions overall and per user |
| `GATEWAY_ADDRESS_PORT` | unset | Loopback listener for private address reports |
| `GATEWAY_LOOPBACK_ISOLATION` | `true` | Per-gateway loopback address in local mode |
| `GATEWAY_ENROLLMENT_DISABLED` | unset | `true` turns off the enrollment listener |
| `GATEWAY_REGISTRATION_CA_FILE` | unset | CA bundle for gateways registered through the provisioning API |
| `GATEWAY_REGISTRATION_TOKEN` | unset | Deprecated full-power provisioning token |

Only non-secret settings belong in `portal.env`. The installer writes `COMPOSE_PROFILES=proxy` and `PORTAL_PORT` to `.env` in remote mode, plus `PORTAL_IMAGE` when using a prebuilt image. Nginx receives `PORTAL_PORT` from `.env` and its own proxy settings. For manual remote setup, set the same `PORTAL_PORT` in `.env` and `portal.env` when using a port other than `8080`. [Remote access setup](docs/admin/admin-guide.md#6-remote-access-through-a-reverse-proxy)

### Development

Use Node.js 24 to match the Docker runtime.

```sh
npm ci
npm test
```

Run the gateway cookie isolation and SSH form checks in Chromium after installing the browser.

```sh
npx playwright install --with-deps chromium
GATEWAY_BROWSER_TESTS=true node --test test/gateway-cookie-browser.test.js
```

Run installer and image packaging regressions on Linux:

```sh
python3 -m unittest discover -s test -p 'installer_test.py'
python3 test/check-container-image.py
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
