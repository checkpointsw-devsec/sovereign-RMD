# Gateway Access – Administrator guide

This guide is for the administrators who install, configure and operate the Gateway Access portal. See the [deployment team guide](../deployment/deployment-guide.md) for gateway deployment.

Gateway Access gives a second, independent way to reach gateways. Each gateway opens an outbound SSH tunnel to a relay, and authorized staff open the gateway's web UI or an SSH terminal through the portal. The portal runs on **Linux, as a Docker container**.

```text
Browser ──HTTPS──► reverse proxy ──► portal container (127.0.0.1:8080) ──► relay loopback ports ──► gateway HTTPS / SSH
                                                                              ▲
                                            gateway ──outbound SSH───────────┘   (enrolls over HTTPS once)
```

## 1. Plan the installation

| Component | What it does | Requirements |
| --- | --- | --- |
| Portal server | Runs the portal container, its database and the enrollment listener | Linux server with Python 3.9+, the Compose plugin and Docker Engine 24 or newer with host networking. For registry installs, the image must support the host CPU architecture. |
| SSH relay | Receives the gateways' outbound tunnels | OpenSSH server. A dedicated portal server is the recommended relay. The local relay setup uses systemd to reload `sshd` and iptables for the tunnel firewall. |
| Reverse proxy | Publishes the portal to remote staff over HTTPS | Included: the `proxy` container (nginx, port 443), set up by the installer in remote mode. Port 443 must be free on the host. |
| DNS and certificates | Browser access and gateway enrollment | Remote web access requires an administrative origin and dedicated gateway hostnames, with TLS coverage for each. The enrollment listener uses a separate certificate. |

The container uses **host networking**. The portal binds only to the host's `127.0.0.1`, and it reaches the gateway tunnel ports that the relay's sshd opens on the host's loopback interface. Docker publishes no ports. The listeners on network interfaces are the enrollment listener and, in remote mode, the HTTPS proxy on port 443.

Network flows to open (scope each rule to the listed sources only):

| From | To | Port | Purpose |
| --- | --- | --- | --- |
| Gateways | Portal server | TCP 8443 (HTTPS default) | Enrollment and lease checks |
| Gateways | Relay | TCP 22 (SSH) | The tunnel |
| Staff networks | Reverse proxy | TCP 443 | Portal and gateway web UIs |
| Portal server | Relay | TCP 22 | Installing and removing gateway keys (only when the relay is a separate host) |

The portal listener (`8080`), the provisioning API port and the address-report port are bound to `127.0.0.1` and must never be opened in a firewall.

Choose a port range for automatic enrollment; the installer suggests `20000`–`32000` (4,000 gateways). Each gateway reserves three ports from it. Keep the range free of other services and, where possible, away from the ephemeral port range (`cat /proc/sys/net/ipv4/ip_local_port_range`).

## 2. Install the portal

1. Install Docker Engine and the Compose plugin from your distribution or Docker's repository. Check with `docker compose version`.
2. To build from source, copy the program files to the server, for example to `/opt/gateway-access`. To deploy with the installer and a published image, follow [the registry instructions](#prebuilt-image-from-a-registry).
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
8. removes the old gateway browser-port redirect on an upgrade;
9. tells you how to read the setup token.

The project contains no keys, certificates, passwords or database. Everything secret is created on the server during installation and first start. The installer uses OpenSSL to create and check TLS certificates.

The container runs as an unprivileged user with a read-only file system, no Linux capabilities and `no-new-privileges`. It restarts automatically.

The runtime UI uses `lib/views/layout.html` as its shared HTML shell and the JavaScript modules in `lib/views/` to render page content. Browser scripts are in `lib/browser/`. The stylesheet is `public/portal.css` in the repository, `/app/public/portal.css` inside Docker, and `/portal.css` in the browser. Bundle generation reads its scripts and template from `/app/gateway/`. From the installation directory, run `docker compose exec portal ls /app/lib/views /app/public /app/gateway` to inspect these directories.

Edit UI files in the source checkout. For a source installation, run `docker compose up -d --build --no-deps portal` to rebuild and recreate the portal container. For a registry installation, build and publish a new image from the checkout, then upgrade to its digest. [Prebuilt image from a registry](#prebuilt-image-from-a-registry)

Running the installer again upgrades the image and keeps `data/` and administrator-managed settings in `portal.env`, including `GATEWAY_ENROLLMENT_DISABLED` and `GATEWAY_REGISTRATION_CA_FILE`. To move an existing installation, stop the old portal and restore from a backup before running the installer. [Backup and restore](#backup-and-restore)

For a fresh manual installation, copy `examples/portal.env.example` to `portal.env` and edit it. Create the empty data directory with `sudo install -d -o 10001 -g 10001 -m 0700 data`, then start with `docker compose up -d --build`. Use the installer to set permissions on restored data and configuration. It opens directories and files without following symbolic links and sets permissions through validated file descriptors. The installer rejects symbolic links, hard-linked files and special files in these folders.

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

The installer validates the relay's SSH directory, `authorized_keys` and the key-update lock using file descriptors that reject symbolic links. For manual setup and maintenance, run key-file commands as the relay account.

1. Create a dedicated account named `tunnel`, with a home directory and `~/.ssh/authorized_keys`:

   ```sh
   sudo useradd --create-home --shell /bin/sh tunnel
   sudo -u tunnel install -d -m 700 ~tunnel/.ssh
   sudo -u tunnel install -m 600 /dev/null ~tunnel/.ssh/authorized_keys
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
| Enrollment HTTPS port, `--enrollment-port` | `8443` | **HTTPS port** |
| Tunnel port range, `--tunnel-ports` | `20000-32000` (keep it outside `ip_local_port_range`) | **Port allocation** |
| Global reusable enrollment, `--[no-]global-enrollment` | on | **Enable global reusable enrollment** |
| Gateway identity interface, `--gateway-interface` | `Mgmt` (MAC address identity) | **Interface name** |

The installer also sets up these files and settings:

- **TLS** in `data/tls/`: a private CA certificate `enrollment-ca.crt` (10 years) and the listener certificate `enrollment.crt` with key `enrollment.key` (825 days, issued for the listen IP). The portal uses `/app/data/tls/enrollment.crt` and `/app/data/tls/enrollment.key` for the listener, and includes `/app/data/tls/enrollment-ca.crt` as the **Enrollment CA** in bundles. The installer stores the CA private key at `config/enrollment-ca.key`, readable by root only (mode `0600`).
- **Relay**: `tunnel@<listen IP>`, Linux, host key `/app/config/relay-host-key.pub`, sign-in with the **Portal SSH key**. The key is added to `~tunnel/.ssh/authorized_keys` with `from="127.0.0.1,<listen IP>"`, and the installer tests the sign-in. For a relay on another server, use `--no-relay-setup --relay-account tunnel@relay.example.com`.

An installer upgrade moves the existing root-only CA key from `data/tls/enrollment-ca.key` to `config/enrollment-ca.key` and preserves the CA used by existing bundles.

> **The relay account is also the address gateways connect to.** Bundles and enrollment answers give it to the gateways, so it must be an address they can reach, never `127.0.0.1` or `localhost`. Otherwise each gateway connects to its own SSH server and fails with "REMOTE HOST IDENTIFICATION HAS CHANGED". If you correct the address and the relay host key stays the same, run `sudo python3 install-portal.py --reconfigure-enrollment`. It moves existing gateways to the new address; then rerun the enrollment script on each affected gateway.

Later installer reruns keep the stored listener settings. To change the enrollment IP, run `sudo python3 install-portal.py --reconfigure-enrollment --enrollment-ip <new-ip>`. The installer verifies that the certificate's IP subject alternative name matches the requested IP, that the certificate is currently valid and that the private key matches. It renews an installer-issued certificate as needed using the existing enrollment CA, so gateways keep trusting the same CA. Distribute new bundles or update connector profiles to use the new endpoint.

For an externally managed certificate, install a matching, valid certificate and key at the configured paths before reconfiguring to a new IP. The installer preserves these files and stops on a mismatch. For a certificate issued by a public CA, clear **Enrollment CA path** in **Enrollment → Settings**. Rerun the installer to set permissions on files in `data/tls/`, then apply saved listener settings with `docker compose restart portal`.

**Manual setup** (separate relay, or after `--no-enrollment`):

1. Obtain a TLS certificate for the enrollment URL the gateways will use, for example `https://enroll.example.com:8443`. Its subject alternative name must match that host name or IP. Put the certificate, its private key and any private CA certificate in `data/tls/`, then rerun `sudo python3 install-portal.py --yes` to set their permissions (owner 10001, mode `0600`).
2. In the portal open **Enrollment → Settings** and fill in. Paths are inside the container, so they start with `/app/data/tls/` or `/app/config/`:
   - **HTTPS enrollment listener**:
     - **Listen IP**: the server address that gateways reach.
     - **HTTPS port**: for example `8443`.
     - **TLS certificate path**: `/app/data/tls/enrollment.crt`
     - **TLS private key path**: `/app/data/tls/enrollment.key`
     - **Enrollment CA path**: only if the certificate is issued by a private CA, for example `/app/data/tls/enrollment-ca.crt`.
   - **SSH relay**:
     - **Relay platform**: Linux.
     - **Relay account**: `tunnel@<server IP or name the gateways reach>`, for example `tunnel@relay.example.com`. Never use `127.0.0.1` or `localhost`: gateways connect to this address.
     - **Relay host public key path**: `/app/config/relay-host-key.pub`
3. Under **Portal SSH key**, copy the displayed line. As the `tunnel` account on the relay, add it to `~tunnel/.ssh/authorized_keys`. Restrict it to the portal server's IP address. When the relay is this server, also allow `127.0.0.1`, for example `from="127.0.0.1,192.168.10.5"`.

   ```text
   from="127.0.0.1,192.168.10.5" ssh-ed25519 AAAA… gateway-access-portal
   ```

4. Set **Sign-in method** to **Portal SSH key (recommended)** and click **Save settings**.
5. Run `docker compose restart portal`. The settings page then shows **Enrollment listener running**.
6. On the relay, turn off password sign-in for the tunnel account by adding `PasswordAuthentication no` under `Match User tunnel`, then restart sshd.

### Repair a malformed portal relay key

If the portal reports that its saved relay SSH key is malformed or mismatched, stop the portal and print a replacement public key from the repaired record.

```sh
docker compose stop portal
docker compose run --rm --no-deps portal node Configure-Enrollment.js repair-relay-key
```

On the relay, use the `tunnel` account to replace the portal's management key entry in `authorized_keys` with the printed key and keep its `from=` restriction. Leave the individual gateway tunnel key entries in place. Start the portal and verify that it can authenticate to the relay.

```sh
docker compose up -d portal
docker compose exec -T portal node Configure-Enrollment.js test-relay
```

### Global (reusable) enrollment: recommended for large rollouts

1. On **Enrollment → Settings**, under **Global reusable enrollment**:
   - Turn on **Enable global reusable enrollment**.
   - Choose the **Identity source**. The default is the MAC address of the `Mgmt` interface, which gives IDs such as `gw7fcbf460`. Existing gateways keep their stored IDs.
   - Set the **Gateway web UI defaults** (HTTPS host name and port, normally `443`).
   - Set the **Port allocation** range.
   - Enable **Allow global re-enrollment of revoked gateways** if gateways that retain their device credential should be able to restore access using a current global bundle.
2. Save.
3. Open **Enrollment → Global bundle**:
   - Click **Generate** for a new secret.
   - Enter the enrollment HTTPS URL.
   - Choose **Bundle valid for** (1, 7, 30 or 90 days).
   - Enter **Access tags** for the gateways registering through this bundle. Separate tags with commas.
   - Confirm, then click **Save reusable bundle**.
4. Click **Download bundle** and hand the file to the deployment team over an approved, encrypted channel. Then click **Delete from server**.

Each gateway creates its own SSH key and device credential on first contact. The bundle secret is used only to enroll. When the rollout is done or a copy may have leaked, click **Revoke reusable bundle now**. Enrolled gateways keep working.

The portal supports one active global bundle. For successive rollouts, save a new bundle with each rollout’s tags once the previous wave has enrolled. Use individual profiles and tokens when different tag sets must enroll at the same time.

Rerunning a global bundle with the saved tunnel key and device credential resumes the existing registration and replaces a connector still running from an earlier run. To add the bundle’s tags to an automatically enrolled gateway, run a freshly generated, valid global bundle. The portal adds them to the gateway’s existing **Access tags** as part of that run. **Enrollment tags** shows the first-registration record.

A registered gateway can still resume its connection with its saved device credential if a bundle has expired or been revoked. Generate a fresh bundle to add tags. To make individual tag changes, open the gateway’s label on **Gateways** and edit **Gateway access → Access tags**.

- **Lost tunnel key.** Recovery requires the saved device credential `~/.ssh/gateway-access-automatic.token`, the same gateway identity and SSH host fingerprint, a down tunnel and at least two minutes since the last lease. The portal keeps the ID and ports, replaces the relay key, and records `gateway_rekeyed` in the audit log and alerts.
- **Lost device credential.** Unregister the old gateway, finish relay key cleanup if requested, and use **Prepare re-enrollment** to generate a fresh individual replacement bundle. Transfer it securely to the deployment team.
- **Revoked registration.** Global restoration requires a current bundle, the saved device credential and **Allow global re-enrollment of revoked gateways**. An administrator can issue an individual replacement bundle instead.

### Individual enrollment: one gateway with an administrator-chosen ID

1. Under **Enrollment → Gateway profiles**, create a profile with the gateway ID, display name, **Access tags**, HTTPS host name and port, three unique local ports, and the address-report port.
2. Under **Enrollment → Individual tokens**:
   - Click **Set token**, then **Generate** for a new secret.
   - Click **Set enrollment token**.
   - Download the bundle and hand it over the same way.

To generate an individual bundle from the command line instead:

```sh
# New token for a profile that has none yet:
docker compose exec -T portal node Generate-GatewayBootstrap.js lab https://enroll.example.com:8443 \
    /app/data/enrollments/lab-enroll.sh </dev/null
```

For a profile that already has a token, pass the current secret on standard input without echoing it:

```sh
read -rs SECRET && printf '%s' "$SECRET" | docker compose exec -T portal node Generate-GatewayBootstrap.js \
    lab https://enroll.example.com:8443 /app/data/enrollments/lab-enroll-2.sh; unset SECRET
```

The bundle appears in **Enrollment → Bundle files**.

**Enrollment → Bundle files** lists every bundle stored on the server. For deployment through a Check Point Management Server, keep the selected global or individual bundle there until the deployment helper has downloaded it. Delete bundles you no longer need.

Run the helper from Expert mode on the Management Server with access to a SIC-managed Gaia gateway. The download uses a portal administrator session, and Management Run Script transfers the encrypted bundle to the selected gateway. After a successful lease, the helper saves and verifies the Gaia `GatewayAccessTunnel` system-startup job. The job starts the installed connector as Gaia `admin` with its saved profile. [Deploy from a Check Point Management Server](../deployment/deployment-guide.md#deploy-from-a-check-point-management-server)

## 6. Remote access through a reverse proxy

> **Use one wildcard DNS record for the fleet.** Point `*.<suffix>` at the reverse proxy in the DNS used by operators and use a browser-trusted certificate covering the wildcard and portal address. The portal generates a hostname for each enrolled gateway. Verify that an operator workstation can resolve a generated name and open its Web UI before the rollout.

In remote mode the installer runs the HTTPS reverse proxy as a second container, `proxy` (nginx, host networking, TLS on port 443). It forwards every request to the portal on `127.0.0.1:PORTAL_PORT` and keeps the original `Host` header. It also supports WebSockets, overwrites `X-Forwarded-Proto` with `https` and appends the client address to `X-Forwarded-For`. Its log contains no query strings, cookies or `Authorization` headers. The configuration is in `proxy/`. The installer enables the container with `COMPOSE_PROFILES=proxy` in `.env`, so `docker compose up -d` starts it too.

Nginx receives only `PORTAL_PORT` and its proxy-specific settings. The installer keeps the port in `.env` and `portal.env` in sync. For manual port changes, set the same `PORTAL_PORT` in both files and apply the change with `docker compose up -d`.

On upgrade the installer updates the stock proxy environment block in `docker-compose.yml`. If your customized proxy service still imports `portal.env`, update it to pass only `PORTAL_PORT` and its own settings before recreating the proxy.

Set `PORTAL_PUBLIC_ORIGIN` in `portal.env` to your administrative HTTPS URL, such as `https://portal.example.com`. Gateway web UIs use separate hostnames on the same HTTPS port. Choose one hostname configuration in `portal.env`.

- **Explicit hostnames.** Set `GATEWAY_PUBLIC_HOSTS_FILE=/app/config/gateway-public-hosts.json` and create `config/gateway-public-hosts.json`. The container account (UID 10001) needs read access. Keys are gateway IDs, and values are DNS hostnames. Each gateway must have a different registrable domain from the portal and other gateways. For example, with `portal.example.com` as the administrative host:

  ```json
  {
    "gateway-a": "portal-ui.gateway-a.net",
    "gateway-b": "portal-ui.gateway-b.net"
  }
  ```

  Point each hostname to the reverse proxy. Assign a fresh hostname when replacing a gateway with a new device so the new device gets its own browser cookie storage. Restart the portal after changing the file. A gateway must have a mapping before it can open its web UI.
- **Wildcard hostnames.** Set `GATEWAY_PUBLIC_DOMAIN` to a suffix you control, or pass `--gateway-public-domain <suffix>` to the installer. When switching to wildcard mode, remove `GATEWAY_PUBLIC_HOSTS_FILE`. The suffix and each of its DNS parents must be public suffixes under the Public Suffix List, including its private section where applicable. This keeps browser cookies isolated across gateways. Keep the administrative hostname outside this suffix. The portal assigns names of the form `gw-<browserPort>-<32 hex digits>.<suffix>`. [Public Suffix List](https://publicsuffix.org/learn/)

Missing or invalid gateway hostname settings hide **Open web UI**. The administrative portal and browser SSH remain available. If the button appears and the browser reports `ERR_NAME_NOT_RESOLVED`, check that operator DNS resolves the generated hostname to the reverse proxy. On upgrade, the installer removes the legacy `gateway-browser-ports.service` redirect. Close any staff firewall rules for the old browser port range and reopen gateway web UIs from the portal.

**Certificate.** For the bundled proxy, `certs/portal.crt` holds the server certificate followed by intermediates, and `certs/portal.key` holds the private key. Use a single certificate covering the administrative hostname and the mapped gateway names, or the administrative hostname and `*.<suffix>` for wildcard mode. If neither file exists, the installer creates a self-signed certificate covering the administrative origin and any configured wildcard. Install a browser-trusted certificate covering the explicit hostnames when using the map. To replace the existing pair:

```sh
cd /opt/gateway-access
sudo cp /path/to/fullchain.pem certs/portal.crt
sudo cp /path/to/private-key.pem certs/portal.key
sudo chown root:root certs/portal.crt certs/portal.key
sudo chmod 644 certs/portal.crt && sudo chmod 600 certs/portal.key
sudo docker compose restart proxy
```

**Your own proxy.** To use an existing proxy, remove the `COMPOSE_PROFILES=proxy` line from `.env` and run `docker compose --profile proxy rm --stop --force proxy`. Configure the proxy to accept the administrative and gateway hostnames and forward their original `Host` header, including any explicit port. An explicit-hostname example with Caddy:

```caddyfile
portal.example.com, portal-ui.gateway-a.net, portal-ui.gateway-b.net {
    tls /etc/caddy/fullchain.pem /etc/caddy/private-key.pem
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Forwarded-Proto https
    }
}
```

In remote mode the portal refuses provisioning API calls that arrive through the proxy. Automation runs on the portal server against `http://localhost:8081` (`GATEWAY_API_PORT`).

## 7. Users, roles and access

| Role | Can do |
| --- | --- |
| **Administrator** | Everything: enrollment, users, API tokens, certificates, unregistering gateways, audit log |
| **Operator** | List and open the web UI and SSH terminal for gateways that match at least one direct or group access tag |

Use **Groups** to manage shared access:

1. Open **Groups → New group**. Enter the **Group name**, choose the **Group role**, and enter any shared **Access tags**. Click **Create group**.
2. Select a group. Use **Members → Add member** to add an existing user and **Remove** next to a member to remove them.
3. Use **Access tags → Add tags** or **Remove** next to a tag to change shared access. To update the group’s name or role, use **Save group settings**.

An **Administrator** group grants portal-wide administrator access to its members. An **Operator** group grants its tags for access to matching gateways. A user can join several groups and receives the tags from each group along with their direct tags. Role, membership, and tag changes take effect during active sessions. [Group API reference](../../README.md#group-access)

Use **Users → Add user** to create an account. Open **Users → Manage → Direct access tags** and use **Add access tags** or **Remove access tags** to change a user’s direct grants. Set an individual role under **Account role**. A direct Administrator role grants administrative access independently of group membership.

Use **Enrollment → Global bundle → Access tags** or **Enrollment → Gateway profiles → Access tags** to assign tags before enrollment. New gateways inherit those tags at registration. Open the gateway’s label on **Gateways** and select **Gateway access → Access tags** to see or edit the tags that control access now. Changes take effect immediately. Separate tags with commas and use the same spelling and case on the user or group and the gateway. An Operator needs at least one matching tag to access a gateway.

The read-only **Enrollment tags** field in **Manage gateway → Gateway access** shows the original tags from first registration. **None** means the gateway enrolled with zero tags. **Not recorded** indicates the portal has no enrollment snapshot, as with manual registrations and gateways enrolled before this feature. **Search gateways** matches current access tags and original enrollment tags without regard to case.

- Set `PORTAL_REQUIRE_MFA=true` (the installer default) so every user must set up two-step verification at first sign-in.
- If a user loses their device: **Users → Manage → Reset two-step verification**.
- If an account may be compromised: **Users → Manage → Sign out everywhere**, then **Disable user** or **Reset password**.
- Password changes, resets and account-wide or other-session sign-out cancel pending two-step sign-ins.
- Sessions end after 15 minutes without activity and 8 hours at most.
- Sign-in is throttled per user (10 failures) and per source address (30 failures) for 5 minutes.

## 8. Operations

### Automation (API tokens)

Create tokens in **Enrollment → API tokens**:

- Give each token a name, only the scopes it needs (`register`, `unregister` and/or `status` for provisioning; `gateways`, `profiles`, `enrollment`, `alerts`, `audit`, `tokens`, `users` and/or `groups` for managing the portal) and a validity period.
- The token is shown once. Store it in the team vault (HashiCorp Vault or Azure Key Vault), not in a file.
- Revoke unused tokens.
- Use the `gateways` and `users` scopes to add or remove individual access tags on gateways and users. Use a named token with the `groups` scope to manage groups, roles, shared tags and membership. Changes involving an Administrator group also require the `users` scope.
- Use the `profiles` scope to set tags on individual enrollment profiles or the `enrollment` scope to save a new global bundle with rollout tags. [Management API reference](../../README.md#manage-the-portal-with-the-api)
- Use the `bundles` scope to download individual bundles through the loopback API. The Check Point deployment helper uses an administrator session to download either bundle type from **Enrollment → Bundle files**.
- Treat a token with the `users` scope like an administrator account: it can create administrators. A `tokens` token can only create tokens with its own scopes or fewer, valid no longer than itself.

Example, with the token read from the vault into the shell session only:

```sh
read -rs GATEWAY_API_TOKEN && export GATEWAY_API_TOKEN
curl --fail -H "Authorization: Bearer $GATEWAY_API_TOKEN" -H 'Content-Type: application/json' \
     --data @new-gateway.json http://localhost:8081/api/gateways
curl --fail -X DELETE -H "Authorization: Bearer $GATEWAY_API_TOKEN" http://localhost:8081/api/gateways/lab
curl --fail -H "Authorization: Bearer $GATEWAY_API_TOKEN" http://localhost:8081/api/gateways/status   # scope status
curl --fail -X PATCH -H "Authorization: Bearer $GATEWAY_API_TOKEN" -H 'Content-Type: application/json' \
     --data '{"label":"Lab North"}' http://localhost:8081/api/gateways/lab                          # scope gateways
curl --fail -H "Authorization: Bearer $GATEWAY_API_TOKEN" 'http://localhost:8081/api/audit?event=portal_login' # scope audit
```

The API covers enrollment profiles and settings, global bundle creation and revocation, API tokens, users, groups, alerts, audit queries, and gateway management. Use the portal UI to issue individual enrollment tokens, list or delete saved bundle files, and manage gateway certificate trust. API changes appear in the **Audit log** with the token name as the user. [Management API reference](../../README.md#manage-the-portal-with-the-api)

### Gateway status

The first column, **Status**, has two icons for the connector and tunnel. Hover over them to see labels such as **Connector online**, **Last seen …**, **Tunnel up** or **Tunnel down** with its duration. When tunnel alerts are enabled, the tunnel icon turns red at the configured alert delay. Open the gateway’s label for detailed status in **Manage gateway**.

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
2. Copy the whole `data/` folder: `portal.sqlite3`, `portal.sqlite3-wal`, `portal.sqlite3-shm` and `enrollment.key` together. Also back up `config/` (including `enrollment-ca.key` if present), `certs/`, `portal.env` and `.env`.
3. `docker compose start`

Store the backup encrypted and with the same access restrictions as the live folder. Both the database and the key are needed to restore. To restore, put the folders back and rerun the installer to reset their ownership.

### Upgrade

1. Back up as above.
2. For a source installation, replace the program files with the complete release, including `lib/views/`. Keep `data/`, `config/`, `certs/`, `portal.env` and `.env`. Configure dedicated gateway hostnames and TLS coverage before restarting a remote installation. [Remote access setup](#6-remote-access-through-a-reverse-proxy)
3. Run `sudo python3 install-portal.py --yes` to rebuild from source with the latest base image or pull the configured registry image. When you use a pinned image, pass the new release digest with `--image`. The installer pulls the latest proxy image in remote mode, and database upgrades run automatically when the portal starts. [Prebuilt image from a registry](#prebuilt-image-from-a-registry)
4. Download the global bundle again so gateways get the latest connector scripts.

On upgrade, former Viewers become Operators and keep their tags and memberships. The migration adds existing unrestricted Operators to the `legacy-operator-access` group and tags existing gateway records to preserve their access. The migration uses an available suffix if the name is already in use. Set rollout tags on future enrollments and review the migrated group to narrow access where needed.

### Prebuilt image from a registry

Publish the portal image to a registry such as GitHub Container Registry (GHCR). Share `install-portal.py` and the image digest with your GitHub release.

1. On a build machine, open the source checkout. Sign in to the registry with `sudo docker login ghcr.io` and replace `your-org` with your lowercase GitHub owner name. Publish the release image.

   ```sh
   sudo python3 install-portal.py --publish-image ghcr.io/your-org/gateway-access-portal:1.5.0
   ```

   The command builds from the checkout, pushes the tag and prints the digest-pinned image reference.
2. On the portal server, save the release's `install-portal.py` in a dedicated install directory such as `/opt/gateway-access`. Sign in with `sudo docker login ghcr.io` if the package is private. From that directory, run the installer with the released image reference and your portal hostname.

   ```sh
   sudo python3 install-portal.py --image 'ghcr.io/your-org/gateway-access-portal@sha256:…' \
     --public-origin https://portal.example.com --yes
   ```

   The installer pulls the image and copies missing deployment files (`docker-compose.yml` and the nginx configuration for remote mode) into the install directory. It saves the selected digest as `PORTAL_IMAGE` in `.env` for later runs and `docker compose up -d`.
3. To upgrade, use the new release's installer and image digest in the same directory. To build from source, use a source checkout and run the installer with `--image local`.

Use an image built for the portal server's CPU architecture. The included HTTPS proxy also requires access to its container registry in remote mode.

### Gateway HTTPS certificates

The portal automatically trusts a gateway's self-signed certificate when it matches the fingerprint the gateway reported at enrollment. For other gateways, open **Manage gateway → HTTPS certificate** and compare the fingerprint with one read on the gateway console:

```sh
openssl s_client -connect 127.0.0.1:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

## 9. Settings reference (`portal.env`)

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORTAL_PORT` | `8080` | Portal listener on the host's `127.0.0.1` |
| `PORTAL_PUBLIC_ORIGIN` | unset | Administrative origin in remote mode behind the reverse proxy |
| `GATEWAY_PUBLIC_HOSTS_FILE` | unset | Path to the dedicated gateway hostname map inside the container |
| `GATEWAY_PUBLIC_DOMAIN` | unset | Public Suffix List suffix for generating gateway hostnames, used as an alternative to the hostname map |
| `GATEWAY_API_PORT` | unset | Loopback-only provisioning API (needed for automation in remote mode) |
| `PORTAL_REQUIRE_MFA` | `false` (installer: `true`) | Require two-step verification for everyone |
| `PORTAL_IDLE_TIMEOUT_MINUTES` | `15` | Inactivity sign-out (1–15) |
| `PORTAL_SESSION_HOURS` | `8` | Maximum session length (1–12) |
| `GATEWAY_MAX_TERMINALS`, `GATEWAY_MAX_TERMINALS_PER_USER` | `100`, `10` | Browser SSH sessions overall and per user |
| `GATEWAY_ADDRESS_PORT` | unset | Loopback listener for private gateway address reports |
| `GATEWAY_ENROLLMENT_DISABLED` | unset | `true` turns off the enrollment listener |
| `GATEWAY_REGISTRATION_CA_FILE` | unset | CA bundle for gateways registered through the provisioning API |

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
| Gateway web UI connection or certificate error | Check that the gateway hostname resolves to the proxy, TCP 443 is reachable, and the proxy certificate covers that name. |
| "Gateway web access unavailable" | Check that the gateway has a hostname assignment and that the hostname settings pass validation. Open the gateway from the portal. |
| Rerunning the bundle fails with "still connected with its previous key" (409) | The gateway lost its saved key while its old registration is still online. Stop the other connector (or wait for the old tunnel to drop), wait 2 minutes, run the bundle again. |
| Alerts do not arrive | **Alerts → Save and send test alert** shows the result per channel. `docker compose logs portal` shows `alert_delivery` errors with a code or HTTP status. |
| Gateway web UI answers 421 | The request used an obsolete or unrecognized hostname. Open the gateway from the portal again. |
| Browser shows "connection refused" for the portal URL | The proxy is not running: `docker compose ps` should list `gateway-portal-proxy`. Check `docker compose logs proxy`, that `certs/portal.crt` and `certs/portal.key` exist, and that nothing else uses port 443. In local mode there is no proxy; use `http://localhost:8080` on the server. |
| Installer: "Port 443 is already used by another program" | Another web server (for example nginx or Apache installed on the host) owns port 443. Remove its HTTPS site or stop it. |
