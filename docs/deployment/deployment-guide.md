# Gateway Access – Deployment team guide

This guide is for the team that deploys gateways and uses the portal to reach them. Portal installation and configuration are in the [administrator guide](../admin/admin-guide.md).

Gateway Access is a second, independent way into a gateway. The gateway keeps an outbound SSH tunnel to the company relay. Through the portal you can open the gateway's web UI or an SSH terminal, without inbound access to the site.

## 1. Sign in

1. Open the portal address you received from the portal administrators, for example `https://portal.example.com`.
2. Sign in with your portal username and password.
3. The first time, the portal may ask you to set up **two-step verification**:
   - Open **Account → Set up two-step verification**.
   - In Microsoft Authenticator (or another authenticator app), add an account and enter the setup key shown.
   - Type the 6-digit code to finish.

   From then on, every sign-in asks for a code from the app.
4. You are signed out after 15 minutes without activity and after 8 hours at most. Working in a gateway's web UI or SSH terminal counts as activity.

If you lose your phone, ask a portal administrator to reset your two-step verification. **Account** also lists your active sessions; use **Sign out other sessions** if you forgot to sign out somewhere.

## 2. Find and open a gateway

The **Gateways** page lists 50 gateways per page. Use **Search gateways** to find a gateway by label, ID, host name, IP address, enrollment tag or access tag. Search matches tags without regard to case.

An **Operator** can find and open a gateway when at least one tag from their account or any of their groups matches a gateway tag exactly, including case. **Administrators** can open any available gateway. If a gateway is missing from your list, ask your portal administrator to check your access tags or group membership.

| Button | What it does |
| --- | --- |
| **Open web UI** | Opens the gateway's web interface (for example the Gaia Portal) in a new tab. In remote mode it uses the gateway's dedicated HTTPS hostname. Sign in with the gateway's own credentials. |
| **Open SSH** | Opens a browser terminal in a new tab. The portal verifies the gateway’s registered SSH host key. |
| Label | Administrators can open **Manage gateway** to view **Enrollment tags** and edit current **Access tags** under **Gateway access**. They can also edit the label, check status and the HTTPS certificate, or unregister the gateway. Hover over the label to see the gateway ID. |

Browser SSH requires JavaScript. **Connect** becomes available after the terminal loads. Enter the gateway’s Linux username and password, then select **Connect**. The status changes to **Connected** when the shell is ready.

Hover over the connector and tunnel icons in the first column, **Status**, to read their labels.

| Status label | Meaning |
| --- | --- |
| **Connector online** | The gateway checked in within the last minute. |
| **Last seen … ago** | The tunnel is down or the gateway lost connectivity. |
| **Waiting for connector** | Enrolled, but no check-in since the portal last restarted. |
| **Enrollment pending** | Enrollment started but did not finish. Rerun the bundle on the gateway. |
| **Unregistered** | Access is revoked. |
| **Tunnel up** / **Tunnel down …** | Whether the relay holds the gateway's tunnel, and for how long it has been down. |

## 3. Before you deploy a gateway

For portal and relay host setup, follow the administrator guide. The installer applies permissions to validated files in `data/` and `config/` and checks relay SSH files without following symbolic links. Use the `tunnel` account for manual edits to relay key files. The bundled Nginx proxy receives only `PORTAL_PORT` and its own settings. [Administrator guide](../admin/admin-guide.md)

Check the following:

- [ ] **Bundle.** You have the enrollment bundle from the portal administrators (`automatic-enroll.sh` for the global rollout, or `<gateway>-enroll.sh` for a single gateway), and it hasn't expired. Global bundles are valid for 1–90 days.
- [ ] **Outbound access.** The gateway can reach:
  - the enrollment URL (HTTPS, for example `enroll.example.com:8443`);
  - the relay on SSH port 22.
- [ ] **Tools.** The gateway has `ssh`, `ssh-keygen`, `base64`, and `curl` (or `curl_cli` on Gaia).
- [ ] **Interface.** For the global bundle, the gateway has the identity interface the administrators chose (normally `Mgmt`) with an address.
- [ ] **Account.** You know which Linux account will run the tunnel. Always use the same account on that gateway; its keys are stored in that account's home directory.

**Handling the bundle.** A bundle contains an enrollment secret:

- Transfer it only over SCP/SFTP or an approved encrypted channel. Never use email, chat or USB sticks you don't control.
- Do not copy the `~/.gateway-access` or `~/.ssh/gateway-access-*` files from one gateway to another. Each gateway must create its own key.

## 4. Deploy a gateway

### Global bundle (most gateways)

1. Copy the bundle to the gateway:

   ```sh
   scp automatic-enroll.sh admin@<gateway>:~/
   ```

2. On the gateway, as the tunnel account, test one connection:

   ```sh
   sh ~/automatic-enroll.sh --once
   ```

   The script creates the gateway's own SSH key and device credential, reads its identity (for example MAC `00:1C:7F:CB:F4:60` gives a new gateway the ID `gw7fcbf460`), enrolls and opens the tunnel. Press Ctrl+C when you have checked step 3.
3. In the portal, search for the gateway ID or host name. Check for **Connector online** and **Tunnel up**. Open the web UI, then use **Open SSH** and confirm the terminal shows **Connected**.
4. Keep the tunnel running permanently (see [section 5](#5-keep-the-tunnel-running)).
5. Delete the bundle from the gateway once enrollment works:

   ```sh
   rm ~/automatic-enroll.sh
   ```

Rerunning a current bundle with the saved tunnel key and device credential keeps the same ID, ports and key, and replaces a connector still running from an earlier run. A freshly generated, valid global bundle adds its tags to the existing gateway’s **Access tags** when you rerun it. Keep the saved tunnel key and device credential in the tunnel account's home directory for recovery. [Re-enroll a gateway](#7-re-enroll-a-gateway)

### Individual bundle (one named gateway)

Same steps, with the gateway-specific file:

```sh
sh ~/<gateway>-enroll.sh --once
```

The gateway gets the ID the administrators defined in its profile.

### Deploy from a Check Point Management Server

Save the current global or individual bundle in **Enrollment → Bundle files**. Copy the [deployment script](../deploy-checkpoint-bundle.sh) to the Management Server and run it from an authorized Expert shell. Use the portal's administrative HTTPS URL, the exact saved filename and the target's Management object name or UID. The target needs established SIC and outbound access to the enrollment listener and SSH relay.

```sh
bash deploy-checkpoint-bundle.sh \
  --portal https://portal.example.com \
  --bundle automatic-enroll.sh \
  --target 'branch-lab-gateway'
```

For an individual deployment, change `--bundle` to the saved gateway-specific filename. The script prompts for the portal administrator password and two-step code when required. For unattended operation, supply an active administrator session with `--portal-cookies` and an existing Management login JSON file with `--management-session`. Use `--portal-ca` and `--management-ca` for private CAs. Use `--management-url` when the address in the Management login response differs from the HTTPS address on its certificate. Run `bash deploy-checkpoint-bundle.sh --help` for all options.

The [Check Point deployment capabilities](../../README.md#check-point-management-deployment) describe bundle delivery, target requirements, and the startup job.

After deployment, find the printed gateway ID in the portal and verify **Connector online** and **Tunnel up**. [Check Point Management API](https://sc1.checkpoint.com/documents/latest/APIs/index.html#cli/run-script~v2.2.1) · [Gaia Job Scheduler](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_Gaia_AdminGuide/Content/Topics-GAG/Job-Scheduler-Gaia-Clish.htm)

For a manual cron entry, see the [tunnel startup guide](../../cron.md).

## 5. Keep the tunnel running

The bundle installs everything under `~/.gateway-access/<id>/`. For the global bundle `<id>` is `automatic`; for an individual bundle it is the gateway ID. The tunnel must run at boot and restart if it stops.

On a Linux gateway with systemd, create `/etc/systemd/system/gateway-access.service`. Replace `gwtunnel` with the tunnel account and `automatic` with the install folder:

```ini
[Unit]
Description=Gateway Access tunnel
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
User=gwtunnel
ExecStart=/bin/sh /home/gwtunnel/.gateway-access/automatic/gateway-enrollment.sh enroll --once /home/gwtunnel/.gateway-access/automatic/enrollment.profile
Restart=always
RestartSec=10s

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now gateway-access.service
sudo journalctl -u gateway-access.service -f
```

On gateways without systemd, run the same `ExecStart` command with the platform's approved startup method. Ask the gateway platform team which one to use.

Check the tunnel after a reboot. The connector icon should show **Connector online** within about a minute.

To stop public-IP lookups (the connector asks ipify for the gateway's public address), set `GATEWAY_PUBLIC_IP_LOOKUP=off` for the service.

## 6. Revoke a gateway

Revoke a gateway when it is decommissioned, replaced, or may be compromised. Revoking:

- blocks portal access to the gateway immediately;
- closes open web and SSH sessions;
- removes the gateway's key from the relay;
- stops the tunnel at the gateway's next check, within about a minute.

From the gateway itself (no portal administrator rights needed):

```sh
sh ~/.gateway-access/<id>/gateway-enrollment.sh unregister ~/.gateway-access/<id>/enrollment.profile
```

Or ask a portal administrator to click the gateway's label, then **Unregister…**.

If the script says the portal could not finish relay key cleanup, run it again later. The gateway is already blocked.

When you decommission the hardware, also stop and disable the service, then remove `~/.gateway-access` and `~/.ssh/gateway-access-*` from the tunnel account.

## 7. Re-enroll a gateway

| Situation | What to do |
| --- | --- |
| The gateway was rebooted or lost connectivity | Nothing. The tunnel reconnects by itself. |
| The service was stopped | Start the service again, or rerun the bundle. |
| The gateway lost its tunnel key | If `~/.ssh/gateway-access-automatic.token` is still present and the identity and SSH host fingerprint are unchanged, stop the old connector and wait until the tunnel is down and at least two minutes have passed since its last lease. Rerun a current global bundle to keep the same ID and ports. |
| The gateway lost its device credential | Ask a portal administrator for an individual replacement bundle. |
| The gateway was revoked and should come back | Ask the portal administrators for a new individual bundle, or rerun a current global bundle when global re-enrollment is enabled and the gateway still has its saved device credential. |
| The gateway was replaced with new hardware | Enroll the new device as a new gateway, and ask the administrators to unregister and remove the old one. |

## 8. Troubleshooting

| Message on the gateway | Cause and fix |
| --- | --- |
| `Gateway enrollment could not reach the portal` | No route to the enrollment URL, a firewall block, or a proxy in the way. Test with `curl -v https://<enrollment-url>`. |
| `… (HTTP 401)` | Bundle expired, revoked or replaced. Ask for a current bundle. |
| `… (HTTP 403)`, "recovery requires the existing device credential" | The portal could not verify the saved device credential. Ask a portal administrator for an individual replacement bundle. |
| `… (HTTP 409)`, "identity settings changed" | The administrators changed the identity settings. Ask for a newly generated global bundle. |
| `… (HTTP 409)`, "key is already bound" | The gateway's key belongs to another enrollment. Don't copy keys between gateways; contact the administrators. |
| `… (HTTP 409)`, "still connected with its previous key" | Stop the old connector and wait until the tunnel is down and at least two minutes have passed since its last lease. Rerun a current bundle with the saved device credential. |
| `… (HTTP 410)` | The gateway was revoked. See [section 7](#7-re-enroll-a-gateway). |
| `REMOTE HOST IDENTIFICATION HAS CHANGED` right after enrollment | The relay address in the portal points to the gateway itself (for example `127.0.0.1`). Ask the administrators to set a relay address the gateways can reach. |
| `… (HTTP 502)` "Relay key installation failed" | Problem on the relay side. Report it to the portal administrators, then rerun. |
| `MAC address unavailable on Mgmt` / `IPv4 address unavailable` | The identity interface is missing or has no address. Fix the interface, or ask which interface to use. |
| `Gateway enrollment revoked or rejected` while running | The gateway was unregistered or its token was replaced. |

| Problem in the portal | What to check |
| --- | --- |
| **Open web UI** shows "Gateway HTTPS unavailable" | The connector is offline, or the gateway's HTTPS certificate changed. Ask an administrator to check **HTTPS certificate**. |
| **Open web UI** is unavailable after an upgrade | Open a fresh link from the portal. Ask an administrator to check the gateway's HTTPS hostname assignment if the portal still reports it unavailable. |
| The SSH tab opens but **Connect** stays disabled | Enable JavaScript for the portal and reload the SSH tab. If **Connect** stays disabled, ask a portal administrator to check that the terminal scripts load. |
| SSH says **SSH connection, credentials, or host key rejected** | Check the tunnel status and the gateway’s Linux username and password. If the gateway’s SSH host key changed, for example after a reinstall, ask an administrator to verify the change and re-enroll the gateway. |
| SSH shows **Disconnected** right after **Connect** | Close unused terminal tabs and check **Connector online** and **Tunnel up**. The default limit is 10 terminals per user. If the connection still fails, ask a portal administrator to check whether the reverse proxy allows WebSocket connections to the portal. |
| The gateway is missing from the list | Search by ID, host name, IP address or tag. If it is still missing, ask an administrator to confirm it is registered and your account has access. |
| The browser warns about the certificate | The portal uses a self-signed certificate until the administrators install their own. Check with them before accepting it. |
