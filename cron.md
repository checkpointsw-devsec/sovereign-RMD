# Gateway tunnel startup

## Check Point Gaia managed by a Management Server

From Expert mode on the Management Server, run the deployment helper with a saved global or individual enrollment bundle and one gateway with established SIC. The helper downloads the bundle through a portal administrator session, transfers it encrypted via Management Run Script, and starts the connector as Gaia `admin`. [Deployment guide](docs/deployment/deployment-guide.md#deploy-from-a-check-point-management-server)

```bash
bash docs/deploy-checkpoint-bundle.sh \
  --portal https://portal.example.com \
  --bundle automatic-enroll.sh \
  --target gw-branch-01
```

After the gateway confirms a lease, the helper saves the `GatewayAccessTunnel` job with `system-startup` recurrence. The job starts the installed connector with its saved profile. Check the job in Gaia Scheduled Jobs, or run these commands from Expert mode on the gateway.

```sh
clish -c 'show cron job GatewayAccessTunnel command'
clish -c 'show cron job GatewayAccessTunnel recurrence'
```

## Manual cron

Run the enrollment bundle once as the gateway’s tunnel account, then use that same account’s crontab to launch the installed connector. If the initial test tunnel is still running, stop it with Ctrl+C before enabling cron. [Deployment guide](docs/deployment/deployment-guide.md#5-keep-the-tunnel-running)

If the gateway has cron and `flock`, open `crontab -e` as the tunnel account and add this single line. For an individual enrollment bundle, replace `automatic` with the gateway ID.

```cron
* * * * * dir="$HOME/.gateway-access/automatic"; PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin flock -n "$dir/cron.lock" /bin/sh "$dir/gateway-enrollment.sh" enroll --once "$dir/enrollment.profile" >> "$dir/connector.log" 2>&1
```

`--once` keeps the connector running for the life of the tunnel. `flock -n` skips each scheduled launch while it’s running, so cron can restart it on the next minute after it exits. Without the lock, a new launch can replace the active connector and interrupt the tunnel.

## Verify the gateway after startup

After enabling the job and again after a reboot, sign in to the portal and find the gateway in **Gateways**. Check **Connector online** and **Tunnel up** in the **Status** column.

If either status stays down after boot, check `connector.log` for manual cron or verify the saved command and recurrence in Gaia Scheduled Jobs. For an initial Check Point deployment failure, use the task IDs and any gateway log path printed by the deployment helper. [Gateway status and troubleshooting](docs/deployment/deployment-guide.md#8-troubleshooting)
