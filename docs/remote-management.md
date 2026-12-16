# Smarta Gateway remote management

On the Sensors dashboard, enable the sensor service and then remote
management. Choose an approved Gateway that has advertised management version 1.
The portal assigns command IDs and configuration revisions. A sensor command
requires an authorised registration for the selected Gateway and generation.
Sensor firmware validates product thresholds and settings before applying them.

Use the command list to correlate the Gateway-assigned phases and confirmed
results. The requested configuration revision can advance while a sensor is
asleep. A terminal successful result or an authenticated applied-version report
is the evidence of application.

When the sensor service owns heartbeat, use **Gateway OTA version** to
assign an existing stable release to an individual Gateway. The existing
metadata, chunk and status routes continue to serve the release.

The authenticated Gateway API extends heartbeat and adds
`POST /api/command-results`. The existing `POST /api/telemetry` accepts Gateway
samples as well as its independent sensor record batches. Terminal results
and operational samples receive exact receipts after SQLite commits.
Replays keep the original payload and state, and conflicting retries cannot
replace stored results. Disabling management stops the heartbeat opt-in.

Keep `sensors.sqlite` with the service data during backup and restore. A
consistent backup must include committed WAL contents or use a SQLite snapshot.
The file holds sensor credentials and command sequence state, and must remain
private. A dashboard settings export does not contain this database. The
management tables are additive and stay intact if the previous portal image
is restored.

Compatible Gateway firmware documents the wire fields and replay rules in
its remote management contract.

## Software qualification

Run `npm test` and the dashboard browser tests. To include the real Gateway
and radar services in the wire test, build the Gateway native fixture with
`tools/test_native.py --sanitizers --radar PATH`. Pass a JSON command array
that launches the resulting management executable in
`SMARTA_PORTAL_WIRE_RUNNER`, set `SMARTA_PORTAL_RADAR_WIRE=1`, and rerun
`npm test`. This test simulates the radio link and does not use the deployed
portal or bench devices.
