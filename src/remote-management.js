'use strict';

const { HttpError } = require('./http-utils');

const states = ['queued', 'dispatched', 'acknowledged', 'completed', 'failed', 'expired'];
const terminal = state => states.indexOf(state) >= 3;
const actions = new Set([
    'gateway.status', 'gateway.diagnostics', 'gateway.inventory', 'gateway.configuration', 'gateway.firmware',
    'gateway.configure', 'gateway.restart', 'sensor.configure', 'sensor.measurement', 'sensor.diagnostics',
    'sensor.information', 'sensor.configuration'
]);
const maximum32 = 0xffffffff;
const maximum64 = 0xffffffffffffffffn;
const lifetime = 7 * 86400;
const zero = '0000000000000000';
const hex = (value, count) => typeof value === 'string' && value.length === count && !/[^0-9a-f]/.test(value);
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const integer = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
const decimal64 = value => typeof value === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(value) && BigInt(value) <= maximum64;
const check = (condition, message, status = 400) => { if (!condition) throw new HttpError(status, message); };
const keys = (value, allowed) => object(value) && Object.keys(value).every(key => allowed.includes(key));

function canonical(value) {
    if (Array.isArray(value)) return value.map(canonical);
    if (!object(value)) return value;
    return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]));
}

function configuration(type, input) {
    if (type === 'gateway.configure') {
        const flags = ['sound_startup', 'sound_button', 'sound_alerts'];
        check(keys(input, ['metrics_interval_s', ...flags]) && integer(input.metrics_interval_s, 60, 3600) &&
            flags.every(key => typeof input[key] === 'boolean'), 'Invalid Gateway settings');
        return canonical(input);
    }
    check(keys(input, ['interval_s', 'threshold', 'settings']) && integer(input.interval_s, 10, 86400),
        'Invalid reporting interval or sensor settings');
    const result = { interval_s: input.interval_s };
    const signed = value => integer(value, -2147483648, 2147483647);
    if (input.threshold !== undefined) {
        const { threshold } = input;
        check(keys(threshold, ['field', 'low', 'high']) && integer(threshold.field, 1, 255) &&
            signed(threshold.low) && signed(threshold.high) && threshold.low <= threshold.high, 'Invalid sensor threshold');
        result.threshold = canonical(threshold);
    }
    if (input.settings !== undefined) {
        check(Array.isArray(input.settings) && input.settings.length <= 2, 'At most two sensor settings are allowed');
        let previous = 0;
        result.settings = input.settings.map(setting => {
            check(keys(setting, ['id', 'value']) && integer(setting.id, previous + 1, 255) &&
                signed(setting.value), 'Sensor settings must have increasing IDs and signed values');
            previous = setting.id;
            return canonical(setting);
        });
        if (!result.settings.length) delete result.settings;
    }
    return result;
}

function install(db) {
    db.exec(`
        CREATE TABLE IF NOT EXISTS remote_switch (id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL);
        INSERT OR IGNORE INTO remote_switch VALUES(1,0);
        CREATE TABLE IF NOT EXISTS remote_firmware (gateway TEXT PRIMARY KEY, version TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS remote_gateways (
            gateway TEXT PRIMARY KEY, issued TEXT NOT NULL, accepted TEXT NOT NULL, ready INTEGER NOT NULL,
            requested INTEGER NOT NULL, applied INTEGER NOT NULL, config_error TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS remote_commands (
            gateway TEXT NOT NULL, id TEXT NOT NULL, command TEXT NOT NULL, created INTEGER NOT NULL,
            expires INTEGER NOT NULL, state TEXT NOT NULL, report TEXT, target TEXT NOT NULL,
            generation INTEGER NOT NULL, revision INTEGER NOT NULL,
            PRIMARY KEY(gateway,id));
        CREATE INDEX IF NOT EXISTS remote_commands_target ON remote_commands(gateway,target,generation,revision DESC,id DESC);
        CREATE TABLE IF NOT EXISTS remote_inventory (
            gateway TEXT NOT NULL, device TEXT NOT NULL, generation INTEGER NOT NULL,
            requested INTEGER NOT NULL, applied INTEGER NOT NULL, interval INTEGER,
            PRIMARY KEY(gateway, device, generation));
        CREATE TABLE IF NOT EXISTS remote_metrics (
            gateway TEXT NOT NULL, id TEXT NOT NULL, sample TEXT NOT NULL, received INTEGER NOT NULL,
            PRIMARY KEY(gateway,id));
        CREATE TABLE IF NOT EXISTS remote_fault_events (
            gateway TEXT NOT NULL, id TEXT NOT NULL, sensor TEXT NOT NULL, code INTEGER NOT NULL,
            state INTEGER NOT NULL, sample TEXT NOT NULL, received INTEGER NOT NULL,
            PRIMARY KEY(gateway,id));
        CREATE INDEX IF NOT EXISTS remote_faults_source ON remote_fault_events(gateway,sensor,code);
        CREATE TABLE IF NOT EXISTS remote_fault_state (
            gateway TEXT PRIMARY KEY, watermark INTEGER NOT NULL, sample TEXT NOT NULL, received INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS remote_faults_gateway ON remote_fault_events(gateway);`);
}

function createRemoteManagement({ get, all, run, factory, approved, now = () => Math.floor(Date.now() / 1000) }) {
    function authorise(gateway) {
        check(hex(gateway, 64) && approved(gateway), 'Gateway is not authorised', 403);
    }
    const enabled = () => Boolean(get('SELECT enabled FROM remote_switch WHERE id=1').enabled);
    const setEnabled = value => {
        check(typeof value === 'boolean', 'Enabled must be Boolean');
        run('UPDATE remote_switch SET enabled=? WHERE id=1', Number(value));
        return { enabled: value };
    };
    const firmwareFor = gateway => get('SELECT version FROM remote_firmware WHERE gateway=?', gateway)?.version ?? null;
    function setFirmware(gateway, version) {
        authorise(gateway);
        check(version === null || (typeof version === 'string' &&
            /^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$/.test(version) &&
            version.split('.').every(part => Number(part) <= 65535)), 'Use a stable Gateway firmware version or clear the assignment');
        if (version === null) run('DELETE FROM remote_firmware WHERE gateway=?', gateway);
        else run('INSERT INTO remote_firmware VALUES(?,?) ON CONFLICT(gateway) DO UPDATE SET version=excluded.version', gateway, version);
        return { firmware_version: version };
    }
    const stateFor = gateway => get('SELECT * FROM remote_gateways WHERE gateway=?', gateway);
    const inventoryFor = (gateway, device, generation) => get(
        'SELECT requested,applied,interval FROM remote_inventory WHERE gateway=? AND device=? AND generation=?',
        gateway, device, generation);

    function enqueue(gateway, input) {
        authorise(gateway);
        check(enabled(), 'Enable remote management first', 409);
        check(keys(input, ['type', 'target', 'arguments', 'version', 'expires_utc']) && actions.has(input.type),
            'Unsupported remote command');
        const gatewayState = stateFor(gateway);
        check(gatewayState, 'Gateway has not advertised management version 1', 409);
        const current = now();
        const expires = input.expires_utc ?? current + 3600;
        check(integer(expires, current + 1, Math.min(maximum32, current + lifetime)), 'Invalid command expiry');

        const { type } = input;
        let device = '', generation = 0;
        const parameters = { expires_utc: expires };
        if (type.startsWith('sensor.')) {
            const target = input.target;
            check(keys(target, ['device', 'generation']) && hex(target.device, 12) &&
                integer(target.generation, 1, maximum32), 'Invalid sensor target');
            const sensor = factory(target.device);
            check(sensor?.gateway === gateway && sensor?.generation === target.generation &&
                sensor.status === 'authorised' &&
                get('SELECT 1 AS active FROM registrations WHERE gateway=? AND device=? AND generation=?',
                    gateway, target.device, target.generation), 'Sensor registration is not active on this Gateway', 409);
            device = target.device;
            generation = target.generation;
            parameters.target = { device, generation };
        } else check(input.target === undefined, 'Gateway commands have no sensor target');

        let revision = 0;
        if (type.endsWith('.configure')) {
            const settings = configuration(type, input.arguments);
            const prior = get(`SELECT revision,command FROM remote_commands
                WHERE gateway=? AND target=? AND generation=? AND revision>0 ORDER BY revision DESC,id DESC LIMIT 1`,
                gateway, device, generation);
            const observed = device ? inventoryFor(gateway, device, generation) : gatewayState;
            const requested = Math.max(prior?.revision ?? 0, observed?.requested ?? 0, observed?.applied ?? 0);
            revision = input.version ?? requested + 1;
            check(integer(revision, Math.max(1, requested), maximum32), 'Configuration revision is stale or exhausted', 409);
            if (revision === requested && device) {
                const previous = prior && JSON.parse(prior.command).parameters.arguments;
                if (previous) delete previous.version;
                check(prior?.revision === revision && JSON.stringify(canonical(previous)) === JSON.stringify(canonical(settings)),
                    'This sensor revision already identifies different settings', 409);
            }
            parameters.arguments = device ? { version: revision, ...settings } : settings;
            if (!device) parameters.version = revision;
        } else {
            check(input.version === undefined, 'This command has no configuration revision');
            if (type === 'gateway.inventory') {
                check(keys(input.arguments, ['slot']) && integer(input.arguments.slot, 0, 15), 'Inventory slot must be 0–15');
                parameters.arguments = { slot: input.arguments.slot };
            } else check(input.arguments === undefined || (keys(input.arguments, []) && !Object.keys(input.arguments).length),
                'This command takes no arguments');
        }

        check(get(`SELECT count(*) AS count FROM remote_commands WHERE gateway=? AND
            state IN ('queued','dispatched','acknowledged') AND (expires>=? OR id>?)`,
            gateway, current, gatewayState.accepted).count < 128, 'Remote command queue full', 503);
        const next = BigInt('0x' + (gatewayState.accepted > gatewayState.issued ? gatewayState.accepted : gatewayState.issued)) + 1n;
        check(next <= maximum64, 'Gateway command sequence exhausted', 409);
        const id = next.toString(16).padStart(16, '0');
        const command = { id, type, parameters };
        run(`INSERT INTO remote_commands (gateway,id,command,created,expires,state,target,generation,revision)
            VALUES(?,?,?,?,?,'queued',?,?,?)`, gateway, id, JSON.stringify(command), current, expires, device, generation, revision);
        run('UPDATE remote_gateways SET issued=? WHERE gateway=?', id, gateway);
        return { ...command, state: 'queued' };
    }

    function receipts(gateway, batch, terminalOnly = false) {
        check(Array.isArray(batch) && batch.length <= 4, 'Invalid command result batch');
        const ids = new Set();
        return batch.flatMap(payload => {
            check(object(payload) && hex(payload.id, 16) && payload.id !== zero && !ids.has(payload.id) &&
                states.includes(payload.state) && (!terminalOnly || terminal(payload.state)) &&
                typeof payload.error === 'string' && /^[a-z_]{1,40}$/.test(payload.error) &&
                integer(payload.attempts, 0, 255) && integer(payload.phases, 0, 126) &&
                Object.hasOwn(payload, 'result'), 'Invalid command result');
            ids.add(payload.id);
            const { id, state, error, attempts, phases, result } = payload;
            const row = get('SELECT state,report,target FROM remote_commands WHERE gateway=? AND id=?', gateway, id);
            if (!row) return [];
            check(result === null || (row.target ? typeof result === 'string' && /^(?:[0-9a-f]{2}){1,27}$/.test(result) :
                object(result) && JSON.stringify(result).length <= 512), 'Invalid command result data');
            const report = JSON.stringify({ id, state, error, attempts, phases, result: canonical(result) });
            if (terminal(row.state)) return row.report === report ? [{ id, state }] : [];
            if (states.indexOf(state) < states.indexOf(row.state)) return [];
            if (!terminal(state) && row.report) {
                const previous = JSON.parse(row.report);
                if (attempts < previous.attempts || (phases & previous.phases) !== previous.phases) return [];
            }
            run('UPDATE remote_commands SET state=?,report=? WHERE gateway=? AND id=?', state, report, gateway, id);
            return terminal(state) ? [{ id, state }] : [];
        });
    }

    function heartbeat(gateway, input) {
        authorise(gateway);
        const firmware = firmwareFor(gateway);
        const desired = firmware ? { desired_state: { firmware_version: firmware } } : {};
        const status = input.management;
        if (!enabled() || status?.version !== 1) return desired;
        check(typeof status.storage_ready === 'boolean' && hex(status.accepted_through, 16) &&
            integer(status.requested_version, 0, maximum32) && integer(status.applied_version, 0, maximum32) &&
            typeof status.config_error === 'string' && /^[a-z_]{1,40}$/.test(status.config_error), 'Invalid Gateway management state');
        run(`INSERT INTO remote_gateways VALUES(?,?,?,?,?,?,?) ON CONFLICT(gateway) DO UPDATE SET
            accepted=max(accepted,excluded.accepted), ready=excluded.ready, requested=excluded.requested,
            applied=excluded.applied, config_error=excluded.config_error`, gateway, zero, status.accepted_through,
            Number(status.storage_ready), status.requested_version, status.applied_version, status.config_error);
        const inventory = input.sensor_sync?.inventory;
        if (inventory && hex(inventory.device, 12) && integer(inventory.generation, 1, maximum32) &&
            integer(inventory.management_requested_version, 0, maximum32) &&
            integer(inventory.management_applied_version, 0, maximum32)) {
            const interval = inventory.management_applied_interval_s;
            run(`INSERT INTO remote_inventory VALUES(?,?,?,?,?,?) ON CONFLICT(gateway,device,generation) DO UPDATE SET
                requested=excluded.requested, applied=excluded.applied, interval=excluded.interval`,
                gateway, inventory.device, inventory.generation, inventory.management_requested_version,
                inventory.management_applied_version, integer(interval, 10, 86400) ? interval : null);
        }
        const confirmed = receipts(gateway, input.command_results ?? []);
        const accepted = stateFor(gateway).accepted;
        const commands = status.storage_ready ? all(`SELECT command FROM remote_commands WHERE gateway=? AND id>?
            AND state IN ('queued','dispatched','acknowledged') ORDER BY id LIMIT 16`, gateway, accepted)
            .map(row => JSON.parse(row.command)) : [];
        return { ...desired, management: { version: 1, result_upload: true, receipts: confirmed }, commands };
    }

    function results(gateway, input) {
        authorise(gateway);
        check(enabled(), 'Remote management is disabled', 409);
        check(input.version === 1, 'Unsupported command result version');
        return { version: 1, receipts: receipts(gateway, input.command_results, true) };
    }

    function telemetry(gateway, input) {
        authorise(gateway);
        check(enabled(), 'Remote management is disabled', 409);
        const sample = input.gateway;
        check(input.version === 1 && Array.isArray(input.records) && input.records.length === 0 && object(sample) &&
            typeof sample.id === 'string' && /^[0-9a-f]{16}-[0-9a-f]{8}$/.test(sample.id), 'Invalid Gateway telemetry envelope');
        const numeric = ['faults','radio_errors','operational_lost','heap_free','heap_min','internal_heap_min',
            'internal_largest','cell_stack_min','lora_stack_min','ui_stack_min'];
        check(numeric.every(key => integer(sample[key], 0, maximum32)) &&
            integer(sample.uptime_s, 0, Number.MAX_SAFE_INTEGER) && integer(sample.clock_source, 0, 3) &&
            (sample.observed_utc === null || integer(sample.observed_utc, 1, maximum32)) &&
            typeof sample.ppp === 'boolean' && typeof sample.radio === 'boolean' &&
            (sample.external_power === null || typeof sample.external_power === 'boolean') &&
            (sample.signal_dbm === null || integer(sample.signal_dbm, -32768, 32767)) &&
            integer(sample.sensors, 0, 16) && integer(sample.recent, 0, sample.sensors) &&
            input.data_loss_total === sample.lost &&
            (sample.pending === null ? sample.lost === null : integer(sample.pending, 0, 1024) && decimal64(sample.lost)),
            'Invalid Gateway telemetry sample');
        const data = JSON.stringify(canonical(sample));
        check(data.length <= 2048, 'Gateway telemetry sample too large');
        const previous = get('SELECT sample FROM remote_metrics WHERE gateway=? AND id=?', gateway, sample.id);
        check(!previous || previous.sample === data, 'Gateway telemetry receipt conflict', 409);
        if (!previous) {
            check(get('SELECT count(*) AS count FROM remote_metrics').count < 100000, 'Gateway telemetry capacity reached', 503);
            run('INSERT INTO remote_metrics VALUES(?,?,?,?)', gateway, sample.id, data, now());
        }
        return { gateway_receipt: sample.id };
    }

    const faultId = id => typeof id === 'string' && /^[0-9a-f]{16}-[0-9a-f]{8}$/.test(id);
    const validFault = input => {
        const isSensor = integer(input.code, 100, 103);
        return hex(input.sensor, 16) && (isSensor || integer(input.code, 1, 18)) &&
            (isSensor ? input.sensor !== zero : input.sensor === zero) &&
            integer(input.severity, 1, 4) && typeof input.description === 'string' &&
            /^[A-Za-z0-9 ,./()-]{1,96}$/.test(input.description);
    };

    function faultEvent(gateway, input) {
        authorise(gateway);
        const fields = ['kind', 'id', 'sensor', 'code', 'state', 'severity', 'description', 'occurrences',
            'utc', 'uptime_s', 'detail', 'lost'];
        check(keys(input, fields) && input.kind === 'fault' && faultId(input.id) && validFault(input) &&
            integer(input.state, 1, 4) && ([16, 18].includes(input.code) ? input.state === 3 : input.state !== 3) &&
            integer(input.occurrences, input.state === 3 ? 0 : 1, 65535) &&
            integer(input.utc, 0, maximum32) && integer(input.uptime_s, 0, maximum32) &&
            integer(input.detail, -2147483648, 2147483647) && integer(input.lost, 0, maximum32),
            'Invalid Gateway fault event');
        const sample = JSON.stringify(canonical(input));
        const previous = get('SELECT sample FROM remote_fault_events WHERE gateway=? AND id=?', gateway, input.id);
        check(!previous || previous.sample === sample, 'Gateway fault receipt conflict', 409);
        if (!previous) {
            check(get('SELECT count(*) AS count FROM remote_fault_events').count < 100000,
                'Gateway fault event capacity reached', 503);
            run('INSERT INTO remote_fault_events VALUES(?,?,?,?,?,?,?)', gateway, input.id, input.sensor,
                input.code, input.state, sample, now());
        }
        return { gateway_receipt: input.id };
    }

    const faultKey = fault => fault.sensor + ':' + fault.code;

    function faultState(gateway, input) {
        authorise(gateway);
        check(keys(input, ['kind', 'id', 'lost', 'active']) && input.kind === 'fault_state' && faultId(input.id) &&
            integer(input.lost, 0, maximum32) && Array.isArray(input.active) && input.active.length <= 33,
            'Invalid Gateway fault state');
        const seen = new Set();
        for (const fault of input.active) {
            check(keys(fault, ['sensor', 'code', 'severity', 'description', 'occurrences']) && validFault(fault) &&
                ![16, 18].includes(fault.code) && integer(fault.occurrences, 1, 65535) && !seen.has(faultKey(fault)),
                'Invalid or duplicate active fault');
            seen.add(faultKey(fault));
        }
        const anchor = get('SELECT rowid FROM remote_fault_events WHERE gateway=? AND id=?', gateway, input.id);
        check(anchor, 'Missing Gateway fault state watermark', 409);
        const sample = JSON.stringify(canonical(input));
        const previous = get('SELECT watermark,sample FROM remote_fault_state WHERE gateway=?', gateway);
        check(previous?.watermark !== anchor.rowid || previous.sample === sample, 'Gateway fault state receipt conflict', 409);
        if (!previous || anchor.rowid > previous.watermark) {
            run(`INSERT INTO remote_fault_state VALUES(?,?,?,?) ON CONFLICT(gateway)
                DO UPDATE SET watermark=excluded.watermark,sample=excluded.sample,received=excluded.received`,
                gateway, anchor.rowid, sample, now());
        }
        return { gateway_receipt: input.id };
    }

    function diagnostics(gateway) {
        const samples = rows => rows.map(row => ({ received: row.received, ...JSON.parse(row.sample) }));
        const checkpoint = get('SELECT watermark,sample,received FROM remote_fault_state WHERE gateway=?', gateway);
        const active = new Map();
        if (checkpoint) {
            const state = JSON.parse(checkpoint.sample);
            for (const fault of state.active) {
                const key = faultKey(fault);
                active.set(key, { ...fault, state: 1, id: state.id + ':' + key, received: checkpoint.received });
            }
        }
        const changes = samples(all(`SELECT e.received,e.sample FROM remote_fault_events e WHERE e.gateway=?
            AND e.rowid>? AND e.state<>3 AND e.rowid=(SELECT max(c.rowid) FROM remote_fault_events c
                WHERE c.gateway=e.gateway AND c.sensor=e.sensor AND c.code=e.code)
            ORDER BY e.rowid`, gateway, checkpoint?.watermark ?? 0));
        for (const fault of changes) {
            const key = faultKey(fault);
            if (fault.state === 1) active.set(key, fault);
            else active.delete(key);
        }
        return {
            active: Array.from(active.values()).sort((a, b) => b.received - a.received).slice(0, 64),
            recent: samples(all(`SELECT received,sample FROM remote_fault_events WHERE gateway=?
                ORDER BY rowid DESC LIMIT 50`, gateway))
        };
    }

    function confirmedSensorSettings(gateway, device, generation, applied) {
        if (!applied) return null;
        const version = applied.toString(16).padStart(8, '0');
        const row = get(`SELECT command, json_extract(report, '$.result') AS result FROM remote_commands
            WHERE gateway=? AND target=? AND generation=? AND state='completed' AND json_extract(report, '$.error')='none'
            AND ((revision=? AND json_extract(report, '$.result')=?)
                OR (json_extract(command, '$.type')='sensor.configuration' AND substr(json_extract(report, '$.result'),1,8)=?))
            ORDER BY id DESC LIMIT 1`, gateway, device, generation, applied, version, version);
        if (!row) return null;
        const command = JSON.parse(row.command);
        if (command.type === 'sensor.configure') {
            const { version: confirmed, ...settings } = command.parameters.arguments;
            return confirmed === applied ? settings : null;
        }
        // V2 configuration uses a big-endian header, optional threshold and sorted product settings.
        const bytes = Buffer.from(row.result, 'hex');
        if (![17, 22, 27].includes(bytes.length)) return null;
        const interval = bytes.readUInt32BE(4);
        const field = bytes[8], low = bytes.readInt32BE(9), high = bytes.readInt32BE(13);
        if (!integer(interval, 10, 86400) || (field ? low > high : low !== 0 || high !== 0)) return null;
        const settings = [];
        for (let offset = 17, previous = 0; offset < bytes.length; offset += 5) {
            const id = bytes[offset];
            if (id <= previous) return null;
            settings.push({ id, value: bytes.readInt32BE(offset + 1) });
            previous = id;
        }
        return { interval_s: interval, ...(field ? { threshold: { field, low, high } } : {}), settings };
    }

    function view(gateway) {
        authorise(gateway);
        const status = stateFor(gateway);
        const requestedVersion = (device, generation, observed) => {
            const latest = get(`SELECT max(revision) AS revision FROM remote_commands
                WHERE gateway=? AND target=? AND generation=? AND revision>0`, gateway, device, generation);
            return Math.max(latest.revision ?? 0, observed?.requested ?? 0, observed?.applied ?? 0);
        };
        // A sleeping sensor may have a pending revision before its first management inventory report.
        const inventory = all('SELECT device,generation FROM registrations WHERE gateway=? ORDER BY device,generation DESC', gateway)
            .filter(({ device, generation }) => {
                const sensor = factory(device);
                return sensor?.gateway === gateway && sensor.generation === generation && sensor.status === 'authorised';
            })
            .map(({ device, generation }) => {
                const observed = inventoryFor(gateway, device, generation);
                const applied = observed?.applied ?? 0;
                return { device, generation, requested: requestedVersion(device, generation, observed),
                    applied, interval: observed?.interval ?? null,
                    configuration: confirmedSensorSettings(gateway, device, generation, applied) };
            });
        return { enabled: enabled(), gateway: status ? { ...status, requested: requestedVersion('', 0, status) } : null,
            firmware_version: firmwareFor(gateway), inventory, diagnostics: diagnostics(gateway),
            commands: all(`SELECT command,report,created,state FROM remote_commands WHERE gateway=? AND (
                id IN (SELECT id FROM remote_commands WHERE gateway=? ORDER BY id DESC LIMIT 100)
                OR (state IN ('queued','dispatched','acknowledged') AND (expires>=? OR id>?)))
                ORDER BY id DESC`, gateway, gateway, now(), status?.accepted ?? zero)
                .map(row => ({ ...JSON.parse(row.command), created: row.created, state: row.state, report: JSON.parse(row.report) })),
            metrics: all('SELECT received,sample FROM remote_metrics WHERE gateway=? ORDER BY rowid DESC LIMIT 24', gateway)
                .map(row => ({ received: row.received, ...JSON.parse(row.sample) })) };
    }

    return { enabled, setEnabled, setFirmware, enqueue, heartbeat, results, telemetry, faultEvent, faultState, view };
}

module.exports = { install, createRemoteManagement };
