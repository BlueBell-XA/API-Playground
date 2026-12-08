'use strict';

const http = require('node:http');
const { randomBytes } = require('node:crypto');
const { mkdirSync, writeFileSync } = require('node:fs');
const { join } = require('node:path');
const { once } = require('node:events');
const express = require('express');
const RED = require('node-red');
const { apiHttpOptions, loadConfig } = require('./config');
const { createDispatcher } = require('./dispatcher');
const { flows } = require('./dashboard');
const { equal } = require('./http-utils');
const { management } = require('./management');
const { openStore } = require('./store');
const { version } = require('../package.json');

async function main() {
    process.umask(0o077);
    const config = loadConfig();
    config.dashboardToken = randomBytes(32).toString('hex');
    const store = openStore(config);
    store.recoverPending();
    store.prune(store.config());
    store.pruneAuth();
    const dispatcher = createDispatcher(store, config);
    const userDir = join(config.dataDir, 'node-red');
    mkdirSync(userDir, { recursive: true });
    const flow = flows();
    writeFileSync(join(userDir, 'flows.json'), JSON.stringify(flow));
    const app = express();
    app.disable('x-powered-by');
    app.set('query parser', 'simple');
    const admin = http.createServer(app);
    const api = http.createServer(apiHttpOptions);
    api.on('checkContinue', (req, res) => api.emit('request', req, res));
    api.maxConnections = config.concurrent * 4;
    admin.maxConnections = 128;
    const dashboardCookie = 'playground_dashboard';
    const dashboardToken = config.dashboardToken;
    const credentials = Buffer.from(config.adminUser + ':' + config.adminPassword).toString('base64');

    function basic(req) {
        const value = /^Basic ([A-Za-z0-9+/]+=*)$/i.exec(req.headers.authorization || '')?.[1];
        return Boolean(value && equal(value, credentials));
    }
    function sameOrigin(req) {
        if (req.headers['sec-fetch-site'] === 'cross-site') return false;
        const origin = req.headers.origin;
        if (!origin) return true;
        try { return ['http:', 'https:'].includes(new URL(origin).protocol) && new URL(origin).host === req.headers.host; } catch { return false; }
    }
    function dashboardAuth(req) {
        if (!sameOrigin(req)) return false;
        const cookie = (req.headers.cookie || '').split(';').map(item => item.trim()).find(item => item.startsWith(dashboardCookie + '='));
        return basic(req) || Boolean(cookie && equal(cookie.slice(dashboardCookie.length + 1), dashboardToken));
    }
    function challenge(res) {
        res.writeHead(401, {
            'www-authenticate': 'Basic realm="API Playground", charset="UTF-8"',
            'cache-control': 'no-store'
        }).end('Administrator authentication required');
    }

    app.get('/health', (req, res) => res.status(api.listening ? 200 : 503).json({ ready: api.listening }));
    app.use((req, res, next) => {
        if (!basic(req)) { challenge(res); return; }
        res.set('cache-control', 'no-store');
        res.set('x-content-type-options', 'nosniff');
        res.set('x-frame-options', 'DENY');
        if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method) && (!sameOrigin(req) || req.headers['x-playground-action'] !== '1')) {
            res.status(403).json({ error: 'Management action requires a same-origin request' });
            return;
        }
        if (req.path === '/dashboard' || req.path.startsWith('/dashboard/')) {
            res.cookie(dashboardCookie, dashboardToken, { httpOnly: true, sameSite: 'strict', path: '/dashboard', secure: Boolean(req.socket.encrypted) });
        }
        next();
    });
    app.get('/', (req, res) => res.redirect('/dashboard/overview'));
    management(app, store, dispatcher, config, version);
    RED.init(admin, {
        userDir, flowFile: 'flows.json', nodesDir: [join(__dirname, 'nodes'), join(__dirname, '..', 'node_modules')],
        httpAdminRoot: false, disableEditor: true, httpNodeRoot: '/', credentialSecret: config.credentialSecret,
        telemetryEnabled: false,
        editorTheme: { projects: { enabled: false }, telemetry: { enabled: false } },
        externalModules: { autoInstall: false, palette: { allowInstall: false, allowUpload: false } },
        functionGlobalContext: { playground: { server: api, dispatch: dispatcher.dispatch } },
        dashboard: { maxHttpBufferSize: 65536, ioMiddleware: (socket, next) => next(dashboardAuth(socket.request) ? undefined : new Error('Authentication required')) }
    });
    app.use('/', RED.httpNode);
    const ready = once(RED.events, 'flows:started', { signal: AbortSignal.timeout(25000) });
    await Promise.all([RED.start(), ready]);
    if (api.listenerCount('request') !== 1 || admin.listenerCount('upgrade') === 0 ||
        flow.some(node => node.type === 'ui-template' && !RED.nodes.getNode(node.id))) {
        throw new Error('Node-RED dispatcher or Dashboard flow failed to start');
    }

    // Engine.IO installs handlers directly on the HTTP server, ahead of Express middleware.
    // Wrap them after flow startup so an anonymous handshake never allocates a dashboard session.
    const socketPath = '/dashboard/socket.io';
    const requestHandlers = admin.listeners('request');
    const upgradeHandlers = admin.listeners('upgrade');
    admin.removeAllListeners('request');
    admin.removeAllListeners('upgrade');
    admin.on('request', (req, res) => {
        const socketRequest = (req.url || '').split('?')[0].startsWith(socketPath);
        if (socketRequest && !dashboardAuth(req)) { challenge(res); return; }
        for (const handler of requestHandlers) handler.call(admin, req, res);
    });
    admin.on('upgrade', (req, socket, head) => {
        if ((req.url || '').split('?')[0] !== socketPath + '/' || !dashboardAuth(req)) {
            socket.end('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
            return;
        }
        for (const handler of upgradeHandlers) handler.call(admin, req, socket, head);
    });

    await Promise.all([[api, config.apiPort], [admin, config.adminPort]].map(async ([server, port]) => {
        server.listen(port, '0.0.0.0');
        await once(server, 'listening');
    }));
    console.log('API Playground ready');
    const prune = setInterval(() => {
        try { store.prune(store.config()); } catch { console.error('History retention failed'); }
        try { store.pruneAuth(); } catch { console.error('Device credential cleanup failed'); }
    }, 60000);
    let stopping = false;
    async function stop() {
        if (stopping) return;
        stopping = true;
        clearInterval(prune);
        dispatcher.stop();
        const closed = [api, admin].map(server => new Promise(resolve => server.close(resolve)));
        const deadline = setTimeout(() => {
            api.closeAllConnections();
            admin.closeAllConnections();
        }, 5000);
        deadline.unref();
        await RED.stop();
        await Promise.all(closed);
        store.close();
        clearTimeout(deadline);
    }
    process.once('SIGTERM', () => stop().catch(() => process.exit(1)));
    process.once('SIGINT', () => stop().catch(() => process.exit(1)));
}

main().catch(error => {
    console.error('Startup failed: ' + error.message);
    process.exit(1);
});
