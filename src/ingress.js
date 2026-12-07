'use strict';

const http = require('node:http');
const { apiHttpOptions } = require('./config');
const { parseTarget } = require('./http-utils');

const hopByHop = ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade'];

function filtered(headers) {
    const forbidden = new Set([...hopByHop, ...(headers.connection || '').toLowerCase().split(',').map(name => name.trim())]);
    return Object.fromEntries(Object.entries(headers).filter(([name]) => !forbidden.has(name)));
}

function proxy(req, res) {
    if (!parseTarget(req.url)) {
        res.writeHead(404, { 'cache-control': 'no-store', connection: 'close' }).end();
        return;
    }
    const requestHeaders = { ...filtered(req.headers), host: 'app:8080' };
    if (req.headers['transfer-encoding']) requestHeaders['transfer-encoding'] = 'chunked';
    if (req.headers['content-length']) requestHeaders['content-length'] = req.headers['content-length'];
    const origin = http.request({
        hostname: 'app', port: 8080, method: req.method, path: req.url,
        headers: requestHeaders, timeout: 135000, agent: false
    }, upstream => {
        const headers = filtered(upstream.headers);
        if (!req.complete) {
            req.unpipe(origin);
            headers.connection = 'close';
        }
        res.writeHead(upstream.statusCode, headers);
        upstream.on('error', () => res.destroy());
        upstream.pipe(res);
    });
    const connectDeadline = setTimeout(() => origin.destroy(Object.assign(new Error('Origin connection timed out'), { code: 'ETIMEDOUT' })), 5000);
    origin.on('socket', socket => socket.once('connect', () => clearTimeout(connectDeadline)));
    origin.on('continue', () => res.writeContinue());
    origin.on('timeout', () => origin.destroy());
    origin.on('error', error => {
        clearTimeout(connectDeadline);
        req.unpipe(origin);
        if (res.headersSent || (error.code === 'ECONNRESET' && origin.socket?.bytesWritten > 0)) res.destroy();
        else if (!res.destroyed) res.writeHead(502, { 'cache-control': 'no-store', connection: 'close' }).end();
    });
    req.on('error', () => origin.destroy());
    res.on('close', () => { if (!res.writableFinished) origin.destroy(); });
    origin.flushHeaders();
    req.pipe(origin);
}

const server = http.createServer(apiHttpOptions, proxy);
server.on('checkContinue', proxy);
server.maxConnections = 300;
server.on('upgrade', (req, socket) => socket.end('HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'));
server.on('connect', (req, socket) => socket.end('HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'));
server.listen(8080, '0.0.0.0');

// Only Docker's local health check can use this listener; public traffic still enters on 8080.
const health = http.createServer(apiHttpOptions, async (req, res) => {
    if (req.method !== 'GET' || req.url !== '/health') { res.writeHead(404).end(); return; }
    const ready = server.listening && await fetch('http://app:8080/_playground/ready', {
        signal: AbortSignal.timeout(2000), redirect: 'error'
    }).then(reply => reply.status === 204, () => false);
    res.writeHead(ready ? 204 : 503, { 'cache-control': 'no-store' }).end();
});
health.listen(8081, '127.0.0.1');
process.once('SIGTERM', () => {
    server.close();
    health.close();
    setTimeout(() => { server.closeAllConnections(); health.closeAllConnections(); }, 5000).unref();
});
