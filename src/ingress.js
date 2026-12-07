'use strict';

const http = require('node:http');
const { parseTarget } = require('./http-utils');

const hopByHop = ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade'];

function filtered(headers) {
    const forbidden = new Set([...hopByHop, ...(headers.connection || '').toLowerCase().split(',').map(name => name.trim())]);
    return Object.fromEntries(Object.entries(headers).filter(([name]) => !forbidden.has(name)));
}

const server = http.createServer({ requestTimeout: 30000, headersTimeout: 10000 }, (req, res) => {
    if (!parseTarget(req.url)) {
        res.writeHead(404, { 'cache-control': 'no-store', connection: 'close' }).end();
        return;
    }
    const origin = http.request({
        hostname: 'app', port: 8080, method: req.method, path: req.url,
        headers: { ...filtered(req.headers), host: 'app:8080' }, timeout: 135000, agent: false
    }, upstream => {
        res.writeHead(upstream.statusCode, filtered(upstream.headers));
        upstream.on('error', () => res.destroy());
        upstream.pipe(res);
    });
    origin.on('timeout', () => origin.destroy());
    origin.on('error', () => {
        if (res.headersSent || origin.socket?.bytesWritten > 0) res.destroy();
        else if (!res.destroyed) res.writeHead(502, { 'cache-control': 'no-store' }).end();
    });
    req.on('error', () => origin.destroy());
    res.on('close', () => { if (!res.writableFinished) origin.destroy(); });
    req.pipe(origin);
});
server.maxConnections = 300;
server.on('upgrade', (req, socket) => socket.end('HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'));
server.on('connect', (req, socket) => socket.end('HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'));
server.listen(8080, '0.0.0.0');
process.once('SIGTERM', () => {
    server.close();
    setTimeout(() => server.closeAllConnections(), 5000).unref();
});
