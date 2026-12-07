'use strict';

module.exports = RED => {
    function Playground(config) {
        RED.nodes.createNode(this, config);
        const bridge = this.context().global.get('playground');
        const handle = (req, res) => {
            bridge.dispatch(req, res).catch(() => {
                if (!res.headersSent && !res.destroyed) res.writeHead(500).end();
                else res.destroy();
            });
        };
        bridge.server.on('request', handle);
        this.on('close', () => bridge.server.off('request', handle));
    }
    RED.nodes.registerType('playground-dispatcher', Playground);
};
