'use strict';

const { readFileSync } = require('node:fs');
const { join } = require('node:path');

const pages = [
    ['overview', 'Overview', 'view-dashboard-outline'],
    ['endpoints', 'Endpoints', 'code-tags'],
    ['history', 'Request History', 'history'],
    ['files', 'Files', 'folder-outline'],
    ['pending', 'Pending Requests', 'timer-outline'],
    ['devices', 'Devices', 'chip'],
    ['sensors', 'Smarta Sensors', 'radar'],
    ['settings', 'Settings', 'cog-outline']
];

function template(source, shared) {
    const script = /<script>([\s\S]+)<\/script>/.exec(source);
    const definition = shared + script[1].replace('export default {', 'return {');
    const options = new Function(definition)();
    const handlers = group => Object.keys(options[group] ?? {}).map(name =>
        name + '(...args){return this.pgOptions.' + group + '.' + name + '.apply(this,args)}'
    ).join(',');
    // FlowFuse consumes individual Options API properties and does not support mixins
    // or top-level declarations. Keep each widget's helpers in its own data closure.
    const scriptBody = '<script>export default {' +
        'data:function(){const page=(function(){' + definition + '})();' +
        'const base=page.mixins[0];const methods={...base.methods,...page.methods};' +
        'return {...base.data(),...page.data(),pgOptions:{...page,base},' +
        '...Object.fromEntries(Object.entries(methods).map(([key,method])=>[key,method.bind(this)]))}},' +
        'computed:{' + handlers('computed') + '},watch:{' + handlers('watch') + '},' +
        'mounted:function(){this.pgOptions.base.mounted.call(this)},' +
        'unmounted:function(){this.pgOptions.base.unmounted.call(this)}}' +
        '</script>';
    return source.replace(script[0], () => scriptBody);
}

function flows() {
    const root = require('./flows.json');
    const ui = join(__dirname, 'dashboard');
    const css = readFileSync(join(ui, 'style.css'), 'utf8');
    const shared = readFileSync(join(ui, 'shared.js'), 'utf8');
    return [...root, ...pages.flatMap(([slug, name, icon], order) => {
        const id = 'pg-page-' + slug;
        return [
        { id, type: 'ui-page', name, icon, ui: 'console', path: '/' + slug, layout: 'grid', theme: 'theme', order: order + 1,
            breakpoints: [{ px: 0, cols: 3 }, { px: 576, cols: 6 }, { px: 768, cols: 9 }, { px: 1024, cols: 12 }], visible: 'true', disabled: 'false' },
        { id: id + '-group', type: 'ui-group', name, page: id, width: '12', height: '1', order: 1, showTitle: false, className: 'pg-group', visible: 'true', disabled: 'false', groupType: 'default' },
        { id: id + '-template', type: 'ui-template', z: 'playground', group: id + '-group', name, order: 1, width: '0', height: '0',
            templateScope: 'local', storeOutMessages: false, passthru: false, resendOnRefresh: false, wires: [],
            format: template(readFileSync(join(ui, slug + '.html'), 'utf8'), shared) + '<style>' + css + '</style>' }
        ];
    })];
}

module.exports = { flows };
