import { readFileSync } from 'node:fs';

const report = JSON.parse(readFileSync(0, 'utf8'));
if (!report.vulnerabilities || report.error) throw new Error('No valid npm audit report was received');
let failed = false;
for (const [name, finding] of Object.entries(report.vulnerabilities)) {
    const advisories = finding.via.filter(cause => typeof cause === 'object');
    const serious = advisories.filter(cause => ['high', 'critical'].includes(cause.severity));
    if (!serious.length) continue;
    // The image removes the bundled npm CLI and its private dependency tree.
    if (name === 'tar' && serious.every(cause => cause.severity === 'high') &&
        finding.nodes.every(path => path === 'node_modules/npm/node_modules/tar')) {
        console.log('Build-only npm CLI: ' + serious.map(cause => cause.url).join(', '));
        continue;
    }
    console.error(name + ': ' + serious.map(cause => cause.url).join(', ') + ' at ' + finding.nodes.join(', '));
    failed = true;
}
if (failed) process.exitCode = 1;
