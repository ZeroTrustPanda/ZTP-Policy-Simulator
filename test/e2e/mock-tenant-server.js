// Toolkit server with a stubbed Zscaler API for one tenant ("alpha"), for browser end-to-end tests.
const https = require('https');
const { EventEmitter } = require('events');
const RULES = [
  { id: 11, name: 'Recommended Firewall Rule', order: 1, rank: 7, state: 'ENABLED', action: 'ALLOW', nwServices: [{ id: 80, name: 'HTTP' }, { id: 443, name: 'HTTPS' }, { id: 53, name: 'DNS' }] },
  { id: 12, name: 'Default Firewall Filtering Rule', order: -1, rank: 7, state: 'ENABLED', action: 'BLOCK_DROP', defaultRule: true }];
const SERVICES = [{ id: 80, name: 'HTTP', destTcpPorts: [{ start: 80 }] }, { id: 443, name: 'HTTPS', destTcpPorts: [{ start: 443 }] }, { id: 53, name: 'DNS', destUdpPorts: [{ start: 53 }] }];
https.request = (opts, cb) => {
  const req = new EventEmitter(); let payload = '';
  req.setTimeout = () => {}; req.write = (d) => { payload += d; }; req.destroy = () => {};
  req.end = () => setTimeout(() => {
    const res = new EventEmitter(); res.statusCode = 200; res.headers = {}; res.setEncoding = () => {};
    let body;
    if (opts.path.startsWith('/oauth2/')) body = new URLSearchParams(payload).get('client_secret') === 'alpha-secret' ? { access_token: 'aa.e30.alpha', expires_in: 3600 } : (res.statusCode = 401, { error: 'invalid_client' });
    else if (/\/firewallFilteringRules$/.test(opts.path)) body = RULES;
    else if (/\/networkServices$/.test(opts.path)) body = SERVICES;
    else if (/\/status$/.test(opts.path)) body = { status: 'ACTIVE' };
    else if (/\/advancedSettings$/.test(opts.path)) body = { zscalerClientConnector1AndPacRoadWarriorInFirewall: true };
    else if (/urlLookup/.test(opts.path)) body = [{ url: 'x', urlClassifications: ['WEB_SEARCH'] }];
    else if (/^\/zpa\//.test(opts.path)) { res.statusCode = 403; body = { message: 'not subscribed' }; }
    else body = [];
    cb(res); res.emit('data', JSON.stringify(body)); res.emit('end');
  }, 5);
  return req;
};
process.env.NO_OPEN = '1'; process.env.NO_UPDATE_CHECK = '1';
const Z = require('../../src/zscaler');
for (const k of Object.keys(Z.FAMILY_GAP)) Z.FAMILY_GAP[k] = 5;
require('../../server.js');
