'use strict';
// Several people, several tenants, one server: two sessions connected to two different tenants (different API
// clients) load and simulate at the same time. Each must only ever use its own token and see its own policy.
// The Zscaler API is stubbed per tenant (synthetic data).
const test = require('node:test');
const assert = require('node:assert');
const https = require('https');
const { EventEmitter } = require('events');

const TENANT = {
  alpha: { token: 'aa.e30.alpha', rules: [
    { id: 11, name: 'Recommended Firewall Rule', order: 1, rank: 7, state: 'ENABLED', action: 'ALLOW', nwServices: [{ id: 80, name: 'HTTP' }, { id: 443, name: 'HTTPS' }, { id: 53, name: 'DNS' }] },
    { id: 12, name: 'Default Firewall Filtering Rule', order: -1, rank: 7, state: 'ENABLED', action: 'BLOCK_DROP', defaultRule: true }] },
  beta: { token: 'bb.e30.beta', rules: [
    { id: 21, name: 'Default Firewall Filtering Rule', order: -1, rank: 7, state: 'ENABLED', action: 'BLOCK_DROP', defaultRule: true }] },
};
const SERVICES = [{ id: 80, name: 'HTTP', destTcpPorts: [{ start: 80 }] }, { id: 443, name: 'HTTPS', destTcpPorts: [{ start: 443 }] }, { id: 53, name: 'DNS', destUdpPorts: [{ start: 53 }] }];
const seen = { alpha: 0, beta: 0, crossed: [] };
const realRequest = https.request;
https.request = (opts, cb) => {
  const req = new EventEmitter();
  let payload = '';
  req.setTimeout = () => {}; req.write = (d) => { payload += d; }; req.destroy = () => {};
  req.end = () => setImmediate(() => {
    const res = new EventEmitter(); res.statusCode = 200; res.headers = {}; res.setEncoding = () => {};
    let body;
    if (opts.path.startsWith('/oauth2/')) {
      const t = Object.keys(TENANT).find((k) => opts.hostname.startsWith(k + '.'));
      const secret = new URLSearchParams(payload).get('client_secret');
      if (!t || secret !== `${t}-secret`) { res.statusCode = 401; body = { error: 'invalid_client' }; }
      else body = { access_token: TENANT[t].token, expires_in: 3600 };
    } else {
      const auth = String(opts.headers.Authorization || '');
      const t = Object.keys(TENANT).find((k) => auth === `Bearer ${TENANT[k].token}`);
      if (!t) { res.statusCode = 401; body = { message: 'bad token' }; } else {
        seen[t]++;
        if (/\/firewallFilteringRules$/.test(opts.path)) body = TENANT[t].rules;
        else if (/\/networkServices$/.test(opts.path)) body = SERVICES;
        else if (/\/status$/.test(opts.path)) body = { status: 'ACTIVE' };
        else if (/\/advancedSettings$/.test(opts.path)) body = { enableAdminRankAccess: false, zscalerClientConnector1AndPacRoadWarriorInFirewall: true };
        else if (/^\/zpa\//.test(opts.path)) { res.statusCode = 403; body = { message: 'not subscribed' }; }
        else body = [];
      }
    }
    cb(res);
    res.emit('data', JSON.stringify(body)); res.emit('end');
  });
  return req;
};

process.env.PORT = '0'; process.env.NO_OPEN = '1'; process.env.NO_UPDATE_CHECK = '1'; process.env.HOST = '127.0.0.1';
const Z = require('../src/zscaler');
for (const k of Object.keys(Z.FAMILY_GAP)) Z.FAMILY_GAP[k] = 1;
const app = require('../server');
const ready = new Promise((r) => (app.server.listening ? r() : app.server.once('listening', r)));
test.after(() => { app.server.close(); https.request = realRequest; require('../src/pac').stopWorker(); });
const post = (p, body) => fetch(`http://127.0.0.1:${app.server.address().port}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
  .then(async (r) => Object.assign(await r.json(), { _status: r.status }));

test('two tenants at once: separate tokens, separate policy, separate results', async () => {
  await ready;
  const [A, B] = await Promise.all(['alpha', 'beta'].map((t) => post('/api/connect', { vanityDomain: t, clientId: `${t}-id`, clientSecret: `${t}-secret` })));
  assert.ok(A.sessionId && B.sessionId && A.sessionId !== B.sessionId);
  assert.ok(A.probe.ZIA.ok && B.probe.ZIA.ok);
  // A wrong secret for one tenant doesn't affect the others.
  const bad = await post('/api/connect', { vanityDomain: 'alpha', clientId: 'alpha-id', clientSecret: 'nope' });
  assert.equal(bad._status, 401);

  await Promise.all([A, B].map((S) => post('/api/load', { sessionId: S.sessionId, groups: ['zia'] })));
  const wait = async (S) => { for (let i = 0; i < 400; i++) { const s = await post('/api/load-status', { sessionId: S.sessionId }); if (s.job && s.job.done) return s; await new Promise((r) => setTimeout(r, 20)); } throw new Error('load timeout'); };
  const [la, lb] = await Promise.all([wait(A), wait(B)]);
  assert.equal(la.snapshot.counts.firewallRules, 2);
  assert.equal(lb.snapshot.counts.firewallRules, 1);

  // Interleave many simulations across both sessions.
  const body = { target: 'https://www.example.com', ip: '203.0.113.80', categories: ['WEB_SEARCH'], noLookup: true };
  const runs = await Promise.all(Array.from({ length: 12 }, (_, i) => { const S = i % 2 ? B : A; return post('/api/simulate', Object.assign({ sessionId: S.sessionId }, body)).then((r) => ({ who: i % 2 ? 'beta' : 'alpha', r })); }));
  for (const { who, r } of runs) {
    if (who === 'alpha') assert.equal(r.summary.overall, 'ALLOWED', 'alpha allows HTTP/HTTPS through the firewall');
    else { assert.equal(r.summary.overall, 'BLOCKED'); assert.equal(r.summary.primary.rule, 'Default Firewall Filtering Rule'); }
  }
  assert.ok(seen.alpha > 0 && seen.beta > 0, 'both tenants were called with their own tokens');

  // One person disconnecting leaves the other untouched.
  await post('/api/disconnect', { sessionId: A.sessionId });
  assert.equal((await post('/api/simulate', Object.assign({ sessionId: A.sessionId }, body)))._status, 440);
  assert.equal((await post('/api/simulate', Object.assign({ sessionId: B.sessionId }, body))).summary.overall, 'BLOCKED');
});
