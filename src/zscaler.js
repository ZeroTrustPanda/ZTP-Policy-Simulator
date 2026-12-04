'use strict';
// Zscaler OneAPI client (ZIdentity OAuth2 client-credentials) + policy snapshot loader.
// Reads policy with GET (plus POST /urlLookup, a read). Policy changes (PUT/POST/DELETE) are made only by
// src/changes.js, only when write mode is switched on for the session, and only after the admin confirms a preview.
//
// Auth mirrors the ZTP wizard's working client: POST {vanity}.zslogin.net/oauth2/v1/token with
// grant_type/client_id/client_secret and NO audience parameter. (An audience such as
// https://api.zscaler.com still returns a token, but api.zsapi.net rejects it on every endpoint.)
// Transport uses node's https module, as the wizard does.

const https = require('https');

function rawRequest(method, host, path, payload, headers, timeoutMs = 45000) {
  return new Promise((resolve, reject) => {
    const opts = { hostname: host, port: 443, path, method, headers: Object.assign({}, headers), rejectUnauthorized: true };
    if (payload) opts.headers['Content-Length'] = Buffer.byteLength(payload);
    const req = https.request(opts, (res) => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { data += c; });
      res.on('end', () => {
        let body = data;
        try { body = data ? JSON.parse(data) : null; } catch { /* keep string */ }
        resolve({ status: res.statusCode, headers: res.headers, body, text: data });
      });
    });
    req.on('error', (e) => {
      const err = new Error(`${e.code || 'NETWORK'}: ${e.message} (${host})` +
        (/CERT|SELF_SIGNED|UNABLE_TO_VERIFY/.test(e.code || e.message) ? ' — TLS interception? Set NODE_EXTRA_CA_CERTS to the Zscaler root CA' : ''));
      err.code = e.code || 'NETWORK';
      reject(err);
    });
    req.setTimeout(timeoutMs, () => req.destroy(Object.assign(new Error('Request timeout'), { code: 'ETIMEDOUT' })));
    if (payload) req.write(payload);
    req.end();
  });
}

function fetchText(url, redirects = 3) {
  return new Promise((resolve, reject) => {
    const mod = url.startsWith('http:') ? require('http') : https;
    const req = mod.get(url, { timeout: 15000 }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && redirects > 0) { res.resume(); return resolve(fetchText(new URL(res.headers.location, url).toString(), redirects - 1)); }
      if (res.statusCode !== 200) { res.resume(); return reject(new Error(`HTTP ${res.statusCode}`)); }
      let d = ''; res.setEncoding('utf8'); res.on('data', (c) => { d += c; if (d.length > 5e6) req.destroy(new Error('file is larger than 5 MB')); }); res.on('end', () => resolve(d));
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('timeout')));
  });
}

function snippet(body) {
  const s = typeof body === 'string' ? body : JSON.stringify(body);
  return (s || '').replace(/\s+/g, ' ').slice(0, 300);
}

// Seconds to wait from a 429: Retry-After / X-RateLimit-Reset headers, or ZIA's body form {"Retry-After": "12 seconds"}.
function retryAfterSeconds(r) {
  const h = r.headers || {};
  let v = h['retry-after'] || h['x-ratelimit-reset'];
  if (!v && r.body && typeof r.body === 'object') v = r.body['Retry-After'] || r.body.retryAfter;
  const n = parseInt(String(v || '').replace(/[^0-9]/g, ''), 10);
  return isNaN(n) ? null : n;
}

class ZClient {
  constructor(cfg) {
    this.cfg = Object.assign({ cloud: 'production' }, cfg);
    const c = (this.cfg.cloud || 'production').trim().toLowerCase();
    const prod = !c || c === 'production';
    const vanity = String(this.cfg.vanityDomain || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\.zslogin\.net.*$/, '').replace(/\/.*$/, '');
    this.tokenHost = vanity.includes('.') ? vanity : prod ? `${vanity}.zslogin.net` : `${vanity}.${c}.zslogin.net`;
    this.apiHost = (this.cfg.apiBase || '').replace(/^https?:\/\//, '').replace(/\/.*$/, '') || (prod ? 'api.zsapi.net' : `api.${c}.zsapi.net`);
    this.token = null;
    this.tokenExp = 0;
    this.lastCall = 0;
    this.log = [];
  }

  // Tokens are cached per audience. ZIA/ZCC/ZPA work with a plain client-credentials token (as the wizard
  // uses); Z-Insights is requested with audience https://api.zscaler.com, as the official SDKs do.
  async auth(force = false, audience = null) {
    this.tokens = this.tokens || {};
    const key = audience || '';
    const t = this.tokens[key];
    if (!force && t && Date.now() < t.exp - 60000) return t.token;
    // Parallel callers share one token request instead of each fetching their own.
    this._authing = this._authing || {};
    if (!force && this._authing[key]) return this._authing[key];
    const p = this._fetchToken(audience, key);
    this._authing[key] = p;
    try { return await p; } finally { if (this._authing[key] === p) delete this._authing[key]; }
  }

  async _fetchToken(audience, key) {
    const { clientId, clientSecret } = this.cfg;
    if (!this.cfg.vanityDomain || !clientId || !clientSecret) throw new Error('Vanity domain, client ID and client secret are required');
    const form = { grant_type: 'client_credentials', client_id: clientId, client_secret: clientSecret };
    if (audience) form.audience = audience;
    const payload = new URLSearchParams(form).toString();
    const r = await rawRequest('POST', this.tokenHost, '/oauth2/v1/token', payload, { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' });
    this.pushLog('POST', `https://${this.tokenHost}/oauth2/v1/token${audience ? ' (audience ' + audience + ')' : ''}`, r.status, r.status === 200 ? '' : snippet(r.body));
    if (r.status !== 200 || !r.body || !r.body.access_token) {
      let hint = '';
      if (r.body && r.body.error === 'invalid_client') hint = ' — check client ID/secret, vanity domain, that the API client is enabled, and that it has ZIA/ZCC/ZPA scopes in ZIdentity';
      throw Object.assign(new Error(`ZIdentity token request to ${this.tokenHost} failed (${r.status}): ${snippet(r.body)}${hint}`), { status: 401 });
    }
    this.tokens[key] = { token: r.body.access_token, exp: Date.now() + (r.body.expires_in || 3600) * 1000 };
    if (!audience) { this.token = r.body.access_token; this.tokenExp = this.tokens[key].exp; }
    return r.body.access_token;
  }

  pushLog(method, url, status, err) {
    this.log.push({ t: Date.now(), method, url, status, err });
    if (this.log.length > 500) this.log.shift();
  }

  async request(method, path, { query, body, audience, headers: extra, rateRetries = 5 } = {}, attempt = 0) {
    if (audience === undefined && path.startsWith('/zins')) audience = ZINS_AUDIENCE;
    // Each product has its own rate limits, so calls are spaced per product (ZIA allows roughly 1-2 req/s; the others
    // are more generous). Products can then load in parallel without one slowing the others down.
    const token = await this.auth(false, audience || null); // before taking a slot, so a token fetch can't squeeze the spacing
    const fam = familyOf(path);
    this.lastCalls = this.lastCalls || {};
    const gaps = Object.assign({}, FAMILY_GAP, this.cfg.rateGaps || {});
    const minGap = gaps[fam] == null ? 600 : gaps[fam];
    const slot = Math.max(Date.now(), (this.lastCalls[fam] || 0) + minGap);
    this.lastCalls[fam] = slot; // reserve the slot before waiting, so parallel callers queue behind it
    if (slot > Date.now()) await new Promise((r) => setTimeout(r, slot - Date.now()));
    this.lastCall = Date.now();
    let p = path;
    if (query) p += (p.includes('?') ? '&' : '?') + new URLSearchParams(query).toString();
    const h = Object.assign({ Authorization: `Bearer ${token}`, Accept: 'application/json', 'Cache-Control': 'no-cache' }, extra || {});
    if (body) h['Content-Type'] = 'application/json';
    const r = await rawRequest(method, this.apiHost, p, body ? JSON.stringify(body) : null, h);
    this.pushLog(method, `https://${this.apiHost}${p}`, r.status, r.status >= 400 ? snippet(r.body) : '');
    if (r.status === 429 && attempt < rateRetries) {
      const ra = retryAfterSeconds(r) || 2;
      await new Promise((res) => setTimeout(res, Math.min(ra, 30) * 1000));
      return this.request(method, path, { query, body, audience, headers: extra, rateRetries }, attempt + 1);
    }
    if (r.status === 401 && attempt === 0) {
      // Z-Insights: if the audience token is rejected, try the plain token before giving up (and vice versa).
      if (path.startsWith('/zins') || path.startsWith('/private')) return this.request(method, path, { query, body, audience: audience ? null : ZINS_AUDIENCE, headers: extra }, 1);
      await this.auth(true, audience || null); return this.request(method, path, { query, body, audience, headers: extra }, 1);
    }
    if (r.status < 200 || r.status >= 300) {
      throw Object.assign(new Error(`HTTP ${r.status} ${method} ${p}: ${snippet(r.body) || '(empty body)'}${hintFor(r.status, path)}`), { status: r.status, retryAfter: r.status === 429 ? retryAfterSeconds(r) : null });
    }
    return r.body;
  }

  get(path, query) { return this.request('GET', path, { query }); }
  post(path, body, query) { return this.request('POST', path, { body, query }); }
  put(path, body, query) { return this.request('PUT', path, { body, query }); }
  del(path, query) { return this.request('DELETE', path, { query }); }
}

// Rate-limit family of an API path, and the minimum spacing (ms) between calls in that family.
function familyOf(path) { const m = String(path).match(/^\/(zia|zcc|zpa|ztw|ziam|zins|private)\b/); return m ? m[1] : 'zia'; }
const FAMILY_GAP = { zia: 600, private: 600, zins: 600, zcc: 600, ztw: 400, zpa: 150, ziam: 200 };

function hintFor(status, path) {
  const prod = path.startsWith('/zcc') ? 'Client Connector' : path.startsWith('/zpa') ? 'ZPA' : path.startsWith('/ztw') ? 'Cloud & Branch Connector' : path.startsWith('/zins') ? 'Z-Insights' : path.startsWith('/private') ? 'ZIA logs' : 'ZIA';
  if (status === 401) return prod === 'Z-Insights' ? ' — rejected with both token types; in ZIdentity give this API client the Z-Insights (Analytics) API resource/role' : ` — token rejected; the API client may lack ${prod} scope in ZIdentity`;
  if (status === 403) return ` — API client lacks permission for this ${prod} resource (ZIdentity role/scope)`;
  if (status === 404) return ' — endpoint not available on this tenant/subscription';
  return '';
}

const ZIA = '/zia/api/v1';
const ZTW = '/ztw/api/v1';
const ZINS_AUDIENCE = 'https://api.zscaler.com';

// Endpoint catalog. group drives the UI checkboxes; required means the module needs it to evaluate.
const CAC_TYPES = ['SOCIAL_NETWORKING', 'STREAMING_MEDIA', 'WEBMAIL', 'INSTANT_MESSAGING', 'BUSINESS_PRODUCTIVITY', 'ENTERPRISE_COLLABORATION', 'SALES_AND_MARKETING',
  'SYSTEM_AND_DEVELOPMENT', 'CONSUMER', 'HOSTING_PROVIDER', 'IT_SERVICES', 'FILE_SHARE', 'DNS_OVER_HTTPS', 'HUMAN_RESOURCES', 'LEGAL', 'HEALTH_CARE', 'FINANCE', 'CUSTOM_CAPP', 'AI_ML'];
const ENDPOINTS = [
  { key: 'urlFilteringRules', group: 'zia', label: 'URL filtering rules', path: `${ZIA}/urlFilteringRules` },
  { key: 'firewallRules', group: 'zia', label: 'Firewall rules', path: `${ZIA}/firewallFilteringRules` },
  { key: 'dnsRules', group: 'zia', label: 'DNS control rules', path: `${ZIA}/firewallDnsRules` },
  { key: 'sslRules', group: 'zia', label: 'SSL inspection rules', path: `${ZIA}/sslInspectionRules` },
  { key: 'cloudAppRules', group: 'zia', label: 'Cloud App Control rules', multi: CAC_TYPES.map((t) => ({ type: t, path: `${ZIA}/webApplicationRules/${t}` })) },
  { key: 'fileTypeRules', group: 'zia', label: 'File type control rules', path: `${ZIA}/fileTypeRules` },
  { key: 'sandboxRules', group: 'zia', label: 'Sandbox rules', path: `${ZIA}/sandboxRules` },
  { key: 'webDlpRules', group: 'zia', label: 'Web DLP rules', path: `${ZIA}/webDlpRules` },
  { key: 'atpSettings', group: 'zia', label: 'ATP settings', path: `${ZIA}/cyberThreatProtection/advancedThreatSettings` },
  { key: 'atpMaliciousUrls', group: 'zia', label: 'ATP denylist (security/advanced)', path: `${ZIA}/security/advanced` },
  { key: 'atpSecurityExceptions', group: 'zia', label: 'ATP allowlist (security)', path: `${ZIA}/security` },
  // All categories, not customOnly: URLs/keywords/IPs a tenant adds to a predefined category (e.g. "Webmail") change
  // how a destination is categorised too. Predefined entries with nothing added are dropped to keep the snapshot small.
  { key: 'customUrlCategories', group: 'zia', label: 'URL categories (custom, and URLs added to predefined)', path: `${ZIA}/urlCategories`,
    pick: (d) => arr(d).filter((c) => c.customCategory || ['urls', 'dbCategorizedUrls', 'keywords', 'keywordsRetainingParentCategory', 'ipRanges', 'ipRangesRetainingParentCategory'].some((k) => arr(c[k]).length)) },
  { key: 'networkServices', group: 'zia', label: 'Network services', path: `${ZIA}/networkServices` },
  { key: 'networkServiceGroups', group: 'zia', label: 'Network service groups', path: `${ZIA}/networkServiceGroups` },
  { key: 'networkApplicationGroups', group: 'zia', label: 'Network application groups', path: `${ZIA}/networkApplicationGroups` },
  { key: 'ipDestinationGroups', group: 'zia', label: 'IP destination groups', path: `${ZIA}/ipDestinationGroups` },
  { key: 'ipSourceGroups', group: 'zia', label: 'IP source groups', path: `${ZIA}/ipSourceGroups` },
  { key: 'advancedSettings', group: 'zia', label: 'Advanced settings (admin ranking, firewall scope)', path: `${ZIA}/advancedSettings`,
    slim: null, pick: (d) => ({ enableAdminRankAccess: !!(d && d.enableAdminRankAccess),
      // Firewall policy for Z-Tunnel 1.0 / PAC ("Road Warrior") traffic; null when the API doesn't return it
      zscalerClientConnector1AndPacRoadWarriorInFirewall: d && typeof d.zscalerClientConnector1AndPacRoadWarriorInFirewall === 'boolean' ? d.zscalerClientConnector1AndPacRoadWarriorInFirewall : null }) },
  { key: 'locations', group: 'zia', label: 'Locations', path: `${ZIA}/locations`, query: { pageSize: '1000' } },
  { key: 'workloadGroups', group: 'zia', label: 'Workload groups', path: `${ZIA}/workloadGroups`, optional: true },
  // Cloud & Branch Connector (ZTW): traffic forwarding rules and the objects they reference
  { key: 'ztwForwardingRules', group: 'ztw', label: 'Connector traffic forwarding rules', path: `${ZTW}/ecRules/ecRdr` },
  { key: 'ztwWorkloadGroups', group: 'ztw', label: 'Connector workload groups', path: `${ZTW}/workloadGroups` },
  { key: 'ztwEcGroups', group: 'ztw', label: 'Cloud & Branch Connector groups', path: `${ZTW}/ecgroup`,
    slim: (g) => ({ id: g.id, name: g.name, desc: g.desc, deployType: g.deployType, platform: g.platform, formFactor: g.formFactor, status: g.status, operationalStatus: g.operationalStatus,
      location: g.location && { id: g.location.id, name: g.location.name }, provTemplate: g.provTemplate && { id: g.provTemplate.id, name: g.provTemplate.name },
      ecVMs: arr(g.ecVMs).map((v) => ({ id: v.id, name: v.name, status: v.status, operationalStatus: v.operationalStatus, formFactor: v.formFactor, upgradeStatus: v.upgradeStatus, ziaGateway: v.ziaGateway && v.ziaGateway.name, zpaBroker: v.zpaBroker && v.zpaBroker.name })) }) },
  { key: 'ztwGateways', group: 'ztw', label: 'Connector forwarding gateways', path: `${ZTW}/gateways` },
  { key: 'ztwIpSourceGroups', group: 'ztw', label: 'Connector IP source groups', path: `${ZTW}/ipSourceGroups` },
  { key: 'ztwIpDestinationGroups', group: 'ztw', label: 'Connector IP destination groups', path: `${ZTW}/ipDestinationGroups` },
  { key: 'ztwNetworkServices', group: 'ztw', label: 'Connector network services', path: `${ZTW}/networkServices` },
  { key: 'ztwNetworkServiceGroups', group: 'ztw', label: 'Connector network service groups', path: `${ZTW}/networkServiceGroups` },
  { key: 'zccPoliciesWin', group: 'zcc', label: 'ZCC app profiles (Windows)', path: '/zcc/papi/public/v1/web/policy/listByCompany', query: { deviceType: '3', pageSize: '500' } },
  { key: 'zccPoliciesMac', group: 'zcc', label: 'ZCC app profiles (macOS)', path: '/zcc/papi/public/v1/web/policy/listByCompany', query: { deviceType: '4', pageSize: '500' } },
  { key: 'zccForwardingProfiles', group: 'zcc', label: 'ZCC forwarding profiles', path: '/zcc/papi/public/v1/webForwardingProfile/listByCompany' },
  { key: 'zccAppServices', group: 'zcc', label: 'ZCC IP-based app bypass definitions', path: '/zcc/papi/public/v1/webAppService/listByCompany' },
];

const slimConnector = (c) => ({ id: c.id, name: c.name, enabled: c.enabled, appConnectorGroupId: c.appConnectorGroupId, appConnectorGroupName: c.appConnectorGroupName,
  controlChannelStatus: c.controlChannelStatus || c.ctrlChannelStatus, currentVersion: c.currentVersion, expectedVersion: c.expectedVersion, upgradeStatus: c.upgradeStatus,
  lastBrokerConnectTime: c.lastBrokerConnectTime, lastBrokerDisconnectTime: c.lastBrokerDisconnectTime, publicIp: c.publicIp, privateIp: c.privateIp, location: c.location });
const slimCert = (c) => ({ id: c.id, name: c.name || c.cName, cName: c.cName, issuedBy: c.issuedBy, issuedTo: c.issuedTo, validFromInEpochSec: c.validFromInEpochSec, validToInEpochSec: c.validToInEpochSec, status: c.status });
const zpaBase = (id, v = 1) => `/zpa/mgmtconfig/v${v}/admin/customers/${id}`;
function zpaEndpoints(customerId) {
  const base = zpaBase(customerId), v2 = zpaBase(customerId, 2);
  return [
    { key: 'zpaApps', group: 'zpa', label: 'ZPA application segments', path: `${base}/application`, query: { pagesize: '500' } },
    { key: 'zpaSegmentGroups', group: 'zpa', label: 'ZPA segment groups', path: `${base}/segmentGroup`, query: { pagesize: '500' } },
    { key: 'zpaAccessRules', group: 'zpa', label: 'ZPA access policy', path: `${base}/policySet/rules/policyType/ACCESS_POLICY`, query: { pagesize: '500' } },
    { key: 'zpaForwardingRules', group: 'zpa', label: 'ZPA client forwarding policy', path: `${base}/policySet/rules/policyType/CLIENT_FORWARDING_POLICY`, query: { pagesize: '500' } },
    { key: 'zpaServerGroups', group: 'zpa', label: 'ZPA server groups', path: `${base}/serverGroup`, query: { pagesize: '500' } },
    { key: 'zpaAccessPolicySet', group: 'zpa', label: 'ZPA access policy set', path: `${base}/policySet/policyType/ACCESS_POLICY` },
    { key: 'zpaIdps', group: 'zpa', label: 'ZPA identity providers', path: `${v2}/idp`, query: { pagesize: '500' } },
    { key: 'zpaSamlAttributes', group: 'zpa', label: 'ZPA SAML attributes', path: `${v2}/samlAttribute`, query: { pagesize: '500' } },
    { key: 'zpaPostureProfiles', group: 'zpa', label: 'ZPA posture profiles', path: `${v2}/posture`, query: { pagesize: '500' } },
    { key: 'zpaTrustedNetworks', group: 'zpa', label: 'ZPA trusted networks', path: `${v2}/network`, query: { pagesize: '500' } },
    // Path health: App Connectors and certificates (trimmed to what the health check needs; no PEMs or keys kept)
    { key: 'zpaConnectorGroups', group: 'zpa', label: 'ZPA App Connector groups', path: `${base}/appConnectorGroup`, query: { pagesize: '500' },
      slim: (g) => ({ id: g.id, name: g.name, enabled: g.enabled, location: g.location, connectors: arr(g.connectors).map(slimConnector) }) },
    { key: 'zpaConnectors', group: 'zpa', label: 'ZPA App Connectors', path: `${base}/connector`, query: { pagesize: '500' }, slim: slimConnector },
    { key: 'zpaBaCerts', group: 'zpa', label: 'ZPA Browser Access certificates', path: `${base}/certificate`, query: { pagesize: '500' }, slim: slimCert },
    { key: 'zpaEnrollmentCerts', group: 'zpa', label: 'ZPA enrollment certificates', path: `${v2}/enrollmentCert`, query: { pagesize: '500' }, slim: slimCert },
  ];
}

function catalog(client) {
  const list = ENDPOINTS.slice();
  if (client && client.cfg.zpaCustomerId) list.push(...zpaEndpoints(client.cfg.zpaCustomerId));
  return list;
}

function unwrap(d) {
  if (d && !Array.isArray(d) && typeof d === 'object') {
    for (const k of ['list', 'policies', 'items', 'data']) if (Array.isArray(d[k])) return d[k];
  }
  return d;
}

// ZPA customer ID from the OneAPI token. Zscaler doesn't document a lookup, so read the token's claims
// (no verification needed: we only use them as candidates) and keep the first one ZPA accepts.
function jwtClaims(token) {
  try { return JSON.parse(Buffer.from(String(token).split('.')[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')); } catch { return null; }
}
function zpaIdCandidates(claims) {
  const named = [], other = [];
  const walk = (v, key, depth) => {
    if (depth > 4 || v == null) return;
    if (Array.isArray(v)) { v.forEach((x) => walk(x, key, depth + 1)); return; }
    if (typeof v === 'object') { for (const [k, x] of Object.entries(v)) walk(x, k, depth + 1); return; }
    const str = String(v);
    for (const m of str.match(/\b\d{15,20}\b/g) || []) (/zpa|customer|tenant|org/i.test(key || '') ? named : other).push(m);
  };
  walk(claims, '', 0);
  return [...new Set([...named, ...other])].slice(0, 8);
}
async function zpaWorks(client, id) {
  try { await client.get(`${zpaBase(id)}/segmentGroup`, { pagesize: '1' }); return { ok: true }; }
  catch (e) { return { ok: false, error: e.message, status: e.status }; }
}
async function discoverZpaCustomerId(client) {
  const claims = jwtClaims(await client.auth());
  const cands = zpaIdCandidates(claims);
  client.pushLog('INFO', `ZPA customer ID: ${cands.length} candidate(s) in token claims [${Object.keys(claims || {}).join(', ')}]`, 0, '');
  for (const id of cands) if ((await zpaWorks(client, id)).ok) return id;
  return null;
}

// Connect probe: one cheap call per product so the user sees what the API client can reach.
async function probe(client) {
  const checks = [
    ['ZIA', `${ZIA}/status`],
    ['ZCC', '/zcc/papi/public/v1/webForwardingProfile/listByCompany'],
    ['ZTW', `${ZTW}/ecgroup/lite`],
  ];
  const out = {};
  for (const [name, path] of checks) {
    try { await client.get(path); out[name] = { ok: true }; }
    catch (e) { out[name] = { ok: false, error: e.message, status: e.status }; }
  }
  if (!client.cfg.zpaCustomerId) {
    try { client.cfg.zpaCustomerId = await discoverZpaCustomerId(client) || undefined; if (client.cfg.zpaCustomerId) client.cfg.zpaIdSource = 'token'; } catch {}
  }
  out.ZPA = client.cfg.zpaCustomerId ? await zpaWorks(client, client.cfg.zpaCustomerId)
    : { ok: false, needsId: true, error: 'The ZPA customer ID isn\'t in the API token. Enter it in Load policies to include ZPA.' };
  return out;
}

// Load selected endpoints. job.items[key] = {label, group, state: pending|loading|ok|error, count, error}
async function loadSnapshot(client, { groups = ['zia', 'zcc', 'zpa'], job } = {}) {
  const snap = { loadedAt: null, data: {}, errors: {} };
  const items = catalog(client).filter((e) => groups.includes(e.group));
  if (job) { job.items = {}; for (const e of items) job.items[e.key] = { label: e.label, group: e.group, state: 'pending' }; }
  // One lane per product (ZIA, ZCC, ZPA, Cloud/Branch Connector), run in parallel; within a lane, calls are sequential
  // and spaced by the client's per-product rate limiting.
  const lanes = new Map();
  for (const e of items) { const f = familyOf(e.path); if (!lanes.has(f)) lanes.set(f, []); lanes.get(f).push(e); }
  // Up to 3 requests in flight per lane: request starts stay spaced by the rate limiter, but response latency overlaps.
  await Promise.all([...lanes.values()].map((lane) => { let i = 0; const w = async () => { while (i < lane.length) await loadOne(lane[i++]); }; return Promise.all([w(), w(), w()]); }));
  async function loadOne(e) {
    if (job) job.items[e.key].state = 'loading';
    try {
      const d = await fetchEndpoint(client, e);
      snap.data[e.key] = d.data;
      if (job) Object.assign(job.items[e.key], { state: 'ok', count: Array.isArray(d.data) ? d.data.length : d.data ? 1 : 0, error: d.warning });
    } catch (err) {
      // A feature the tenant doesn't license isn't a failure: record it, and treat that policy set as empty.
      if (/NOT_SUBSCRIBED/.test(err.message)) {
        const why = (err.message.match(/"message":"([^"]{0,140})/) || [])[1] || 'not subscribed';
        (snap.notSubscribed = snap.notSubscribed || {})[e.key] = why;
        snap.data[e.key] = [];
        if (job) Object.assign(job.items[e.key], { state: 'na', count: 0, error: `Not subscribed on this tenant — ${why}` });
        return;
      }
      snap.errors[e.key] = err.message;
      if (job) Object.assign(job.items[e.key], { state: 'error', error: err.message });
    }
  }
  // Merge per-platform ZCC app profiles into one list for the engine.
  const zp = [...(snap.data.zccPoliciesWin || []).map((p) => Object.assign({ _platform: 'Windows' }, p)), ...(snap.data.zccPoliciesMac || []).map((p) => Object.assign({ _platform: 'macOS' }, p))];
  if (snap.data.zccPoliciesWin || snap.data.zccPoliciesMac) snap.data.zccPolicies = zp;
  // Microsoft 365 published endpoints: the members of the Zscaler-managed OFFICE365 app service group that the
  // "Office 365 One Click" rules use (the API returns the group name only). Optional; without it, M365 IPs not in the
  // tenant's Client Connector M365 definitions show as "can't check".
  if (groups.includes('zia') && [...(snap.data.firewallRules || []), ...(snap.data.dnsRules || [])].some((r) => (r.appServiceGroups || []).some((g) => /OFFICE365/i.test((g && g.name) || g)))) {
    if (job) job.items.m365 = { label: 'Microsoft 365 endpoints (for the Office 365 One Click rules)', group: 'zia', state: 'loading' };
    try {
      const txt = await fetchText(`https://endpoints.office.com/endpoints/worldwide?clientrequestid=${require('crypto').randomUUID()}`);
      const list = JSON.parse(txt);
      const ips = [...new Set(list.flatMap((e) => e.ips || []).filter((x) => !x.includes(':')))];
      const urls = [...new Set(list.flatMap((e) => e.urls || []).map((u) => String(u).replace(/^\*\./, '')))];
      snap.data.m365Endpoints = { ips, urls, fetchedAt: Date.now() };
      if (job) Object.assign(job.items.m365, { state: 'ok', count: ips.length + urls.length });
    } catch (e) {
      snap.errors.m365Endpoints = e.message;
      if (job) Object.assign(job.items.m365, { state: 'error', error: `${e.message} — Microsoft 365 IPs are checked against the tenant's Client Connector M365 definitions only` });
    }
  }
  // Fetch PAC files referenced by app profiles (pac_url) so they can be evaluated locally.
  const pacUrls = new Map();
  const addPac = (u, owner) => { if (u && /^https?:\/\//i.test(u)) pacUrls.set(u, (pacUrls.get(u) || []).concat(owner)); };
  for (const p of zp) addPac(p.pac_url || p.pacUrl || (p.policyExtension && p.policyExtension.pacUrl), `${p._platform} app profile "${p.name}"`);
  for (const f of snap.data.zccForwardingProfiles || []) for (const a of f.forwardingProfileActions || []) if (a.systemProxyData && Number(a.systemProxyData.enablePAC) === 1) addPac(a.systemProxyData.pacURL, `forwarding profile "${f.name}"`);
  if (pacUrls.size) {
    if (job) job.items.pacFiles = { label: `PAC files referenced by app profiles (${pacUrls.size})`, group: 'zcc', state: 'loading' };
    snap.data.pacFetched = [];
    for (const [u, owners] of pacUrls) {
      try { snap.data.pacFetched.push({ url: u, owners, text: await fetchText(u) }); }
      catch (e) { snap.data.pacFetched.push({ url: u, owners, error: e.message }); }
    }
    const ok = snap.data.pacFetched.filter((x) => x.text).length;
    if (job) Object.assign(job.items.pacFiles, { state: ok === pacUrls.size ? 'ok' : 'error', count: ok, error: ok === pacUrls.size ? undefined : snap.data.pacFetched.filter((x) => x.error).map((x) => `${x.url}: ${x.error}`).join('; ') });
  }
  snap.loadedAt = Date.now();
  return snap;
}

// Resolve a user's groups/department from ZIA (best effort).
// User lookup: ZIA's user list first, then ZIdentity (OneAPI /ziam), which is where ZPA's SCIM/SAML identity comes
// from and which still works when ZIA's /users is blocked for the API client.
const ZID = '/ziam/admin/api/v1';
const recs = (d) => (Array.isArray(d) ? d : (d && (d.records || d.list || d.items)) || []);

// ZIdentity directory index: every user and group, paged (cached 10 minutes per client). Search and exact lookups
// run on this list, so they work even if the API ignores a filter parameter. Capped for very large tenants.
const ZID_MAX = 25000;
async function zidPaged(client, path) {
  const out = []; let complete = true;
  for (let offset = 0; offset < ZID_MAX; offset += 1000) {
    const page = recs(await client.get(`${ZID}/${path}`, { limit: '1000', offset: String(offset) }));
    out.push(...page);
    if (page.length < 1000) break;
    if (offset + 1000 >= ZID_MAX) complete = false;
  }
  return { list: out, complete };
}
async function zidIndex(client) {
  const c = client._zid;
  if (c && Date.now() - c.at < 600000) return c.promise;
  const promise = (async () => {
    const [u, g] = await Promise.all([zidPaged(client, 'users'), zidPaged(client, 'groups').catch(() => ({ list: [], complete: false }))]);
    return { users: u.list, groups: g.list, complete: u.complete };
  })();
  client._zid = { at: Date.now(), promise };
  promise.catch(() => { client._zid = null; });
  return promise;
}
const zidUserKeys = (x) => [x.loginName, x.primaryEmail, x.secondaryEmail, x.displayName].map((v) => String(v || '').toLowerCase());
async function zidUserGroups(client, id) {
  return recs(await client.get(`${ZID}/users/${encodeURIComponent(id)}/groups`, { limit: '1000' })).map((x) => x.name || x.displayName).filter(Boolean);
}

async function lookupUser(client, nameOrEmail, opts = {}) {
  const q = String(nameOrEmail).toLowerCase();
  let zia = null, ziaErr = null, zid = null, zidErr = null;
  try {
    const list = await client.get(`${ZIA}/users`, { search: nameOrEmail, pageSize: '10' });
    const arr2 = Array.isArray(list) ? list : [];
    const u = arr2.find((x) => String(x.email || '').toLowerCase() === q || String(x.name || '').toLowerCase() === q); // exact only
    if (u) zia = { name: u.name, email: u.email, groups: (u.groups || []).map((g) => g.name), department: u.department && u.department.name };
  } catch (e) { ziaErr = e; }
  try {
    const exact = (list) => list.find((x) => zidUserKeys(x).includes(q));
    let u = null;
    if (opts.zidId) u = { id: opts.zidId, loginName: nameOrEmail, primaryEmail: /@/.test(nameOrEmail) ? nameOrEmail : undefined, displayName: opts.name };
    let indexComplete = false;
    if (!u) {
      try { const idx = await zidIndex(client); u = exact(idx.users); indexComplete = idx.complete; client._zidDiag = `ZIdentity directory: ${idx.users.length} user${idx.users.length === 1 ? '' : 's'} read${idx.complete ? '' : ' (capped)'}${u ? '' : `, none with login or email ${nameOrEmail}`}`; }
      catch (e) { zidErr = e; client._zidDiag = `ZIdentity directory couldn't be read: ${e.message}`; }
    }
    if (!u && !indexComplete) { // index unavailable or capped: ask the API with filters, still requiring an exact match
      for (const query of [{ loginName: nameOrEmail }, { 'primaryEmail[like]': nameOrEmail }, { 'loginName[like]': nameOrEmail }]) {
        try { u = exact(recs(await client.get(`${ZID}/users`, Object.assign({ limit: '100' }, query)))); } catch (e) { if (!zidErr) zidErr = e; }
        if (u) break;
      }
    }
    if (u) {
      zid = { name: u.displayName || u.loginName, email: u.primaryEmail || u.loginName, loginName: u.loginName, groups: await zidUserGroups(client, u.id),
        department: u.department && (u.department.displayName || u.department.name), idp: u.idp && (u.idp.displayName || u.idp.name) };
    }
  } catch (e) { zidErr = e; }
  if (!zia && !zid) {
    if (ziaErr && zidErr) throw new Error(`ZIA: ${ziaErr.message} · ZIdentity: ${zidErr.message}`);
    if (ziaErr && !zidErr) return null;
    if (zidErr && !ziaErr) return null;
    return null;
  }
  const groups = [...new Set([...(zia ? zia.groups : []), ...(zid ? zid.groups : [])])];
  return Object.assign({}, zid || {}, zia || {}, { groups, department: (zia && zia.department) || (zid && zid.department),
    source: zia && zid ? 'ZIA + ZIdentity' : zia ? 'ZIA' : 'ZIdentity', ziaError: ziaErr && !zia ? ziaErr.message : undefined });
}

// ZPA SCIM attribute name (e.g. emails.value, userName) by IdP and attribute ID.
async function zpaScimAttrName(client, idpId, attrId) {
  const a = await client.get(`/zpa/mgmtconfig/v1/admin/customers/${client.cfg.zpaCustomerId}/idp/${encodeURIComponent(idpId)}/scimattribute/${encodeURIComponent(attrId)}`);
  return a && (a.name || a.schemaURI);
}

// ZPA's own view of a user: the SCIM groups the IdP pushed for them, per SCIM-enabled IdP. Guards against the API
// ignoring the scimUserName filter (then it would return every group).
async function zpaScimMembership(client, idps, userName) {
  const out = [];
  const base = `/zpa/userconfig/v1/customers/${client.cfg.zpaCustomerId}/scimgroup/idpId`;
  const list = (r) => (Array.isArray(r) ? r : (r && r.list) || []);
  const total = (r) => (r && r.totalCount != null ? +r.totalCount : null);
  for (const idp of idps) {
    try {
      const all = await client.get(`${base}/${encodeURIComponent(idp.id)}`, { pagesize: '1' });
      const mine = await client.get(`${base}/${encodeURIComponent(idp.id)}`, { scimUserName: userName, pagesize: '500' });
      const n = total(mine) != null ? total(mine) : list(mine).length, nAll = total(all);
      const ignored = nAll != null && nAll > 3 && n === nAll;
      out.push({ idpId: String(idp.id), idp: idp.name, groups: ignored ? null : list(mine).map((g) => ({ id: String(g.id), name: g.name })), note: ignored ? 'the API ignored the user filter' : null });
    } catch (e) { out.push({ idpId: String(idp.id), idp: idp.name, groups: null, note: e.message }); }
  }
  return out;
}

// ZPA SCIM group name by ID (rules reference SCIM groups by ID).
async function zpaScimGroupName(client, id) {
  const g = await client.get(`/zpa/userconfig/v1/customers/${client.cfg.zpaCustomerId}/scimgroup/${encodeURIComponent(id)}`);
  return g && g.name;
}

// URL / IP category lookup (read-only POST, up to 100 entries per call). Pass rateRetries: 0 to get 429s back
// as errors (with err.retryAfter) so a long-running caller can wait and report progress itself.
const URL_LOOKUP_MAX = 100;
async function urlLookup(client, urls, { rateRetries } = {}) {
  const out = await client.request('POST', `${ZIA}/urlLookup`, { body: urls, rateRetries });
  return Array.isArray(out) ? out : [];
}

// One catalog entry: a single GET, a multi-part entry (Cloud App Control rule types), or a paged ZPA list.
async function fetchEndpoint(client, e) {
  if (e.multi) {
    const all = [], failed = [];
    const parts = await Promise.all(e.multi.map((part) => client.get(part.path).then((d) => ({ part, d }), (err) => ({ part, err }))));
    for (const { part, d, err } of parts) { // keep rule-type order stable whatever order the responses arrive in
      if (err) failed.push(`${part.type}: ${err.status || err.message}`);
      else for (const r of arr(unwrap(d))) all.push(Object.assign({ ruleType: part.type }, r));
    }
    if (failed.length === e.multi.length) throw new Error(`all rule types failed (${failed[0]})`);
    return { data: all, warning: failed.length ? `${failed.length} rule type(s) not available: ${failed.slice(0, 3).join('; ')}` : undefined };
  }
  const first = await client.get(e.path, e.query);
  let data = unwrap(first);
  const pages = first && +first.totalPages;
  if (e.group === 'zpa' && Array.isArray(data) && pages > 1) {
    for (let pg = 2; pg <= Math.min(pages, 50); pg++) data = data.concat(arr(unwrap(await client.get(e.path, Object.assign({}, e.query, { page: String(pg) })))));
  }
  if (e.slim && Array.isArray(data)) data = data.map(e.slim);
  if (e.pick) data = e.pick(data);
  return { data };
}
const arr = (x) => (Array.isArray(x) ? x : x == null ? [] : [x]);

// Re-read selected policy sets (after a change) into an existing snapshot.
async function refreshKeys(client, snap, keys) {
  for (const e of catalog(client).filter((x) => keys.includes(x.key))) {
    try { snap.data[e.key] = (await fetchEndpoint(client, e)).data; delete snap.errors[e.key]; }
    catch (err) { snap.errors[e.key] = err.message; }
  }
  snap.loadedAt = Date.now();
}

module.exports = { familyOf, FAMILY_GAP, fetchText, zpaScimMembership, zidIndex, zidUserKeys, zpaScimAttrName, zpaScimGroupName, zpaWorks, zpaIdCandidates, jwtClaims, ZClient, loadSnapshot, refreshKeys, ZIA, zpaBase, CAC_TYPES, probe, catalog, lookupUser, urlLookup, URL_LOOKUP_MAX, ENDPOINTS };
