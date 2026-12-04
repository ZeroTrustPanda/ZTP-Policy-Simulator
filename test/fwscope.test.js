'use strict';
// Firewall scope (which forwarding paths the firewall applies to), app profile shadowing, Zscaler-hosted PAC
// recognition, posture requirements in mixed ZPA rules, and disabled rules that would change the outcome.
// Synthetic policy only (no customer data).

const { test } = require('node:test');
const assert = require('node:assert/strict');
const E = require('../src/engine');
const M = require('../src/matchers');
const ZCC = require('../src/zcc');
const ZSR = require('../src/zsranges');

const fwRules = (extra = []) => [
  ...extra,
  { id: 1, name: 'Block malicious IPs and domains', order: 1, rank: 7, state: 'ENABLED', action: 'BLOCK_DROP', destIpCategories: ['MALWARE_SITE'] },
  { id: 9, name: 'Default Firewall Filtering Rule', order: -1, rank: 7, state: 'ENABLED', action: 'BLOCK_DROP', defaultRule: true },
];
const act = (networkType, actionType, enablePacketTunnel) => ({ networkType, actionType, enablePacketTunnel });
function snap(over = {}) {
  return {
    data: Object.assign({
      firewallRules: fwRules(),
      urlFilteringRules: [], sslRules: [], dnsRules: [], cloudAppRules: [], sandboxRules: [], fileTypeRules: [], webDlpRules: [],
      advancedSettings: { enableAdminRankAccess: false },
      locations: [
        { id: 10, name: 'HQ-GRE', ipAddresses: ['198.51.100.10'], ofwEnabled: true },
        { id: 11, name: 'Branch-NoFW', ipAddresses: ['198.51.100.11'], ofwEnabled: false },
        { id: 12, name: 'ORG_DEFAULT', ofwEnabled: false }, // no IPs / VPN credentials: carries no traffic
      ],
      zccForwardingProfiles: [
        { id: 0, name: 'Default', forwardingProfileActions: [act(0, 1, 0), act(1, 3, 0), act(2, 1, 0), act(3, 1, 0)] },
        { id: 5, name: 'ZT2', forwardingProfileActions: [act(0, 1, 1), act(1, 1, 1), act(2, 1, 1), act(3, 1, 1)] },
      ],
      zccPolicies: [],
    }, over),
  };
}
const ctxFor = (target, extra = {}) => { const t = M.parseTarget(target); return Object.assign({ target: t, port: 443, protocol: 'tcp', groups: [], locationGroups: [], resolvedIps: ['203.0.113.80'], categories: ['WEB_SEARCH'], notes: [], useZpa: false }, extra); };
const fwOf = (r) => r.modules.find((m) => m.module === 'Firewall');

test('web traffic blocked by the default firewall rule says why and how to fix it', () => {
  const r = E.simulate(snap({ zccPolicies: [{ id: 1, name: 'All', _platform: 'Windows', ruleOrder: 1, active: 1, groupAll: 1, onNetPolicy: { id: '5', name: 'ZT2' } }] }), ctxFor('https://www.example.com'));
  assert.equal(r.summary.overall, 'BLOCKED');
  assert.equal(r.summary.primary.module, 'Firewall');
  assert.match(r.summary.primary.note, /No Firewall Filtering rule allows web traffic/);
  assert.match(r.summary.primary.note, /HTTP, HTTPS and DNS/);
  assert.equal(fwOf(r).scope.applies, 'depends', 'Branch-NoFW has the firewall off');
  assert.ok(r.summary.lines.some((l) => /The firewall applies to: .*Windows · All \(Z-Tunnel 2\.0\).*Location HQ-GRE/.test(l)));
  const p = r.summary.alsoBasedOn.find((c) => c.kind === 'path');
  assert.ok(p && /Location Branch-NoFW/.test(p.condition) && p.action === 'ALLOW', 'location without firewall is allowed by the web policies');
  assert.ok(!r.summary.alsoBasedOn.some((c) => /ORG_DEFAULT/.test(c.condition)), 'a location with no IPs carries no traffic');
});

test('an allow rule for HTTP/HTTPS lets web traffic through to URL Filtering', () => {
  const allow = { id: 2, name: 'Recommended Firewall Rule', order: 1, rank: 7, state: 'ENABLED', action: 'ALLOW', nwServices: [{ id: 80, name: 'HTTP' }, { id: 443, name: 'HTTPS' }, { id: 53, name: 'DNS' }] };
  const s = snap({ firewallRules: fwRules([allow]).map((r, i) => Object.assign({}, r, r.defaultRule ? {} : { order: i + 1 })),
    networkServices: [{ id: 80, name: 'HTTP', destTcpPorts: [{ start: 80 }] }, { id: 443, name: 'HTTPS', destTcpPorts: [{ start: 443 }] }, { id: 53, name: 'DNS', destUdpPorts: [{ start: 53 }], destTcpPorts: [{ start: 53 }] }] });
  const r = E.simulate(s, ctxFor('https://www.example.com'));
  assert.notEqual(fwOf(r).verdict, 'BLOCK', JSON.stringify(fwOf(r).decidingRule && fwOf(r).decidingRule.criteria));
  assert.equal(r.summary.overall, 'ALLOWED');
});

test('location with "Enable Firewall" off: firewall not applied', () => {
  const r = E.simulate(snap(), ctxFor('https://www.example.com', { location: 'Branch-NoFW' }));
  assert.equal(fwOf(r).verdict, 'N/A');
  assert.match(fwOf(r).reason, /"Enable Firewall" is off for location Branch-NoFW/);
  assert.equal(r.summary.overall, 'ALLOWED');
  const on = E.simulate(snap(), ctxFor('https://www.example.com', { location: 'HQ-GRE' }));
  assert.equal(on.summary.overall, 'BLOCKED');
  assert.equal(fwOf(on).scope.applies, 'yes');
});

test('Z-Tunnel 1.0 paths depend on "Enable Firewall for Z-Tunnel 1.0 and PAC Road Warriors"', () => {
  const pol = [{ id: 1, name: 'Default', _platform: 'Windows', ruleOrder: 1, active: 1, groupAll: 1, onNetPolicy: null }];
  const base = { zccPolicies: pol, locations: [] };
  const unknown = E.simulate(snap(base), ctxFor('https://www.example.com'));
  const p = unknown.summary.alsoBasedOn.find((c) => c.kind === 'path');
  assert.ok(p, 'Z-Tunnel 1.0 path listed');
  assert.match(p.condition, /Windows · Default \(Z-Tunnel 1\.0 \/ Enforce proxy\)/);
  assert.match(p.condition, /only if "Enable Firewall for Z-Tunnel 1\.0 and PAC Road Warriors" is on/);
  const fwd = unknown.modules.find((m) => /Forwarding/.test(m.module));
  assert.match(fwd.profiles[0].forwardingProfile, /Default \(default/);
  const on = E.simulate(snap(Object.assign({}, base, { advancedSettings: { zscalerClientConnector1AndPacRoadWarriorInFirewall: true } })), ctxFor('https://www.example.com'));
  assert.equal(fwOf(on).scope.applies, 'yes');
  assert.ok(!on.summary.alsoBasedOn.some((c) => c.kind === 'path'), 'no exceptions once the setting is on');
  const off = E.simulate(snap(Object.assign({}, base, { advancedSettings: { zscalerClientConnector1AndPacRoadWarriorInFirewall: false } })), ctxFor('https://www.example.com'));
  assert.equal(fwOf(off).verdict, 'N/A', 'every path skips the firewall');
  assert.equal(off.summary.overall, 'ALLOWED');
});

test('first matching app profile wins; later ones on the platform never apply', () => {
  const pol = [
    { id: 1, name: 'Everyone', _platform: 'Windows', ruleOrder: 1, active: 1, groupAll: 1, onNetPolicy: { id: '5', name: 'ZT2' } },
    { id: 2, name: 'Default', _platform: 'Windows', ruleOrder: 2, active: 1, groupAll: 1, onNetPolicy: null },
    { id: 3, name: 'Mac only', _platform: 'macOS', ruleOrder: 1, active: 1, groupAll: 1, onNetPolicy: { id: '5', name: 'ZT2' } },
  ];
  const rows = ZCC.evaluateProfiles({ zccPolicies: pol, zccForwardingProfiles: snap().data.zccForwardingProfiles }, ctxFor('https://www.example.com'), {});
  const d = rows.find((r) => r.name === 'Default');
  assert.equal(d.applies, 'no');
  assert.match(d.appliesTo, /"Everyone" \(order 1\) comes first/);
  assert.equal(rows.find((r) => r.name === 'Mac only').applies, 'yes');
});

test('a Zscaler-hosted PAC that returns a Service Edge IP goes to Zscaler, not "another proxy"', () => {
  assert.equal(ZSR.isZscalerIp('104.129.194.40'), true);
  assert.equal(ZSR.isZscalerIp('203.0.113.9'), false);
  assert.equal(ZCC.pacVerdict('PROXY 104.129.194.40:9400; DIRECT').kind, 'ZSCALER');
  assert.equal(ZCC.pacVerdict('PROXY 203.0.113.9:9400', 'https://pac.zscaler.net/zscaler.net/recommended.pac').kind, 'ZSCALER');
  assert.equal(ZCC.pacVerdict('PROXY 203.0.113.9:8080', 'https://pac.example.org/proxy.pac').kind, 'OTHER_PROXY');
  const pac = require('../src/pac');
  assert.equal(pac.verdict(pac.parseResult('PROXY 165.225.10.10:9400; DIRECT')).kind, 'ZSCALER');
  assert.equal(pac.verdict(pac.parseResult('PROXY 203.0.113.9:8080')).kind, 'OTHER_PROXY');
});

test('ZPA rule with posture and other open conditions still says what posture it needs', () => {
  const s = { data: {
    zpaApps: [{ id: 'a1', name: 'EHR', domainNames: ['ehr.example.org'], enabled: true, tcpPortRanges: ['443', '443'] }],
    zpaPostureProfiles: [{ postureUdid: 'p1', name: 'EDR running', postureType: 'FILE_PATH', postureTypeValue: '2', postureConfig: { filePath: 'C:\\EDR\\agent.exe' }, platformType: ['WINDOWS'] }],
    zpaAccessRules: [
      { id: 'r1', name: 'Admins', ruleOrder: 1, action: 'ALLOW', conditions: [{ operator: 'OR', operands: [{ objectType: 'SCIM', lhs: '99', name: 'userName', rhs: 'admin@example.org' }] }] },
      { id: 'r2', name: 'Clinicians', ruleOrder: 2, action: 'ALLOW', conditions: [
        { operator: 'OR', operands: [{ objectType: 'APP', rhs: 'a1', name: 'EHR' }] },
        { operator: 'OR', operands: [{ objectType: 'SCIM_GROUP', lhs: '7', rhs: '55', name: 'Clinicians' }] },
        { operator: 'OR', operands: [{ objectType: 'POSTURE', lhs: 'p1', rhs: 'true' }] }] },
    ],
    firewallRules: fwRules(), urlFilteringRules: [], locations: [], zccPolicies: [], zccForwardingProfiles: [],
  } };
  const r = E.simulate(s, ctxFor('https://ehr.example.org', { useZpa: true, resolvedIps: [] }));
  const z = r.modules.find((m) => m.module === 'ZPA Access Policy');
  assert.equal(z.deviceConditional, undefined, 'posture is not the only open condition');
  assert.equal(z.postureNeeds.length, 1);
  assert.equal(z.postureNeeds[0].name, 'EDR running');
  assert.match(z.postureNeeds[0].requirement, /file path C:\\EDR\\agent\.exe exists \(Windows\)/);
  assert.ok(z.postureNeeds[0].alsoNeeds.some((x) => /SCIM group/.test(x)));
  const cond = r.summary.alsoBasedOn.map((c) => c.condition).join(' | ');
  assert.match(cond, /needs file path C:\\EDR\\agent\.exe exists/);
  assert.match(cond, /SCIM attribute userName = admin@example\.org/);
});

test('a disabled rule that would change the outcome is reported', () => {
  const allow = { id: 2, name: 'Allow web (disabled)', order: 1, rank: 7, state: 'DISABLED', action: 'ALLOW' };
  const r = E.simulate(snap({ firewallRules: fwRules([allow]), locations: [], zccPolicies: [] }), ctxFor('https://www.example.com'));
  assert.equal(r.summary.overall, 'BLOCKED');
  const d = r.summary.alsoBasedOn.find((c) => c.kind === 'disabled');
  assert.ok(d, JSON.stringify(r.summary.alsoBasedOn));
  assert.equal(d.rule, 'Allow web (disabled)');
  assert.equal(d.action, 'ALLOW');
});
