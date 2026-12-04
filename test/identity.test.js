'use strict';
// ZCC Log Explorer: who and which device a log bundle belongs to (for "Simulate policy" as that user on that device).
// Line formats follow real Client Connector logs; names and IDs here are synthetic.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const zlib = require('node:zlib');
const P = require('../src/zcc/parser');
const { createDataset } = require('../src/zcc/store');

const H = (t, msg) => `2026-12-01 ${t}(-0500)[100:200] INF ${msg}`;
const DEV = 'A54C184B69E722D6587F308E9C2F92DA3B4FFAE1';
const SYSINFO = 'Command: C:\\Windows\\system32\\systeminfo\r\nOutput: \r\nHost Name:                     RAD-WS-014\r\nOS Name:                       Microsoft Windows 11 Enterprise\r\nOS Version:                    10.0.22631 N/A Build 22631\r\n';
const APPINFO = `<AppInfo>\nCOMMERCIAL BINARY\n<SysInfo><![CDATA[\n\n${SYSINFO}]]></SysInfo></AppInfo>`;

function zip(files) {
  const crc32 = (buf) => { let c, crc = 0xffffffff; for (let n = 0; n < buf.length; n++) { c = (crc ^ buf[n]) & 0xff; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; crc = (crc >>> 8) ^ c; } return (crc ^ 0xffffffff) >>> 0; };
  const parts = [], cen = []; let off = 0;
  for (const f of files) {
    const data = Buffer.from(f.data), comp = zlib.deflateRawSync(data), name = Buffer.from(f.name);
    const h = Buffer.alloc(30); h.writeUInt32LE(0x04034b50, 0); h.writeUInt16LE(20, 4); h.writeUInt16LE(8, 8); h.writeUInt32LE(crc32(data), 14); h.writeUInt32LE(comp.length, 18); h.writeUInt32LE(data.length, 22); h.writeUInt16LE(name.length, 26);
    const c = Buffer.alloc(46); c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); c.writeUInt16LE(20, 6); c.writeUInt16LE(8, 10); c.writeUInt32LE(crc32(data), 16); c.writeUInt32LE(comp.length, 20); c.writeUInt32LE(data.length, 24); c.writeUInt16LE(name.length, 28); c.writeUInt32LE(off, 42);
    parts.push(h, name, comp); cen.push(c, name); off += 30 + name.length + comp.length;
  }
  const cd = Buffer.concat(cen), e = Buffer.alloc(22);
  e.writeUInt32LE(0x06054b50, 0); e.writeUInt16LE(files.length, 8); e.writeUInt16LE(files.length, 10); e.writeUInt32LE(cd.length, 12); e.writeUInt32LE(off, 16);
  return new Uint8Array(Buffer.concat([...parts, cd, e]));
}

test('device name and OS from AppInfo.xml; device ID from Client Connector file names', () => {
  assert.deepEqual(P.appInfoMeta(APPINFO), { hostname: 'RAD-WS-014', os: 'Windows 11 Enterprise' });
  assert.equal(P.appInfoMeta('<AppInfo>nothing useful</AppInfo>'), null);
  assert.equal(P.deviceIdFromName(`log-${DEV.toLowerCase()}/ZSATunnel_2026-12-01-10-00-00.000000.log`), DEV);
  assert.equal(P.deviceIdFromName(`tray_notifications_${DEV}.db`), DEV);
  assert.equal(P.deviceIdFromName('ZSATunnel_2026-12-01-10-00-00.000000.log'), null);
});

test('signed-in user: the Client Connector login wins over the Windows logon account', () => {
  const lines = [
    H('09:00:00.000000', 'Logon SID full user name: CORP\\jdoe'),
    H('09:00:01.000000', 'ZSAUserNameForm_Initialized ZSAAuth.clientPolicy.loginName: '),
    H('09:00:02.000000', 'ZSAUserNameForm_Initialized ZSAAuth.clientPolicy.loginName: dana.lee@hospital.example'),
    H('09:00:03.000000', 'Logon SID full user name: NT AUTHORITY\\SYSTEM'),
    H('09:00:04.000000', 'support contact noreply@hospital.example user: noreply@hospital.example'),
  ].join('\n');
  const tl = P.buildTimeline([{ name: 'ZSATray_2026-12-01-09-00-00.000000.log', text: lines }]);
  const u = P.findUsers(tl);
  assert.equal(u.user, 'dana.lee@hospital.example');
  assert.deepEqual(u.users.map((x) => [x.user, x.how]), [['dana.lee@hospital.example', 'Client Connector login'], ['jdoe', 'Windows logon']]);
  const only = P.findUsers(P.buildTimeline([{ name: 'ZSAService_2026-12-01-09-00-00.000000.log', text: H('09:00:00.000000', 'Domain\\Username: EC2AMAZ-TEST01\\jdoe') }]));
  assert.equal(only.user, 'jdoe', 'not enrolled: falls back to the Windows account');
});

test('a bundle upload yields the user, device name and device ID on the dataset', () => {
  const bundle = zip([
    { name: `log-${DEV}/AppInfo.xml`, data: APPINFO },
    { name: `log-${DEV}/ZSATray_2026-12-01-09-00-00.000000.log`, data: H('09:00:02.000000', 'ZSAAuth.clientPolicy.loginName: dana.lee@hospital.example') },
    { name: `log-${DEV}/ZSATunnel_2026-12-01-09-00-00.000000.log`, data: H('09:00:05.000000', 'Changing ZIA state from: OFF to CONNECTING') },
    { name: `log-${DEV}/upm_device_stats_${DEV}.db`, data: 'binary' },
  ]);
  const files = P.expandUpload('bundle.zip', bundle, {});
  assert.ok(files.some((f) => f.meta && f.meta.hostname === 'RAD-WS-014'));
  assert.ok(!files.some((f) => /\.db$/.test(f.name) && f.text), 'the .db file is not read');
  const d = createDataset('t', 'upload', 'test-owner');
  d.addFiles(files);
  d.finalize();
  const id = d.summary().identity;
  assert.equal(id.user, 'dana.lee@hospital.example');
  assert.equal(id.hostname, 'RAD-WS-014');
  assert.equal(id.deviceId, DEV);
  assert.equal(id.devices[0].os, 'Windows 11 Enterprise');
});
