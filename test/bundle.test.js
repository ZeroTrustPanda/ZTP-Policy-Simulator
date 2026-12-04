'use strict';
// Browser-side bundle opener (public/zcc/bundle.js): reads a ZCC export's central directory, picks logs by time
// range, and re-packs the chosen entries from their original compressed bytes. The server must unzip the result as
// it would any upload. Synthetic bundle built here (no customer data).

const { test } = require('node:test');
const assert = require('node:assert/strict');
const zlib = require('node:zlib');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { expandUpload } = require('../src/zcc/parser');

// Minimal zip writer (deflate, with optional per-entry modified time).
function crc32(buf) {
  let c, crc = 0xffffffff;
  for (let n = 0; n < buf.length; n++) { c = (crc ^ buf[n]) & 0xff; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; crc = (crc >>> 8) ^ c; }
  return (crc ^ 0xffffffff) >>> 0;
}
function zip(files) {
  const parts = [], cen = []; let off = 0;
  for (const f of files) {
    const data = Buffer.isBuffer(f.data) ? f.data : Buffer.from(f.data);
    const comp = zlib.deflateRawSync(data), name = Buffer.from(f.name);
    const d = f.mtime || new Date(Date.UTC(2026, 6, 1));
    const dosT = (d.getUTCHours() << 11) | (d.getUTCMinutes() << 5) | (d.getUTCSeconds() >> 1);
    const dosD = ((d.getUTCFullYear() - 1980) << 9) | ((d.getUTCMonth() + 1) << 5) | d.getUTCDate();
    const h = Buffer.alloc(30); h.writeUInt32LE(0x04034b50, 0); h.writeUInt16LE(20, 4); h.writeUInt16LE(8, 8); h.writeUInt16LE(dosT, 10); h.writeUInt16LE(dosD, 12);
    h.writeUInt32LE(crc32(data), 14); h.writeUInt32LE(comp.length, 18); h.writeUInt32LE(data.length, 22); h.writeUInt16LE(name.length, 26);
    parts.push(h, name, comp);
    const c = Buffer.alloc(46); c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); c.writeUInt16LE(20, 6); c.writeUInt16LE(8, 10); c.writeUInt16LE(dosT, 12); c.writeUInt16LE(dosD, 14);
    c.writeUInt32LE(crc32(data), 16); c.writeUInt32LE(comp.length, 20); c.writeUInt32LE(data.length, 24); c.writeUInt16LE(name.length, 28); c.writeUInt32LE(off, 42);
    cen.push(c, name); off += 30 + name.length + comp.length;
  }
  const cd = Buffer.concat(cen), e = Buffer.alloc(22);
  e.writeUInt32LE(0x06054b50, 0); e.writeUInt16LE(files.length, 8); e.writeUInt16LE(files.length, 10); e.writeUInt32LE(cd.length, 12); e.writeUInt32LE(off, 16);
  return Buffer.concat([...parts, cd, e]);
}
const pad = (n) => String(n).padStart(2, '0');
const stamp = (t) => `${t.getUTCFullYear()}-${pad(t.getUTCMonth() + 1)}-${pad(t.getUTCDate())}-${pad(t.getUTCHours())}-${pad(t.getUTCMinutes())}-${pad(t.getUTCSeconds())}.000000`;
const line = (t, msg) => `${t.toISOString().replace('T', ' ').replace('Z', '')}000(-0500)[1:2] INF ${msg}`;
function logText(t, n) { const out = []; for (let i = 0; i < n; i++) out.push(line(new Date(t.getTime() + i * 1000), `event ${i}`)); return out.join('\n') + '\n'; }

// 6 days, 4 rotated tunnel logs a day in log-AAAA/, plus a service log per day and a UPM log.
const files = [{ name: 'SystemInfo.xml', data: '<x/>' }, { name: 'zapprd.log', data: 'no timestamps\n' }];
const t0 = Date.UTC(2026, 6, 1);
for (let d = 0; d < 6; d++) {
  for (let k = 0; k < 4; k++) {
    const t = new Date(t0 + d * 86400e3 + k * 6 * 3600e3);
    const inner = zip([{ name: `ZSATunnel_${stamp(t)}.log`, data: logText(t, 50) }]);
    files.push({ name: `log-AAAA/ZSATunnel_${stamp(t)}.log.zip`, data: inner, mtime: new Date(t.getTime() + 6 * 3600e3) });
  }
  const t = new Date(t0 + d * 86400e3);
  files.push({ name: `log-AAAA/ZSAService_${stamp(t)}.log`, data: logText(t, 20), mtime: new Date(t.getTime() + 3600e3) });
}
files.push({ name: `ZSAUpm_${stamp(new Date(t0))}.log`, data: logText(new Date(t0), 10) });
// A log caught mid-rotation at export time: the plain file and a half-written .log.zip of the same name.
const tRot = new Date(t0 + 6 * 86400e3);
files.push({ name: `log-AAAA/ZSATunnel_${stamp(tRot)}.log`, data: logText(tRot, 5), mtime: new Date(tRot.getTime() + 600e3) });
files.push({ name: `log-AAAA/ZSATunnel_${stamp(tRot)}.log.zip`, data: Buffer.from('PK\u0003\u0004truncated'), mtime: new Date(tRot.getTime() + 600e3) });
const BUNDLE = zip(files);

const load = () => import(pathToFileURL(path.join(__dirname, '../public/zcc/bundle.js')).href);

test('reads the central directory and dates every log', async () => {
  const B = await load();
  const entries = await B.readCentralDirectory(new Blob([BUNDLE]));
  assert.equal(entries.length, files.length);
  const inv = B.inventory(entries);
  assert.equal(inv.logs.length, files.length - 2, 'SystemInfo.xml is not a log; the half-written .log.zip is skipped');
  const tun = inv.logs.filter((l) => l.group === 'tunnel');
  assert.equal(tun.length, 25);
  assert.ok(tun.every((l) => l.folder === 'log-AAAA'));
  assert.equal(tun.filter((l) => !l.rotated).length, 1, 'the plain copy is kept');
  const first = tun.sort((a, b) => a.start - b.start)[0];
  assert.equal(first.start, t0);
  assert.equal(first.end, t0 + 6 * 3600e3, 'ends where the next file starts');
  assert.equal(inv.newest, t0 + 6 * 86400e3, 'the latest busy period ends where the small last file begins (a near-empty day does not anchor the range)');
  assert.equal(inv.untimed, 1);
});

test('selects logs overlapping the range, by group and folder', async () => {
  const B = await load();
  const inv = B.inventory(await B.readCentralDirectory(new Blob([BUNDLE])));
  const groups = ['tunnel', 'service', 'other'];
  const day = B.select(inv, { from: t0 + 2 * 86400e3, to: t0 + 3 * 86400e3 - 1, groups });
  const tun = day.filter((l) => l.group === 'tunnel');
  assert.equal(tun.length, 4, 'the four that start that day (the one before ends exactly at midnight)');
  const mid = B.select(inv, { from: t0 + 2 * 86400e3 + 3600e3, to: t0 + 2 * 86400e3 + 2 * 3600e3, groups: ['tunnel'] });
  assert.equal(mid.length, 1, 'a range inside one file selects that file');
  assert.equal(day.filter((l) => l.group === 'service').length, 1);
  assert.ok(!day.some((l) => l.base === 'zapprd.log'), 'undated logs only with no time limit');
  assert.ok(B.select(inv, { groups }).some((l) => l.base === 'zapprd.log'));
  assert.equal(B.select(inv, { groups: ['upm'] }).length, 1);
  assert.equal(B.select(inv, { groups, folders: [''] }).filter((l) => l.group === 'tunnel').length, 0);
});

test('re-packed entries unzip on the server to the same logs', async () => {
  const B = await load();
  const blob = new Blob([BUNDLE]);
  const inv = B.inventory(await B.readCentralDirectory(blob));
  const sel = B.select(inv, { from: t0 + 86400e3, to: t0 + 2 * 86400e3 - 1, groups: ['tunnel', 'service'] });
  const parts = B.batches(sel, 1500); // force several batches
  assert.ok(parts.length > 1);
  const names = [];
  for (const p of parts) {
    const z = new Uint8Array(await (await B.buildZip(blob, p)).arrayBuffer());
    const out = expandUpload('part.zip', z, {});
    assert.ok(out.every((f) => !f.error), JSON.stringify(out.filter((f) => f.error)));
    for (const f of out) { names.push(f.name); assert.match(f.text, /INF event 0/); }
  }
  assert.equal(names.filter((n) => /ZSATunnel/.test(n)).length, sel.filter((l) => l.group === 'tunnel').length);
  assert.ok(names.some((n) => /ZSAService/.test(n)));
});

test('default range fits the budget', async () => {
  const B = await load();
  const inv = B.inventory(await B.readCentralDirectory(new Blob([BUNDLE])));
  const all = B.select(inv, { from: inv.newest - 7 * 86400e3, to: inv.newest, groups: ['tunnel'] }).reduce((n, l) => n + l.est, 0);
  assert.equal(B.defaultPreset(inv, ['tunnel'], all * 10), '7d');
  const key = B.defaultPreset(inv, ['tunnel'], all / 3);
  const p = B.PRESETS.find((x) => x.key === key);
  const est = B.select(inv, { from: inv.newest - p.ms, to: inv.newest, groups: ['tunnel'] }).reduce((n, l) => n + l.est, 0);
  assert.ok(est <= (all / 3) * 0.6, `${key}: ${est}`);
});
