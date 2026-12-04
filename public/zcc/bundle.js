// Open a Client Connector log bundle (.zip) in the browser and send the server only the logs you choose.
//
// A full ZCC export can be several GB: every rotated ZSATunnel log for months, as nested .log.zip files. Uploading all
// of it fails ("Failed to fetch") and parsing it would exhaust memory. Instead:
//   1. read the zip's central directory (the last few hundred KB of the file) — no decompression;
//   2. work out each log's time span: start from the timestamp in its name, end from the next file of the same
//      component (or the zip entry's modified time for the newest one);
//   3. keep the logs that overlap the chosen time range and components;
//   4. send them in batches, each batch a small zip assembled from the bundle's original compressed bytes
//      (Blob slices: nothing is decompressed or re-encoded in the browser, so this works in every browser and uses
//      little memory). The server unzips them as it would any upload.

const SIG = { EOCD: 0x06054b50, EOCD64_LOC: 0x07064b50, EOCD64: 0x06064b50, CEN: 0x02014b50, LOC: 0x04034b50 };
const view = async (blob, start, end) => new DataView(await blob.slice(start, end).arrayBuffer());

export async function readCentralDirectory(blob) {
  const size = blob.size;
  const tailLen = Math.min(size, 65557 + 20);
  const tail = await view(blob, size - tailLen, size);
  let eocd = -1;
  for (let i = tail.byteLength - 22; i >= 0; i--) if (tail.getUint32(i, true) === SIG.EOCD) { eocd = i; break; }
  if (eocd < 0) throw new Error('This is not a zip file, or it is damaged (no central directory).');
  let count = tail.getUint16(eocd + 10, true), cdSize = tail.getUint32(eocd + 12, true), cdOff = tail.getUint32(eocd + 16, true);
  if (count === 0xffff || cdSize === 0xffffffff || cdOff === 0xffffffff) {
    const loc = eocd - 20;
    if (loc >= 0 && tail.getUint32(loc, true) === SIG.EOCD64_LOC) {
      const z = Number(tail.getBigUint64(loc + 8, true));
      const z64 = await view(blob, z, z + 56);
      if (z64.getUint32(0, true) === SIG.EOCD64) {
        count = Number(z64.getBigUint64(32, true)); cdSize = Number(z64.getBigUint64(40, true)); cdOff = Number(z64.getBigUint64(48, true));
      }
    }
  }
  if (cdOff + cdSize > size) throw new Error('The zip file is incomplete (was the download or copy cut short?).');
  const cd = await view(blob, cdOff, cdOff + cdSize);
  const utf8 = new TextDecoder('utf-8'), latin = new TextDecoder('latin1');
  const out = [];
  let p = 0;
  for (let i = 0; i < count && p + 46 <= cd.byteLength; i++) {
    if (cd.getUint32(p, true) !== SIG.CEN) break;
    const flags = cd.getUint16(p + 8, true), method = cd.getUint16(p + 10, true);
    const time = cd.getUint16(p + 12, true), date = cd.getUint16(p + 14, true), crc = cd.getUint32(p + 16, true);
    let csize = cd.getUint32(p + 20, true), usize = cd.getUint32(p + 24, true), lho = cd.getUint32(p + 42, true);
    const nlen = cd.getUint16(p + 28, true), elen = cd.getUint16(p + 30, true), clen = cd.getUint16(p + 32, true);
    const nameBytes = new Uint8Array(cd.buffer, cd.byteOffset + p + 46, nlen).slice();
    const name = (flags & 0x0800 ? utf8 : latin).decode(nameBytes);
    if (csize === 0xffffffff || usize === 0xffffffff || lho === 0xffffffff) {
      let e = p + 46 + nlen; const end = e + elen;
      while (e + 4 <= end) {
        const id = cd.getUint16(e, true), sz = cd.getUint16(e + 2, true); let q = e + 4;
        if (id === 1) {
          if (usize === 0xffffffff) { usize = Number(cd.getBigUint64(q, true)); q += 8; }
          if (csize === 0xffffffff) { csize = Number(cd.getBigUint64(q, true)); q += 8; }
          if (lho === 0xffffffff) lho = Number(cd.getBigUint64(q, true));
        }
        e += 4 + sz;
      }
    }
    out.push({ name, nameBytes, flags, method, time, date, crc, csize, usize, lho, mtime: dosTime(date, time) });
    p += 46 + nlen + elen + clen;
  }
  return out;
}

// DOS date/time from the zip, as a naive (wall-clock) epoch like the timestamps in ZCC file names.
function dosTime(d, t) {
  if (!d) return null;
  return Date.UTC(1980 + (d >> 9), ((d >> 5) & 15) - 1, d & 31, t >> 11, (t >> 5) & 63, (t & 31) * 2);
}

export const GROUPS = [
  { key: 'tunnel', label: 'Tunnel', hint: 'ZSATunnel — ZIA and ZPA traffic', re: /^ZSATunnel/i, on: true },
  { key: 'service', label: 'Service', hint: 'ZSAService — login, policy, posture', re: /^ZSAService/i, on: true },
  { key: 'tray', label: 'Tray app', hint: 'ZSATray, ZSATrayManager, ZSATrayHelper', re: /^ZSATray/i, on: true },
  { key: 'helper', label: 'Helper', hint: 'ZSAHelper — installs and updates', re: /^ZSAHelper/i, on: false },
  { key: 'upm', label: 'UPM / ZDX', hint: 'ZSAUpm* — Digital Experience, large and not ZPA related', re: /^(ZSAUpm|com\.zscaler\.UPM)/i, on: false },
  { key: 'other', label: 'Other logs', hint: 'credential provider, setup and other logs', re: /./, on: true },
];
const TS_RE = /_(\d{4})-(\d{2})-(\d{2})-(\d{2})-(\d{2})-(\d{2})(?:\.\d+)?/;
const isLog = (base) => { const n = base.replace(/\.zip$/i, ''); return /\.(log|txt)$/i.test(n) || /\.log\.\d+$/i.test(n); };

// Log files in the bundle with component, folder, time span and estimated text size.
export function inventory(entries) {
  const logs = [];
  // A log being rotated when the bundle was exported can appear twice: X.log and a half-written X.log.zip. Keep the
  // plain copy.
  const plain = new Set(entries.filter((e) => /\.log$/i.test(e.name)).map((e) => e.name.toLowerCase()));
  for (const e of entries) {
    if (/\.log\.zip$/i.test(e.name) && plain.has(e.name.slice(0, -4).toLowerCase())) continue;
    if (e.name.endsWith('/') || e.name.includes('__MACOSX')) continue;
    const base = e.name.split('/').pop();
    if (!base || base.startsWith('.') || !isLog(base)) continue;
    if (e.flags & 1 || ![0, 8].includes(e.method)) continue; // encrypted or unsupported compression
    const m = TS_RE.exec(base);
    const comp = base.replace(TS_RE, '').replace(/\.(log|txt)(\.\d+)?(\.zip)?$/i, '').replace(/[_.-]+$/, '') || base;
    const group = GROUPS.find((g) => g.re.test(base)).key;
    const folder = e.name.includes('/') ? e.name.slice(0, e.name.lastIndexOf('/')) : '';
    logs.push(Object.assign({}, e, { base, comp, group, folder, rotated: /\.zip$/i.test(base),
      start: m ? Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) : null }));
  }
  // Time span: until the next file of the same component in the same folder; the newest runs to its modified time.
  const series = new Map();
  for (const l of logs) if (l.start != null) {
    const k = l.folder + '|' + l.comp;
    if (!series.has(k)) series.set(k, []);
    series.get(k).push(l);
  }
  for (const list of series.values()) {
    list.sort((a, b) => a.start - b.start);
    // The newest file runs to its modified time, but no longer than files in this series usually last: a log that
    // was touched again weeks later (or a zip that stamped every entry with the export time) shouldn't stretch.
    const gaps = list.slice(1).map((l, i) => l.start - list[i].start).sort((a, b) => a - b);
    const typical = gaps.length ? Math.max(15 * 60e3, gaps[Math.floor(gaps.length / 2)]) : 86400e3;
    list.forEach((l, i) => { const next = list[i + 1]; l.end = next ? next.start : Math.min(Math.max(l.start, l.mtime || l.start), l.start + typical); });
  }
  // Text size: plain logs are known; rotated .log.zip files are estimated from this bundle's own compression ratio.
  const ratios = {};
  for (const g of GROUPS) {
    const r = logs.filter((l) => l.group === g.key && !l.rotated && l.csize > 65536).map((l) => l.usize / l.csize).sort((a, b) => a - b);
    ratios[g.key] = r.length ? r[Math.floor(r.length / 2)] : 10;
  }
  for (const l of logs) l.est = l.rotated ? Math.round(l.usize * ratios[l.group]) : l.usize;
  const timed = logs.filter((l) => l.start != null);
  const anchorSet = timed.filter((l) => l.group === 'tunnel').length ? timed.filter((l) => l.group === 'tunnel') : timed;
  // "Newest" = the end of the last day with real activity (at least a tenth of the busiest day), so a stray small log
  // written much later doesn't leave the default range nearly empty.
  const vol = new Map();
  for (const l of anchorSet) { const d = Math.floor(l.start / 86400e3); vol.set(d, (vol.get(d) || 0) + l.est); }
  const peak = Math.max(0, ...vol.values());
  const lastDay = Math.max(-Infinity, ...[...vol].filter(([, v]) => v >= peak * 0.1).map(([d]) => d));
  const recent = anchorSet.filter((l) => Math.floor(l.start / 86400e3) === lastDay);
  const folders = [...new Set(logs.map((l) => l.folder))].sort().map((f) => {
    const ls = logs.filter((l) => l.folder === f && l.start != null);
    return { name: f, count: logs.filter((l) => l.folder === f).length, from: ls.length ? Math.min(...ls.map((l) => l.start)) : null, to: ls.length ? Math.max(...ls.map((l) => l.end)) : null };
  });
  return {
    logs, folders,
    from: timed.length ? Math.min(...timed.map((l) => l.start)) : null,
    to: timed.length ? Math.max(...timed.map((l) => l.end)) : null,
    newest: recent.length ? Math.max(...recent.map((l) => Math.min(l.end, l.start + 86400e3))) : null,
    untimed: logs.filter((l) => l.start == null).length,
  };
}

// Logs overlapping [from, to] (null = no limit), in the chosen groups and folders. Logs with no date in their name are
// included only when there is no time limit.
export function select(inv, { from = null, to = null, groups, folders }) {
  const g = new Set(groups), f = folders ? new Set(folders) : null;
  const all = from == null && to == null;
  return inv.logs.filter((l) => g.has(l.group) && (!f || f.has(l.folder))
    && (l.start == null ? all : (to == null || l.start <= to) && (from == null || l.end > from || l.start >= from)));
}

export const PRESETS = [
  { key: '1h', label: '1 hour', ms: 3600e3 },
  { key: '6h', label: '6 hours', ms: 6 * 3600e3 },
  { key: '24h', label: '24 hours', ms: 86400e3 },
  { key: '3d', label: '3 days', ms: 3 * 86400e3 },
  { key: '7d', label: '7 days', ms: 7 * 86400e3 },
  { key: 'all', label: 'Everything', ms: null },
];
// Largest preset (up to 7 days) whose selection fits comfortably in the server's budget.
export function defaultPreset(inv, groups, budget) {
  for (const key of ['7d', '3d', '24h', '6h', '1h']) {
    const p = PRESETS.find((x) => x.key === key);
    const sel = select(inv, { from: inv.newest - p.ms, to: inv.newest, groups });
    if (sel.reduce((n, l) => n + l.est, 0) <= budget * 0.6) return key;
  }
  return '1h';
}

// A zip of the chosen entries, assembled from the bundle's own compressed bytes.
export async function buildZip(blob, entries) {
  const parts = [], cen = [];
  let off = 0;
  for (const e of entries) {
    const lh = await view(blob, e.lho, e.lho + 30);
    if (lh.getUint32(0, true) !== SIG.LOC) throw new Error(`Damaged entry in the bundle: ${e.name}`);
    const dataStart = e.lho + 30 + lh.getUint16(26, true) + lh.getUint16(28, true);
    const flags = e.flags & 0x0800; // keep the UTF-8 name flag; sizes are known, so no data descriptor
    const h = new DataView(new ArrayBuffer(30));
    h.setUint32(0, SIG.LOC, true); h.setUint16(4, 20, true); h.setUint16(6, flags, true); h.setUint16(8, e.method, true);
    h.setUint16(10, e.time, true); h.setUint16(12, e.date, true); h.setUint32(14, e.crc, true);
    h.setUint32(18, e.csize, true); h.setUint32(22, e.usize, true); h.setUint16(26, e.nameBytes.length, true);
    parts.push(h.buffer, e.nameBytes, blob.slice(dataStart, dataStart + e.csize));
    const c = new DataView(new ArrayBuffer(46));
    c.setUint32(0, SIG.CEN, true); c.setUint16(4, 20, true); c.setUint16(6, 20, true); c.setUint16(8, flags, true); c.setUint16(10, e.method, true);
    c.setUint16(12, e.time, true); c.setUint16(14, e.date, true); c.setUint32(16, e.crc, true);
    c.setUint32(20, e.csize, true); c.setUint32(24, e.usize, true); c.setUint16(28, e.nameBytes.length, true); c.setUint32(42, off, true);
    cen.push(c.buffer, e.nameBytes);
    off += 30 + e.nameBytes.length + e.csize;
  }
  const cdSize = cen.reduce((n, x) => n + x.byteLength, 0);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, SIG.EOCD, true); end.setUint16(8, entries.length, true); end.setUint16(10, entries.length, true);
  end.setUint32(12, cdSize, true); end.setUint32(16, off, true);
  return new Blob([...parts, ...cen, end.buffer], { type: 'application/zip' });
}

// Side files that name the device (AppInfo.xml holds the machine name and OS) for the chosen folders, and the
// device IDs Client Connector puts in folder and file names (log-<ID>/, *_<ID>.db).
export function deviceMeta(entries, folders) {
  const want = new Set(folders);
  const folderOf = (n) => (n.includes('/') ? n.slice(0, n.lastIndexOf('/')) : '');
  const appInfo = entries.filter((e) => /(^|\/)AppInfo\.xml$/i.test(e.name) && want.has(folderOf(e.name)) && e.usize < 8 * 1048576 && [0, 8].includes(e.method) && !(e.flags & 1));
  const ids = new Set();
  for (const e of entries) {
    if (!want.has(folderOf(e.name))) continue;
    const m = /(?:^|\/)log-([0-9a-f]{32,64})\//i.exec(e.name) || /_([0-9a-f]{32,64})\.db$/i.exec(e.name);
    if (m) ids.add(m[1].toUpperCase());
  }
  return { appInfo, deviceIds: [...ids] };
}

// Batches of at most maxBytes compressed (and maxCount entries) per request.
export function batches(entries, maxBytes = 48 * 1048576, maxCount = 400) {
  const out = [];
  let cur = [], size = 0;
  for (const e of entries) {
    if (cur.length && (size + e.csize > maxBytes || cur.length >= maxCount)) { out.push(cur); cur = []; size = 0; }
    cur.push(e); size += e.csize;
  }
  if (cur.length) out.push(cur);
  return out;
}

// Files per day, for the bundle's activity strip.
export function perDay(inv, groups) {
  const g = new Set(groups);
  const days = new Map();
  for (const l of inv.logs) {
    if (l.start == null || !g.has(l.group)) continue;
    const d = Math.floor(l.start / 86400e3);
    days.set(d, (days.get(d) || 0) + l.est);
  }
  return days;
}
