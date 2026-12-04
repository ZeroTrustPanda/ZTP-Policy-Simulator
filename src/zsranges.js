'use strict';
// Is a proxy address Zscaler? Used for PAC results.
//
// A PAC file hosted in ZIA (pac.<cloud>/...) is served with ${GATEWAY} etc. already replaced by the address of a
// nearby ZIA Public Service Edge, so a PAC fetched by the toolkit returns e.g. "PROXY 104.129.194.40:9400".
// That is Zscaler, not "another proxy". We recognise it two ways:
//   1. the IP is in a published Zscaler range (config.zscaler.com/<cloud>/cenr and /hubs; aggregate prefixes), or
//   2. the PAC itself came from a Zscaler PAC host and the proxy is an IP literal (a substituted gateway macro).
const M = require('./matchers');

// Aggregate prefixes from Zscaler's published lists. Not exhaustive: rule 2 covers new edges in Zscaler-hosted PACs.
const RANGES = [
  '8.25.203.0/24', '64.74.126.64/26', '70.39.159.0/24', '72.52.96.0/26', '89.167.131.0/24', '94.188.131.0/25',
  '101.2.192.0/18', '104.129.192.0/20', '112.137.170.0/24', '124.248.141.0/24', '136.226.0.0/16', '137.31.0.0/16',
  '137.83.128.0/18', '140.210.152.0/23', '147.161.128.0/17', '154.113.23.0/24', '159.254.58.0/23', '159.254.62.0/23',
  '159.254.66.0/23', '165.225.0.0/16', '167.103.0.0/16', '170.85.0.0/16', '185.46.212.0/22', '197.98.201.0/24',
  '199.168.148.0/22', '205.220.52.0/22', '205.220.118.0/23', '209.51.184.0/26', '211.144.19.0/24', '213.152.228.0/24',
  '216.52.207.64/26', '216.218.133.192/26', '220.243.154.0/23', '221.122.91.0/24',
];
const NAME = /zscaler|zscloud|zscalerone|zscalertwo|zscalerthree|zscalerbeta|zscalergov|zscalerten|zspreview|\$\{?(GATEWAY|SECONDARY_GATEWAY|COUNTRY_GATEWAY|GATEWAY_HOST|ZAPP_[A-Z_]+)\}?/i;
const PAC_HOST = /^https?:\/\/(pac\.|[^/]*\.)?(zscaler(one|two|three|beta|gov|ten)?|zscloud|zspreview)\.(net|com|us)\//i;
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

function isZscalerIp(ip) {
  if (!IPV4.test(String(ip || ''))) return false;
  return M.ipInList(String(ip), RANGES).rel === 'match';
}
// host: proxy host (no port); pacUrl: where the PAC came from (optional)
function isZscalerProxy(host, pacUrl) {
  const h = String(host || '').replace(/^\[|\]$/g, '');
  if (NAME.test(h)) return { zscaler: true, why: 'Zscaler host' };
  if (/^(127\.0\.0\.1|localhost|::1)$/i.test(h)) return { zscaler: true, why: 'Client Connector local listener', local: true };
  if (isZscalerIp(h)) return { zscaler: true, why: 'Zscaler Service Edge IP' };
  if (IPV4.test(h) && pacUrl && PAC_HOST.test(pacUrl)) return { zscaler: true, why: 'gateway address filled in by the Zscaler-hosted PAC' };
  return { zscaler: false };
}

module.exports = { isZscalerIp, isZscalerProxy, RANGES, PAC_HOST };
