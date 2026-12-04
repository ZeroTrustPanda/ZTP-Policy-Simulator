# Synthetic ZCC bundle with a device folder, AppInfo.xml (machine name) and an enrolled user, for the
# Log Explorer -> Simulate hand-off test. No customer data.
import zipfile, sys
out = sys.argv[1]
DEV = 'A54C184B69E722D6587F308E9C2F92DA3B4FFAE1'
H = lambda t, lvl, msg: f'2026-12-01 {t}(-0500)[100:200] {lvl} {msg}'
tray = '\n'.join([H('09:00:00.000000', 'INF', 'Logon SID full user name: CORP\\dlee'), H('09:00:01.000000', 'INF', 'ZSAUserNameForm_Initialized ZSAAuth.clientPolicy.loginName: dana.lee@hospital.example')]) + '\n'
tun = []
for i, host in enumerate(['portal.example.org', 'files.example.net', 'www.example.com']):
    cid = 11 + i; t = f'10:00:0{i}'
    tun += [
        H(f'{t}.000000', 'INF', f'===> ID={cid}, TUN-Proxy: connection to 203.0.113.{5+i} sock-fd=1, src_port={5000+i}, dst_port=443, localAddr: 100.64.0.1:9000'),
        H(f'{t}.000100', 'DBG', f'ID={cid}, HTTPS, SNI-Host={host}'),
        H(f'{t}.000200', 'DBG', f'ID={cid}, PAC Parse Action: Proxy: 198.51.100.1'),
        H(f'{t}.000300', 'DBG', f'ID={cid}, Forwarding connection for 203.0.113.{5+i}:443 to packet modifier'),
        H(f'{t}.500000', 'INF', f'===> ID={cid}, ~ZTCPServerConnection state=closed ServerConnections=1 clt_bytes=1000, srv_bytes=5000!'),
    ]
appinfo = '<AppInfo>\nCOMMERCIAL BINARY\n<SysInfo><![CDATA[\nCommand: systeminfo\nOutput: \nHost Name:                     DLEE-MBP\nOS Name:                       Microsoft Windows 11 Enterprise\n]]></SysInfo></AppInfo>'
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr(f'log-{DEV}/AppInfo.xml', appinfo)
    z.writestr(f'log-{DEV}/ZSATray_2026-12-01-09-00-00.000000.log', tray)
    z.writestr(f'log-{DEV}/ZSATunnel_2026-12-01-10-00-00.000000.log', '\n'.join(tun) + '\n')
    z.writestr(f'tray_notifications_{DEV}.db', 'x')
print('ok')
