# End-to-end checks for: connect-and-load, recent simulations, share links, Log Explorer -> Simulate with user+device.
import asyncio, sys, json
from playwright.async_api import async_playwright
# Run: PORT=7812 node test/e2e/mock-tenant-server.js &  python3 test/e2e/make-identity-bundle.py /tmp/identity.zip
#      python3 test/e2e/features.e2e.py [dark|light]     (env: BASE, CHROME, BUNDLE, SHOTS)
import os
B = os.environ.get('BASE', 'http://localhost:7812')
CHROME = os.environ.get('CHROME', '/usr/bin/google-chrome')
BUNDLE = os.environ.get('BUNDLE', '/tmp/identity.zip')
SHOTS = os.environ.get('SHOTS', '/tmp/ztp-e2e-shots')
os.makedirs(SHOTS, exist_ok=True)
results = []
def check(name, ok, detail=''):
    results.append((name, bool(ok), detail)); print(('PASS' if ok else 'FAIL'), name, detail)

async def visible(pg, sel):
    try: return await pg.is_visible(sel)
    except Exception: return False

async def connect(pg, auto=True):
    await pg.goto(B + '/#simulator'); await pg.wait_for_timeout(300)
    if not auto: await pg.uncheck('#autoLoad')
    await pg.fill('#vanity', 'alpha'); await pg.fill('#cid', 'alpha-id'); await pg.fill('#csec', 'alpha-secret')
    await pg.click('#btnConnect')

async def simulate(pg, target, port='', proto='tcp'):
    await pg.fill('#target', target); await pg.fill('#port', port); await pg.select_option('#protocol', proto)
    await pg.click('#btnSim'); await pg.wait_for_selector('#simOut .tile', timeout=15000); await pg.wait_for_timeout(200)
    return await pg.inner_text('#simOut .tile .act')

async def main(theme):
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path=CHROME, args=['--no-sandbox'])
        ctx = await b.new_context(viewport={'width': 1366, 'height': 900})
        await ctx.add_init_script(f"try{{localStorage.setItem('ztp.theme','{theme}')}}catch(e){{}}")
        errs = []
        pg = await ctx.new_page(); pg.on('pageerror', lambda e: errs.append(str(e)))

        # 1. Connect and load in one step (mock tenant)
        await connect(pg)
        await pg.wait_for_selector('#step3:not(.hidden)', timeout=20000)
        check('connect: lands on Simulate after auto-load', True)
        check('connect: policies loaded badge', await visible(pg, '#loadedBadge'), await pg.inner_text('#loadedText'))
        toast = await pg.inner_text('#toast') if await visible(pg, '#toast') else ''
        check('connect: toast says ready and ZPA skipped', 'Ready to simulate' in toast and 'ZPA was skipped' in toast, toast[:120])
        act = await simulate(pg, 'https://www.example.com')
        check('connect: simulation runs against the loaded tenant', 'ALLOW' in act, act)

        # 2. Recent simulations
        act2 = await simulate(pg, '8.8.8.8', '53', 'udp')
        chips = await pg.query_selector_all('#recentRow .rchip')
        check('recent: two chips after two simulations', len(chips) == 2, str(len(chips)))
        first_label = await chips[1].inner_text()
        await pg.fill('#target', 'something-else.example'); await pg.fill('#port', '')
        await chips[1].click(); await pg.wait_for_timeout(1500)
        check('recent: clicking re-fills the form', (await pg.input_value('#target')) == 'https://www.example.com', await pg.input_value('#target'))
        dest = await pg.inner_text('#simOut .tile .ctx')
        check('recent: and re-runs it', 'www.example.com' in dest, dest)
        check('recent: newest first after re-run', 'www.example.com' in await (await pg.query_selector('#recentRow .rchip')).inner_text())
        await pg.screenshot(path=f'{SHOTS}/recent-{theme}.png')

        # 3. Share link: build it from the last run, open it in a fresh tab with nothing loaded
        await pg.fill('#target', 'https://share.example.org'); await pg.fill('#port', '')
        if not await pg.is_checked('#secChips input[data-sec="secWho"]'): await pg.click('#secChips label:has(input[data-sec="secWho"])')
        await pg.fill('#location', 'HQ'); await pg.click('#btnSim'); await pg.wait_for_selector('#simOut .tile', timeout=15000)
        url = await pg.evaluate('shareUrl(lastSim.state).url')
        check('share: link has no credentials or session', 'alpha-secret' not in url and 'sessionId' not in url and len(url) < 3000, f'{len(url)} chars')
        pg2 = await ctx.new_page(); pg2.on('pageerror', lambda e: errs.append(str(e)))
        await pg2.goto(url); await pg2.wait_for_timeout(600)
        bar = await pg2.inner_text('#pendingSimBar') if await visible(pg2, '#pendingSimBar .pending-bar') else ''
        check('share: shows the waiting bar when nothing is loaded', 'share.example.org' in bar and 'shared link' in bar, bar[:120])
        check('share: address bar cleaned', (await pg2.evaluate('location.hash')) == '#simulator')
        await pg2.screenshot(path=f'{SHOTS}/share-pending-{theme}.png')
        await pg2.click('#btnDemo'); await pg2.wait_for_selector('#simOut .tile', timeout=15000); await pg2.wait_for_timeout(300)
        ctxt = await pg2.inner_text('#simOut .tile .ctx')
        check('share: runs once policies are loaded', 'share.example.org' in ctxt, ctxt)
        check('share: location carried over', (await pg2.input_value('#location')) == 'HQ')
        check('share: waiting bar cleared', not await visible(pg2, '#pendingSimBar .pending-bar'))
        # same tab, already loaded: a pasted link runs immediately
        st = await pg2.evaluate("formState()")
        st['values']['target'] = 'https://again.example.org'
        await pg2.evaluate("u => { location.hash = u.slice(u.indexOf('#')) }", await pg2.evaluate("s => shareUrl(s).url", st))
        await pg2.wait_for_timeout(2500)
        check('share: pasted link in a loaded tab runs at once', 'again.example.org' in await pg2.inner_text('#simOut .tile .ctx'))
        await pg2.close()

        # 4. Log Explorer -> Simulate with user and device (sample policies: dana.lee has RAD-WS-014 first, DLEE-MBP second)
        pg3 = await ctx.new_page(); pg3.on('pageerror', lambda e: errs.append(str(e)))
        await pg3.goto(B + '/#zcc'); await pg3.wait_for_timeout(1200)
        fr = pg3.frame_locator('#zccFrame')
        await fr.locator('#loadBtn').click()
        await fr.locator('#fileInput').set_input_files(BUNDLE)
        await pg3.wait_for_timeout(2500)
        frame = [f for f in pg3.frames if '/zcc/' in f.url][0]
        ov = await frame.inner_text('main#view')
        check('explorer: shows user and device', 'dana.lee@hospital.example' in ov and 'DLEE-MBP' in ov, ov[ov.find('User'):ov.find('User')+160].replace('\n', ' '))
        await frame.goto(B + '/zcc/#/web'); await pg3.wait_for_timeout(1200)
        btns = frame.locator('button.sim')
        n = await btns.count()
        title = await btns.first.get_attribute('title') if n else ''
        check('explorer: Simulate buttons carry the identity', n > 0 and 'dana.lee@hospital.example' in title and 'DLEE-MBP' in title, title)
        await btns.first.click(); await pg3.wait_for_timeout(1500)
        bar = await pg3.inner_text('#pendingSimBar') if await visible(pg3, '#pendingSimBar .pending-bar') else ''
        check('handoff (not loaded): waits with user and device', 'dana.lee@hospital.example' in bar and 'DLEE-MBP' in bar, bar[:160])
        await pg3.click('#btnDemo'); await pg3.wait_for_selector('#simOut .tile', timeout=15000); await pg3.wait_for_timeout(800)
        sel = await pg3.evaluate('selDevice'); pills = await pg3.inner_text('#cmpPills')
        check('handoff: simulates as the user from the logs', 'dana.lee' in pills, pills)
        check('handoff: on the device named in the logs (not the default)', sel == 'D1-MAC', str(sel))
        tile = await pg3.inner_text('#simOut .tile')
        check('handoff: result names the device', 'DLEE-MBP' in tile, tile[tile.find('Device'):tile.find('Device')+60].replace('\n', ' '))
        await pg3.wait_for_timeout(600)
        check('handoff: result scrolled into view', await pg3.evaluate("(() => { const r = document.getElementById('simOut').getBoundingClientRect(); return r.top < innerHeight && r.bottom > 0; })()"))
        await pg3.screenshot(path=f'{SHOTS}/handoff-{theme}.png')
        # loaded already: a second click runs immediately
        await pg3.evaluate("openTool('zcc')"); await pg3.wait_for_timeout(500)
        frame = [f for f in pg3.frames if '/zcc/' in f.url][0]
        await frame.locator('button.sim').nth(1).click(); await pg3.wait_for_timeout(2500)
        check('handoff (loaded): runs at once on the same device', (await pg3.evaluate('selDevice')) == 'D1-MAC' and 'files.example.net' in (await pg3.inner_text('#simOut .tile .ctx')), await pg3.inner_text('#simOut .tile .ctx'))

        # Phone width: the waiting bar and recent chips fit
        pg5 = await ctx.new_page(); await pg5.set_viewport_size({'width': 390, 'height': 800})
        await pg5.goto(url); await pg5.wait_for_timeout(700)
        check('phone: waiting bar fits', (await pg5.evaluate('document.documentElement.scrollWidth')) <= 390)
        await pg5.click('#btnDemo'); await pg5.wait_for_selector('#simOut .tile', timeout=15000); await pg5.wait_for_timeout(400)
        check('phone: recent row and copy buttons fit', (await pg5.evaluate('document.documentElement.scrollWidth')) <= 390, str(await pg5.evaluate('document.documentElement.scrollWidth')))
        await pg5.close()
        # 5. Connect without auto-load stays on Load policies
        pg4 = await ctx.new_page()
        await connect(pg4, auto=False); await pg4.wait_for_selector('#step2:not(.hidden)', timeout=10000); await pg4.wait_for_timeout(800)
        check('connect: unticked auto-load stops at Load policies', await visible(pg4, '#step2') and not await visible(pg4, '#step3'))
        check('connect: auto-load choice remembered', (await pg4.evaluate("localStorage.getItem('ztp-sim.autoload')")) == '0')
        await pg4.evaluate("localStorage.setItem('ztp-sim.autoload','1')")
        check('no page errors', not errs, '; '.join(errs)[:300])
        await b.close()

theme = sys.argv[1] if len(sys.argv) > 1 else 'dark'
asyncio.run(main(theme))
print('SUMMARY', theme, sum(1 for r in results if r[1]), '/', len(results))
