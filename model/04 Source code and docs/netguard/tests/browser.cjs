const { chromium } = require('../../explorer/node_modules/playwright');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');

const root = path.resolve(__dirname, '../..');
const out = path.join(root, 'outputs/netguard');
const report = { checks: [], baseline: {}, fixed: {} };
const server = http.createServer((req, res) => {
  const file = path.resolve(root, '.' + decodeURIComponent(req.url.split('?')[0]));
  if (!file.startsWith(root + '/') || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
    res.writeHead(404).end(); return;
  }
  res.setHeader('Content-Type', file.endsWith('.html') ? 'text/html' : file.endsWith('.js') ? 'application/javascript' : 'application/octet-stream');
  fs.createReadStream(file).pipe(res);
});

(async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const browser = await chromium.launch({headless: true});
  try {
    const page = await browser.newPage({viewport: {width: 1440, height: 960}});
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.route('https://cdnjs.cloudflare.com/ajax/libs/d3/**', route => route.fulfill({
      contentType: 'application/javascript', body: fs.readFileSync(path.join(out, 'source/d3.min.js'))
    }));
    await page.route('https://fonts.googleapis.com/**', route => route.fulfill({body: ''}));
    const wrapped = 'src_ip,dst_ip,src_intf,dst_intf,dst_port,net_proto,event_action\n' +
      'src_ip=192.0.2.1,dst_ip=198.51.100.1,src_intf=lan,dst_intf=dmz,dst_port=3389,net_proto=6,event_action=deny\n' +
      'src_ip=192.0.2.1,dst_ip=198.51.100.2,src_intf=lan,dst_intf=dmz,dst_port=0,net_proto=1,event_action=accept\n';
    for (const [key, url] of [['baseline', '/outputs/netguard/source/NETGUARD.html'], ['fixed', '/netguard/NETGUARD.html']]) {
      await page.goto(origin + url);
      await page.waitForFunction(() => document.querySelectorAll('.node').length > 0);
      report[key].wrapped = await page.evaluate(text => {
        const m = buildModel(parseCSV(text));
        return {firstId: m.nodes[0].id, real: m.real, blockedWeight: m.edges[0].w,
                action: m.edges[0].action, icmpReason: m.edges[1].reason};
      }, wrapped);
    }
    assert.equal(report.fixed.wrapped.firstId, '192.0.2.1');
    assert.equal(report.fixed.wrapped.real, true);
    assert.equal(report.fixed.wrapped.blockedWeight, 0);
    assert.equal(report.fixed.wrapped.action, 'deny');
    assert.equal(report.fixed.wrapped.icmpReason, 'ping_sweep');
    console.log('Passed step', report.checks.length + 1); report.checks.push('Wrapped FortiGate values, ICMP recognition, blocked edge exclusion');

    await page.locator('#file').setInputFiles({name: 'blocked.csv', mimeType: 'text/csv', buffer: Buffer.from(wrapped)});
    await page.waitForFunction(() => document.querySelector('#dsName').textContent === 'blocked.csv');
    const reached = await page.evaluate(() => [...propagate('192.0.2.1', 4, .02).keys()]);
    assert(!reached.includes('198.51.100.1'));
    assert(reached.includes('198.51.100.2'));
    console.log('Passed step', report.checks.length + 1); report.checks.push('Blast radius follows allowed fixture path and excludes denied destination');

    await page.locator('.node').first().click({force: true});
    const start = Date.now();
    await page.locator('#file').setInputFiles(path.join(out, 'source/unsen.csv'));
    await page.waitForFunction(() => document.querySelector('#dsName').textContent === 'unsen.csv', null, {timeout: 120000});
    report.fixed.csvLoadMs = Date.now() - start;
    report.fixed.csv = await page.evaluate(() => ({nodes: M.nodes.length, edges: M.edges.length,
      zones: M.zones.length, real: M.real, alerts: M.alerts.length,
      wrappedIds: M.nodes.filter(n => n.id.includes('=')).length,
      blockedEdges: M.edges.filter(e => !e.traversable).length,
      blockedWithWeight: M.edges.filter(e => !e.traversable && e.w > 0).length,
      renderedNodes: document.querySelectorAll('.node').length,
      renderedEdges: document.querySelectorAll('.edge').length}));
    assert(report.fixed.csv.real);
    assert.equal(report.fixed.csv.wrappedIds, 0);
    assert.equal(report.fixed.csv.blockedWithWeight, 0);
    assert(report.fixed.csv.renderedNodes > 0);
    console.log('Passed step', report.checks.length + 1); report.checks.push('Full 91.9 MB test CSV import, including replacing a selected graph');

    const load = Date.now();
    await page.locator('#file').setInputFiles(path.join(out, 'network_graph_data.json'));
    await page.waitForFunction(() => document.querySelector('#dsName').textContent === 'network_graph_data.json', null, {timeout: 120000});
    report.fixed.jsonLoadMs = Date.now() - load;
    const exported = JSON.parse(fs.readFileSync(path.join(out, 'network_graph_data.json')));
    report.fixed.json = await page.evaluate(() => ({nodes: M.nodes.length, edges: M.edges.length, alerts: M.alerts.length,
      sourceRows: M.edges.reduce((n, e) => n + e.n, 0), model: M.meta.model.name}));
    assert.equal(report.fixed.json.nodes, exported.nodes.length);
    assert.equal(report.fixed.json.edges, exported.edges.length);
    assert.equal(report.fixed.json.alerts, exported.alerts.length);
    assert.equal(report.fixed.json.sourceRows, exported.meta.audit.valid_rows);
    await page.locator('[data-tab=pModel]').click();
    assert((await page.locator('#pModel').innerText()).includes('Isolation Forest'));
    assert((await page.locator('#pModel').innerText()).includes('F1'));
    console.log('Passed step', report.checks.length + 1); report.checks.push('Model JSON import reconciles graph, observations, alerts, and model panel');

    await page.locator('[data-tab=pSim]').click();
    await page.locator('#run').click();
    await page.waitForFunction(() => !document.querySelector('#timeline').hidden);
    assert((await page.locator('#simOut').innerText()).length > 0);
    assert(await page.locator('.edge').count() <= 420);
    await page.getByRole('button', {name: 'Clear simulation'}).click();
    assert(await page.locator('#timeline').isHidden());
    console.log('Passed step', report.checks.length + 1); report.checks.push('Real graph blast radius start, output, playback and clear');

    await page.locator('#zoneSel').selectOption({index: 1});
    assert(await page.locator('.zone-group.sel').count() > 0);
    await page.locator('#zoneSel').selectOption('');
    if (await page.locator('.al').count()) {
      await page.locator('.al').first().click();
      assert(await page.locator('.hostcard').count() > 0);
    }
    await page.locator('#aSearch').fill('impossible-fixture-search-value');
    assert.equal(await page.locator('.al').count(), 0);
    await page.locator('#aSearch').fill('');
    await page.getByRole('button', {name: 'Switch to light theme'}).click();
    assert.equal(await page.locator('html').getAttribute('data-theme'), 'light');
    console.log('Passed step', report.checks.length + 1); report.checks.push('Zone filter, host selection, alert search and theme control');

    const prior = await page.locator('#dsName').innerText();
    for (const [name, data] of [['empty.csv', ''], ['bad.csv', 'wrong,headers\n1,2'],
        ['bad.json', '{'], ['invalid.json', JSON.stringify({nodes: [{id:'a'}], edges:[{s:'a',t:'missing',p:22}]})]]) {
      await page.locator('#file').setInputFiles({name, mimeType:'text/plain', buffer: Buffer.from(data)});
      await page.waitForFunction(() => document.querySelector('#dsMeta').getAttribute('role') === 'alert');
      assert.equal(await page.locator('#dsName').innerText(), prior);
    }
    console.log('Passed step', report.checks.length + 1); report.checks.push('Empty CSV, wrong headers, malformed JSON and dangling edges retain prior graph');

    await page.locator('#file').setInputFiles(path.join(out, 'network_graph_data.json'));
    await page.waitForFunction(() => document.querySelector('#dsMeta').getAttribute('role') !== 'alert');
    await page.getByRole('button', {name: 'Switch to dark theme'}).click();
    await page.locator('[data-tab=pModel]').click();
    await page.setViewportSize({width: 390, height: 844});
    report.fixed.mobileOverflow = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth);
    await page.screenshot({path: path.join(out, 'mobile.png'), fullPage:true});
    assert.equal(report.fixed.mobileOverflow, false);
    console.log('Passed step', report.checks.length + 1); report.checks.push('390 px mobile layout has no horizontal overflow');
    await page.setViewportSize({width: 1440, height:960});
    await page.screenshot({path: path.join(out, 'desktop.png'), fullPage:true});
    const offline = await browser.newContext({offline: true});
    const bundled = await offline.newPage();
    bundled.on('pageerror', e => errors.push(e.message));
    await bundled.goto('file://' + path.join(out, 'bundle/NETGUARD.html'));
    await bundled.waitForFunction(() => document.querySelectorAll('.node').length > 0);
    await bundled.locator('#file').setInputFiles(path.join(out, 'bundle/network_graph_data.json'));
    await bundled.waitForFunction(() => document.querySelector('#dsName').textContent === 'network_graph_data.json');
    assert.equal(await bundled.evaluate(() => M.nodes.length), exported.nodes.length);
    assert.equal(await bundled.evaluate(() => M.edges.length), exported.edges.length);
    await offline.close();
    console.log('Passed offline bundle'); report.checks.push('Extracted ZIP app opens from disk and imports model JSON while offline');
    report.pageErrors = errors;
    assert.deepEqual(errors, []);
    console.log('Passed step', report.checks.length + 1); report.checks.push('No uncaught browser errors across all scenarios');
    report.passed = true;
  } finally {
    fs.writeFileSync(path.join(out, 'browser-results.json'), JSON.stringify(report, null, 2));
    await browser.close();
    server.close();
  }
  console.log(JSON.stringify(report, null, 2));
})().catch(error => { console.error(error); server.close(); process.exitCode = 1; });
