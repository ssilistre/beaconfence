// Chromium integration test. Run inside the networkless container in CI.
// The packaged extension contains no Javascript. All test code runs here.
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');

const target = 's-cdn.anthropic.com';
const root = path.resolve(process.env.EXTENSION_DIR || 'extension');
const executable = process.env.CHROMIUM || '/ms-playwright/chromium-1259/chrome-linux64/chrome';
const id = createHash('sha256').update(root).digest('hex').slice(0, 32)
  .replace(/[a-f\d]/g, c => String.fromCharCode(97 + parseInt(c, 16)));
const page = 'chrome-extension://' + id + '/popup.html';

function protocol(browser) {
  let buffer = '';
  let sequence = 0;
  const calls = new Map();
  browser.stdio[4].setEncoding('utf8').on('data', chunk => {
    buffer += chunk;
    const messages = buffer.split('\0');
    buffer = messages.pop();
    for (const message of messages) {
      const response = JSON.parse(message);
      const call = calls.get(response.id);
      if (call) {
        calls.delete(response.id);
        if (response.error) call.reject(Error(response.error.message));
        else call.resolve(response.result);
      }
    }
  });
  browser.on('exit', () => {
    for (const call of calls.values()) call.reject(Error('Chromium exited'));
  });
  return (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const id = ++sequence;
    calls.set(id, { resolve, reject });
    browser.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + '\0');
  });
}

async function run() {
  assert.equal(process.platform, 'linux');
  assert.ok(Object.values(os.networkInterfaces()).flat().every(address => address.internal),
    'Only run in an isolated container with --network none');
  const received = [];
  const server = http.createServer((req, res) => {
    received.push([req.headers.host.split(':')[0], req.url]);
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Access-Control-Allow-Origin': '*' });
    res.end('fixture');
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'beaconfence-'));
  const chrome = spawn(executable, [
    '--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
    '--disable-background-networking', '--no-first-run', '--no-default-browser-check',
    '--no-proxy-server', '--host-resolver-rules=MAP * 127.0.0.1',
    '--disable-component-update', '--remote-debugging-pipe',
    '--user-data-dir=' + profile, '--disable-extensions-except=' + root, '--load-extension=' + root,
    'about:blank',
  ], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] });
  const send = protocol(chrome);
  const timer = setTimeout(() => {
    console.error('Chromium test timed out');
    chrome.kill('SIGKILL');
    process.exit(1);
  }, 45000);
  try {
    const version = await send('Browser.getVersion');
    console.log('Testing ' + version.product);
    const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
    const call = (method, params) => send(method, params, sessionId);
    const evaluate = async expression => {
      const r = await call('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
      if (r.exceptionDetails) throw Error(r.exceptionDetails.exception?.description || 'Evaluation failed');
      return r.result.value;
    };
    // Give the extension registry a bounded period to load the unpacked rules.
    let loaded = false;
    for (let attempt = 0; attempt < 20; attempt++) {
      await call('Page.navigate', { url: page });
      await delay(150);
      if (await evaluate("document.title === 'BeaconFence' && document.readyState === 'complete'")) {
        loaded = true;
        break;
      }
    }
    assert.ok(loaded, 'Extension popup failed to load');
    assert.deepEqual(await evaluate('chrome.declarativeNetRequest.getEnabledRulesets()'), ['beaconfence']);
    const matrix = [
      ...['image', 'script', 'xmlhttprequest', 'ping', 'main_frame', 'sub_frame', 'other']
        .map(type => [type, 'https://' + target + '/images/fixture.gif?synthetic=1', true]),
      ['websocket', 'wss://' + target + '/socket', true],
      ['script', 'https://' + target + './v/s.js', true],
      ['script', 'https://api.anthropic.com/s.js', false],
      ['main_frame', 'https://claude.ai/', false],
      ['script', 'https://sub.' + target + '/s.js', false],
      ['image', 'https://' + target + '.invalid/example', false],
      ['xmlhttprequest', 'https://example.invalid/?q=' + target, false],
    ];
    for (const [type, url, blocked] of matrix) {
      const request = { url, type, initiator: 'https://claude.ai' };
      const outcome = await evaluate('chrome.declarativeNetRequest.testMatchOutcome(' +
        JSON.stringify(request) + ')');
      assert.equal(outcome.matchedRules.length > 0, blocked, type + ' ' + url);
    }
    console.log('DNR: ' + matrix.length + '/' + matrix.length + ' matching decisions passed');
    const rect = await evaluate('({width:document.body.offsetWidth,height:document.body.offsetHeight})');
    assert.ok(rect.width >= 320 && rect.width <= 400 && rect.height < 600 && rect.height > 120);
    if (process.env.CAPTURE) {
      const { data } = await call('Page.captureScreenshot', {
        format: 'png', clip: { x: 0, y: 0, ...rect, scale: 2 }, captureBeyondViewport: true,
      });
      fs.writeFileSync(process.env.CAPTURE, Buffer.from(data, 'base64'));
    }

    // These HTTP requests resolve to the in-container loopback fixture only.
    const url = (hostname, endpoint) => 'http://' + hostname + ':' + port + endpoint;
    const control = url('allowed.invalid', '/control');
    assert.ok(!(await call('Page.navigate', { url: control })).errorText);
    for (let i = 0; i < 40; i++) {
      if (await evaluate('document.body?.innerText') === 'fixture') break;
      await delay(50);
    }
    assert.equal(await evaluate('document.body.innerText'), 'fixture');
    const outcomes = await evaluate('Promise.all(' + JSON.stringify([
      url(target, '/images/fixture.gif'), url(target, '/v/s.js'),
      url('api.anthropic.com', '/allowed'), url('sub.' + target, '/allowed'),
    ]) + '.map(u => fetch(u).then(r => r.text()).catch(() => "blocked")))');
    assert.deepEqual(outcomes, ['blocked', 'blocked', 'fixture', 'fixture']);
    const navigation = await call('Page.navigate', { url: url(target, '/main') });
    assert.equal(navigation.errorText, 'net::ERR_BLOCKED_BY_CLIENT');
    assert.equal(received.some(([host]) => host === target), false);
    assert.ok(received.some(([host, route]) => host === 'api.anthropic.com' && route === '/allowed'));
    console.log('Network: 3 blocked, 3 controls reached loopback, 0 target hits');
  } finally {
    clearTimeout(timer);
    chrome.kill('SIGKILL');
    server.closeAllConnections();
    server.close();
  }
}

run().catch(error => { console.error(error); process.exitCode = 1; });
