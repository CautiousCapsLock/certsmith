// Clicks through the Linux target, saved logins, the Readme window and the update settings in a real browser,
// against the server that scripts/linux-target-server.sh prepared. Run by CI:
//   node scripts/ui-test.js /path/to/certsmith
const { chromium } = require('playwright-core');
const { spawn } = require('child_process');
const fs = require('fs'), os = require('os'), path = require('path');

const URL_ = 'http://127.0.0.1:8099/';
const assert = (ok, what) => { if (!ok) throw new Error('FAILED: ' + what); console.log('ok   ' + what); };

(async () => {
  const data = fs.mkdtempSync(path.join(os.tmpdir(), 'cs-'));
  const srv = spawn(process.argv[2], ['-data', data, '-no-tls', '-listen', '127.0.0.1:8099'],
    { stdio: 'inherit', env: { ...process.env, CERTSMITH_ADMIN_USER: 'admin', CERTSMITH_ADMIN_PASSWORD: 'correct horse battery' } });
  const browser = await chromium.launch({ channel: 'chrome', headless: true });
  const page = await (await browser.newContext({ viewport: { width: 1300, height: 1000 } })).newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e)));
  // a browser alert, confirm or prompt would be a leftover of the old page: every question is a dialog in the page now
  page.on('dialog', d => { errors.push('browser dialog: ' + d.message()); d.dismiss(); });
  const api = (method, p, body) => page.evaluate(async ([m, p, b]) => {
    const r = await fetch(p, { method: m, headers: { 'X-Certsmith': '1', 'Content-Type': 'application/json' }, body: b ? JSON.stringify(b) : undefined });
    const t = await r.text(); if (!r.ok) throw new Error(p + ': ' + t); return t ? JSON.parse(t) : null;
  }, [method, p, body]);
  // form fields are found by their label; dialogs are role=dialog (role=alertdialog for questions)
  const field = (root, label) => root.getByLabel(new RegExp('^' + label)).first();
  const dialog = () => page.locator('[role=dialog]').first();
  const noDialog = (timeout) => page.waitForFunction(() => !document.querySelector('[role=dialog]'), null, { timeout: timeout || 30000 });
  try {
    for (let i = 0; ; i++) { try { await page.goto(URL_); break; } catch (e) { if (i > 40) throw e; await new Promise(r => setTimeout(r, 250)); } }
    await api('POST', '/api/login', { username: 'admin', password: 'correct horse battery' });
    await page.reload();
    await page.waitForSelector('#readme-btn');

    // the Readme opens its own window, and a second press brings the same one forward
    const [win] = await Promise.all([page.waitForEvent('popup'), page.click('#readme-btn')]);
    await win.waitForLoadState();
    assert(/Readme/.test(await win.title()), 'the Readme opens in its own window');
    assert(await page.locator('[role=dialog]').count() === 0, 'and not in a dialog');
    let again = false; page.once('popup', () => { again = true; });
    await page.click('#readme-btn'); await page.waitForTimeout(500);
    assert(!again, 'a second press opens no second window');
    await win.close();

    // a certificate from the built-in test CA
    const st = (await api('GET', '/api/state')).db.settings;
    await api('PUT', '/api/settings', { ...st, acme_directory: 'selfsigned' });
    await api('POST', '/api/certs', { name: 'web', domains: ['fw.lab.example'], dns_id: '', key_type: 'rsa2048', auto_renew: true, enabled: true });
    for (let i = 0; ; i++) {
      const c = (await api('GET', '/api/state')).db.certificates[0];
      if (c.serial) break;
      if (i > 60) throw new Error('no certificate: ' + JSON.stringify(c));
      await page.waitForTimeout(500);
    }
    await page.reload(); await page.waitForSelector('#readme-btn');

    // Settings: test builds, and a saved login
    const tab = name => page.locator('header nav a, header nav button').filter({ hasText: new RegExp('^' + name) }).first().click();
    await tab('Settings');
    assert(await page.getByText('Offer test builds').count() === 1, 'Settings offers test builds');
    await page.getByRole('button', { name: 'Add login' }).click();
    let m = dialog();
    await field(m, 'Name').fill('Shared one');
    await field(m, 'Account').fill('cs-web');
    await field(m, 'Sign in with').selectOption('password');
    assert(await field(m, 'Account password').isVisible(), 'the password is asked for');
    assert(!(await field(m, 'SSH private key').isVisible()), 'and the key is not');
    await field(m, 'Account password').fill('log in 1');
    await m.getByRole('button', { name: 'Save', exact: true }).click();
    await noDialog();
    await page.getByText('Shared one').first().waitFor();
    assert(true, 'the login is listed');

    // the target
    await tab('Targets');
    await page.getByRole('button', { name: 'Add target' }).first().click();
    m = dialog();
    await field(m, 'Vendor').selectOption('Linux server');
    await field(m, 'Name').fill('Web server');
    await field(m, 'Host').fill('localhost');
    assert(await m.getByRole('button', { name: 'Generate key' }).isVisible(), 'a key can be generated');
    await m.getByRole('button', { name: 'Generate key' }).click();
    await m.getByText(/^ssh-ed25519 /).waitFor();
    assert(true, 'and its public half is shown');
    await field(m, 'Login').selectOption({ label: 'Shared one (cs-web)' });
    assert(!(await m.getByRole('button', { name: 'Generate key' }).isVisible()), 'a saved login replaces the login fields');
    const certSel = field(m, 'Certificate');
    if (!(await certSel.inputValue())) await certSel.selectOption({ index: 1 });
    assert(await m.getByRole('button', { name: 'Test connection' }).isVisible(), 'Test connection is there');
    await m.getByRole('button', { name: 'Test connection' }).click();
    await page.getByText("Trust this server's SSH host key?").waitFor({ timeout: 30000 });
    assert(await page.getByText(/SHA256:/).count() > 0, 'the fingerprint is shown');
    await page.getByRole('button', { name: 'Trust this key' }).click();
    await m.getByText('sudo works').waitFor({ timeout: 30000 });
    await m.getByText('7 certificates found').waitFor({ timeout: 60000 });
    assert(true, 'the certificates are found');
    assert(await m.getByText('Docker container hc-prog:8104').count() > 0, 'Hypercorn started by its own code in a container is found by its files');
    const boxes = m.locator('table [role=checkbox]');
    for (let i = 0; i < 7; i++) { assert(await boxes.nth(i).isEnabled() && !(await boxes.nth(i).isChecked()), 'row ' + (i + 1) + ' can be ticked, and is not'); await boxes.nth(i).check(); }
    // files that no recognised server names, entered by hand: shown again with what they hold
    await m.getByText('Enter the files yourself').click();
    await field(m, 'Certificate file').fill('/etc/ssl/cs/manual.pem');
    await field(m, 'Key file').fill('/etc/ssl/cs/manual.key');
    await field(m, 'Then').selectOption('none');
    await m.getByRole('button', { name: 'Add these files' }).click();
    await m.getByText('8 certificates found').waitFor({ timeout: 60000 });
    assert(await m.getByText('entered by hand').count() === 1 && await m.locator('table [role=checkbox][aria-checked=true]').count() === 8, 'the files entered by hand are listed, and ticked with the rest');
    await m.getByText('Limit what this account may do with sudo').click();
    assert(/cs-web ALL=\(tomcat\) \S*tee -- \/opt\/cs\/app\.pem/.test(await m.locator('pre').filter({ hasText: 'ALL=' }).last().innerText()), 'the sudo rules are shown');
    await page.screenshot({ path: '/tmp/ui-target.png', fullPage: true });
    await m.getByRole('button', { name: 'Save', exact: true }).click();
    await noDialog(90000);
    await tab('Certificates');
    await page.getByRole('button', { name: 'Deploy', exact: true }).first().click();
    for (let i = 0; ; i++) {
      const t = (await api('GET', '/api/state')).db.targets[0];
      if (t.last_error) throw new Error('deploy: ' + t.last_error);
      if (t.deployed_serial) {
        console.log('     ' + t.message);
        assert(/Files \(not checked: no port was given\)/.test(t.message) && !/not checked/.test(t.message.replace('Files (not checked: no port was given)', '')), 'the certificate is deployed and served');
        assert(/Docker container hc-prog:8104/.test(t.message), 'including to the Hypercorn found by its files');
        break;
      }
      if (i > 240) throw new Error('the deployment did not end');
      await page.waitForTimeout(500);
    }
    // the saved target opens with its choices, and the call log shows the commands
    await page.reload(); await page.waitForSelector('#readme-btn'); await tab('Targets');
    await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
    m = dialog();
    assert(await m.getByText('Tomcat').count() > 0, 'the choices are there when the target is edited');
    await m.getByRole('button', { name: 'API calls' }).click();
    await page.getByText('SSH tee').first().waitFor();
    assert(await page.getByText('no reply').count() === 0, 'the call log shows the commands as answered');
    assert(errors.length === 0, 'no errors in the page ' + errors.join(' | '));
  } catch (e) {
    console.error(e); console.error('page errors:', errors);
    try { console.error((await page.locator('body').innerText()).slice(0, 4000)); } catch (_) { /* gone */ }
    process.exitCode = 1;
  } finally { await browser.close(); srv.kill(); }
})();
