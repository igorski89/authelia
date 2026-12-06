// SPDX-FileCopyrightText: 2026 SGNL fork contributors
//
// SPDX-License-Identifier: Apache-2.0

// OpenID Connect in a real browser with a password and a passkey, since the portal cookie is host only and always
// strict (upstream #13800): an app's authorization request arrives from another site, so it has to work through the
// portal. A public client with a loopback redirect (an MCP client such as Claude Code) logs in with consent and gets
// tokens; another app is then signed in to without a password, also with prompt=none, both from the address bar and
// from a link on another site (whose request carries no portal cookie); and a denied consent goes back to the client
// with access_denied. Run by run.sh.
import { chromium, request } from 'playwright-core';
import crypto from 'node:crypto';
import fs from 'node:fs';

const NOTIF = process.argv[2];
const ISS = 'https://id.example.com:9091/realms/test';
const LOOPBACK = 'http://127.0.0.1:47621/callback';
const APP = 'https://app.example.com/cb';
const results = [];
const check = (name, ok, detail = '') => { results.push(!!ok); console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${!ok && detail ? '  [' + detail + ']' : ''}`); };

const api = await request.newContext({ baseURL: 'https://127.0.0.1:9091', ignoreHTTPSErrors: true,
  extraHTTPHeaders: { 'X-Forwarded-Proto': 'https', 'X-Forwarded-Host': 'id.example.com:9091' } });
const tok = await (await api.post('/realms/test/api/oidc/token', { form: { grant_type: 'client_credentials', scope: 'authelia.admin.read authelia.admin.write', audience: `${ISS}/api/admin` },
  headers: { Authorization: 'Basic ' + Buffer.from('agent:insecure_secret').toString('base64') } })).json();
const A = { Authorization: `Bearer ${tok.access_token}` };

// A user with a password and a passkey, set up through an invite as in invite_passkey.mjs.
await api.post('/realms/test/api/admin/users', { headers: A, data: { username: 'oidcuser', email: 'oidcuser@example.com' } });
await api.post('/realms/test/api/admin/users/oidcuser/invite', { headers: A });
const link = (fs.readFileSync(NOTIF, 'utf8').match(/https:\/\/id\.example\.com:9091\/realms\/test\/account-setup\?token=[A-Za-z0-9._-]+/g) || []).pop();

const browser = await chromium.launch({ channel: 'chrome', headless: true, args: ['--host-resolver-rules=MAP id.example.com 127.0.0.1'] });
const virtual = { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true };
const setup = await browser.newContext({ ignoreHTTPSErrors: true });
const sp = await setup.newPage();
const scdp = await setup.newCDPSession(sp);
await scdp.send('WebAuthn.enable');
const { authenticatorId } = await scdp.send('WebAuthn.addVirtualAuthenticator', { options: virtual });
await sp.goto(link);
await sp.waitForSelector('#password1-textfield:not([disabled])', { timeout: 20000 });
await sp.fill('#password1-textfield', 'an-oidc-password-1');
await sp.fill('#password2-textfield', 'an-oidc-password-1');
await sp.click('#reset-button');
await sp.waitForURL(/settings\/two-factor-authentication/, { timeout: 20000 });
await sp.click('#webauthn-credential-add', { timeout: 20000 });
await sp.waitForSelector('#webauthn-credential-description', { timeout: 10000 });
await sp.fill('#webauthn-credential-description', 'laptop');
await sp.click('#dialog-next');
await sp.waitForTimeout(3000);
const credentials = (await scdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials;
check('setup: the user has a passkey', credentials.length === 1, credentials.length);
await setup.close();

// A fresh browser with the passkey and no session. The redirects to the clients are caught in the browser.
const c = await browser.newContext({ ignoreHTTPSErrors: true });
const p = await c.newPage();
const s = await c.newCDPSession(p);
await s.send('WebAuthn.enable');
const { authenticatorId: id } = await s.send('WebAuthn.addVirtualAuthenticator', { options: virtual });
for (const cred of credentials) await s.send('WebAuthn.addCredential', { authenticatorId: id, credential: cred });

// A redirect to a client is recorded when the browser requests it: a redirect from the server (302) to the app host,
// which doesn't resolve, fails the navigation after the request is seen, and the loopback one is answered here.
let callback = null;
p.on('request', (req) => {
  if (req.url().startsWith(LOOPBACK) || req.url().startsWith(APP)) callback = req.url();
});
await c.route(LOOPBACK + '**', (route) => route.fulfill({ status: 200, contentType: 'text/plain', body: 'ok' }));

// Navigates to an authorization request; a navigation which ends at the app host fails, which is expected.
const navigate = (url) => p.goto(url).catch(() => {});

// Navigates to an authorization request from a page of another site, as an app does: the strict portal cookie isn't
// sent with it. Records whether the authorization request carried the portal cookie.
let carried = null;
p.on('request', (req) => {
  if (req.url().includes('/api/oidc/authorization?') && carried === null) carried = /(^|;\s*)__Host-Http-authelia_session=/.test(req.headers().cookie || '');
});
// A page of another site (another registrable domain than the portal's example.com), answered in the browser.
const ELSEWHERE = 'https://elsewhere.example.org/';
let elsewhereLink = '';
await c.route(ELSEWHERE + '**', (route) => route.fulfill({ status: 200, contentType: 'text/html',
  body: `<a id="go" href="${elsewhereLink.replace(/&/g, '&amp;')}">go</a>` }));
async function crossSite(url) {
  carried = null;
  elsewhereLink = url;
  await p.waitForTimeout(500);
  await navigate(ELSEWHERE);
  await p.click('#go').catch(() => {});
}

let prompted = { password: false, consent: false };

// Follows the portal until a client callback is reached: the password when asked, the remember-device question, and
// the consent screen (accepted or denied).
async function untilCallback(consent, timeout = 40000) {
  const end = Date.now() + timeout;
  while (!callback && Date.now() < end) {
    if (await p.locator('#password-textfield:not([disabled])').count() && !(await p.inputValue('#password-textfield'))) {
      prompted.password = true;
      if (await p.locator('#username-textfield:not([disabled])').count()) await p.fill('#username-textfield', 'oidcuser');
      await p.fill('#password-textfield', 'an-oidc-password-1');
      await p.click('#sign-in-button');
    }
    const no = p.getByRole('button', { name: /^no$/i });
    if (await no.count()) await no.click().catch(() => {});
    const decision = consent ? '#openid-consent-accept' : '#openid-consent-deny';
    if (await p.locator(`${decision}:not([disabled])`).count()) {
      prompted.consent = true;
      await p.click(decision);
    }
    await p.waitForTimeout(500);
  }
  const got = callback;
  callback = null;
  return got ? new URL(got) : null;
}

function authorize(client, redirect, extra = {}) {
  const verifier = crypto.randomBytes(48).toString('base64url');
  const state = crypto.randomBytes(16).toString('base64url');
  const url = `${ISS}/api/oidc/authorization?` + new URLSearchParams({ client_id: client, response_type: 'code', redirect_uri: redirect,
    scope: client === 'loopback-app' ? 'openid profile email groups offline_access' : 'openid profile email', state,
    code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256', ...extra });
  return { url, verifier, state };
}

// 1. A fresh login of the loopback client: portal, password and passkey, consent, code, tokens.
let r = authorize('loopback-app', LOOPBACK);
prompted = { password: false, consent: false };
await navigate(r.url);
let cb = await untilCallback(true);
check('login: the loopback client gets a code after password, passkey and consent', cb?.searchParams.get('code') && cb.searchParams.get('state') === r.state && prompted.consent, `${cb} ${p.url()}`);
const tokens = cb?.searchParams.get('code') ? await (await api.post('/realms/test/api/oidc/token', { form: { grant_type: 'authorization_code', code: cb.searchParams.get('code'),
  redirect_uri: LOOPBACK, client_id: 'loopback-app', code_verifier: r.verifier } })).json() : {};
check('login: the code is exchanged for an access token and a refresh token', tokens.access_token && tokens.refresh_token, JSON.stringify(tokens).slice(0, 200));

// 2. Another app while logged in, typed into the address bar (same site): a code without a password.
r = authorize('sso-app', APP);
prompted = { password: false, consent: false };
await p.waitForTimeout(500);
await navigate('about:blank');
await navigate(r.url);
cb = await untilCallback(true, 20000);
check('single sign-on: another app gets a code without the password', cb?.searchParams.get('code') && !prompted.password, `${cb} password asked: ${prompted.password} ${p.url()}`);

// 3. The same from a link on another site, as an app sends the user: the strict portal cookie isn't sent, the request
//    goes through the portal, which finds the session, and the app still gets a code without a password.
r = authorize('sso-app', APP);
prompted = { password: false, consent: false };
await crossSite(r.url);
cb = await untilCallback(true, 20000);
console.log(`     (the cross-site authorization request carried the portal cookie: ${carried})`);
check('single sign-on from another site: a code without the password, through the portal', carried === false && cb?.searchParams.get('code') && !prompted.password, `${cb} carried: ${carried} ${p.url()}`);

// 4. prompt=none from another site: the request carries no portal cookie, and the session is still found through the
//    portal, so a logged in user gets a code silently.
r = authorize('sso-app', APP, { prompt: 'none' });
prompted = { password: false, consent: false };
await crossSite(r.url);
cb = await untilCallback(true, 20000);
console.log(`     (prompt=none from another site: ${cb ? (cb.searchParams.get('error') || 'code') : 'no callback'}; cookie carried: ${carried})`);
check('prompt=none from another site: a logged in user gets a code silently', carried === false && cb?.searchParams.get('code') && !prompted.password, `${cb} carried: ${carried} ${p.url()}`);

// 5. prompt=none typed into the address bar (same site) while logged in.
r = authorize('sso-app', APP, { prompt: 'none' });
prompted = { password: false, consent: false };
await p.waitForTimeout(500);
await navigate('about:blank');
await navigate(r.url);
cb = await untilCallback(true, 20000);
check('prompt=none: a logged in user gets a code silently', cb?.searchParams.get('code') && !prompted.password, `${cb} ${p.url()}`);

// 6. A denied consent goes back to the registered client with access_denied.
r = authorize('loopback-app', LOOPBACK, { prompt: 'consent' });
prompted = { password: false, consent: false };
await p.waitForTimeout(500);
await navigate('about:blank');
await navigate(r.url);
cb = await untilCallback(false, 20000);
check('consent denied: the loopback client gets access_denied', cb?.searchParams.get('error') === 'access_denied' && cb.searchParams.get('state') === r.state, `${cb} ${p.url()}`);

await browser.close();
console.log(`${results.filter(Boolean).length}/${results.length} passed`);
process.exit(results.every(Boolean) ? 0 : 1);
