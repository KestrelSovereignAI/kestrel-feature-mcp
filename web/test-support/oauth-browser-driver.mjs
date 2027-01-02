import { chromium, expect } from '@playwright/test';
import { createInterface } from 'node:readline';

const input = createInterface({ input: process.stdin });
const lines = input[Symbol.asyncIterator]();
const configuration = JSON.parse((await lines.next()).value);
const origin = process.argv[2];
const browser = await chromium.launch({ args: [
    '--host-resolver-rules=MAP console.example 127.0.0.1, MAP issuer.example 127.0.0.1, MAP remote.example 127.0.0.1',
] });
try {
    const page = await browser.newPage({ ignoreHTTPSErrors: true });
    const errors = [], requests = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('request', request => requests.push({ url: request.url(), method: request.method(), headers: request.headers() }));
    await page.goto(origin + '/#key=' + encodeURIComponent(configuration.key));
    await page.waitForFunction(() => window.ownedOAuthReady);
    const openConnections = () => page.getByRole('button', { name: /^(Connections|\d+ connected)$/ }).click();
    if (configuration.agent_name) {
        await page.evaluate(async name => {
            const { default: api } = await import('/js/api.js');
            api.setHostAgent(name);
        }, configuration.agent_name);
        await openConnections();
        await page.getByRole('button', { name: 'Refresh connections', exact: true }).click();
    }
    await expect(page.getByRole('status')).toHaveText('No saved connectors for your account.');
    const endpoint = page.getByLabel('MCP server URL', { exact: true });
    const scopes = page.getByLabel('Scopes', { exact: true });
    if (configuration.one_click) {
        const first = page.getByRole('button', { name: 'Connect Owned test connector' });
        const second = page.getByRole('button', { name: 'Connect Second test app' });
        await expect(first).toBeVisible();
        await expect(second).toBeVisible();
        await expect(endpoint).toBeHidden();
        await page.getByLabel('Category').selectOption('Developer');
        await expect(first).toHaveCount(0);
        await expect(second).toBeVisible();
        await page.getByLabel('Category').selectOption('');
        await page.getByRole('searchbox', { name: 'Search apps' }).fill('Owned');
        await expect(first).toBeVisible();
        await expect(second).toHaveCount(0);
        expect(requests.filter(request => request.method === 'POST')).toHaveLength(0);
        const completed = page.waitForResponse(response => response.url().endsWith('/callback')
            && response.request().method() === 'POST');
        await first.click();
        const receipt = await completed;
        expect(receipt.ok()).toBe(true);
        await page.waitForURL(url => url.origin === origin && url.pathname === '/'
            && url.searchParams.get('panel') === 'mcp-connectors');
        await page.waitForFunction(() => window.ownedOAuthReady);
        await expect(page.getByRole('button', { name: '1 connected' })).toBeVisible();
        await expect(page.getByRole('article').filter({ hasText: 'Owned test connector' })).toContainText('Connected');
        expect(requests.some(request => request.method === 'POST' && request.url.endsWith('/connect'))).toBe(false);
    } else {
        await page.getByText('MCP Registry and custom servers', { exact: true }).click();
    }
    if (!configuration.mode && !configuration.one_click) {
        const choose = page.getByRole('article').filter({ hasText: 'Owned test connector' })
            .getByRole('button', { name: 'Use connector' });
        const search = page.getByRole('searchbox', { name: 'Find a connector' });
        await search.fill(' owned ');
        await page.getByRole('button', { name: 'Search MCP Registry' }).click();
        await expect(page.getByText('MCP Registry results', { exact: true })).toBeVisible();
        await choose.click();
        await expect(endpoint).toHaveValue(configuration.server);
        await expect(scopes).toHaveValue('read');
        await expect(page.getByRole('button', { name: 'Authorize connector' })).toBeFocused();
        expect(requests.filter(request => request.method === 'POST')).toHaveLength(0);
        await endpoint.fill(configuration.server + '/other');
        await expect(scopes).toHaveValue('');
        await page.getByRole('button', { name: 'Next page' }).click();
        await expect(page.getByRole('heading', { name: 'Second Registry connector' })).toBeVisible();
        await search.fill('broken');
        await page.getByRole('button', { name: 'Search MCP Registry' }).click();
        await expect(page.getByText('Connector search is unavailable.', { exact: false })).toBeVisible();
        await expect(page.getByRole('heading', { name: 'Second Registry connector' })).toHaveCount(0);
        await endpoint.fill(configuration.server + '/other');
        await scopes.fill('read');
        await expect(page.getByRole('button', { name: 'Authorize connector' })).toBeEnabled();
        await page.getByRole('button', { name: 'Clear search' }).click();
        await endpoint.fill(configuration.server);
        await scopes.fill('read');
    } else if (!configuration.one_click) {
        await endpoint.fill(configuration.server);
        await scopes.fill('read');
    }
    if (!configuration.one_click) {
        await page.getByRole('button', { name: 'Authorize connector', exact: true }).click();
        if (configuration.mode === 'scope-approval') {
            await expect(page.getByRole('status')).toHaveText(
                'This connector requested more access. Check its documentation for the required scopes, then start a new authorization.');
            expect(new URL(page.url()).origin).toBe(origin);
            expect(requests.filter(request => request.method === 'POST' && new URL(request.url).pathname.endsWith('/authorizations')))
                .toHaveLength(1);
            expect(await page.evaluate(() => Object.keys(sessionStorage).filter(key => key.startsWith('kestrel.mcp-oauth.')))).toEqual([]);
            expect(errors).toEqual([]);
            process.stdout.write(JSON.stringify({ additional_approval_visible: true, consent_not_started: true }) + '\n');
            input.close();
            await browser.close();
            process.exit(0);
        }
        await page.waitForURL(url => url.origin === origin && url.pathname === '/oauth/mcp/callback');
        if (configuration.mode === 'hosted-consent') {
            await expect(page.locator('#oauth-status')).toContainText('Authorization response received.');
            expect(new URL(page.url()).search).toBe('');
            expect(requests.filter(request => request.method === 'POST' && new URL(request.url).pathname.endsWith('/callback'))).toHaveLength(1);
            for (const request of requests.filter(request => request.method === 'POST'
                && /\/(?:authorizations|callback)$/.test(new URL(request.url).pathname))) {
                expect(new URL(request.url).pathname.startsWith(configuration.agent_prefix + '/api/mcp/oauth/')).toBe(true);
            }
            expect(errors).toEqual([]);
            process.stdout.write(JSON.stringify({ original_hosted_agent: true, callback_once: true }) + '\n');
            input.close();
            await browser.close();
            process.exit(0);
        }
        if (configuration.mode === 'exchange-error') {
            await expect(page.locator('#oauth-status')).toContainText('Authorization could not be completed.');
            expect(new URL(page.url()).search).toBe('');
            await expect(page.getByRole('link', { name: 'Return to Console' })).toBeVisible();
            await page.getByRole('link', { name: 'Return to Console' }).click();
            await page.waitForFunction(() => window.ownedOAuthReady);
            await openConnections();
            await expect(page.getByText('Authorization outcome uncertain', { exact: true })).toBeVisible();
            expect(requests.filter(request => request.method === 'POST' && new URL(request.url).pathname.endsWith('/callback'))).toHaveLength(1);
            expect(errors).toEqual([]);
            process.stdout.write(JSON.stringify({ safe_console_return: true, unknown_outcome_visible: true, callback_once: true }) + '\n');
            input.close();
            await browser.close();
            process.exit(0);
        }
        await expect(page.locator('#oauth-status')).toContainText('Authorization response received.');
        expect(new URL(page.url()).search).toBe('');
        expect(await page.evaluate(() => Object.keys(sessionStorage).filter(key => key.startsWith('kestrel.mcp-oauth.')))).toEqual([]);
        await page.getByRole('link', { name: 'Return to Console' }).click();
        await page.waitForFunction(() => window.ownedOAuthReady);
        await openConnections();
        await expect(page.getByText('Authorized; ready to connect', { exact: true })).toBeVisible();
        const mounted = page.waitForResponse(response => response.url().endsWith('/connect')
            && response.request().method() === 'POST' && response.request().postDataJSON().refresh === false);
        await page.getByRole('button', { name: 'Connect with saved grant', exact: true }).click();
        expect((await mounted).status()).toBe(200);
    } else {
        await openConnections();
    }
    const managedState = page.locator('details').getByText('Connected', { exact: true });
    await expect(managedState).toBeVisible();
    await expect(page.getByRole('button', { name: 'Renew connection', exact: true })).toBeEnabled();
    const name = await page.evaluate(async () => {
        const { default: api } = await import('/js/api.js');
        const value = await api.requestHost('/api/mcp/oauth/connections', {}, true);
        return value.connections[0].connection_id;
    });
    process.stdout.write(JSON.stringify({ phase: 'connected', name }) + '\n');
    const permission = JSON.parse((await lines.next()).value);
    expect(permission.approved).toBe(true);
    const result = await page.evaluate(async () => {
        const { default: api } = await import('/js/api.js');
        return api.requestHost('/api/owned-credential-call', { method: 'POST' }, true);
    });
    expect(result).toBeTruthy();
    await page.evaluate(async () => {
        const { bus } = await import('/js/ui-ext/bus.js');
        bus.emit('auth:change');
    });
    await expect(managedState).toHaveCount(0);
    await page.getByRole('button', { name: 'Refresh connections', exact: true }).click();
    await expect(managedState).toBeVisible();
    const refreshed = page.waitForResponse(response => response.url().endsWith('/connect')
        && response.request().method() === 'POST' && response.request().postDataJSON().refresh === true);
    await page.getByRole('button', { name: 'Refresh credentials', exact: true }).click();
    expect((await refreshed).status()).toBe(200);
    await expect(page.getByRole('button', { name: 'Refresh credentials', exact: true })).toBeEnabled();
    await expect(managedState).toBeVisible();
    if (process.argv[3]) await page.screenshot({ path: process.argv[3], fullPage: true });
    await page.getByRole('button', { name: 'Disconnect locally', exact: true }).click();
    await expect(page.getByText('Disconnected locally', { exact: true })).toBeVisible();
    await expect(page.getByRole('status')).toContainText('Provider-side revocation was not attempted.');
    expect(requests.filter(request => request.method === 'POST' && new URL(request.url).pathname.endsWith('/callback'))).toHaveLength(1);
    for (const request of requests.filter(request => new URL(request.url).origin !== origin)) {
        expect(request.headers.authorization).toBeUndefined();
        expect(request.headers['x-api-key']).toBeUndefined();
        expect(request.headers.cookie).toBeUndefined();
    }
    expect(errors).toEqual([]);
    process.stdout.write(JSON.stringify({ native_console_consent: true, callback_query_removed: true,
        original_callback_once: true, native_connect: true, original_governed_call: true,
        auth_change_cleared_private_dom: true, refresh_without_new_consent: true,
        local_disconnect: true, foreign_origin_without_console_credentials: true }) + '\n');
} finally {
    input.close();
    await browser.close();
}
