import { mountNativeConsole } from './native-console.js';
const oauthFixture = window.oauthAppFixture;
await mountNativeConsole({ getToken: () => oauthFixture?.key ?? 'owned-mcp-composition-api-key',
    renderer: '/features/mcpagent/static/parent-entry.js',
    endpoint: oauthFixture ? '/api/owned-credential-call' : '/api/owned-turn', partType: 'mcp_app',
    sessionId: oauthFixture ? 'credential-chat' : 'original-chat' });
window.nativeParentReady = true;
