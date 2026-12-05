import test from 'node:test';
import assert from 'node:assert/strict';
import { UnifiedSSHClient } from '../unified-ssh.mjs';

function backend(hosts) {
  const calls = [];
  return {
    calls,
    async listKnownHosts() { return hosts; },
    async accessStatus(renew) { return {renew}; },
    async runRemoteCommand(alias, command) {
      calls.push({alias, command});
      return {code: 0};
    },
  };
}

test('ambiguous targets require a qualified name and never trigger fallback', async () => {
  const home = backend([{alias:'edge',hostname:'10.0.0.5'},{alias:'home-only',hostname:'10.0.0.7'}]);
  const work = backend([{alias:'edge',hostname:'10.0.0.6'}]);
  const ssh = new UnifiedSSHClient(new Map([['homelab',home],['shms',work]]),{allowedRealms:()=>['homelab','shms']});
  const result = await ssh.runRemoteCommand('edge','show version');
  assert.equal(result.error.kind,'ambiguous_target');
  assert.deepEqual(result.error.matches, ['homelab/edge','shms/edge']);
  assert.equal(home.calls.length + work.calls.length, 0);
  assert.equal((await ssh.runRemoteCommand('shms/edge','show version')).code,0);
  assert.equal((await ssh.runRemoteCommand('home-only','show version')).code,0);
  assert.deepEqual(home.calls,[{alias:'home-only',command:'show version'}]);
  assert.deepEqual(work.calls,[{alias:'edge',command:'show version'}]);
});

test('a realm grant for one caller cannot expose another realm inventory', async () => {
  const home = backend([{alias:'home-only'}]);
  const work = backend([{alias:'work-only'}]);
  const ssh = new UnifiedSSHClient(new Map([['homelab',home],['shms',work]]),{allowedRealms:()=>['homelab']});
  assert.deepEqual((await ssh.listKnownHosts()).map(host=>host.qualifiedAlias),['homelab/home-only']);
  assert.equal((await ssh.runRemoteCommand('shms/work-only','show version')).error.kind,'realm_denied');
  assert.equal(work.calls.length,0);
});
