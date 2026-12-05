function failure(kind, message, matches) {
  return {stdout: '', stderr: message, code: 255, error: {
    kind, message, ...(matches && {matches}),
  }};
}

export class UnifiedSSHClient {
  constructor(backends, {allowedRealms = () => ['homelab']} = {}) {
    this.backends = backends;
    this.allowedRealms = allowedRealms;
  }

  visibleBackends() {
    const allowed = new Set(this.allowedRealms());
    return [...this.backends].filter(([realm]) => allowed.has(realm));
  }

  async listKnownHosts() {
    const views = await Promise.all(this.visibleBackends().map(async ([realm, backend]) =>
      (await backend.listKnownHosts()).map(host => ({
        ...host, realm, qualifiedAlias: realm + '/' + host.alias,
      })),
    ));
    return views.flat();
  }

  async resolve(target) {
    if (typeof target !== 'string' || !target) {
      return {error: failure('invalid_request', 'An SSH target is required.')};
    }

    const delimiter = target.indexOf('/');
    const realm = delimiter < 0 ? null : target.slice(0, delimiter);
    const query = target.slice(delimiter + 1).toLowerCase();
    const available = this.visibleBackends();
    if (realm && !available.some(([name]) => name === realm)) {
      return {error: failure('realm_denied', 'This SSH realm is unavailable for the current caller.')};
    }

    const matchesByRealm = await Promise.all(available
      .filter(([name]) => !realm || realm === name)
      .map(async ([name, backend]) => {
        const hosts = await backend.listKnownHosts();
        return hosts.filter(host => [host.alias, host.hostname, host.name]
          .some(label => label?.toLowerCase() === query))
          .map(host => ({backend, host: {...host, realm: name, qualifiedAlias: name + '/' + host.alias}}));
      }));
    const matches = matchesByRealm.flat();
    if (matches.length > 1) {
      return {error: failure('ambiguous_target', 'Specify a qualified SSH target.',
        matches.map(match => match.host.qualifiedAlias))};
    }
    return matches[0] ?? {error: failure('invalid_request', 'Unknown SSH target.')};
  }

  async getHostInfo(target) {
    return (await this.resolve(target)).host ?? null;
  }

  async runRemoteCommand(target, command) {
    const {host, backend, error} = await this.resolve(target);
    return error ?? backend.runRemoteCommand(host.alias, command);
  }

  async accessStatus(renew) {
    const backends = this.visibleBackends();
    if (backends.length === 1) return backends[0][1].accessStatus(renew);
    return Object.fromEntries(await Promise.all(backends.map(async ([realm, backend]) =>
      [realm, await backend.accessStatus(renew)])));
  }
}
