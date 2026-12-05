#!/usr/bin/env node

/**
 * MCP SSH Agent - HTTP Server with SSE Support
 *
 * This is an HTTP-based MCP server that uses Server-Sent Events (SSE) for streaming.
 * It provides the same SSH operations as the STDIO version but over HTTP.
 */

import express from 'express';
import { HomeBrokerClient, homeToolNames, loadHomeBrokerConfig, loadHomeInventory } from './home-broker.mjs';
import { UnifiedSSHClient } from './unified-ssh.mjs';
import cors from 'cors';
import { homedir } from 'os';
import { chmod, readFile } from 'fs/promises';
import { AsyncLocalStorage } from 'node:async_hooks';
import { existsSync } from 'fs';
import { join } from 'path';
import { createRequire } from 'module';
import { KNOWN_HOSTS, assertSafeTarget, classifySshFailure, ensureKnownHosts, replaceHostKey, sshOptions } from './ssh-exec.mjs';
import { NautobotClient, SlotDirectory, askpassEnv, customerSshOptions, pickSlot, proxyCommand, runDiscover } from './customers.mjs';
import { RealmCredentials, RealmError, findRealmHost, loadRealms, normalizeHost, realmSshOptions } from './realm.mjs';

// Use createRequire to work around ESM import issues
const require = createRequire(import.meta.url);

// Required libraries
const { execFile } = require('child_process');
const { promisify } = require('util');
const sshConfig = require('ssh-config');

const execFileAsync = promisify(execFile);
const homeRequestContext = new AsyncLocalStorage();

// Import MCP components
const { Server } = require('@modelcontextprotocol/sdk/server/index.js');
// Use the Streamable HTTP transport (supports unified POST/GET, SSE fallback, stateless/stateful)
const { StreamableHTTPServerTransport } = require('@modelcontextprotocol/sdk/server/streamableHttp.js');
const { CallToolRequestSchema, ListToolsRequestSchema } = require('@modelcontextprotocol/sdk/types.js');

// OAuth/OpenID configuration
const OAUTH_ISSUER = process.env.OAUTH_ISSUER || 'https://authelia.nstam.eu';
const OAUTH_AUTHORIZATION_ENDPOINT = process.env.OAUTH_AUTHORIZATION_ENDPOINT || `${OAUTH_ISSUER}/api/oidc/authorization`;
const OAUTH_TOKEN_ENDPOINT = process.env.OAUTH_TOKEN_ENDPOINT || process.env.OAUTH_TOKEN_URL || `${OAUTH_ISSUER}/api/oidc/token`;
const OAUTH_JWKS_URI = process.env.OAUTH_JWKS_URI || `${OAUTH_ISSUER}/jwks.json`;
const OAUTH_USERINFO_ENDPOINT = process.env.OAUTH_USERINFO_ENDPOINT || `${OAUTH_ISSUER}/api/oidc/userinfo`;
const OAUTH_INTROSPECTION_ENDPOINT = process.env.OAUTH_INTROSPECTION_ENDPOINT || `${OAUTH_ISSUER}/api/oidc/introspection`;
const OAUTH_DEVICE_AUTHORIZATION_ENDPOINT = process.env.OAUTH_DEVICE_AUTHORIZATION_ENDPOINT || `${OAUTH_ISSUER}/api/oidc/device-authorization`;
const OAUTH_SCOPES = (process.env.OAUTH_SCOPE || process.env.OAUTH_SCOPES || '')
  .split(/[\s,]+/)
  .map(scope => scope.trim())
  .filter(scope => scope.length > 0);
const OAUTH_RESOURCE = process.env.OAUTH_RESOURCE || process.env.MCP_RESOURCE || 'https://mcp.nstam.eu/ssh';
const OAUTH_CLIENT_ID = process.env.OAUTH_CLIENT_ID || 'mcp';

const oauthProtectedResourceMetadata = sanitizeMetadata({
  resource: OAUTH_RESOURCE,
  authorization_servers: [OAUTH_ISSUER],
  token_endpoint: OAUTH_TOKEN_ENDPOINT,
  scopes_supported: OAUTH_SCOPES.length ? OAUTH_SCOPES : undefined,
  bearer_methods_supported: ['authorization_header'],
});

const oauthAuthorizationServerMetadata = sanitizeMetadata({
  issuer: OAUTH_ISSUER,
  authorization_endpoint: OAUTH_AUTHORIZATION_ENDPOINT,
  token_endpoint: OAUTH_TOKEN_ENDPOINT,
  jwks_uri: OAUTH_JWKS_URI,
  response_types_supported: ['code'],
  grant_types_supported: ['authorization_code', 'client_credentials'],
  code_challenge_methods_supported: ['S256'],
  token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
  scopes_supported: OAUTH_SCOPES.length ? OAUTH_SCOPES : ['openid', 'profile', 'email'],
  claims_supported: ['aud', 'iss', 'sub', 'exp', 'iat'],
  introspection_endpoint: OAUTH_INTROSPECTION_ENDPOINT,
  device_authorization_endpoint: OAUTH_DEVICE_AUTHORIZATION_ENDPOINT,
});

const openIdConfiguration = sanitizeMetadata({
  ...oauthAuthorizationServerMetadata,
  userinfo_endpoint: OAUTH_USERINFO_ENDPOINT,
  subject_types_supported: ['public', 'pairwise'],
  id_token_signing_alg_values_supported: ['RS256'],
  request_parameter_supported: true,
  token_endpoint_auth_methods_supported: oauthAuthorizationServerMetadata.token_endpoint_auth_methods_supported,
  grant_types_supported: oauthAuthorizationServerMetadata.grant_types_supported,
  response_types_supported: oauthAuthorizationServerMetadata.response_types_supported,
  scopes_supported: oauthAuthorizationServerMetadata.scopes_supported,
});

function sanitizeMetadata(metadata) {
  return Object.fromEntries(
    Object.entries(metadata).filter(([, value]) => {
      if (value === undefined || value === null) {
        return false;
      }
      if (Array.isArray(value)) {
        return value.length > 0;
      }
      return true;
    }),
  );
}

// Configuration from environment variables
const PORT = process.env.PORT || 3009;
const HOST = process.env.HOST || '0.0.0.0';
const DEBUG = process.env.DEBUG === 'true';
const HOME_BROKER_CONFIG = process.env.MCP_SSH_HOME_BROKER_CONFIG;
if (HOME_BROKER_CONFIG && HOST !== '127.0.0.1') throw new Error('Home Broker MCP must bind to loopback');
const HOME_BROKER_SOCKET = process.env.MCP_SSH_HOME_BROKER_SOCKET;
if (HOME_BROKER_SOCKET && (!HOME_BROKER_CONFIG || HOME_BROKER_SOCKET !== '/run/home-ssh-mcp/mcp.sock')) {
  throw new Error('Invalid isolated Home Broker MCP socket');
}


// Debug logging function
function debugLog(message) {
  if (DEBUG) {
    console.error(`[DEBUG] ${message}`);
  }
}

// SSH Configuration Parser
class SSHConfigParser {
  constructor() {
    const homeDir = homedir();
    this.configPath = join(homeDir, '.ssh', 'config');
    this.knownHostsPath = join(homeDir, '.ssh', 'known_hosts');
  }

  async parseConfig() {
    try {
      const content = await readFile(this.configPath, 'utf-8');
      const config = sshConfig.parse(content);
      return this.extractHostsFromConfig(config, this.configPath);
    } catch (error) {
      debugLog(`Error reading SSH config: ${error.message}`);
      return [];
    }
  }

  async processIncludeDirectives(configPath) {
    try {
      const content = await readFile(configPath, 'utf-8');
      const config = sshConfig.parse(content);
      const hosts = [];

      for (const section of config) {
        if (section.param === 'Include' && section.value) {
          const includePaths = this.expandIncludePath(section.value, configPath);

          for (const includePath of includePaths) {
            try {
              const includeHosts = await this.processIncludeDirectives(includePath);
              hosts.push(...includeHosts);
            } catch (error) {
              debugLog(`Error processing include file ${includePath}: ${error.message}`);
            }
          }
        }
      }

      // Add hosts from the current config file
      const currentHosts = this.extractHostsFromConfig(config, configPath);
      hosts.push(...currentHosts);

      return hosts;
    } catch (error) {
      debugLog(`Error processing config file ${configPath}: ${error.message}`);
      return [];
    }
  }

  expandIncludePath(includePath, baseConfigPath) {
    const { dirname, resolve } = require('path');
    const { glob } = require('glob');
    const { existsSync } = require('fs');

    // Handle tilde expansion
    if (includePath.startsWith('~/')) {
      includePath = includePath.replace('~', homedir());
    }

    // Handle relative paths
    if (!includePath.startsWith('/')) {
      const baseDir = dirname(baseConfigPath);
      includePath = resolve(baseDir, includePath);
    }

    try {
      // Handle glob patterns
      if (includePath.includes('*') || includePath.includes('?')) {
        return glob.sync(includePath).filter(path => existsSync(path));
      } else {
        return existsSync(includePath) ? [includePath] : [];
      }
    } catch (error) {
      debugLog(`Error expanding include path ${includePath}: ${error.message}`);
      return [];
    }
  }

  extractHostsFromConfig(config, configPath) {
    const hosts = [];

    for (const section of config) {
      // Skip Include directives as they are processed separately
      if (section.param === 'Include') {
        continue;
      }

      if (section.param === 'Host' && section.value !== '*') {
        const hostInfo = {
          hostname: '',
          alias: section.value,
          configFile: configPath
        };

        // Search all entries for this host
        for (const param of section.config) {
          // Safety check for undefined param
          if (!param || !param.param) {
            continue;
          }

          switch (param.param.toLowerCase()) {
            case 'hostname':
              hostInfo.hostname = param.value;
              break;
            case 'user':
              hostInfo.user = param.value;
              break;
            case 'port':
              hostInfo.port = parseInt(param.value, 10);
              break;
            case 'identityfile':
              hostInfo.identityFile = param.value;
              break;
            default:
              // Store other parameters
              hostInfo[param.param.toLowerCase()] = param.value;
          }
        }

        // Only add hosts with complete information
        if (hostInfo.hostname) {
          hosts.push(hostInfo);
        }
      }
    }

    return hosts;
  }

  async parseKnownHosts() {
    try {
      const content = await readFile(this.knownHostsPath, 'utf-8');
      const knownHosts = content
        .split('\n')
        .filter(line => line.trim() !== '')
        .map(line => {
          // Format: hostname[,hostname2...] key-type public-key
          const parts = line.split(' ')[0];
          return parts.split(',')[0];
        });

      return knownHosts;
    } catch (error) {
      debugLog(`Error reading known_hosts file: ${error.message}`);
      return [];
    }
  }

  async getAllKnownHosts() {
    // First: Get all hosts from ~/.ssh/config including Include directives (these are prioritized)
    const configHosts = await this.processIncludeDirectives(this.configPath);

    // Second: Get hostnames from ~/.ssh/known_hosts
    const knownHostnames = await this.parseKnownHosts();

    // Create a comprehensive list starting with config hosts
    const allHosts = [...configHosts];

    // Add hosts from known_hosts that aren't already in the config
    // These will appear after the config hosts
    for (const hostname of knownHostnames) {
      if (!configHosts.some(host =>
          host.hostname === hostname ||
          host.alias === hostname)) {
        allHosts.push({
          hostname: hostname,
          source: 'known_hosts'
        });
      }
    }

    // Mark config hosts for clarity
    configHosts.forEach(host => {
      host.source = 'ssh_config';
    });

    return allHosts;
  }
}

// SSH Client Implementation
class SSHClient {
  constructor() {
    this.configParser = new SSHConfigParser();
    this.realms = loadRealms();
    this.credentials = new Map(this.realms.map((realm) => [realm.name, new RealmCredentials(realm)]));
    // A mounted ~/.ssh/config (OrbStack, transitional) serves hosts outside the realms.
    this.legacyConfig = existsSync(this.configParser.configPath);
    // Realms with `customers`: Nautobot lookup and VPN slots on the jump host.
    this.nautobot = new Map();
    this.slotDirs = new Map();
    for (const realm of this.realms.filter((r) => r.customers)) {
      const credentials = this.credentials.get(realm.name);
      this.nautobot.set(realm.name, new NautobotClient({ url: realm.customers.nautobot, token: () => credentials.nautobotToken() }));
      this.slotDirs.set(realm.name, new SlotDirectory({
        discover: async () => {
          const jump = await this.jumpRoute(realm);
          return runDiscover(jump.args, jump.target);
        },
      }));
    }
    debugLog(`Realms: ${this.realms.map((r) => `${r.name} (${r.hosts.length} hosts)`).join(', ') || 'none'}`);
  }

  // Curated hosts (realms file) and ad-hoc hosts (shared through Vault).
  async realmHostList() {
    const out = [];
    for (const realm of this.realms) {
      const describe = (host, source) => ({
        alias: host.alias,
        hostname: host.hostname,
        user: host.user,
        port: host.port,
        realm: realm.name,
        auth: host.auth,
        source,
        ...(host.note ? { note: host.note } : {}),
      });
      out.push(...realm.hosts.map((h) => describe(h, 'curated')));
      if (!realm.adhocPath) continue;
      try {
        const adhoc = await this.credentials.get(realm.name).adhocHosts();
        out.push(...adhoc.map((h) => describe(h, 'adhoc')));
      } catch (error) {
        debugLog(`Ad-hoc hosts of ${realm.name} unavailable: ${error.message}`);
      }
    }
    return out;
  }

  async listKnownHosts() {
    const realmHosts = await this.realmHostList();
    if (!this.legacyConfig) return realmHosts;
    const taken = new Set(realmHosts.flatMap((h) => [h.alias, h.hostname]));
    const others = await this.configParser.getAllKnownHosts();
    return [...realmHosts, ...others.filter((h) => !taken.has(h.alias) && !taken.has(h.hostname))];
  }

  async findHost(hostAlias) {
    const curated = findRealmHost(this.realms, hostAlias);
    if (curated) return { ...curated, source: 'curated' };
    for (const realm of this.realms) {
      if (!realm.adhocPath) continue;
      try {
        const hosts = await this.credentials.get(realm.name).adhocHosts();
        const host = hosts.find((h) => h.alias === hostAlias || h.hostname === hostAlias);
        if (host) return { realm, host, source: 'adhoc' };
      } catch (error) {
        debugLog(`Ad-hoc lookup in ${realm.name} failed: ${error.message}`);
      }
    }
    return null;
  }

  // ssh options to the jump host of a customers realm (a certificate host of that realm).
  async jumpRoute(realm) {
    const host = realm.hosts.find((h) => h.alias === realm.customers.jump);
    if (!host) throw new RealmError('client_setup', `Jump host ${realm.customers.jump} is not a host of realm ${realm.name}.`);
    const issued = await this.credentials.get(realm.name).ensureCertificate();
    return {
      args: [
        ...realmSshOptions(host, issued, null),
        '-o', 'BatchMode=yes',
        '-o', 'StrictHostKeyChecking=yes',
        '-o', `UserKnownHostsFile=${KNOWN_HOSTS}`,
        '-o', 'ConnectTimeout=20',
      ],
      target: host.hostname,
    };
  }

  // A host found in Nautobot for a realm with `customers`, or null.
  // Returns { realm, device } or { lookupError }.
  async lookupCustomer(target) {
    let lookupError = null;
    for (const realm of this.realms.filter((r) => r.customers)) {
      try {
        const device = await this.nautobot.get(realm.name).lookup(target);
        if (!device) continue;
        if (device.tenant && realm.customers.skipTenants.includes(device.tenant)) continue;
        return { realm, device };
      } catch (error) {
        debugLog(`Nautobot lookup in ${realm.name} failed: ${error.message}`);
        lookupError = error;
      }
    }
    return lookupError ? { lookupError } : null;
  }

  // Route to a customer device: VPN slot, tenant login, ProxyCommand through the jump host.
  async customerRoute({ realm, device }, { forScan = false } = {}) {
    const info = {
      name: realm.name,
      auth: 'password',
      source: 'nautobot',
      tenant: device.tenant,
      device: device.name,
      platform: device.platform,
    };
    try {
      if (!device.hostname) {
        return { failure: { kind: 'unknown_host', message: `${device.name} is in Nautobot without a primary IPv4 address.` }, realm: info };
      }
      if (!device.tenant) {
        return { failure: { kind: 'vault_setup', message: `${device.name} has no tenant in Nautobot, so there is no login to use.` }, realm: info };
      }
      const directory = this.slotDirs.get(realm.name);
      const { slotMap } = realm.customers;
      let slot = pickSlot(await directory.slots(), device.hostname, device.tenant, slotMap);
      if (!slot) slot = pickSlot(await directory.slots({ fresh: true }), device.hostname, device.tenant, slotMap);
      if (!slot) {
        return {
          failure: {
            kind: 'no_vpn',
            message: `No open VPN slot of tenant ${device.tenant} routes ${device.hostname} (${device.name}).`,
            hint: "Open the tenant's VPN in Nautobot's VPN manager, then try again. Another tenant's VPN is never used.",
          },
          realm: info,
        };
      }
      info.vpn = slot.slug;
      const jump = await this.jumpRoute(realm);
      const proxy = proxyCommand(jump.args, jump.target, slot.worker, device.hostname, 22);
      if (forScan) return { opts: customerSshOptions({ username: 'hostkey-scan' }, 22, proxy), target: device.hostname, realm: info };
      const login = await this.credentials.get(realm.name).customerLogin(device.tenant);
      return {
        opts: customerSshOptions(login, 22, proxy),
        target: device.hostname,
        env: askpassEnv(login.password),
        batch: false,
        realm: info,
      };
    } catch (error) {
      return { failure: { kind: error.kind || 'vault_unavailable', message: error.message }, realm: info };
    }
  }

  // How to reach a host. Hosts from the realms file or the ad-hoc list use
  // the MCP's own credentials: a Vault certificate (auth "certificate") or
  // the realm's static key (auth "key"). Anything else goes through a
  // mounted ~/.ssh config if this instance has one, and is refused if not.
  // When Vault fails for a curated host and a mounted config exists, that is
  // tried instead, and realm.error says why.
  async connection(hostAlias) {
    assertSafeTarget(hostAlias);
    const match = await this.findHost(hostAlias);
    if (!match) {
      const customer = await this.lookupCustomer(hostAlias);
      if (customer?.device) return this.customerRoute(customer);
      if (this.legacyConfig) return { opts: [], target: hostAlias };
      return {
        failure: {
          kind: 'unknown_host',
          message: `${hostAlias} is not in the MCP's host list${customer?.lookupError ? '' : ' or in Nautobot'}.`,
          hint: customer?.lookupError
            ? `Nautobot could not be asked (${customer.lookupError.message}). Check listKnownHosts, or add it with addHost.`
            : 'Check listKnownHosts. To use a new host now, add it with addHost.',
        },
      };
    }
    const credentials = this.credentials.get(match.realm.name);
    const realm = { name: match.realm.name, auth: match.host.auth, source: match.source };
    try {
      if (match.host.auth === 'key') {
        const { key } = await credentials.ensureStaticKey();
        return { opts: realmSshOptions(match.host, { key, cert: null }), target: match.host.hostname, realm };
      }
      const issued = await credentials.ensureCertificate();
      return {
        opts: realmSshOptions(match.host, issued),
        target: match.host.hostname,
        realm: { ...realm, validUntil: new Date(issued.validUntil).toISOString() },
      };
    } catch (error) {
      debugLog(`Realm ${match.realm.name}: ${error.message}`);
      const failure = { kind: error.kind || 'vault_unavailable', message: error.message };
      if (this.legacyConfig && match.source === 'curated') {
        return { opts: [], target: hostAlias, realm: { ...realm, auth: 'mounted-config', error: failure } };
      }
      return { failure, realm };
    }
  }

  failed(route) {
    return {
      stdout: '',
      stderr: route.failure.message,
      code: 255,
      error: route.failure,
      ...(route.realm ? { realm: route.realm } : {}),
    };
  }

  adhocRealm(name) {
    const realms = this.realms.filter((r) => r.adhocPath);
    const realm = name ? realms.find((r) => r.name === name) : realms[0];
    if (!realm) throw new Error(name ? `Realm ${name} does not keep ad-hoc hosts.` : 'No realm keeps ad-hoc hosts.');
    return realm;
  }

  async addHost(args) {
    const realm = this.adhocRealm(args.realm);
    const entry = normalizeHost(args.alias, { ...args, auth: args.auth || 'key' }, realm.name);
    if (findRealmHost(this.realms, entry.alias)) {
      throw new Error(`${entry.alias} is a curated host; change it in the realms file instead.`);
    }
    const credentials = this.credentials.get(realm.name);
    const stored = {
      hostname: entry.hostname,
      user: entry.user,
      port: entry.port,
      auth: entry.auth,
      ...(entry.note ? { note: entry.note } : {}),
      addedAt: new Date().toISOString(),
      addedBy: process.env.MCP_SSH_INSTANCE || 'ssh-mcp',
    };
    const replaced = await credentials.updateAdhoc((hosts) => {
      const existed = Boolean(hosts[entry.alias]);
      hosts[entry.alias] = stored;
      return existed;
    });
    const out = { added: { alias: entry.alias, ...stored }, realm: realm.name, replaced };
    if (entry.auth === 'key') {
      try {
        out.publicKey = await credentials.publicStaticKey();
        out.hint = `The host must list this public key in ~${entry.user}/.ssh/authorized_keys. If it trusts the ${realm.name} SSH CA instead, add it again with auth=certificate.`;
      } catch (error) {
        out.warning = `Static key unavailable: ${error.message}`;
      }
    }
    return out;
  }

  async listAdhocHosts() {
    const out = [];
    for (const realm of this.realms.filter((r) => r.adhocPath)) {
      try {
        const hosts = await this.credentials.get(realm.name).adhocHosts({ fresh: true });
        out.push({ realm: realm.name, hosts });
      } catch (error) {
        out.push({ realm: realm.name, error: { kind: error.kind, message: error.message } });
      }
    }
    return { realms: out };
  }

  async removeAdhocHost(alias, realmName) {
    const realm = this.adhocRealm(realmName);
    const removed = await this.credentials.get(realm.name).updateAdhoc((hosts) => {
      const existed = Boolean(hosts[alias]);
      delete hosts[alias];
      return existed;
    });
    return { alias, realm: realm.name, removed };
  }

  async accessStatus(renew) {
    const out = [];
    for (const credentials of this.credentials.values()) {
      let renewal;
      if (renew) {
        try {
          const result = await credentials.ensureCertificate({ force: true });
          renewal = { ok: true, validUntil: new Date(result.validUntil).toISOString() };
        } catch (error) {
          renewal = { ok: false, kind: error.kind, message: error.message };
        }
      }
      const status = await credentials.status();
      if (credentials.realm.adhocPath) {
        try {
          status.adhocHosts = (await credentials.adhocHosts()).length;
        } catch (error) {
          status.adhocHosts = { error: error.kind, message: error.message };
        }
      }
      if (credentials.realm.customers) {
        try {
          const slots = await this.slotDirs.get(credentials.realm.name).slots({ fresh: Boolean(renew) });
          status.customers = { nautobot: credentials.realm.customers.nautobot, vpnSlots: slots.map((s) => `${s.slug}${s.up ? '' : ' (worker down)'}`) };
        } catch (error) {
          status.customers = { nautobot: credentials.realm.customers.nautobot, error: { kind: error.kind, message: error.message } };
        }
      }
      out.push({ ...status, ...(renewal ? { renewal } : {}) });
    }
    return { realms: out, mountedConfig: this.legacyConfig };
  }

  // Runs ssh or scp without ever prompting. A failure of ssh itself (as
  // opposed to a non-zero remote exit) comes back as `error` with a `kind`.
  async exec(binary, args, timeout, { env, batch = true } = {}) {
    ensureKnownHosts();
    // Password logins need BatchMode off so ssh uses SSH_ASKPASS; the first
    // value of an option wins, so it goes before the defaults.
    const first = batch ? [] : ['-o', 'BatchMode=no'];
    try {
      const { stdout, stderr } = await execFileAsync(binary, [...first, ...sshOptions(), ...args], {
        timeout,
        maxBuffer: 1024 * 1024 * 10, // 10MB buffer
        ...(env ? { env: { ...process.env, ...env } } : {}),
      });
      return { stdout: stdout || '', stderr: stderr || '', code: 0 };
    } catch (error) {
      const stderr = typeof error.stderr === 'string' ? error.stderr : error.message;
      const result = {
        stdout: error.stdout || '',
        stderr,
        code: typeof error.code === 'number' ? error.code : 255
      };
      const failure = classifySshFailure(error, stderr);
      if (failure) result.error = failure;
      debugLog(`${binary} failed (${failure ? failure.kind : 'remote exit ' + result.code})`);
      return result;
    }
  }

  async runRemoteCommand(hostAlias, command) {
    const route = await this.connection(hostAlias);
    if (route.failure) return this.failed(route);
    debugLog(`Executing: ssh ${route.target} ${command}`);
    const result = await this.exec('ssh', [...route.opts, '--', route.target, command], 30000, route);
    if (route.realm) result.realm = route.realm;
    return result;
  }

  async getHostInfo(hostAlias) {
    const realmHost = (await this.realmHostList()).find((h) => h.alias === hostAlias || h.hostname === hostAlias);
    if (realmHost) return realmHost;
    const customer = await this.lookupCustomer(hostAlias);
    if (customer?.device) {
      const { device, realm } = customer;
      let vpn = null;
      try {
        vpn = pickSlot(await this.slotDirs.get(realm.name).slots(), device.hostname, device.tenant, realm.customers.slotMap)?.slug || null;
      } catch (error) {
        debugLog(`Slot lookup failed: ${error.message}`);
      }
      return { alias: device.name, hostname: device.hostname, tenant: device.tenant, platform: device.platform, realm: realm.name, auth: 'password', source: 'nautobot', vpn: vpn || 'none open' };
    }
    if (!this.legacyConfig) return null;
    const hosts = await this.configParser.processIncludeDirectives(this.configParser.configPath);
    return hosts.find(host => host.alias === hostAlias || host.hostname === hostAlias) || null;
  }

  async checkConnectivity(hostAlias) {
    try {
      const result = await this.runRemoteCommand(hostAlias, 'echo connected');
      const connected = result.code === 0 && result.stdout.trim() === 'connected';
      const realm = result.realm ? { realm: result.realm } : {};
      if (connected) return { connected, message: 'Connection successful', ...realm };
      return {
        connected,
        message: result.error ? result.error.message : 'Connection failed',
        error: result.error,
        stderr: result.stderr,
        ...realm
      };
    } catch (error) {
      return { connected: false, message: error instanceof Error ? error.message : String(error) };
    }
  }

  async transfer(route, args) {
    if (route.failure) {
      const { stdout, ...failed } = this.failed(route);
      return { success: false, ...failed };
    }
    const result = await this.exec('scp', [...route.opts, ...args], 60000, route);
    const realm = route.realm ? { realm: route.realm } : {};
    if (result.code === 0) return { success: true, ...realm };
    return { success: false, error: result.error, stderr: result.stderr, ...realm };
  }

  async uploadFile(hostAlias, localPath, remotePath) {
    const route = await this.connection(hostAlias);
    return await this.transfer(route, ['--', localPath, `${route.target}:${remotePath}`]);
  }

  async downloadFile(hostAlias, remotePath, localPath) {
    const route = await this.connection(hostAlias);
    return await this.transfer(route, ['--', `${route.target}:${remotePath}`, localPath]);
  }

  async replaceHostKey(hostAlias, fingerprint) {
    assertSafeTarget(hostAlias);
    const match = await this.findHost(hostAlias);
    if (!match) {
      const customer = await this.lookupCustomer(hostAlias);
      if (customer?.device) {
        const route = await this.customerRoute(customer, { forScan: true });
        if (route.failure) return { replaced: false, error: route.failure };
        return await replaceHostKey(hostAlias, fingerprint, { target: route.target, opts: route.opts });
      }
      if (this.legacyConfig) return await replaceHostKey(hostAlias, fingerprint);
      return { replaced: false, error: { kind: 'unknown_host', message: `${hostAlias} is not in the MCP's host list.` } };
    }
    // Scan over the realm route; no credentials are needed to read a host key.
    return await replaceHostKey(hostAlias, fingerprint, {
      target: match.host.hostname,
      opts: realmSshOptions(match.host, null),
    });
  }

  async runCommandBatch(hostAlias, commands) {
    try {
      const results = [];
      let success = true;

      for (const command of commands) {
        const result = await this.runRemoteCommand(hostAlias, command);
        results.push(result);

        if (result.code !== 0) {
          success = false;
          // Continue executing remaining commands
        }
      }

      return {
        results,
        success
      };
    } catch (error) {
      debugLog(`Error during batch execution on ${hostAlias}: ${error.message}`);
      return {
        results: [{
          stdout: '',
          stderr: error instanceof Error ? error.message : String(error),
          code: 1
        }],
        success: false
      };
    }
  }
}

// Create MCP Server instance
function createMCPServer(sshClient) {
  const server = new Server(
    { name: "mcp-ssh-http", version: "1.1.0" },
    { capabilities: { tools: {} } }
  );

  // Handler for listing available tools
  server.setRequestHandler(ListToolsRequestSchema, async () => {
    debugLog("Received listTools request");
    return {
      tools: [
        {
          name: "listKnownHosts",
          description: "Lists the hosts this MCP can reach: curated hosts from the realms file, hosts added with addHost (source 'adhoc'), and, on instances that still mount a ~/.ssh config, the hosts from that config. Customer devices are not listed: any device or VM name or IP that is in Nautobot can be used directly as hostAlias (it is reached through the tenant's open VPN slot with the tenant's login).",
          inputSchema: {
            type: "object",
            properties: {},
            required: [],
          },
        },
        {
          name: "runRemoteCommand",
          description: "Executes a shell command on an SSH host. Never prompts: a host seen for the first time is trusted and recorded; a host whose key CHANGED is refused with error.kind 'host_key_changed' and the fingerprint it presented (see replaceHostKey). error.kind explains any other ssh failure (auth_failed, no_route, timeout, client_setup). Hosts in a realm are reached with the MCP's own Vault-issued certificate; the result's realm field says which credential was used and, if Vault failed, why (vault_denied, vault_unavailable, vault_setup). A customer device can be named by its Nautobot name or IP: it is reached through the tenant's open VPN slot with the tenant's login (error.kind no_vpn when that VPN is not open).",
          inputSchema: {
            type: "object",
            properties: {
              hostAlias: {
                type: "string",
                description: "Alias or hostname of the SSH host",
              },
              command: {
                type: "string",
                description: "The shell command to execute",
              },
            },
            required: ["hostAlias", "command"],
          },
        },
        {
          name: "getHostInfo",
          description: "Returns all configuration details for an SSH host",
          inputSchema: {
            type: "object",
            properties: {
              hostAlias: {
                type: "string",
                description: "Alias or hostname of the SSH host",
              },
            },
            required: ["hostAlias"],
          },
        },
        {
          name: "checkConnectivity",
          description: "Checks if an SSH connection to the host is possible",
          inputSchema: {
            type: "object",
            properties: {
              hostAlias: {
                type: "string",
                description: "Alias or hostname of the SSH host",
              },
            },
            required: ["hostAlias"],
          },
        },
        {
          name: "uploadFile",
          description: "Uploads a local file to an SSH host",
          inputSchema: {
            type: "object",
            properties: {
              hostAlias: {
                type: "string",
                description: "Alias or hostname of the SSH host",
              },
              localPath: {
                type: "string",
                description: "Path to the local file",
              },
              remotePath: {
                type: "string",
                description: "Path on the remote host",
              },
            },
            required: ["hostAlias", "localPath", "remotePath"],
          },
        },
        {
          name: "downloadFile",
          description: "Downloads a file from an SSH host",
          inputSchema: {
            type: "object",
            properties: {
              hostAlias: {
                type: "string",
                description: "Alias or hostname of the SSH host",
              },
              remotePath: {
                type: "string",
                description: "Path on the remote host",
              },
              localPath: {
                type: "string",
                description: "Path to the local destination",
              },
            },
            required: ["hostAlias", "remotePath", "localPath"],
          },
        },
        {
          name: "addHost",
          description: "Adds a host to the MCP's shared ad-hoc host list (stored in Vault, seen by every MCP instance) so it can be used right away, without editing the curated host file. auth 'key' (default) logs in with the realm's static MCP key: the result returns that public key, which must be in the host's authorized_keys. auth 'certificate' is for hosts that trust the realm's SSH CA. Adding an existing ad-hoc alias replaces it.",
          inputSchema: {
            type: "object",
            properties: {
              alias: { type: "string", description: "Short name to use as hostAlias" },
              hostname: { type: "string", description: "IP address or DNS name" },
              user: { type: "string", description: "Login account" },
              port: { type: "number", description: "SSH port (default 22)" },
              auth: { type: "string", enum: ["key", "certificate"], description: "How the MCP logs in (default key)" },
              realm: { type: "string", description: "Realm to add it to (default: the first realm with an ad-hoc list)" },
              note: { type: "string", description: "Why it was added" },
            },
            required: ["alias", "hostname", "user"],
          },
        },
        {
          name: "listAdhocHosts",
          description: "Lists the hosts added with addHost, per realm, with who added them and when, so they can be reviewed and moved into the curated host file or Nautobot.",
          inputSchema: { type: "object", properties: {}, required: [] },
        },
        {
          name: "removeAdhocHost",
          description: "Removes a host from the ad-hoc host list.",
          inputSchema: {
            type: "object",
            properties: {
              alias: { type: "string", description: "Alias given to addHost" },
              realm: { type: "string", description: "Realm (default: the first realm with an ad-hoc list)" },
            },
            required: ["alias"],
          },
        },
        {
          name: "accessStatus",
          description: "Shows, per realm (a group of hosts reached with a Vault-issued SSH certificate), whether Vault credentials are configured and until when the MCP's certificate is valid. With renew=true it asks Vault for a fresh certificate now and reports why that failed, if it did. Use it when a realm host fails with a vault_* error kind.",
          inputSchema: {
            type: "object",
            properties: {
              renew: {
                type: "boolean",
                description: "Request a new certificate from Vault now",
              },
            },
            required: [],
          },
        },
        {
          name: "replaceHostKey",
          description: "Replaces the recorded SSH host key of a host after an error.kind 'host_key_changed'. Use ONLY after telling the user the presented fingerprint and getting their explicit confirmation that the change is expected (for example the host was reinstalled). The fingerprint argument must be the one the host presents; if it does not match, nothing changes and the current fingerprints are returned.",
          inputSchema: {
            type: "object",
            properties: {
              hostAlias: {
                type: "string",
                description: "Alias or hostname of the SSH host",
              },
              fingerprint: {
                type: "string",
                description: "The SHA256:... fingerprint the user confirmed",
              },
            },
            required: ["hostAlias", "fingerprint"],
          },
        },
        {
          name: "runCommandBatch",
          description: "Executes multiple shell commands sequentially on an SSH host",
          inputSchema: {
            type: "object",
            properties: {
              hostAlias: {
                type: "string",
                description: "Alias or hostname of the SSH host",
              },
              commands: {
                type: "array",
                items: { type: "string" },
                description: "List of shell commands to execute",
              },
            },
            required: ["hostAlias", "commands"],
          },
        },
      ].filter(tool => !(sshClient instanceof UnifiedSSHClient) || homeToolNames.has(tool.name)).map(tool => {
        if (!(sshClient instanceof UnifiedSSHClient)) return tool;
        if (tool.name === "runRemoteCommand") return {...tool, description:"Executes one CLI command on the resolved SSH target. Use its qualifiedAlias when the target name occurs in more than one realm."};
        if (tool.name === "listKnownHosts") return {...tool, description:"Lists the Home YAML inventory and shows which targets the Broker permits. Use qualifiedAlias for command execution."};
        return tool;
      }),
    };
  });

  // Handler for tool calls
  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { name, arguments: args } = request.params;
    if (sshClient instanceof UnifiedSSHClient && !homeToolNames.has(name)) throw new Error("Tool unavailable in isolated Home Broker mode");
    debugLog(`Received callTool request for tool: ${name}`);

    if (!args && !["listKnownHosts", "accessStatus", "listAdhocHosts"].includes(name)) {
      throw new Error(`No arguments provided for tool: ${name}`);
    }

    try {
      switch (name) {
        case "listKnownHosts": {
          const hosts = await sshClient.listKnownHosts();
          return {
            content: [{ type: "text", text: JSON.stringify(hosts, null, 2) }],
          };
        }

        case "runRemoteCommand": {
          const result = await sshClient.runRemoteCommand(
            args.hostAlias,
            args.command
          );
          return {
            content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          };
        }

        case "getHostInfo": {
          const hostInfo = await sshClient.getHostInfo(args.hostAlias);
          return {
            content: [{ type: "text", text: JSON.stringify(hostInfo, null, 2) }],
          };
        }

        case "checkConnectivity": {
          const status = await sshClient.checkConnectivity(args.hostAlias);
          return {
            content: [{ type: "text", text: JSON.stringify(status, null, 2) }],
          };
        }

        case "uploadFile": {
          const result = await sshClient.uploadFile(
            args.hostAlias,
            args.localPath,
            args.remotePath
          );
          return {
            content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          };
        }

        case "downloadFile": {
          const result = await sshClient.downloadFile(
            args.hostAlias,
            args.remotePath,
            args.localPath
          );
          return {
            content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          };
        }

        case "addHost": {
          const result = await sshClient.addHost(args);
          return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
        }

        case "listAdhocHosts": {
          const result = await sshClient.listAdhocHosts();
          return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
        }

        case "removeAdhocHost": {
          const result = await sshClient.removeAdhocHost(args.alias, args.realm);
          return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
        }

        case "accessStatus": {
          const result = await sshClient.accessStatus(Boolean(args?.renew));
          return {
            content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          };
        }

        case "replaceHostKey": {
          const result = await sshClient.replaceHostKey(args.hostAlias, args.fingerprint);
          return {
            content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          };
        }

        case "runCommandBatch": {
          const result = await sshClient.runCommandBatch(
            args.hostAlias,
            args.commands
          );
          return {
            content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          };
        }

        default:
          throw new Error(`Unknown tool: ${name}`);
      }
    } catch (error) {
      debugLog(`Error executing tool ${name}: ${error.message}`);
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              error: error instanceof Error ? error.message : String(error),
            }),
          },
        ],
      };
    }
  });

  return server;
}

// Main function to start the HTTP server
async function main() {
  try {
    const app = express();

    // Enable CORS
    app.use(cors({
      origin: '*',
      methods: ['GET', 'POST', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'Authorization'],
    }));

    app.use(express.json());

    const sendAuthorizationServerMetadata = (_req, res) => {
      res.json(oauthAuthorizationServerMetadata);
    };

    const sendOpenIdConfiguration = (_req, res) => {
      res.json(openIdConfiguration);
    };

    const sendProtectedResourceMetadata = (_req, res) => {
      res.json(oauthProtectedResourceMetadata);
    };

    [
      '/.well-known/oauth-authorization-server',
      '/.well-known/oauth-authorization-server/:resourceId(*)',
    ].forEach(path => {
      app.get(path, sendAuthorizationServerMetadata);
    });

    [
      '/.well-known/openid-configuration',
      '/.well-known/openid-configuration/:resourceId(*)',
    ].forEach(path => {
      app.get(path, sendOpenIdConfiguration);
    });

    [
      '/.well-known/oauth-protected-resource',
      '/.well-known/oauth-protected-resource/:resourceId(*)',
    ].forEach(path => {
      app.get(path, sendProtectedResourceMetadata);
    });

    // Create SSH client instance
    debugLog("Initializing SSH client...");
    const homeInventory = HOME_BROKER_CONFIG && process.env.MCP_SSH_HOME_YAML_INVENTORY === 'true'
      ? await loadHomeInventory(process.env.CREDENTIALS_DIRECTORY) : undefined;
    const sshClient = HOME_BROKER_CONFIG
      ? new UnifiedSSHClient(new Map([['homelab',
          new HomeBrokerClient(loadHomeBrokerConfig(HOME_BROKER_CONFIG), {
            requestID: () => homeRequestContext.getStore(),
            inventory: homeInventory,
          }),
        ]]))
      : new SSHClient();

    debugLog("Creating MCP server...");

    // Health check endpoints (primary: /healthz)
    app.get('/healthz', (req, res) => {
      res.json({ status: 'ok', server: 'mcp-ssh-http', version: '1.1.0' });
    });
    // Back-compat: /health
    app.get('/health', (req, res) => {
      res.json({ status: 'ok', server: 'mcp-ssh-http', version: '1.1.0' });
    });

    // Single unified endpoint implementing Streamable HTTP transport.
    // - POST /    : JSON-RPC over HTTP with streaming responses (chunked)
    // - GET  /    : SSE stream when client sends Accept: text/event-stream
    // - DELETE /  : Close stream/session (when applicable)
    const newTransport = () => new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true,
    });
    let sharedTransport;
    if (!HOME_BROKER_CONFIG) {
      sharedTransport = newTransport();
      await createMCPServer(sshClient).connect(sharedTransport);
    }

    app.all('/', async (req, res) => {
      try {
        if (sharedTransport) {
          await sharedTransport.handleRequest(req, res, req.body);
          return;
        }

        // JSON-RPC IDs belong to one client. Request-local transports prevent
        // concurrent callers that use the same ID from sharing a response.
        const transport = newTransport();
        const server = createMCPServer(sshClient);
        res.once('close', () => {
          void server.close().catch(error => debugLog(`Home transport cleanup: ${error.message}`));
        });
        await server.connect(transport);
        await homeRequestContext.run(req.get('x-home-request-id'),
          () => transport.handleRequest(req, res, req.body));
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        debugLog(`Transport error handling ${req.method} ${req.url}: ${msg}`);
        if (!res.headersSent) res.status(500).json({ jsonrpc: '2.0', error: { code: -32000, message: msg }, id: null });
        else res.destroy();
      }
    });

    // Start the server
    const started = async () => {
      if (HOME_BROKER_SOCKET) {
        if (process.env.MCP_SSH_HOME_BROKER_GROUP_ACCESS === "true") await chmod(HOME_BROKER_SOCKET, 0o660);
        console.log('Isolated Home Broker MCP running on a private Unix socket');
        return;
      }
      console.log(`MCP SSH HTTP Server running on http://${HOST}:${PORT}`);
      console.log(`Streamable HTTP endpoint (unified): http://${HOST}:${PORT}/`);
      console.log(`Health check: http://${HOST}:${PORT}/healthz`);
      console.log(`Debug mode: ${DEBUG}`);
    };
    const server = HOME_BROKER_SOCKET ? app.listen(HOME_BROKER_SOCKET, started) : app.listen(PORT, HOST, started);

    // Graceful shutdown
    process.on('SIGTERM', () => {
      console.log('SIGTERM received, shutting down gracefully...');
      server.close(() => {
        console.log('Server closed');
        process.exit(0);
      });
    });

    process.on('SIGINT', () => {
      console.log('SIGINT received, shutting down gracefully...');
      server.close(() => {
        console.log('Server closed');
        process.exit(0);
      });
    });

  } catch (error) {
    console.error(`Error starting MCP SSH HTTP Server: ${error.message}`);
    process.exit(1);
  }
}

// Start the server
main().catch(error => {
  console.error(`Unhandled error: ${error.message}`);
  process.exit(1);
});
