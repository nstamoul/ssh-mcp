// Home-only client transport. No device-secret or signing-token access.
// The separate certificate lifecycle service supplies the local identity.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { readFileSync, statSync } from 'node:fs';
import { isAbsolute } from 'node:path';

const run = promisify(execFile);
const allowed = new Set(['listKnownHosts', 'getHostInfo', 'accessStatus', 'runRemoteCommand']);
export const homeToolNames = allowed;
const realm = Object.freeze({name:'homelab',auth:'broker-certificate',source:'home-broker'});
const invalid = (kind,message)=>({stdout:'',stderr:message,code:255,error:{kind,message},realm});

export function loadHomeBrokerConfig(path) {
  const d=JSON.parse(readFileSync(path,'utf8'));
  const keys=['version','endpoint','port','principal','keyFile','certificateFile','knownHostsFile','hosts'];
  if (Object.keys(d).some(k=>!keys.includes(k)) || d.version!==1 ||
      d.endpoint!=='127.0.0.1' || d.port!==2223 || d.principal!=='home-ssh-mcp') throw new Error('Invalid isolated Home Broker configuration');
  for(const key of ['keyFile','certificateFile','knownHostsFile']) {
    if(typeof d[key]!=='string'||!isAbsolute(d[key])||/[\r\n\0]/.test(d[key])) throw new Error('Invalid Home Broker identity file path');
  }
  if(!Array.isArray(d.hosts)||d.hosts.length===0||d.hosts.length>500) throw new Error('Invalid curated Home Broker inventory');
  const seen=new Set();
  for(const h of d.hosts) {
    if(Object.keys(h).some(k=>!['alias','hostname','platform'].includes(k)) ||
       !/^[a-z0-9][a-z0-9-]{0,62}$/.test(h.alias) ||
       typeof h.hostname!=='string'||!/^[0-9a-fA-F:.]+$/.test(h.hostname) ||
       typeof h.platform!=='string'||seen.has(h.alias)||seen.has(h.hostname)||h.alias===h.hostname) throw new Error('Invalid curated Home Broker host');
    seen.add(h.alias);seen.add(h.hostname);
  }
  return d;
}

export function homeBrokerArgs(cfg,alias,command,requestID) {
  if(typeof command!=='string'||!command.trim()||command.length>32768||/[\0\r\n]/.test(command)) throw new Error('A single nonempty CLI command is required');
  const h=cfg.hosts.find(h=>h.alias===alias||h.hostname===alias);
  if(!h) throw new Error('Host is not in the curated Home Broker inventory');
  const requestOption = typeof requestID === "string" && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(requestID)
    ? ["-o", "SetEnv=HOME_MCP_REQUEST_ID=" + requestID] : [];
  return ['-F','/dev/null',...requestOption,'-p',String(cfg.port),'-l',cfg.principal+'+'+h.alias+'.homelab',
    '-i',cfg.keyFile,'-o','CertificateFile='+cfg.certificateFile,'-o','IdentitiesOnly=yes',
    '-o','IdentityAgent=none','-o','BatchMode=yes','-o','PreferredAuthentications=publickey',
    '-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+cfg.knownHostsFile,
    '-o','GlobalKnownHostsFile=/dev/null','-o','UpdateHostKeys=no',
    '-o','ClearAllForwardings=yes','-o','ForwardAgent=no','-o','ConnectTimeout=10',
    '--',cfg.endpoint,command];
}

export async function loadHomeInventory(credentialsDirectory, execute = run) {
  if (!isAbsolute(credentialsDirectory)) throw new Error('Invalid Home inventory credential directory');
  const {stdout} = await execute('/opt/home-access/bin/broker', [
    'homelab', '-mcp-inventory',
    '-inventory', credentialsDirectory + '/home-inventory',
    '-policy', credentialsDirectory + '/home-policy',
  ], {timeout: 10000, maxBuffer: 8 * 1024 * 1024});
  const inventory = JSON.parse(stdout);
  if (!Array.isArray(inventory)) throw new Error('Invalid Home inventory projection');
  return inventory;
}

export class HomeBrokerClient {
  constructor(cfg,{exec=run,stat=statSync,requestID=()=>undefined,inventory=cfg.hosts}={}) {
    this.cfg = cfg;
    this.exec = exec;
    this.stat = stat;
    this.requestID = requestID;
    this.inventory = inventory.map(host => ({
      ...host, qualifiedAlias: 'homelab/' + host.alias,
      authorized: host.authorized ?? true,
      realm:'homelab', auth:'broker-certificate', source:'home-broker',
    }));
  }
  async listKnownHosts() { return this.inventory.map(host => ({...host})); }
  async getHostInfo(alias) {
    if (typeof alias !== 'string') return null;
    const target = alias.toLowerCase();
    const matches = this.inventory.filter(host =>
      [host.alias, host.qualifiedAlias, host.name, host.hostname].some(value => value?.toLowerCase() === target));
    return matches.length === 1 ? {...matches[0]} : null;
  }
  async accessStatus(renew){
    if(renew) return {realm:'homelab',error:'Certificate renewal is managed by the independent systemd service.'};
    let identityReady=false;
    try{identityReady=this.filesReady();}catch{}
    return {realm:'homelab',endpoint:this.cfg.endpoint,port:this.cfg.port,identityFilesPresent:identityReady,renewalMode:'systemd-timer',liveAuthenticationVerified:false};
  }
  filesReady(){
    return [this.cfg.keyFile,this.cfg.certificateFile,this.cfg.knownHostsFile].every(f=>this.stat(f).isFile()) && (this.stat(this.cfg.keyFile).mode&0o077)===0;
  }
  async runRemoteCommand(alias,command){
    const host = await this.getHostInfo(alias);
    if (!host) return invalid('invalid_request','Unknown or ambiguous Home target. Use its qualified alias.');
    if (!host.authorized) return invalid('access_denied','The Home Broker policy does not grant access to this target.');
    let args;
    try{args=homeBrokerArgs({...this.cfg,hosts:[host]},host.alias,command,this.requestID());}catch(e){return invalid('invalid_request',e.message);}
    try{if(!this.filesReady()) return invalid('identity_unavailable','Service certificate or pinned host key files unavailable.');}
    catch{return invalid('identity_unavailable','Service certificate or pinned host key files unavailable.');}
    try{
      const {stdout,stderr}=await this.exec('/usr/bin/ssh',args,{timeout:75000,maxBuffer:10*1024*1024});
      return {stdout:stdout||'',stderr:stderr||'',code:0,realm};
    }catch(e){return {stdout:e.stdout||'',stderr:e.stderr||'Home Broker connection failed',code:typeof e.code==='number'?e.code:255,realm};}
  }
}
