import test from 'node:test';
import assert from 'node:assert/strict';
import { HomeBrokerClient, homeBrokerArgs, homeToolNames } from '../home-broker.mjs';

const cfg={endpoint:'127.0.0.1',port:2223,principal:'home-ssh-mcp',keyFile:'/fixture/key',certificateFile:'/fixture/cert',knownHostsFile:'/fixture/known_hosts',hosts:[{alias:'fixture-switch',hostname:'10.99.99.10',platform:'cisco_ios'}]};
const stat=()=>({isFile:()=>true,mode:0o600});
test('curated alias resolves to local broker, never the device address',()=>{
 const args=homeBrokerArgs(cfg,'10.99.99.10','show privilege');
 assert.ok(args.includes('home-ssh-mcp+fixture-switch.homelab'));
 assert.ok(args.includes('StrictHostKeyChecking=yes'));
 assert.ok(args.includes('IdentityAgent=none'));
 assert.ok(!args.includes('10.99.99.10'));
 assert.deepEqual(args.slice(-3),['--','127.0.0.1','show privilege']);
 for(const host of ['other','-oProxyCommand=x','fixture-switch.shms']) assert.throws(()=>homeBrokerArgs(cfg,host,'show version'));
 assert.throws(()=>homeBrokerArgs(cfg,'fixture-switch','show version\nshow clock'));
});
test('synthetic execution uses only the broker and never retrieves device credentials',async()=>{
 let count=0;
 const c=new HomeBrokerClient(cfg,{stat,exec:async(bin,args)=>{count++;assert.equal(bin,'/usr/bin/ssh');assert.equal(args.at(-2),'127.0.0.1');return {stdout:'fixture result',stderr:''};}});
 assert.equal((await c.runRemoteCommand('fixture-switch','show clock')).stdout,'fixture result');
 assert.equal((await c.runRemoteCommand('unknown','show clock')).code,255);
 assert.equal(count,1);
 assert.equal((await c.listKnownHosts())[0].source,'home-broker');
 assert.ok(!homeToolNames.has('addHost'));
 assert.ok(!homeToolNames.has('replaceHostKey'));
});
test('missing identity fails closed with no invocation or fallback',async()=>{
 const c=new HomeBrokerClient(cfg,{stat:()=>{throw new Error('missing');},exec:async()=>assert.fail('must not execute')});
 assert.equal((await c.runRemoteCommand('fixture-switch','show clock')).error.kind,'identity_unavailable');
 assert.equal((await c.accessStatus(false)).identityFilesPresent,false);
});
test('YAML-derived inventory exposes grant status and accepts qualified aliases',async()=>{
 const inventory=[
  {...cfg.hosts[0],name:'Fixture Switch',port:22,status:'active',authorized:true},
  {alias:'visible-only',name:'Visible Only',hostname:'10.99.99.11',platform:'fortinet',port:22,status:'active',authorized:false},
 ];
 let calls=0;
 const client=new HomeBrokerClient(cfg,{inventory,stat,exec:async()=>{calls++;return {stdout:'ok'};}});
 const hosts=await client.listKnownHosts();
 assert.deepEqual(hosts.map(host=>[host.qualifiedAlias,host.authorized]),[
  ['homelab/fixture-switch',true],['homelab/visible-only',false],
 ]);
 assert.equal((await client.getHostInfo('Fixture Switch')).alias,'fixture-switch');
 assert.equal((await client.runRemoteCommand('homelab/fixture-switch','show version')).code,0);
 assert.equal((await client.runRemoteCommand('visible-only','get system status')).error.kind,'access_denied');
 assert.equal((await client.runRemoteCommand('shms/fixture-switch','show version')).error.kind,'invalid_request');
 assert.equal(calls,1);
});
