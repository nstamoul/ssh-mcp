import test from 'node:test';
import assert from 'node:assert/strict';
import { HomeBrokerClient, homeBrokerArgs, homeToolNames } from '../home-broker.mjs';

const cfg={endpoint:'127.0.0.1',port:2223,principal:'home-access-owner',keyFile:'/fixture/key',certificateFile:'/fixture/cert',knownHostsFile:'/fixture/known_hosts',hosts:[{alias:'fixture-switch',hostname:'10.99.99.10',platform:'cisco_ios'}]};
const stat=()=>({isFile:()=>true,mode:0o600});
test('curated alias resolves to local broker, never the device address',()=>{
 const args=homeBrokerArgs(cfg,'10.99.99.10','show privilege');
 assert.ok(args.includes('home-access-owner+fixture-switch.homelab'));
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
