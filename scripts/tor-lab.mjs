// A private Tor network on loopback, for the leak test that asks the real tor.exe (nothing reaches
// the internet): four authorities that are also relays and exits, a DNS server for the exits that
// writes down what they look up, and an echo server.
//
//   node scripts/tor-lab.mjs <empty work folder> <bin folder with tor\> [seconds, default 900]
//
// It needs about a minute to agree on a network. Then, in another shell:
//   SPHERE_LEAK_TORRC=<work folder>\lab\client.torrc-extra  SPHERE_LEAK_ECHO=26080
//   cargo test --manifest-path rust\Cargo.toml --target-dir rust\target\agent-check real_tor -- --ignored
// lab\exit-dns.log then lists every name the exits looked up. A file lab\stop ends the network.
import fs from 'fs'; import path from 'path'; import net from 'net'; import dgram from 'dgram';
import {spawn,execFileSync} from 'child_process';
const S=process.argv[2], BIN=process.argv[3]; const D=path.join(S,'lab'); fs.mkdirSync(D);
const TOR=path.join(BIN,'tor','tor.exe'), GEN=path.join(BIN,'tor','tor-gencert.exe');
const DNS=26053, ECHO=26080, N=4; const log=fs.createWriteStream(path.join(D,'exit-dns.log'));
const u=dgram.createSocket('udp4');
u.on('message',(m,r)=>{ let i=12,l=[]; while(m[i]){l.push(m.subarray(i+1,i+1+m[i]).toString());i+=m[i]+1;} const t=m.readUInt16BE(i+1), end=i+5, name=l.join('.').toLowerCase();
  log.write(`${t} ${name}\n`);
  const g=name.match(/^(\w+)-(\d+)\./); let rd=null;
  if(g&&t===1) rd=g[1]==='echo'?Buffer.from([127,0,0,1]):Buffer.from([45,0,g[2]>>8,g[2]&255]);
  if(g&&t===28&&g[1]!=='echo') rd=Buffer.concat([Buffer.from('2a0f0001','hex'),Buffer.alloc(10),Buffer.from([g[2]>>8,g[2]&255])]);
  const h=Buffer.from([m[0],m[1],0x81,0x80,0,1,0,rd?1:0,0,0,0,0]); const a=rd?Buffer.concat([Buffer.from([0xc0,12,0,t,0,1,0,0,0,60,0,rd.length]),rd]):Buffer.alloc(0);
  u.send(Buffer.concat([h,m.subarray(12,end),a]),r.port,r.address); });
u.bind(DNS,'127.0.0.1');
net.createServer(c=>{c.on('error',()=>{});c.on('data',()=>c.write('VIA real-exit'));}).listen(ECHO,'127.0.0.1');
fs.writeFileSync(path.join(D,'resolv.conf'),`nameserver 127.0.0.1:${DNS}\n`);
const auth=[], fp=[];
for(let i=0;i<N;i++){ const d=path.join(D,'n'+i); fs.mkdirSync(path.join(d,'keys'),{recursive:true}); const or=26100+i, dir=26200+i;
  execFileSync(GEN,['--create-identity-key','--passphrase-fd','0','-m','12','-a',`127.0.0.1:${dir}`,'-i',path.join(d,'keys','authority_identity_key'),'-s',path.join(d,'keys','authority_signing_key'),'-c',path.join(d,'keys','authority_certificate')],{input:'passphrase\n',stdio:['pipe','pipe','pipe']});
  const v3=fs.readFileSync(path.join(d,'keys','authority_certificate'),'utf8').match(/fingerprint ([0-9A-F]+)/)[1];
  const o=execFileSync(TOR,['--ignore-missing-torrc','-f',path.join(d,'none'),'--list-fingerprint','--orport',String(or),'--Nickname','test'+i,'--dirserver','xyzzy 127.0.0.1:1 '+'f'.repeat(40),'--datadirectory',d],{encoding:'utf8',stdio:['pipe','pipe','pipe']});
  const f=o.trim().split('\n').pop().trim().replace(/^\S+\s+/,'').replaceAll(' ','');
  auth.push(`DirAuthority test${i} orport=${or} no-v2 v3ident=${v3} 127.0.0.1:${dir} ${f}`); }
const common=['TestingTorNetwork 1','PathsNeededToBuildCircuits 0.25','TestingDirAuthVoteExit *','TestingDirAuthVoteGuard *',...auth];
fs.writeFileSync(path.join(D,'client.torrc-extra'),['TestingTorNetwork 1','PathsNeededToBuildCircuits 0.25','ClientDNSRejectInternalAddresses 0','ClientRejectInternalAddresses 0',...auth].join('\n')+'\n');
const kids=[]; for(let i=0;i<N;i++){ const d=path.join(D,'n'+i);
  fs.writeFileSync(path.join(d,'torrc'),[...common,`DataDirectory ${d}`,`Nickname test${i}`,'Address 127.0.0.1',`OrPort 127.0.0.1:${26100+i} IPv4Only`,`DirPort 127.0.0.1:${26200+i}`,'SocksPort 0','AssumeReachable 1','ExitRelay 1','ExitPolicyRejectPrivate 0','ExitPolicy accept *:*','IPv6Exit 1',
   `ServerDNSResolvConfFile ${path.join(D,'resolv.conf')}`,'ServerDNSDetectHijacking 0','ServerDNSSearchDomains 0','AuthoritativeDirectory 1','V3AuthoritativeDirectory 1','ContactInfo none','TestingV3AuthInitialVotingInterval 20','TestingV3AuthInitialVoteDelay 4','TestingV3AuthInitialDistDelay 4','V3AuthVotingInterval 20','V3AuthVoteDelay 4','V3AuthDistDelay 4',`Log notice file ${path.join(d,'log')}`].join('\n')+'\n');
  kids.push(spawn(TOR,['-f',path.join(d,'torrc')],{stdio:'ignore',windowsHide:true})); }
const end=()=>{kids.forEach(k=>k.kill());process.exit()}; process.on('SIGINT',end); setTimeout(end,+(process.argv[4]||900)*1000);
fs.writeFileSync(path.join(D,'pids'),kids.map(k=>k.pid).join('\n')); setInterval(()=>{ if(fs.existsSync(path.join(D,'stop'))) end(); },500);
console.log('lab up');
