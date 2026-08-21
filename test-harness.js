// test-harness.js — TI Aggregator logic accuracy test
// Run with: node test-harness.js

const fs = require('fs');

// Concatenate all modules (plain class declarations, browser-compatible)
// Wrap in a function scope to avoid eval issues; use script injection via
// Function constructor to get classes in scope.

const allCode = [
  'js/ti-feedParser.js',
  'js/ti-normalizer.js',
  'js/ti-correlationEngine.js',
  'js/ti-blocklist.js'
].map(f => fs.readFileSync(f, 'utf8')).join('\n');

// Use Function to run in a scope and return classes
const factory = new Function(`
  ${allCode}
  return { TIFeedParser, TINormalizer, TICorrelationEngine, TIBlocklist };
`);
const { TIFeedParser, TINormalizer, TICorrelationEngine, TIBlocklist } = factory();

const parser     = new TIFeedParser();
const normalizer = new TINormalizer();
const blGen      = new TIBlocklist();

let pass = 0, fail = 0;
const ok  = (msg) => { process.stdout.write(`  \x1b[32m✓\x1b[0m ${msg}\n`); pass++; };
const err = (msg) => { process.stdout.write(`  \x1b[31m✗\x1b[0m ${msg}\n`); fail++; };

// ─── T1: Basic IOC type extraction ──────────────────────────────────────────
console.log('\n[T1] Basic IOC type extraction');
const r1 = parser.parseFeed([
  '185.220.101.1',
  'evil-domain.ru',
  '5f4dcc3b5aa765d61d8327deb882cf99',
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  'admin@malicious-campaign.ru',
  'http://phishing.example.org/login'
].join('\n'), 'T1');

const t1Types = r1.iocs.map(i => i.type);
t1Types.includes('ip')     ? ok('IP extracted')     : err('IP NOT extracted');
t1Types.includes('domain') ? ok('Domain extracted') : err('Domain NOT extracted');
t1Types.includes('hash')   ? ok('Hash extracted')   : err('Hash NOT extracted');
t1Types.includes('email')  ? ok('Email extracted')  : err('Email NOT extracted');
t1Types.includes('url')    ? ok('URL extracted')    : err('URL NOT extracted');
console.log(`  → IOCs: ${r1.iocs.map(i=>`[${i.type}]${i.value}`).join(', ')}`);

// ─── T2: Defanging accuracy ──────────────────────────────────────────────────
console.log('\n[T2] Defanging accuracy');
const r2 = parser.parseFeed([
  'hxxp://evil[.]com/path',
  'hxxps://malware(.)xyz/download',
  '198[.]51[.]100[.]1',
  'bad-site[dot]ru'
].join('\n'), 'T2');
const r2vals = r2.iocs.map(i => i.value);
console.log(`  → Extracted: ${JSON.stringify(r2vals)}`);
r2vals.some(v => v === '198.51.100.1')
  ? ok('IP brackets defanged: 198[.]51[.]100[.]1 → 198.51.100.1')
  : err(`IP defang failed — got: ${r2vals}`);
r2vals.some(v => v.includes('evil.com') || v.includes('evil[.]com'.replace('[.]','.')))
  ? ok('hxxp:// URL defanged')
  : err(`hxxp defang partial — got: ${r2vals}`);

// ─── T3: Private/Reserved IP filtering ──────────────────────────────────────
console.log('\n[T3] Private IP filtering');
const r3 = parser.parseFeed([
  '192.168.1.1', '10.0.0.1', '172.16.0.1', '127.0.0.1',
  '169.254.0.1', '8.8.8.8', '1.1.1.1'
].join('\n'), 'T3');
const ips3 = r3.iocs.filter(i => i.type === 'ip').map(i => i.value);
console.log(`  → Public IPs: ${ips3}`);
!ips3.includes('192.168.1.1') ? ok('192.168.1.x filtered') : err('192.168.1.x NOT filtered');
!ips3.includes('10.0.0.1')    ? ok('10.x.x.x filtered')    : err('10.x.x.x NOT filtered');
!ips3.includes('172.16.0.1')  ? ok('172.16.x.x filtered')  : err('172.16.x.x NOT filtered');
!ips3.includes('127.0.0.1')   ? ok('127.x.x.x filtered')   : err('127.x.x.x NOT filtered');
ips3.includes('8.8.8.8')      ? ok('8.8.8.8 passes through') : err('8.8.8.8 wrongly filtered');
ips3.includes('1.1.1.1')      ? ok('1.1.1.1 passes through') : err('1.1.1.1 wrongly filtered');

// ─── T4: CRS scoring at all 4 thresholds ─────────────────────────────────────
console.log('\n[T4] CRS scoring accuracy (all 4 risk bands)');
const testIP = '99.99.99.99';
const c4 = new TICorrelationEngine();

['Feed-A'].forEach(f => c4.addFeedIOCs([normalizer.normalize({type:'ip',value:testIP},f,Date.now())],f));
const e1 = c4.store.get(testIP);
e1.correlationRiskScore === 15 && e1.riskLevel === 'low'
  ? ok(`1 feed → CRS=15 (low) ✓`)
  : err(`1 feed → CRS=${e1.correlationRiskScore} risk=${e1.riskLevel} (expected 15/low)`);

c4.addFeedIOCs([normalizer.normalize({type:'ip',value:testIP},'Feed-B',Date.now())],'Feed-B');
const e2 = c4.store.get(testIP);
e2.correlationRiskScore === 45 && e2.riskLevel === 'medium'
  ? ok(`2 feeds → CRS=45 (medium) ✓`)
  : err(`2 feeds → CRS=${e2.correlationRiskScore} risk=${e2.riskLevel} (expected 45/medium)`);

c4.addFeedIOCs([normalizer.normalize({type:'ip',value:testIP},'Feed-C',Date.now())],'Feed-C');
const e3 = c4.store.get(testIP);
e3.correlationRiskScore === 72 && e3.riskLevel === 'high'
  ? ok(`3 feeds → CRS=72 (high) ✓`)
  : err(`3 feeds → CRS=${e3.correlationRiskScore} risk=${e3.riskLevel} (expected 72/high)`);

c4.addFeedIOCs([normalizer.normalize({type:'ip',value:testIP},'Feed-D',Date.now())],'Feed-D');
const e4 = c4.store.get(testIP);
e4.correlationRiskScore >= 85 && e4.riskLevel === 'critical'
  ? ok(`4 feeds → CRS=${e4.correlationRiskScore} (critical) ✓`)
  : err(`4 feeds → CRS=${e4.correlationRiskScore} risk=${e4.riskLevel} (expected ≥85/critical)`);

// ─── T5: Deduplication across feeds ─────────────────────────────────────────
console.log('\n[T5] Cross-feed deduplication');
const c5 = new TICorrelationEngine();
const dedupIP = '5.5.5.5';
['Feed-1','Feed-2','Feed-3'].forEach(f => {
  c5.addFeedIOCs([normalizer.normalize({type:'ip',value:dedupIP},f,Date.now())],f);
});
c5.store.size === 1
  ? ok('3 feeds × same IOC → 1 store entry (correctly deduplicated)')
  : err(`store.size=${c5.store.size} (expected 1)`);
const dedup = c5.store.get(dedupIP);
dedup.sources.length === 3
  ? ok(`3 unique sources tracked: ${dedup.sources.join(', ')}`)
  : err(`sources.length=${dedup.sources.length} (expected 3)`);
dedup.frequency === 3
  ? ok('frequency=3 ✓')
  : err(`frequency=${dedup.frequency} (expected 3)`);

// ─── T6: Subnet clustering ───────────────────────────────────────────────────
console.log('\n[T6] Subnet clustering (/24 groups)');
const c6 = new TICorrelationEngine();
['185.220.101.1','185.220.101.2','185.220.101.3','45.146.164.1','45.146.164.2'].forEach(ip => {
  c6.addFeedIOCs([normalizer.normalize({type:'ip',value:ip},'Feed',Date.now())],'Feed');
});
const clusters = c6.getSubnetClusters();
clusters.length >= 2 ? ok(`${clusters.length} clusters detected`) : err(`Only ${clusters.length} cluster(s)`);
const c185 = clusters.find(c => c.subnet.startsWith('185.220.101'));
c185 ? ok(`185.220.101.x: ${c185.ips.length} IPs grouped`) : err('185.220.101.x cluster NOT found');
const c45  = clusters.find(c => c.subnet.startsWith('45.146.164'));
c45  ? ok(`45.146.164.x: ${c45.ips.length} IPs grouped`)  : err('45.146.164.x cluster NOT found');

// ─── T7: Hash type classification ────────────────────────────────────────────
console.log('\n[T7] Hash type classification');
const r7 = parser.parseFeed([
  '5f4dcc3b5aa765d61d8327deb882cf99',                                                          // MD5 32-char
  'da39a3ee5e6b4b0d3255bfef95601890afd80709',                                                  // SHA1 40-char
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',                        // SHA256 64-char
].join('\n'), 'T7');
const hashes = r7.iocs.filter(i => i.type === 'hash');
hashes.find(h => h.hashType === 'md5')    ? ok('MD5 (32-char) correctly typed')    : err('MD5 not typed');
hashes.find(h => h.hashType === 'sha1')   ? ok('SHA1 (40-char) correctly typed')   : err('SHA1 not typed');
hashes.find(h => h.hashType === 'sha256') ? ok('SHA256 (64-char) correctly typed') : err('SHA256 not typed');

// ─── T8: CSV format detection and parsing ────────────────────────────────────
console.log('\n[T8] CSV format detection');
const csvText = `ioc,type,comment\n185.1.2.3,ip,botnet\nevil.xyz,domain,phishing`;
const r8 = parser.parseFeed(csvText, 'CSV-Test');
r8.format === 'csv' ? ok(`Format detected: csv ✓`) : err(`Format: ${r8.format} (expected csv)`);
r8.iocs.find(i => i.value === '185.1.2.3' && i.type === 'ip')
  ? ok('CSV IP extracted correctly') : err('CSV IP extraction failed');

// ─── T9: STIX 2.x parsing ────────────────────────────────────────────────────
console.log('\n[T9] STIX 2.x bundle parsing');
const stix = JSON.stringify({
  type: 'bundle', id: 'bundle--001',
  objects: [
    { type: 'indicator', pattern: "[ipv4-addr:value = '45.33.32.156']" },
    { type: 'indicator', pattern: "[domain-name:value = 'malicious.xyz']" },
    { type: 'indicator', pattern: "[file:hashes.'MD5' = 'aabbccddeeff00112233445566778899']" }
  ]
});
const r9 = parser.parseFeed(stix, 'STIX-Test');
console.log(`  → STIX format: ${r9.format}, IOCs: ${r9.iocs.map(i=>`[${i.type}]${i.value}`).join(', ')}`);
r9.format === 'stix' ? ok('STIX format detected') : err(`Format: ${r9.format} (expected stix)`);
r9.iocs.find(i => i.type === 'ip' && i.value === '45.33.32.156')
  ? ok('STIX IPv4 pattern extracted') : err('STIX IPv4 extraction failed');

// ─── T10: Normalization schema fields ────────────────────────────────────────
console.log('\n[T10] Normalization schema completeness');
const norm = normalizer.normalize({ type: 'ip', value: '8.8.4.4' }, 'Test-Feed', Date.now());
const requiredFields = ['type','value','riskLevel','category','sources','firstSeen','lastSeen','frequency'];
requiredFields.forEach(f => {
  norm && norm[f] !== undefined
    ? ok(`field '${f}' present: ${JSON.stringify(norm[f]).slice(0,40)}`)
    : err(`field '${f}' MISSING from normalized IOC`);
});

// ─── T11: getStats accuracy ──────────────────────────────────────────────────
console.log('\n[T11] getStats() accuracy');
const c11 = new TICorrelationEngine();
const iocs11 = [
  {type:'ip',value:'1.1.1.1'}, {type:'ip',value:'2.2.2.2'},
  {type:'domain',value:'a.com'}, {type:'url',value:'http://b.com'},
  {type:'hash',value:'aabbcc'}, {type:'email',value:'x@y.com'}
];
iocs11.forEach(raw => {
  const n = normalizer.normalize(raw, 'Feed', Date.now());
  c11.addFeedIOCs([n], 'Feed');
});
const s11 = c11.getStats();
s11.total === 6      ? ok(`total=6 ✓`)         : err(`total=${s11.total}`);
s11.byType.ip === 2  ? ok(`byType.ip=2 ✓`)     : err(`byType.ip=${s11.byType.ip}`);
s11.byType.domain === 1 ? ok('byType.domain=1 ✓') : err(`byType.domain=${s11.byType.domain}`);

// ─── T12: Blocklist generation ───────────────────────────────────────────────
console.log('\n[T12] Blocklist generation and filtering');
const c12 = new TICorrelationEngine();
// Add IPs with different risk levels
['Feed-A','Feed-B','Feed-C','Feed-D'].forEach(f =>
  c12.addFeedIOCs([normalizer.normalize({type:'ip',value:'9.9.9.9'},f,Date.now())],f)
);
c12.addFeedIOCs([normalizer.normalize({type:'ip',value:'1.2.3.4'},'Feed-A',Date.now())],'Feed-A');

const iocs12   = [...c12.store.values()];
const blAll    = blGen.generate(iocs12, 'ip', 'txt', 'all');
const blHigh   = blGen.generate(iocs12, 'ip', 'txt', 'high');
const blCrit   = blGen.generate(iocs12, 'ip', 'txt', 'critical');
// Count actual IP value lines (non-comment, non-blank)
const countLines = (txt) => txt.split('\n').filter(l => l.trim() && !l.startsWith('#')).length;
const allCount = countLines(blAll), highCount = countLines(blHigh), critCount = countLines(blCrit);
console.log(`  → all=${allCount} IPs, high+=${highCount} IPs, critical=${critCount} IPs`);
allCount  >= 2  ? ok('all filter: includes all IPs')          : err(`all filter: got ${allCount}`);
highCount >= 1  ? ok('high filter: includes critical IPs')    : err(`high filter: got ${highCount}`);
critCount >= 1  ? ok('critical filter: 4-feed IP included')   : err(`critical filter: got ${critCount}`);
blCrit.includes('9.9.9.9')
  ? ok('9.9.9.9 (4-feed, critical) in critical blocklist')
  : err('9.9.9.9 missing from critical blocklist');
!blCrit.includes('1.2.3.4')
  ? ok('1.2.3.4 (1-feed, low) excluded from critical blocklist')
  : err('1.2.3.4 (low) wrongly included in critical blocklist');

// ─── T13: URL tracking-parameter stripping ───────────────────────────────────
console.log('\n[T13] URL tracking-parameter stripping');

// Helper: normalize a URL string directly through the normalizer
const normURL = (raw) => {
  const n = normalizer.normalize({ type: 'url', value: raw }, 'Test-Feed', Date.now());
  return n ? n.value : null;
};

// 13a — utm_source only
const a = normURL('https://evil-example.com/login?utm_source=test');
a === 'https://evil-example.com/login'
  ? ok('utm_source stripped: /login?utm_source=test → /login')
  : err(`utm_source strip failed — got: ${a}`);

// 13b — all five core UTM params at once
const b = normURL('https://phishing.xyz/verify?utm_source=email&utm_medium=cpc&utm_campaign=winter&utm_term=buy&utm_content=banner');
b === 'https://phishing.xyz/verify'
  ? ok('All utm_* params stripped (source+medium+campaign+term+content)')
  : err(`utm_* strip failed — got: ${b}`);

// 13c — fbclid (Facebook click ID)
const c = normURL('http://malware-site.ru/download?fbclid=IwAR3abc123XYZ');
c === 'http://malware-site.ru/download'
  ? ok('fbclid stripped')
  : err(`fbclid strip failed — got: ${c}`);

// 13d — gclid (Google Ads click ID)
const d = normURL('https://evil.tk/offer?gclid=Cj0KCQiA9YqrBhDtARIsAKEabcdef');
d === 'https://evil.tk/offer'
  ? ok('gclid stripped')
  : err(`gclid strip failed — got: ${d}`);

// 13e — msclkid (Microsoft Ads)
const e = normURL('https://c2-panel.ru/gate?msclkid=abc123def456');
e === 'https://c2-panel.ru/gate'
  ? ok('msclkid stripped')
  : err(`msclkid strip failed — got: ${e}`);

// 13f — mixed: tracking params removed, meaningful params preserved
const f = normURL('https://evil.com/login?user=victim&utm_source=phish&session=abc123&fbclid=XYZ');
f === 'https://evil.com/login?user=victim&session=abc123'
  ? ok('Meaningful params (user, session) preserved; tracking params (utm_source, fbclid) removed')
  : err(`Mixed param strip failed — got: ${f}`);

// 13g — URL with no query params: unchanged
const g = normURL('https://malicious-domain.ru/payload.exe');
g === 'https://malicious-domain.ru/payload.exe'
  ? ok('URL with no query string: unchanged')
  : err(`No-query URL modified — got: ${g}`);

// 13h — URL with only meaningful params: all preserved
const h = normURL('https://c2.example.com/api/beacon?id=bot123&cmd=exfil&interval=30');
h === 'https://c2.example.com/api/beacon?id=bot123&cmd=exfil&interval=30'
  ? ok('URL with only meaningful params: all preserved intact')
  : err(`Meaningful params stripped — got: ${h}`);

// 13i — case-insensitive matching (UTM_SOURCE in uppercase)
const i = normURL('https://phish.tk/page?UTM_SOURCE=newsletter&UTM_MEDIUM=email');
i === 'https://phish.tk/page'
  ? ok('Case-insensitive UTM matching (UTM_SOURCE, UTM_MEDIUM stripped)')
  : err(`Case-insensitive strip failed — got: ${i}`);

// 13j — fragment (#) preserved after stripping
const j = normURL('https://evil.com/login?utm_campaign=x#credentials');
j === 'https://evil.com/login#credentials'
  ? ok('URL fragment (#credentials) preserved after tracking param removal')
  : err(`Fragment lost after strip — got: ${j}`);

// 13k — non-URL IOCs are NOT affected by URL normalization (regression check)
const kIP     = normalizer.normalize({ type: 'ip',     value: '185.220.101.1' },   'Feed', Date.now());
const kDomain = normalizer.normalize({ type: 'domain', value: 'evil-domain.ru' },  'Feed', Date.now());
const kHash   = normalizer.normalize({ type: 'hash',   value: '5f4dcc3b5aa765d61d8327deb882cf99' }, 'Feed', Date.now());
kIP     && kIP.value     === '185.220.101.1'   ? ok('IP normalization unaffected') : err(`IP regression: ${kIP?.value}`);
kDomain && kDomain.value === 'evil-domain.ru'  ? ok('Domain normalization unaffected') : err(`Domain regression: ${kDomain?.value}`);
kHash   && kHash.value   === '5F4DCC3B5AA765D61D8327DEB882CF99' ? ok('Hash normalization unaffected') : err(`Hash regression: ${kHash?.value}`);

// ─── Summary ─────────────────────────────────────────────────────────────────
console.log('\n' + '─'.repeat(55));
console.log(`Results: \x1b[32m${pass} passed\x1b[0m, \x1b[31m${fail} failed\x1b[0m`);
process.exit(fail > 0 ? 1 : 0);
