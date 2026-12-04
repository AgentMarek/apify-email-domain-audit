import { Actor } from 'apify';
import dns from 'node:dns/promises';

const COMMON = ['google','selector1','selector2','default','k1','k2','s1','s2','mail','dkim','mandrill','smtp','zoho','protonmail','mxvault','everlytickey1'];
const txt = async (n) => { try { return (await dns.resolveTxt(n)).map((a) => a.join('')); } catch { return []; } };
const norm = (s) => String(s).trim().toLowerCase().replace(/^.*@/, '').replace(/^https?:\/\//, '').replace(/[\/?#].*$/, '').replace(/^www\./, '').replace(/\.$/, '');

async function audit(domain, extra) {
  const issues = []; let score = 0;
  let mx = []; try { mx = await dns.resolveMx(domain); } catch {}
  const nullMx = mx.length === 1 && mx[0].exchange === '';
  const hasMx = mx.length > 0 && !nullMx;
  const spfRecs = (await txt(domain)).filter((t) => /^v=spf1(\s|$)/i.test(t));
  let spf = null;
  if (spfRecs.length > 1) issues.push('Multiple SPF records (invalid, SPF will fail with permerror)');
  if (spfRecs.length) {
    spf = spfRecs[0]; score += 20;
    const all = (spf.match(/\s([+\-~?]?)all\b/i) || [])[1];
    if (all === '-') score += 10; else if (all === '~') { score += 5; issues.push('SPF ends with ~all (softfail); consider -all once senders are verified'); }
    else if (all === '+' || all === '?' || all === undefined) issues.push(all === '+' ? 'SPF +all allows anyone to send as this domain' : 'SPF has no restrictive all mechanism');
    const lookups = (spf.match(/\b(include:|a\b|mx\b|ptr\b|exists:|redirect=)/gi) || []).length;
    if (lookups > 10) issues.push(`SPF has ~${lookups} DNS-lookup mechanisms (limit is 10)`);
    if (/\bptr\b/i.test(spf)) issues.push('SPF uses deprecated ptr mechanism');
  } else if (hasMx) issues.push('No SPF record');
  const dm = (await txt('_dmarc.' + domain)).filter((t) => /^v=DMARC1/i.test(t));
  let dmarcPolicy = null, rua = false;
  if (dm.length) {
    const rec = dm[0]; dmarcPolicy = (rec.match(/\bp=(\w+)/i) || [])[1]?.toLowerCase() || null; rua = /\brua=/i.test(rec);
    score += 15;
    if (dmarcPolicy === 'reject') score += 25; else if (dmarcPolicy === 'quarantine') score += 18; else issues.push('DMARC policy is p=none (monitoring only)');
    if (rua) score += 5; else issues.push('DMARC has no rua= reporting address');
    const pct = (rec.match(/\bpct=(\d+)/i) || [])[1]; if (pct && +pct < 100) issues.push(`DMARC pct=${pct}: policy applies to only part of mail`);
  } else issues.push('No DMARC record');
  const found = [];
  for (const s of [...new Set([...COMMON, ...extra])]) {
    const r = (await txt(`${s}._domainkey.${domain}`)).find((t) => /p=\s*[A-Za-z0-9+\/=]{20,}/.test(t));
    if (r) found.push(s);
  }
  if (found.length) score += 15; else if (hasMx) issues.push('No DKIM key found on common selectors (your selector may be custom)');
  const mta = (await txt('_mta-sts.' + domain)).find((t) => /^v=STSv1/i.test(t));
  if (mta) score += 5; else if (hasMx) issues.push('No MTA-STS policy');
  const tls = (await txt('_smtp._tls.' + domain)).find((t) => /^v=TLSRPTv1/i.test(t));
  if (tls) score += 2;
  const bimi = (await txt('default._bimi.' + domain)).find((t) => /^v=BIMI1/i.test(t));
  if (bimi) score += 3;
  if (!hasMx) issues.unshift('No MX records: domain does not receive email' + (nullMx ? ' (null MX declared)' : ''));
  if (!hasMx && !spf) issues.push('Domain sends no mail? Publish "v=spf1 -all" and a DMARC p=reject to prevent spoofing');
  score = Math.min(100, score);
  const grade = score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 50 ? 'C' : score >= 30 ? 'D' : 'F';
  return { domain, score, grade, hasMx, mx: mx.sort((a, b) => a.priority - b.priority).map((m) => m.exchange), spf, dmarcPolicy, dmarcHasReports: rua, dkimSelectorsFound: found, mtaSts: !!mta, tlsRpt: !!tls, bimi: !!bimi, issues, checkedAt: new Date().toISOString() };
}

await Actor.init();
const input = (await Actor.getInput()) || {};
const extra = (input.dkimSelectors || []).map((s) => String(s).trim()).filter(Boolean);
const domains = [...new Set((input.domains || []).map(norm).filter((d) => d.includes('.')))];
for (const d of domains) {
  try { await Actor.pushData(await audit(d, extra)); } catch (e) { await Actor.pushData({ domain: d, error: String(e.message || e) }); }
}
await Actor.exit();
