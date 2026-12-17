// Cloudflare Worker: takes meeting requests from the public CES 2027 calendar and adds them to slots.json.
//
// The partner's details arrive already encrypted in their browser with the calendar's public key, so this
// worker (and anyone reading the repository) only sees the requested day and time. Admins decrypt them.
//
// Setup (once): Cloudflare dashboard > Workers & Pages > Create > Worker, paste this file, Deploy.
// Then Settings > Variables and Secrets > add a Secret named GH_TOKEN: a GitHub fine-grained token with
// access to chococula/CES2027 only and the permission Contents: Read and write.
//
// Teams alert (optional): in the Teams channel, ... > Workflows > "Post to a channel when a webhook request is
// received", copy the URL it gives, and add it here as a Secret named TEAMS_WEBHOOK. Each new request then posts
// "New meeting request: <day> <time>" there. Only the day and time go out; the details stay encrypted.
// If the organization blocks anonymous webhooks (401 DirectApiAuthorizationRequired), use a Teams workflow with
// the RSS trigger on https://github.com/chococula/CES2027/commits/main.atom instead: each request is a commit
// titled "Meeting request from the public page: <day> <time> PST".

const REPO = 'chococula/CES2027';
const FILE = 'slots.json';
const BRANCH = 'main';
const ORIGIN = 'https://chococula.github.io';       // only the calendar page may send requests
const DAYS = ['2027-01-02', '2027-01-03', '2027-01-04', '2027-01-05', '2027-01-06', '2027-01-07', '2027-01-08', '2027-01-09'];
const START = 7 * 60, END = 21 * 60;               // minutes since midnight
const MAX_LENGTH = 4 * 60;                          // longest request, minutes
const MAX_PENDING = 150;                            // requests waiting for an admin
const PER_IP_PER_HOUR = 6;

const API = `https://api.github.com/repos/${REPO}/contents/${FILE}`;
const PAGE = 'https://chococula.github.io/CES2027/';

function hm(m) { return String(Math.floor(m / 60)).padStart(2, '0') + ':' + String(m % 60).padStart(2, '0'); }
function dayLabel(d) {
  const p = d.split('-').map(Number), t = new Date(Date.UTC(p[0], p[1] - 1, p[2]));
  return ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'][t.getUTCDay()] + ' ' + ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][p[1] - 1] + ' ' + p[2];
}
// Posts an Adaptive Card to a Teams Workflows webhook. Failures are ignored: the request is already saved.
async function notifyTeams(url, d, s, e, pending) {
  const when = dayLabel(d) + ' ' + hm(s) + '–' + hm(e) + ' PST';
  const card = {
    type: 'AdaptiveCard', $schema: 'http://adaptivecards.io/schemas/adaptive-card.json', version: '1.4',
    body: [
      { type: 'TextBlock', text: 'New CES 2027 meeting request', weight: 'Bolder', size: 'Medium' },
      { type: 'TextBlock', text: when, wrap: true },
      { type: 'TextBlock', text: pending + ' request' + (pending > 1 ? 's' : '') + ' waiting. Sign in as admin to see the partner and approve.', wrap: true, isSubtle: true }
    ],
    actions: [{ type: 'Action.OpenUrl', title: 'Open calendar', url: PAGE }]
  };
  try {
    const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'message', text: 'New CES 2027 meeting request: ' + when, attachments: [{ contentType: 'application/vnd.microsoft.card.adaptive', contentUrl: null, content: card }] }) });
    // Shows in the worker's Logs: 202 = Teams accepted it; 401/403 = the workflow only allows tenant users
    if (res.ok) console.log('Teams alert sent:', res.status, when);
    else console.log('Teams alert failed:', res.status, (await res.text()).slice(0, 300));
  } catch (err) { console.log('Teams alert error:', String(err)); }
}
const seen = new Map();                             // ip -> [timestamps], best effort (per worker instance)

function cors() {
  return { 'Access-Control-Allow-Origin': ORIGIN, 'Access-Control-Allow-Methods': 'POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type', 'Vary': 'Origin' };
}
function reply(obj, status) {
  return new Response(JSON.stringify(obj), { status: status || 200, headers: Object.assign({ 'Content-Type': 'application/json' }, cors()) });
}
function b64decodeUtf8(b64) {
  const bin = atob(b64.replace(/\s/g, ''));
  return new TextDecoder().decode(Uint8Array.from(bin, c => c.charCodeAt(0)));
}
function b64encodeUtf8(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}
function isB64(v, max) { return typeof v === 'string' && v.length > 0 && v.length <= max && /^[A-Za-z0-9+/=]+$/.test(v); }

export default {
  async fetch(req, env, ctx) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors() });
    if (req.method !== 'POST') return reply({ error: 'Use POST.' }, 405);
    if (req.headers.get('Origin') !== ORIGIN) return reply({ error: 'Not allowed from this site.' }, 403);
    if (!env.GH_TOKEN) return reply({ error: 'The request service is not set up yet.' }, 503);

    const raw = await req.text();
    if (raw.length > 16000) return reply({ error: 'Request too large.' }, 413);
    let b;
    try { b = JSON.parse(raw); } catch (e) { return reply({ error: 'Bad request.' }, 400); }
    const s = b.s, e = b.e, enc = b.enc || {};
    if (!DAYS.includes(b.d) || !Number.isInteger(s) || !Number.isInteger(e) || s < START || e > END || e <= s || e - s > MAX_LENGTH)
      return reply({ error: 'Pick a time between 07:00 and 21:00 on a CES day, up to 4 hours.' }, 400);
    if (!isB64(enc.k, 1000) || !isB64(enc.iv, 40) || !isB64(enc.ct, 14000)) return reply({ error: 'Bad request.' }, 400);

    const ip = req.headers.get('CF-Connecting-IP') || 'unknown', now = Date.now();
    const recent = (seen.get(ip) || []).filter(t => now - t < 3600e3);
    if (recent.length >= PER_IP_PER_HOUR) return reply({ error: 'Too many requests from this network. Please try again later or email us.' }, 429);

    const gh = { 'Authorization': 'Bearer ' + env.GH_TOKEN, 'Accept': 'application/vnd.github+json', 'User-Agent': 'ces2027-request-worker' };
    for (let attempt = 0; attempt < 4; attempt++) {
      const r = await fetch(`${API}?ref=${BRANCH}&t=${now}`, { headers: gh });
      if (!r.ok) return reply({ error: 'The calendar could not be read. Please try again.' }, 502);
      const file = await r.json();
      const data = JSON.parse(b64decodeUtf8(file.content));
      const reqs = Array.isArray(data.requests) ? data.requests : [];
      if (reqs.length >= MAX_PENDING) return reply({ error: 'We have many requests waiting. Please email us instead.' }, 429);
      if (reqs.some(x => x.d === b.d && x.s < e && x.e > s))
        return reply({ error: 'Someone has just requested this time. Please pick another one.' }, 409);
      const id = 'r' + crypto.randomUUID().replace(/-/g, '').slice(0, 10);
      reqs.push({ id, d: b.d, s, e, at: new Date().toISOString(), enc: { k: enc.k, iv: enc.iv, ct: enc.ct } });
      data.requests = reqs;
      data.updated = new Date().toISOString();
      const put = await fetch(API, {
        method: 'PUT',
        headers: Object.assign({ 'Content-Type': 'application/json' }, gh),
        body: JSON.stringify({ message: 'Meeting request from the public page: ' + dayLabel(b.d) + ' ' + hm(s) + '–' + hm(e) + ' PST', content: b64encodeUtf8(JSON.stringify(data, null, 2) + '\n'), sha: file.sha, branch: BRANCH })
      });
      if (put.ok) {
        recent.push(now); seen.set(ip, recent);
        console.log('Request saved (worker v3). TEAMS_WEBHOOK secret:', env.TEAMS_WEBHOOK ? 'found' : 'MISSING');
        if (env.TEAMS_WEBHOOK) {
          const p = notifyTeams(env.TEAMS_WEBHOOK, b.d, s, e, reqs.length);
          if (ctx && ctx.waitUntil) ctx.waitUntil(p); else await p;
        }
        return reply({ ok: true, id });
      }
      if (put.status !== 409 && put.status !== 422) return reply({ error: 'The request could not be saved. Please try again.' }, 502);
      // someone saved at the same moment: read again and retry
    }
    return reply({ error: 'The calendar is busy. Please try again in a minute.' }, 503);
  }
};
