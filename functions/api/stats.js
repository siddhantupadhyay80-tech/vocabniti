import {
  ADMIN_EMAIL,
  getCorsHeaders,
  isAllowedOrigin,
  requireFirebaseUser
} from './_auth.js';

const ALLOWED_SITES = new Set(['vocabniti', 'ssc-vocab-site']);
const BOT_UA_RE = /bot|crawl|spider|slurp|headless|lighthouse|pingdom|uptime|python-requests|curl\/|wget\/|bytespider|ahrefs|semrush|gtmetrix|pagespeed/i;
const NO_STORE_HEADERS = { 'Cache-Control': 'no-store' };

function getIstDateString(date = new Date()) {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone: 'Asia/Kolkata',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit'
  }).formatToParts(date);
  const byType = Object.fromEntries(parts.map((p) => [p.type, p.value]));
  return `${byType.year}-${byType.month}-${byType.day}`;
}

export async function onRequestOptions(context) {
  return new Response(null, { status: 204, headers: getCorsHeaders(context.request, 'GET, POST, OPTIONS') });
}

export async function onRequestPost(context) {
  const cors = getCorsHeaders(context.request, 'GET, POST, OPTIONS');
  const origin = context.request.headers.get('Origin') || '';

  if (origin && !isAllowedOrigin(origin)) {
    return Response.json({ error: 'Origin not allowed' }, { status: 403, headers: { ...cors, ...NO_STORE_HEADERS } });
  }

  const ua = context.request.headers.get('User-Agent') || '';
  if (!ua || BOT_UA_RE.test(ua)) {
    return Response.json({ ok: true, skipped: 'non-browser' }, { status: 202, headers: { ...cors, ...NO_STORE_HEADERS } });
  }

  if (!context.env.DB) {
    console.error(JSON.stringify({ message: 'stats post failed: D1 DB binding missing' }));
    return Response.json({ error: 'Analytics database not bound' }, { status: 500, headers: { ...cors, ...NO_STORE_HEADERS } });
  }

  let body;
  try {
    const raw = await context.request.text();
    if (!raw || raw.length > 1024) {
      return Response.json({ error: 'Invalid payload size' }, { status: 400, headers: { ...cors, ...NO_STORE_HEADERS } });
    }
    body = JSON.parse(raw);
  } catch (_) {
    return Response.json({ error: 'Malformed JSON body' }, { status: 400, headers: { ...cors, ...NO_STORE_HEADERS } });
  }

  const site = String(body?.site || 'vocabniti').trim();
  if (!ALLOWED_SITES.has(site)) {
    return Response.json({ error: 'Unknown site' }, { status: 400, headers: { ...cors, ...NO_STORE_HEADERS } });
  }

  const uniqueToday = body?.uniqueToday === true ? 1 : 0;
  const uniqueLifetime = body?.uniqueLifetime === true ? 1 : 0;
  const dayIst = getIstDateString();
  const nowIso = new Date().toISOString();

  try {
    await context.env.DB.batch([
      context.env.DB.prepare(
        `INSERT INTO daily_visits (day_ist, site, unique_visitors, page_views)
         VALUES (?1, ?2, ?3, 1)
         ON CONFLICT(day_ist, site) DO UPDATE SET
           unique_visitors = unique_visitors + excluded.unique_visitors,
           page_views = page_views + 1`
      ).bind(dayIst, site, uniqueToday),
      context.env.DB.prepare(
        `INSERT INTO site_totals (site, lifetime_visitors, total_views, updated_at)
         VALUES (?1, ?2, 1, ?3)
         ON CONFLICT(site) DO UPDATE SET
           lifetime_visitors = lifetime_visitors + excluded.lifetime_visitors,
           total_views = total_views + 1,
           updated_at = excluded.updated_at`
      ).bind(site, uniqueLifetime, nowIso)
    ]);

    return Response.json(
      { ok: true, dayIst, site },
      { status: 200, headers: { ...cors, ...NO_STORE_HEADERS } }
    );
  } catch (err) {
    console.error(JSON.stringify({ message: 'stats post query error', error: err?.message || String(err) }));
    return Response.json({ error: 'Failed to record visit' }, { status: 500, headers: { ...cors, ...NO_STORE_HEADERS } });
  }
}

export async function onRequestGet(context) {
  const cors = getCorsHeaders(context.request, 'GET, POST, OPTIONS');
  let user;
  try {
    user = await requireFirebaseUser(context.request);
  } catch (err) {
    return Response.json({ error: err?.message || 'Unauthorized' }, { status: 401, headers: { ...cors, ...NO_STORE_HEADERS } });
  }

  if (user.emailLower !== ADMIN_EMAIL) {
    return Response.json({ error: 'Admin access required' }, { status: 403, headers: { ...cors, ...NO_STORE_HEADERS } });
  }

  if (!context.env.DB) {
    console.error(JSON.stringify({ message: 'stats get failed: D1 DB binding missing' }));
    return Response.json({ error: 'Analytics database not bound' }, { status: 500, headers: { ...cors, ...NO_STORE_HEADERS } });
  }

  const todayIst = getIstDateString();
  const cutoffIst = getIstDateString(new Date(Date.now() - 29 * 86400 * 1000));

  try {
    const [totalsRes, dailyRes] = await context.env.DB.batch([
      context.env.DB.prepare('SELECT site, lifetime_visitors, total_views, updated_at FROM site_totals'),
      context.env.DB.prepare(
        `SELECT day_ist, site, unique_visitors, page_views
         FROM daily_visits
         WHERE day_ist >= ?1
         ORDER BY day_ist DESC, site ASC`
      ).bind(cutoffIst)
    ]);

    const totalsBySite = {};
    for (const row of totalsRes.results || []) {
      totalsBySite[row.site] = {
        lifetimeVisitors: Number(row.lifetime_visitors || 0),
        totalViews: Number(row.total_views || 0),
        updatedAt: row.updated_at || null
      };
    }

    const byDayMap = new Map();
    for (const row of dailyRes.results || []) {
      if (!byDayMap.has(row.day_ist)) {
        byDayMap.set(row.day_ist, {
          dayIst: row.day_ist,
          vocabniti: { unique: 0, views: 0 },
          sscVocabSite: { unique: 0, views: 0 },
          combined: { unique: 0, views: 0 }
        });
      }
      const entry = byDayMap.get(row.day_ist);
      const u = Number(row.unique_visitors || 0);
      const v = Number(row.page_views || 0);
      if (row.site === 'vocabniti') {
        entry.vocabniti.unique += u;
        entry.vocabniti.views += v;
      } else if (row.site === 'ssc-vocab-site') {
        entry.sscVocabSite.unique += u;
        entry.sscVocabSite.views += v;
      }
      entry.combined.unique += u;
      entry.combined.views += v;
    }

    const todayRow = byDayMap.get(todayIst) || {
      dayIst: todayIst,
      vocabniti: { unique: 0, views: 0 },
      sscVocabSite: { unique: 0, views: 0 },
      combined: { unique: 0, views: 0 }
    };

    const vnTotals = totalsBySite.vocabniti || { lifetimeVisitors: 0, totalViews: 0, updatedAt: null };
    const sscTotals = totalsBySite['ssc-vocab-site'] || { lifetimeVisitors: 0, totalViews: 0, updatedAt: null };

    return Response.json(
      {
        todayIst,
        summary: {
          vocabniti: {
            todayUnique: todayRow.vocabniti.unique,
            todayViews: todayRow.vocabniti.views,
            totalUnique: vnTotals.lifetimeVisitors,
            totalViews: vnTotals.totalViews,
            updatedAt: vnTotals.updatedAt
          },
          sscVocabSite: {
            todayUnique: todayRow.sscVocabSite.unique,
            todayViews: todayRow.sscVocabSite.views,
            totalUnique: sscTotals.lifetimeVisitors,
            totalViews: sscTotals.totalViews,
            updatedAt: sscTotals.updatedAt
          },
          combined: {
            todayUnique: todayRow.combined.unique,
            todayViews: todayRow.combined.views,
            totalUnique: vnTotals.lifetimeVisitors + sscTotals.lifetimeVisitors,
            totalViews: vnTotals.totalViews + sscTotals.totalViews
          }
        },
        daily: Array.from(byDayMap.values())
      },
      { headers: { ...cors, ...NO_STORE_HEADERS } }
    );
  } catch (err) {
    console.error(JSON.stringify({ message: 'stats get query error', error: err?.message || String(err) }));
    return Response.json({ error: 'Failed to load analytics' }, { status: 500, headers: { ...cors, ...NO_STORE_HEADERS } });
  }
}
