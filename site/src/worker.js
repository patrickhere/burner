// two jobs: /stats.json, and range requests for .mp4. only those paths come
// through here (run_worker_first), everything else is a static asset

// downloads so far: burner's release tarballs on github (get.sh, homebrew and
// by-hand installs all fetch one) plus the burnervm crate on crates.io. an
// hourly cron counts them and keeps the one row in d1 (burner-stats, the get
// worker's database), so a visitor never waits on github, and a colo whose
// shared ip github has rate limited still gets the last good count
const REPO = "patrickhere/burner";
const CRATE = "burnervm";
const UA = "burnervm.dev (https://burnervm.dev)";
// how long a browser or colo may keep /stats.json, in seconds
const MAX_AGE = 300;

async function countDownloads() {
  let github = 0;
  // 100 is github's page limit. a short page is the last one
  for (let page = 1; ; page++) {
    const gh = await fetch(`https://api.github.com/repos/${REPO}/releases?per_page=100&page=${page}`, {
      headers: { "user-agent": UA, accept: "application/vnd.github+json" },
    });
    if (!gh.ok) throw new Error(`github ${gh.status}`);
    const releases = await gh.json();
    if (!Array.isArray(releases)) throw new Error("github: not a list");
    for (const r of releases) {
      for (const a of r.assets) {
        if (/^burner-v[^/]+\.tar\.gz$/.test(a.name)) github += a.download_count;
      }
    }
    if (releases.length < 100) break;
  }
  const cr = await fetch(`https://crates.io/api/v1/crates/${CRATE}`, { headers: { "user-agent": UA } });
  if (!cr.ok) throw new Error(`crates.io ${cr.status}`);
  const crates = (await cr.json())?.crate?.downloads;
  if (!Number.isInteger(crates)) throw new Error("crates.io: no count");
  return { downloads: github + crates, github, crates, at: new Date().toISOString() };
}

async function refresh(env) {
  const c = await countDownloads();
  await env.DB.prepare(
    "insert into counts (id, downloads, github, crates, at) values (1, ?, ?, ?, ?) " +
      "on conflict (id) do update set downloads = excluded.downloads, github = excluded.github, crates = excluded.crates, at = excluded.at",
  ).bind(c.downloads, c.github, c.crates, c.at).run();
  return c;
}

function json(body, maxAge, status = 200) {
  return new Response(body, {
    status,
    headers: { "content-type": "application/json", "cache-control": `public, max-age=${maxAge}` },
  });
}

async function stats(env) {
  let row;
  try {
    row = await env.DB.prepare("select downloads, github, crates, at from counts where id = 1").first();
  } catch (e) {
    // no table (schema.sql never applied) or d1 down. counting from here
    // wouldn't help, it couldn't be kept
    console.error("stats: reading d1:", e);
    return json('{"error":"unavailable"}', 60, 500);
  }
  // an empty table, before the cron's first good run: count once here.
  // until a count is kept, every request does this
  if (!row) {
    try {
      row = await refresh(env);
    } catch (e) {
      console.error("stats: first count:", e);
      return json('{"error":"unavailable"}', 60, 503);
    }
  }
  return json(JSON.stringify(row), MAX_AGE);
}

// static assets don't answer range requests, and safari (and so imessage link
// previews) won't play an mp4 without them
async function ranged(request, env) {
  const res = await env.ASSETS.fetch(request);
  const range = request.headers.get("range");
  const m = range && /^bytes=(\d*)-(\d*)$/.exec(range);
  if (!m || res.status !== 200) return res;
  const body = new Uint8Array(await res.arrayBuffer());
  const size = body.length;
  let start = m[1] === "" ? size - Number(m[2]) : Number(m[1]);
  let end = m[1] === "" || m[2] === "" ? size - 1 : Math.min(Number(m[2]), size - 1);
  if (!(start >= 0 && start <= end && start < size)) {
    return new Response(null, { status: 416, headers: { "content-range": `bytes */${size}` } });
  }
  const headers = new Headers(res.headers);
  headers.set("content-range", `bytes ${start}-${end}/${size}`);
  headers.set("content-length", String(end - start + 1));
  headers.set("accept-ranges", "bytes");
  return new Response(body.slice(start, end + 1), { status: 206, headers });
}

export default {
  async fetch(request, env, ctx) {
    if (new URL(request.url).pathname === "/stats.json") return stats(env);
    return ranged(request, env);
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(refresh(env));
  },
};
