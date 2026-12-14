# site

burnervm.dev. plain static files in `public/`, served by a cloudflare worker (`wrangler.jsonc`). deploy from this folder with `npx wrangler deploy`. `src/worker.js` answers range requests for the .mp4, which safari needs to play it, and serves `/stats.json`, the downloads count an hourly cron keeps in d1 (`schema.sql`).

the brand files in `public/brand/` are copies: the source of truth is [brand/](../brand) at the top of this repo.
