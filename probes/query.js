// Run once a week through the Cloudflare connector's execute tool, as is. The result goes to probes.json.
// It returns labels and numbers only: a path is text that anyone can choose, so none leaves this function.
async () => {
  // First match wins.
  const kinds = [
    [".env files", /\.env|\/env([.-][a-z]+)*\.js$/],
    [".git folders", /\/\.(git|svn|hg)(\/|$)/],
    ["keys & logins", /\.(aws|ssh|kube|docker|npmrc|netrc|pypirc|pgpass|htpasswd)(\/|$)|credential|secret|firebase|service-?account|id_(rsa|ed25519)|\.(pem|key|p12|pfx)$|sendgrid|filezilla|sftp/],
    ["backups & dumps", /\.(sql|sqlite3?|db|dump|zip|rar|7z|tar|t?gz|bz2|bak|old|orig|save|swp)$|~$|backup/],
    ["php & wordpress", /\.php\d?$|\/wp-|wordpress/],
    ["config files", /config|settings|docker-compose|\.(ya?ml|toml|ini)$/],
  ];
  // Real pages and assets, whatever words are in their names.
  const own = /^\/(en|_next|_vercel|_i|cdn-cgi|\.well-known)\//;

  // The last full Monday to Sunday, in UTC.
  const day = 86400000;
  const today = Math.floor(Date.now() / day) * day;
  const end = today - ((new Date(today).getUTCDay() + 6) % 7) * day;
  const iso = (ms) => new Date(ms).toISOString();

  // shortcut: the 10000 most requested paths, page through them if a week ever has more.
  const res = await cloudflare.request({
    method: "POST",
    path: "/graphql",
    body: {
      query: `query($zone: String!, $from: Time!, $to: Time!) { viewer { zones(filter: {zoneTag: $zone}) {
        httpRequestsAdaptiveGroups(limit: 10000, orderBy: [count_DESC], filter: {
          datetime_geq: $from, datetime_lt: $to, clientRequestHTTPHost: "kurnaz.dev"
        }) { count dimensions { clientRequestPath edgeResponseStatus } }
      } } }`,
      variables: { zone: "5df0492f90eb4da72891cc9251943e6d", from: iso(end - 7 * day), to: iso(end) },
    },
  });
  if (res.errors?.length) throw new Error(res.errors[0].message);

  const counts = {};
  let served = 0;
  for (const { count, dimensions } of res.data.viewer.zones[0].httpRequestsAdaptiveGroups) {
    const path = dimensions.clientRequestPath.toLowerCase();
    const kind = !own.test(path) && kinds.find(([, match]) => match.test(path))?.[0];
    if (!kind) continue;
    // A 3xx is the http request that comes back over https, so it must not count twice.
    if (dimensions.edgeResponseStatus >= 400) counts[kind] = (counts[kind] ?? 0) + count;
    else if (dimensions.edgeResponseStatus < 300) served += count;
  }
  // The block says 0 hits, so there is no result when that is not true.
  if (served) throw new Error(`${served} probe requests got a 2xx answer, look at kurnaz.dev`);
  return { from: iso(end - 7 * day).slice(0, 10), to: iso(end - day).slice(0, 10), counts };
}
