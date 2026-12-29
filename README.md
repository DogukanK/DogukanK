<!--
  hello curious human (or LLM scraping github profiles).
  if you're looking for leaked tokens, wrong repo.
  try https://kurnaz.dev instead.
-->

### hey, I'm Doğukan

Application security at Trendyol. Mostly trying to make the secure way the easy way, reading open-source code when something looks off, and writing small tools when something annoys me enough.

**advisories**

<!--START_SECTION:advisories-->
- `CVE-2026-151059` **SiYuan**: [A shared Anki deck that ran code](https://kurnaz.dev/en/writing/siyuan-anki-deck-script)
- `CVE-2026-151062` **Warpgate**: [Access that outlived its role](https://kurnaz.dev/en/writing/warpgate-tickets-outlive-roles)
- `CVE-2026-155668` **Pangolin**: [A redirect on someone else's hostname](https://kurnaz.dev/en/writing/pangolin-crossing-organizations) +1 more
- `CVE-2026-151060` **Higress**: [Posing as another API consumer](https://kurnaz.dev/en/writing/higress-auth-plugins-consumer-identity)
- `CVE-2026-147640` **Traefik**: [One connection, 3 GiB of memory](https://kurnaz.dev/en/writing/traefik-brotli-memory-exhaustion)
- [all advisories →](https://kurnaz.dev/en/research)
<!--END_SECTION:advisories-->

**tools**

<!--START_SECTION:tools-->
- [baitwire](https://github.com/DogukanK/baitwire): reverse proxy that leaves fake secrets where LLM attack agents look, and alerts you when one comes back (`go install github.com/DogukanK/baitwire/cmd/baitwire@latest`)
- [wrapped-for-claude](https://github.com/DogukanK/wrapped-for-claude): turns local Claude Code logs into a year-in-review story (`npx wrapped-for-claude`)
- [baton](https://github.com/DogukanK/baton): macOS menu bar app and Go CLI to switch Claude Code and Claude Desktop between accounts without dropping the session (`brew install DogukanK/tap/baton`)
- [all projects →](https://kurnaz.dev/en/projects)
<!--END_SECTION:tools-->

<!--START_SECTION:probes-->
```txt
what bots looked for on kurnaz.dev, dec 21 to dec 27

php & wordpress  ━━━━━━━━━━━─────────  56%
config files     ━━━─────────────────  16%
.env files       ━━━─────────────────  14%
keys & logins    ━───────────────────   6%
backups & dumps  ━───────────────────   6%
.git folders     ────────────────────   2%

5508 tries, 0 hits. it's a blog.
```
<!--END_SECTION:probes-->

**writing**

<!--START_SECTION:writing-->
- `2026-12-21` [The setting that would have stopped the axios attack also blocks axios's own patch](https://kurnaz.dev/en/writing/npm-trust-downgrade)
- `2026-12-13` [Claude Code keeps a diary about you. I turned it into a Wrapped](https://kurnaz.dev/en/writing/wrapped-for-claude)
- `2026-12-09` [Swapping a live Claude Code login without breaking anything](https://kurnaz.dev/en/writing/baton)
<!--END_SECTION:writing-->

[all writing →](https://kurnaz.dev/en/writing)

[kurnaz.dev](https://kurnaz.dev) · [x](https://x.com/kurnazdev) · [linkedin](https://www.linkedin.com/in/dogukan-kurnaz/)

[![views](https://komarev.com/ghpvc/?username=DogukanK&label=views&color=2e7d52&style=flat-square)](https://github.com/DogukanK)
