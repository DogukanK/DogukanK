package main

import (
	"strings"
	"testing"
	"time"
)

func TestRenderBar(t *testing.T) {
	got := renderBar(43.5, 20)
	if len([]rune(got)) != 20 {
		t.Fatalf("expected width 20, got %d (%q)", len([]rune(got)), got)
	}
	want := "━━━━━━━━━───────────"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestParseRSS(t *testing.T) {
	sample := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <item>
    <title>Post One</title>
    <link>https://kurnaz.dev/en/writing/one</link>
    <pubDate>Mon, 14 Dec 2026 00:00:00 GMT</pubDate>
  </item>
  <item>
    <title>Post Two</title>
    <link>https://kurnaz.dev/en/writing/two</link>
    <pubDate>Sun, 13 Dec 2026 00:00:00 GMT</pubDate>
  </item>
</channel></rss>`)

	posts, err := parseRSS(sample, 1, nil)
	if err != nil {
		t.Fatalf("parseRSS error: %v", err)
	}
	if len(posts) != 1 || posts[0].Date != "2026-12-14" || posts[0].Title != "Post One" {
		t.Fatalf("unexpected posts: %+v", posts)
	}

	posts, err = parseRSS(sample, 1, []advisory{{URL: "https://kurnaz.dev/en/writing/one"}})
	if err != nil || len(posts) != 1 || posts[0].Title != "Post Two" {
		t.Fatalf("a post linked from the advisories must give its place to the next one: %+v, %v", posts, err)
	}
}

func TestReplaceSection(t *testing.T) {
	src := "before\n<!--START_SECTION:writing-->\nold\n<!--END_SECTION:writing-->\nafter"
	got := replaceSection(src, "writing", "new")
	want := "before\n<!--START_SECTION:writing-->\nnew\n<!--END_SECTION:writing-->\nafter"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderAdvisories(t *testing.T) {
	cve := "CVE-2026-1"
	items := []advisory{
		{ID: "GHSA-a", CVE: &cve, Project: "Traefik", Title: "A [bug]", URL: "https://kurnaz.dev/en/writing/a"},
		{ID: "GHSA-b", Project: "Evil", Title: "x", URL: "javascript:alert(1)"},
		{ID: "GHSA-c", Project: "Pangolin", Title: "C", URL: "https://kurnaz.dev/en/writing/c"},
		{ID: "GHSA-d", Project: "Over", Title: "D", URL: "https://kurnaz.dev/en/writing/d"},
		{ID: "GHSA-e", Project: "Pangolin", Title: "E", URL: "https://kurnaz.dev/en/writing/c"},
	}
	got := renderAdvisories(items, 2)
	want := "- `CVE-2026-1` **Traefik**: [A \\[bug\\]](https://kurnaz.dev/en/writing/a)\n" +
		"- `GHSA-c` `GHSA-e` **Pangolin**: [C · E](https://kurnaz.dev/en/writing/c)\n" +
		"- [all advisories →](https://kurnaz.dev/en/research)"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if renderAdvisories(nil, 3) != "" {
		t.Fatal("empty feed must keep the existing section")
	}
}

func TestRenderTools(t *testing.T) {
	install := "brew install x"
	got := renderTools([]tool{{Name: "baton", URL: "https://github.com/DogukanK/baton", Summary: "Switches accounts.", Install: &install}}, 3)
	want := "- [baton](https://github.com/DogukanK/baton): Switches accounts (`brew install x`)\n- [all projects →](https://kurnaz.dev/en/projects)"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestProbeKind(t *testing.T) {
	for path, want := range map[string]string{
		"/.env":                                ".env files",
		"/db/.ENV.bak":                         ".env files",
		"/env.development.js":                  ".env files",
		"/.git/config":                         ".git folders",
		"/.aws/credentials":                    "keys & logins",
		"/client_secret.json":                  "keys & logins",
		"/config.php.bak":                      "backups & dumps",
		"/www.sql":                             "backups & dumps",
		"/xmlrpc.php":                          "php & wordpress",
		"/wp-includes/css/buttons.css":         "php & wordpress",
		"/docker-compose.yml":                  "config files",
		"/":                                    "",
		"/en/writing/leaked-secrets-in-config": "",
		"/_next/static/chunks/config.js":       "",
		"/.well-known/openid-configuration":    "",
	} {
		if got := probeKind(path); got != want {
			t.Errorf("probeKind(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestLastWeek(t *testing.T) {
	for now, want := range map[string]string{
		"2026-12-20T23:59:00Z": "2026-12-07 2026-12-14", // Sunday, the week is not over
		"2026-12-21T00:00:00Z": "2026-12-14 2026-12-21", // Monday
		"2026-12-24T10:31:00Z": "2026-12-14 2026-12-21",
	} {
		at, err := time.Parse(time.RFC3339, now)
		if err != nil {
			t.Fatal(err)
		}
		from, to := lastWeek(at)
		if got := from.Format("2006-01-02") + " " + to.Format("2006-01-02"); got != want {
			t.Errorf("lastWeek(%s) = %s, want %s", now, got, want)
		}
	}
}

func TestParseProbes(t *testing.T) {
	group := func(path, status string) string {
		return `{"count":3,"dimensions":{"clientRequestPath":"` + path + `","edgeResponseStatus":` + status + `}}`
	}
	parse := func(groups ...string) (map[string]int, error) {
		return parseProbes(strings.NewReader(`{"data":{"viewer":{"zones":[{"httpRequestsAdaptiveGroups":[` + strings.Join(groups, ",") + `]}]}},"errors":null}`))
	}

	// The 301 is the http request that comes back over https, so it must not count twice.
	counts, err := parse(group("/.env", "301"), group("/.env", "403"), group("/api/.env", "404"), group("/", "404"), group("/en", "200"))
	if err != nil || len(counts) != 1 || counts[".env files"] != 6 {
		t.Fatalf("got %v, %v", counts, err)
	}
	if _, err := parse(group("/.env", "200")); err == nil {
		t.Fatal("a served probe must stop the block from claiming 0 hits")
	}
	if _, err := parseProbes(strings.NewReader(`{"data":null,"errors":[{"message":"not authorized"}]}`)); err == nil {
		t.Fatal("a GraphQL error must be reported")
	}
}

func TestRenderProbes(t *testing.T) {
	from := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	got := renderProbes(map[string]int{".env files": 1, "php & wordpress": 3}, from, from.AddDate(0, 0, 7))
	for _, want := range []string{
		"what bots looked for on kurnaz.dev, dec 28 to jan 3\n\nphp & wordpress  ━━━━━━━━━━━━━━━─────  75%\n.env files       ━━━━━───────────────  25%\n",
		"\n\n4 tries, 0 hits. it's a blog.\n```",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
	if renderProbes(nil, from, from) != "" {
		t.Fatal("no data must keep the existing block")
	}
}
