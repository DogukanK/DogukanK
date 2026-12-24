package main

import "testing"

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

func TestRenderProbes(t *testing.T) {
	got := renderProbes(probeWeek{From: "2026-12-28", To: "2027-01-03", Counts: map[string]int{".env files": 1, "php & wordpress": 3}})
	want := "```txt\nwhat bots looked for on kurnaz.dev, dec 28 to jan 3\n\n" +
		"php & wordpress  ━━━━━━━━━━━━━━━─────  75%\n" +
		".env files       ━━━━━───────────────  25%\n\n" +
		"4 tries, 0 hits. it's a blog.\n```"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if renderProbes(probeWeek{From: "2026-12-28", To: "2027-01-03"}) != "" {
		t.Fatal("no data must keep the existing block")
	}
}
