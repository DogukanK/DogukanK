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

	posts, err := parseRSS(sample, 1)
	if err != nil {
		t.Fatalf("parseRSS error: %v", err)
	}
	if len(posts) != 1 || posts[0].Date != "2026-12-14" || posts[0].Title != "Post One" {
		t.Fatalf("unexpected posts: %+v", posts)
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
