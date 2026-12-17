package main

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	githubLogin   = "DogukanK"
	rssFeedURL    = "https://kurnaz.dev/feed.xml"
	advisoriesURL = "https://kurnaz.dev/advisories.json"
	projectsURL   = "https://kurnaz.dev/projects.json"
	maxAdvisories = 3
	maxTools      = 3
	readmePath    = "README.md"
	maxPosts      = 3
	minPushes     = 25
)

var httpClient = &http.Client{Timeout: 15 * time.Second}

type rssFeed struct {
	Channel struct {
		Items []rssItem `xml:"item"`
	} `xml:"channel"`
}

type rssItem struct {
	Title   string `xml:"title"`
	Link    string `xml:"link"`
	PubDate string `xml:"pubDate"`
}

type post struct {
	Date  string
	Title string
	Link  string
}

type pushStats struct {
	Total   int
	Morning int // 06-12
	Daytime int // 12-18
	Evening int // 18-24
	Late    int // 00-06
}

func main() {
	token := strings.TrimSpace(os.Getenv("PROFILE_TOKEN"))
	hasProfileToken := token != ""
	if token == "" {
		token = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}

	raw, err := os.ReadFile(readmePath)
	if err != nil {
		fatalf("read %s: %v", readmePath, err)
	}
	content := string(raw)

	// 1. Sync latest writing from kurnaz.dev RSS
	if posts, err := fetchRSS(rssFeedURL, maxPosts); err != nil {
		fmt.Fprintf(os.Stderr, "warn: rss fetch failed: %v\n", err)
	} else if len(posts) > 0 {
		var lines []string
		for _, p := range posts {
			lines = append(lines, fmt.Sprintf("- `%s` [%s](%s)", p.Date, p.Title, p.Link))
		}
		content = replaceSection(content, "writing", strings.Join(lines, "\n"))
	}

	// 2. Sync latest advisories and featured tools from kurnaz.dev
	var advisories []advisory
	if err := fetchJSON(advisoriesURL, &advisories); err != nil {
		fmt.Fprintf(os.Stderr, "warn: advisories fetch failed: %v\n", err)
	} else if body := renderAdvisories(advisories, maxAdvisories); body != "" {
		content = replaceSection(content, "advisories", body)
	}
	var tools []tool
	if err := fetchJSON(projectsURL, &tools); err != nil {
		fmt.Fprintf(os.Stderr, "warn: projects fetch failed: %v\n", err)
	} else if body := renderTools(tools, maxTools); body != "" {
		content = replaceSection(content, "tools", body)
	}

	// 3. Sync UTC+3 push-hour distribution (preserves existing block if sample is too small)
	if stats, err := fetchPushHours(token, githubLogin, hasProfileToken); err != nil {
		fmt.Fprintf(os.Stderr, "warn: push hours fetch failed: %v\n", err)
	} else if stats.Total >= minPushes {
		content = replaceSection(content, "telemetry", "```txt\n"+renderPushBlock(stats)+"\n```")
	}

	// 4. Update UTC timestamp
	nowStr := time.Now().UTC().Format("2006-01-02 15:04")
	content = replaceSection(content, "updated", fmt.Sprintf("<sub>auto-updates every 6h · last: %s UTC</sub>", nowStr))

	if err := os.WriteFile(readmePath, []byte(content), 0o644); err != nil {
		fatalf("write %s: %v", readmePath, err)
	}
}

type advisory struct {
	ID      string  `json:"id"`
	CVE     *string `json:"cve"`
	Project string  `json:"project"`
	Title   string  `json:"title"`
	URL     string  `json:"url"`
}

type tool struct {
	Name    string  `json:"name"`
	URL     string  `json:"url"`
	Summary string  `json:"summary"`
	Install *string `json:"install"`
}

func fetchJSON(url string, v any) error {
	resp, err := httpClient.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

// safeLink keeps only https links, so a bad feed entry cannot inject a javascript: URL.
func safeLink(u string) string {
	u = strings.TrimSpace(u)
	if !strings.HasPrefix(u, "https://") || strings.ContainsAny(u, " ()<>") {
		return ""
	}
	return u
}

func renderAdvisories(items []advisory, limit int) string {
	var lines []string
	for _, a := range items {
		if len(lines) >= limit {
			break
		}
		link := safeLink(a.URL)
		id := sanitizeMarkdownText(a.ID)
		if a.CVE != nil && *a.CVE != "" {
			id = sanitizeMarkdownText(*a.CVE)
		}
		if link == "" || id == "" || strings.Contains(id, "`") {
			continue
		}
		lines = append(lines, fmt.Sprintf("- `%s` **%s**: [%s](%s)", id, sanitizeMarkdownText(a.Project), sanitizeMarkdownText(a.Title), link))
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(append(lines, "- [all advisories →](https://kurnaz.dev/en/advisories)"), "\n")
}

func renderTools(items []tool, limit int) string {
	var lines []string
	for _, t := range items {
		if len(lines) >= limit {
			break
		}
		link := safeLink(t.URL)
		name := sanitizeMarkdownText(t.Name)
		if link == "" || name == "" {
			continue
		}
		line := fmt.Sprintf("- [%s](%s): %s", name, link, strings.TrimSuffix(sanitizeMarkdownText(t.Summary), "."))
		if t.Install != nil && *t.Install != "" && !strings.Contains(*t.Install, "`") {
			line += fmt.Sprintf(" (`%s`)", strings.TrimSpace(*t.Install))
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(append(lines, "- [all projects →](https://kurnaz.dev/en/projects)"), "\n")
}

func fetchRSS(url string, limit int) ([]post, error) {
	resp, err := httpClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return parseRSS(data, limit)
}

func parseRSS(data []byte, limit int) ([]post, error) {
	var feed rssFeed
	if err := xml.Unmarshal(data, &feed); err != nil {
		return nil, err
	}
	var out []post
	for _, item := range feed.Channel.Items {
		if len(out) >= limit {
			break
		}
		link := strings.TrimSpace(item.Link)
		if !strings.HasPrefix(link, "https://kurnaz.dev/") {
			continue
		}
		title := sanitizeMarkdownText(item.Title)
		if title == "" {
			continue
		}
		out = append(out, post{
			Date:  parsePubDate(item.PubDate),
			Title: title,
			Link:  link,
		})
	}
	return out, nil
}

func sanitizeMarkdownText(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "[", `\[`)
	s = strings.ReplaceAll(s, "]", `\]`)
	return s
}

func parsePubDate(raw string) string {
	raw = strings.TrimSpace(raw)
	layouts := []string{time.RFC1123, time.RFC1123Z, time.RFC822, time.RFC822Z, time.RFC3339}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC().Format("2006-01-02")
		}
	}
	return raw
}

func fetchPushHours(token, login string, useAuthEndpoint bool) (pushStats, error) {
	var stats pushStats
	trt := time.FixedZone("UTC+3", 3*3600)

	endpoint := fmt.Sprintf("https://api.github.com/users/%s/events/public", login)
	if useAuthEndpoint {
		endpoint = fmt.Sprintf("https://api.github.com/users/%s/events", login)
	}

	for page := 1; page <= 3; page++ {
		url := fmt.Sprintf("%s?per_page=100&page=%d", endpoint, page)
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			return stats, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", "DogukanK-profile-sync")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}

		resp, err := httpClient.Do(req)
		if err != nil {
			return stats, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			if page == 1 {
				return stats, fmt.Errorf("status %d", resp.StatusCode)
			}
			break
		}

		var events []struct {
			Type      string `json:"type"`
			CreatedAt string `json:"created_at"`
		}
		err = json.NewDecoder(resp.Body).Decode(&events)
		resp.Body.Close()
		if err != nil {
			return stats, err
		}
		if len(events) == 0 {
			break
		}

		for _, ev := range events {
			if ev.Type != "PushEvent" {
				continue
			}
			t, err := time.Parse(time.RFC3339, ev.CreatedAt)
			if err != nil {
				continue
			}
			h := t.In(trt).Hour()
			switch {
			case h >= 6 && h < 12:
				stats.Morning++
			case h >= 12 && h < 18:
				stats.Daytime++
			case h >= 18 && h < 24:
				stats.Evening++
			default:
				stats.Late++
			}
			stats.Total++
		}
	}
	return stats, nil
}

func renderBar(pct float64, width int) string {
	filled := int(math.Round((pct / 100.0) * float64(width)))
	if filled < 0 {
		filled = 0
	}
	if filled > width {
		filled = width
	}
	return strings.Repeat("━", filled) + strings.Repeat("─", width-filled)
}

func renderPushBlock(s pushStats) string {
	pct := func(n int) float64 {
		if s.Total == 0 {
			return 0
		}
		return (float64(n) / float64(s.Total)) * 100.0
	}
	rows := []struct {
		span  string
		label string
		val   float64
	}{
		{"00-06", "late", pct(s.Late)},
		{"06-12", "morning", pct(s.Morning)},
		{"12-18", "daytime", pct(s.Daytime)},
		{"18-24", "evening", pct(s.Evening)},
	}

	lines := []string{"pushing code (UTC+3)", ""}
	for _, r := range rows {
		lines = append(lines, fmt.Sprintf("%s  %-9s %s  %2.0f%%", r.span, r.label, renderBar(r.val, 20), math.Round(r.val)))
	}
	return strings.Join(lines, "\n")
}

func replaceSection(content, name, body string) string {
	startTag := fmt.Sprintf("<!--START_SECTION:%s-->", name)
	endTag := fmt.Sprintf("<!--END_SECTION:%s-->", name)
	s := strings.Index(content, startTag)
	e := strings.Index(content, endTag)
	if s == -1 || e == -1 || e <= s {
		return content
	}
	return content[:s+len(startTag)] + "\n" + body + "\n" + content[e:]
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
