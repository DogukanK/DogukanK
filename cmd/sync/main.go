package main

import (
	"cmp"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	rssFeedURL    = "https://kurnaz.dev/feed.xml"
	advisoriesURL = "https://kurnaz.dev/advisories.json"
	projectsURL   = "https://kurnaz.dev/projects.json"
	maxAdvisories = 5
	maxTools      = 3
	readmePath    = "README.md"
	maxPosts      = 3
	probesPath    = "probes.json"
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

func main() {
	raw, err := os.ReadFile(readmePath)
	if err != nil {
		fatalf("read %s: %v", readmePath, err)
	}
	content := string(raw)

	// 1. Sync advisories and writing from kurnaz.dev. Writing skips the advisory
	// writeups, so without the advisories both sections stay as they are.
	var advisories []advisory
	if err := fetchJSON(advisoriesURL, &advisories); err != nil {
		fmt.Fprintf(os.Stderr, "warn: advisories fetch failed: %v\n", err)
	} else {
		if body := renderAdvisories(advisories, maxAdvisories); body != "" {
			content = replaceSection(content, "advisories", body)
		}
		if posts, err := fetchRSS(rssFeedURL, maxPosts, advisories); err != nil {
			fmt.Fprintf(os.Stderr, "warn: rss fetch failed: %v\n", err)
		} else if len(posts) > 0 {
			var lines []string
			for _, p := range posts {
				lines = append(lines, fmt.Sprintf("- `%s` [%s](%s)", p.Date, p.Title, p.Link))
			}
			content = replaceSection(content, "writing", strings.Join(lines, "\n"))
		}
	}

	// 2. Sync featured tools from kurnaz.dev
	var tools []tool
	if err := fetchJSON(projectsURL, &tools); err != nil {
		fmt.Fprintf(os.Stderr, "warn: projects fetch failed: %v\n", err)
	} else if body := renderTools(tools, maxTools); body != "" {
		content = replaceSection(content, "tools", body)
	}

	// 3. Render what bots looked for on kurnaz.dev, from the weekly numbers of probes/query.js
	var week probeWeek
	if raw, err := os.ReadFile(probesPath); err != nil {
		fmt.Fprintf(os.Stderr, "warn: probes read failed: %v\n", err)
	} else if err := json.Unmarshal(raw, &week); err != nil {
		fmt.Fprintf(os.Stderr, "warn: probes read failed: %v\n", err)
	} else if body := renderProbes(week); body != "" {
		content = replaceSection(content, "probes", body)
	}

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

// renderAdvisories writes one row per writeup: advisories that share one share a row.
// The row shows the first one and counts the others, so that it stays as short as the rest.
func renderAdvisories(items []advisory, limit int) string {
	type row struct {
		id, project, title, link string
		more                     int
	}
	var rows []row
	for _, a := range items {
		link := safeLink(a.URL)
		id := sanitizeMarkdownText(a.ID)
		if a.CVE != nil && *a.CVE != "" {
			id = sanitizeMarkdownText(*a.CVE)
		}
		if link == "" || id == "" || strings.Contains(id, "`") {
			continue
		}
		id, title := "`"+id+"`", sanitizeMarkdownText(a.Title)
		if i := slices.IndexFunc(rows, func(r row) bool { return r.link == link }); i >= 0 {
			rows[i].more++
			continue
		}
		rows = append(rows, row{id, sanitizeMarkdownText(a.Project), title, link, 0})
	}
	if len(rows) == 0 {
		return ""
	}
	var lines []string
	for _, r := range rows[:min(limit, len(rows))] {
		line := fmt.Sprintf("- %s **%s**: [%s](%s)", r.id, r.project, r.title, r.link)
		if r.more > 0 {
			line += fmt.Sprintf(" +%d more", r.more)
		}
		lines = append(lines, line)
	}
	return strings.Join(append(lines, "- [all advisories →](https://kurnaz.dev/en/research)"), "\n")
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

func fetchRSS(url string, limit int, skip []advisory) ([]post, error) {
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
	return parseRSS(data, limit, skip)
}

// parseRSS leaves out the posts that skip already links to.
func parseRSS(data []byte, limit int, skip []advisory) ([]post, error) {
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
		if !strings.HasPrefix(link, "https://kurnaz.dev/") || slices.ContainsFunc(skip, func(a advisory) bool { return a.URL == link }) {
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

type probeWeek struct {
	From   string         `json:"from"`
	To     string         `json:"to"`
	Counts map[string]int `json:"counts"`
}

func renderProbes(w probeWeek) string {
	from, errFrom := time.Parse(time.DateOnly, w.From)
	to, errTo := time.Parse(time.DateOnly, w.To)
	total := 0
	for _, n := range w.Counts {
		total += n
	}
	if errFrom != nil || errTo != nil || total <= 0 {
		return ""
	}
	kinds := slices.SortedFunc(maps.Keys(w.Counts), func(a, b string) int {
		return cmp.Or(cmp.Compare(w.Counts[b], w.Counts[a]), cmp.Compare(a, b))
	})

	day := func(t time.Time) string { return strings.ToLower(t.Format("Jan 2")) }
	lines := []string{fmt.Sprintf("what bots looked for on kurnaz.dev, %s to %s", day(from), day(to)), ""}
	for _, k := range kinds {
		pct := float64(w.Counts[k]) / float64(total) * 100
		lines = append(lines, fmt.Sprintf("%-15s  %s  %2.0f%%", k, renderBar(pct, 20), pct))
	}
	lines = append(lines, "", fmt.Sprintf("%d tries, 0 hits. it's a blog.", total))
	return "```txt\n" + strings.Join(lines, "\n") + "\n```"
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
