package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	rssFeedURL     = "https://kurnaz.dev/feed.xml"
	advisoriesURL  = "https://kurnaz.dev/advisories.json"
	projectsURL    = "https://kurnaz.dev/projects.json"
	maxAdvisories  = 5
	maxTools       = 3
	readmePath     = "README.md"
	maxPosts       = 3
	cloudflareAPI  = "https://api.cloudflare.com/client/v4/graphql"
	cloudflareZone = "5df0492f90eb4da72891cc9251943e6d" // kurnaz.dev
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

	// 3. Sync what bots looked for on kurnaz.dev last week
	from, to := lastWeek(time.Now())
	if counts, err := fetchProbes(os.Getenv("CLOUDFLARE_TOKEN"), from, to); err != nil {
		fmt.Fprintf(os.Stderr, "warn: probes fetch failed: %v\n", err)
	} else if body := renderProbes(counts, from, to); body != "" {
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
func renderAdvisories(items []advisory, limit int) string {
	type row struct{ ids, project, titles, link string }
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
			rows[i].ids += " " + id
			rows[i].titles += " · " + title
			continue
		}
		rows = append(rows, row{id, sanitizeMarkdownText(a.Project), title, link})
	}
	if len(rows) == 0 {
		return ""
	}
	var lines []string
	for _, r := range rows[:min(limit, len(rows))] {
		lines = append(lines, fmt.Sprintf("- %s **%s**: [%s](%s)", r.ids, r.project, r.titles, r.link))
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

type probeKindRow struct {
	label string
	match *regexp.Regexp
}

// probeKinds sorts the paths bots try into fixed labels, first match wins. Only
// labels reach the README: a raw path is text that anyone can choose.
var probeKinds = []probeKindRow{
	{".env files", regexp.MustCompile(`\.env|/env([.-][a-z]+)*\.js$`)},
	{".git folders", regexp.MustCompile(`/\.(git|svn|hg)(/|$)`)},
	{"keys & logins", regexp.MustCompile(`\.(aws|ssh|kube|docker|npmrc|netrc|pypirc|pgpass|htpasswd)(/|$)|credential|secret|firebase|service-?account|id_(rsa|ed25519)|\.(pem|key|p12|pfx)$|sendgrid|filezilla|sftp`)},
	{"backups & dumps", regexp.MustCompile(`\.(sql|sqlite3?|db|dump|zip|rar|7z|tar|t?gz|bz2|bak|old|orig|save|swp)$|~$|backup`)},
	{"php & wordpress", regexp.MustCompile(`\.php\d?$|/wp-|wordpress`)},
	{"config files", regexp.MustCompile(`config|settings|docker-compose|\.(ya?ml|toml|ini)$`)},
}

// ownPaths are real pages and assets, whatever words are in their names.
var ownPaths = regexp.MustCompile(`^/(en|_next|_vercel|_i|cdn-cgi|\.well-known)/`)

func probeKind(path string) string {
	path = strings.ToLower(path)
	if ownPaths.MatchString(path) {
		return ""
	}
	for _, k := range probeKinds {
		if k.match.MatchString(path) {
			return k.label
		}
	}
	return ""
}

// lastWeek is the last full Monday to Sunday in UTC, so the block changes once a week and not on every sync.
func lastWeek(now time.Time) (from, to time.Time) {
	to = now.UTC().Truncate(24 * time.Hour)
	to = to.AddDate(0, 0, -((int(to.Weekday()) + 6) % 7))
	return to.AddDate(0, 0, -7), to
}

// fetchProbes counts last week's refused requests per probe kind, from Cloudflare's analytics.
func fetchProbes(token string, from, to time.Time) (map[string]int, error) {
	// shortcut: the 10000 most requested paths, page through them if a week ever has more.
	query := `query($zone: String!, $from: Time!, $to: Time!) { viewer { zones(filter: {zoneTag: $zone}) {
		httpRequestsAdaptiveGroups(limit: 10000, orderBy: [count_DESC], filter: {
			datetime_geq: $from, datetime_lt: $to, clientRequestHTTPHost: "kurnaz.dev"
		}) { count dimensions { clientRequestPath edgeResponseStatus } }
	} } }`
	payload, err := json.Marshal(map[string]any{
		"query":     query,
		"variables": map[string]any{"zone": cloudflareZone, "from": from, "to": to},
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, cloudflareAPI, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return parseProbes(io.LimitReader(resp.Body, 8<<20))
}

func parseProbes(r io.Reader) (map[string]int, error) {
	var out struct {
		Data struct {
			Viewer struct {
				Zones []struct {
					Groups []struct {
						Count      int `json:"count"`
						Dimensions struct {
							Path   string `json:"clientRequestPath"`
							Status int    `json:"edgeResponseStatus"`
						} `json:"dimensions"`
					} `json:"httpRequestsAdaptiveGroups"`
				} `json:"zones"`
			} `json:"viewer"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.NewDecoder(r).Decode(&out); err != nil {
		return nil, err
	}
	if len(out.Errors) > 0 {
		return nil, fmt.Errorf("cloudflare: %s", out.Errors[0].Message)
	}
	counts := map[string]int{}
	for _, z := range out.Data.Viewer.Zones {
		for _, g := range z.Groups {
			kind := probeKind(g.Dimensions.Path)
			switch {
			case kind == "":
			case g.Dimensions.Status >= 400:
				counts[kind] += g.Count
			case g.Dimensions.Status < 300:
				// The block says that nobody got anything, so do not publish it when that is not true.
				return nil, fmt.Errorf("%q was served with status %d", g.Dimensions.Path, g.Dimensions.Status)
			}
		}
	}
	return counts, nil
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

func renderProbes(counts map[string]int, from, to time.Time) string {
	total := 0
	for _, n := range counts {
		total += n
	}
	if total == 0 {
		return ""
	}
	kinds := slices.Clone(probeKinds)
	slices.SortStableFunc(kinds, func(a, b probeKindRow) int { return cmp.Compare(counts[b.label], counts[a.label]) })

	day := func(t time.Time) string { return strings.ToLower(t.Format("Jan 2")) }
	lines := []string{fmt.Sprintf("what bots looked for on kurnaz.dev, %s to %s", day(from), day(to.AddDate(0, 0, -1))), ""}
	for _, k := range kinds {
		pct := float64(counts[k.label]) / float64(total) * 100
		lines = append(lines, fmt.Sprintf("%-15s  %s  %2.0f%%", k.label, renderBar(pct, 20), pct))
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
