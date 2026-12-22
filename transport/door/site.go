// SPDX-License-Identifier: Apache-2.0

package door

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Site serves the decoy website: plain static files, GET and HEAD only, no
// directory listings. The files come from dir when it holds an index.html,
// otherwise from a small site generated from seed, so every server has its
// own pages and a server keeps the same pages across restarts.
type Site struct {
	files  http.Handler
	altSvc string
}

// NewSite builds the website handler. altSvc, when set, is sent as the
// Alt-Svc header (the TCP side advertises HTTP/3 on UDP 443 that way, as a
// real HTTP/3 site does).
func NewSite(dir string, seed []byte, altSvc string) (*Site, error) {
	var fsys fs.FS
	if dir != "" {
		if st, err := os.Stat(filepath.Join(dir, "index.html")); err == nil && st.Mode().IsRegular() {
			fsys = os.DirFS(dir)
		}
	}
	if fsys == nil {
		if len(seed) == 0 {
			return nil, errors.New("door: website needs a directory or a seed")
		}
		files, err := GenerateSite(seed, "")
		if err != nil {
			return nil, err
		}
		fsys = memFS{files: files, mod: seededTime(seed)}
	}
	return &Site{files: http.FileServerFS(indexOnlyFS{fsys}), altSvc: altSvc}, nil
}

func (s *Site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.altSvc != "" {
		w.Header().Set("Alt-Svc", s.altSvc)
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	s.files.ServeHTTP(w, r)
}

// SiteReadTimeout and SiteWriteTimeout bound one website request: reading
// it (headers and body), and writing its response.
const (
	SiteReadTimeout  = 60 * time.Second
	SiteWriteTimeout = 120 * time.Second
)

// NewSiteServer is the HTTP/1.1 and HTTP/2 server for decoy connections that
// arrive already decrypted. Its error log is discarded: probers are noise.
func NewSiteServer(h http.Handler) *http.Server {
	var p http.Protocols
	p.SetHTTP1(true)
	// Connections that negotiated h2 reach the server decrypted; it detects
	// the HTTP/2 preface itself.
	p.SetUnencryptedHTTP2(true)
	return &http.Server{
		Handler: h, Protocols: &p,
		ReadHeaderTimeout: 20 * time.Second, IdleTimeout: 75 * time.Second, MaxHeaderBytes: 32 << 10,
		// Visitors share a bounded set of slots with device handshakes, so
		// no request may hold one indefinitely: not a slow upload, and not
		// a client that stops reading its response.
		ReadTimeout: SiteReadTimeout, WriteTimeout: SiteWriteTimeout,
		ErrorLog: log.New(io.Discard, "", 0),
	}
}

// indexOnlyFS hides directories without an index.html, so the file server
// never lists a directory.
type indexOnlyFS struct{ fs.FS }

func (f indexOnlyFS) Open(name string) (fs.File, error) {
	file, err := f.FS.Open(name)
	if err != nil {
		return nil, err
	}
	st, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if st.IsDir() {
		idx, err := f.FS.Open(path.Join(name, "index.html"))
		if err != nil {
			_ = file.Close()
			return nil, fs.ErrNotExist
		}
		_ = idx.Close()
	}
	return file, nil
}

// WriteSite writes a generated website into dir (created 0755). It refuses
// to overwrite an existing index.html, so an operator's own site is kept.
func WriteSite(dir string, seed []byte, title string) error {
	if _, err := os.Stat(filepath.Join(dir, "index.html")); err == nil {
		return nil
	}
	files, err := GenerateSite(seed, title)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p := filepath.Join(dir, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, files[n], 0o644); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------- generator

// pick draws deterministic choices from a seed.
type pick struct {
	seed []byte
	n    uint64
}

func (p *pick) next() uint64 {
	h := sha256.Sum256(append(binary.BigEndian.AppendUint64(nil, p.n), p.seed...))
	p.n++
	return binary.BigEndian.Uint64(h[:8])
}
func (p *pick) intn(n int) int { return int(p.next() % uint64(n)) }
func (p *pick) one(list []string) string {
	return list[p.intn(len(list))]
}

// some returns k distinct items of list in a seeded order.
func (p *pick) some(list []string, k int) []string {
	idx := make([]int, len(list))
	for i := range idx {
		idx[i] = i
	}
	for i := len(idx) - 1; i > 0; i-- {
		j := p.intn(i + 1)
		idx[i], idx[j] = idx[j], idx[i]
	}
	out := make([]string, 0, k)
	for _, i := range idx[:min(k, len(idx))] {
		out = append(out, list[i])
	}
	return out
}

var (
	firstNames = []string{"Anna", "Ben", "Clara", "Daniel", "Elena", "Felix", "Greta", "Henrik", "Ines", "Jonas", "Katja", "Lukas", "Maren", "Nils", "Olga", "Paul", "Rosa", "Stefan", "Tara", "Viktor", "Alex", "Sam", "Mira", "Theo", "Julia", "Mateo", "Lea", "Oskar", "Nora", "Emil"}
	lastNames  = []string{"Novak", "Berg", "Lindqvist", "Moreau", "Kowalski", "Hart", "Ferreira", "Weiss", "Holm", "Rossi", "Brandt", "Okafor", "Silva", "Varga", "Keller", "Dahl", "Marsh", "Ito", "Fischer", "Costa", "Lund", "Byrne", "Nakamura", "Petrov", "Haas", "Quinn", "Sato", "Engel", "Reyes", "Wolff"}
	roles      = []string{"software developer", "systems engineer", "photographer", "designer", "data analyst", "backend developer", "network engineer", "researcher", "teacher", "freelance developer"}
	places     = []string{"Lisbon", "Berlin", "Toronto", "Melbourne", "Vienna", "Oslo", "Prague", "Seattle", "Utrecht", "Ljubljana", "Valencia", "Tallinn"}
	interests  = []string{"self-hosting", "film photography", "cycling", "home automation", "old synthesizers", "hiking", "bread baking", "chess", "small web projects", "gardening", "astronomy", "bouldering"}
	noteTitles = []string{
		"Moving my notes to plain text", "A quiet weekend with a Raspberry Pi", "What I learned from a year of journaling",
		"Backups I actually test", "Notes on a slow laptop", "Rebuilding this site, again", "A short trip and a long walk",
		"Keeping a small server tidy", "Reading list for the winter", "Why I still like static sites", "Fixing a squeaky bike",
		"Simple tools I keep using", "Learning to cook one dish properly", "Cleaning up old photos",
	}
	noteBodies = []string{
		"It started as a small experiment and turned into a habit. The setup is deliberately boring: a few folders, a text editor and a script that runs once a night.",
		"Nothing here is new, but writing it down helps me remember why I made each choice. Most of the work was removing things rather than adding them.",
		"The first attempt failed for a silly reason, which taught me more than the second attempt that worked. I keep a short checklist now.",
		"I spent more time reading than doing, which is probably the right ratio. The result is small, fast and easy to fix when something breaks.",
		"There is a lot of advice online about this. Most of it is good, some of it is overkill for one person. I picked the parts that fit my week.",
		"I will probably change my mind about some of this. For now it works, it is cheap, and I understand every piece of it.",
	}
	projectWords = []string{"Lantern", "Kestrel", "Pebble", "Juniper", "Harbor", "Quill", "Atlas", "Ember", "Willow", "Basalt", "Fern", "Orbit", "Cobalt", "Drift", "Marlin", "Tundra"}
	projectKinds = []string{"a small static site generator", "a tiny RSS reader", "a home inventory app", "a command-line notes tool", "a recipe organizer", "a photo gallery for the web", "a simple uptime checker", "a bookmark manager"}
	taglines     = []string{"Small, fast and easy to host.", "Built for people who like simple tools.", "No accounts, no tracking, just files.", "Runs anywhere, stays out of the way."}
	palettes     = [][3]string{{"#fdfcf9", "#222222", "#8a4b2a"}, {"#ffffff", "#1d2733", "#2f6db5"}, {"#f6f7f2", "#2b2b2b", "#4c7a43"}, {"#faf8ff", "#2a2438", "#6b4fa3"}, {"#fffdf7", "#262320", "#b0552c"}, {"#f4f6f8", "#1f2328", "#0f766e"}}
	fonts        = []string{
		`Georgia, "Times New Roman", serif`, `-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif`,
		`"Helvetica Neue", Arial, sans-serif`, `Charter, "Bitstream Charter", Cambria, serif`, `system-ui, sans-serif`,
	}
)

func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.TrimSuffix(b.String(), "-")
}

func page(title, css, body string) []byte {
	return fmt.Appendf(nil, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s</title>
<style>
%s
</style>
</head>
<body>
%s
</body>
</html>
`, html.EscapeString(title), css, body)
}

// GenerateSite makes a small website from seed: a personal page with a few
// notes, a page for a hobby project, or a "being rebuilt" page. title, when
// set, names the site (for example the operator's domain).
func GenerateSite(seed []byte, title string) (map[string][]byte, error) {
	if len(seed) == 0 {
		return nil, errors.New("door: site seed required")
	}
	p := &pick{seed: seed}
	pal := palettes[p.intn(len(palettes))]
	width := 34 + p.intn(14)
	css := fmt.Sprintf(`body{margin:0;background:%s;color:%s;font-family:%s;line-height:1.6}
main{max-width:%drem;margin:0 auto;padding:3rem 1.25rem}
a{color:%s}
h1{font-size:%.1frem;margin:0 0 .5rem}
h2{font-size:1.2rem;margin-top:2.5rem}
ul{padding-left:1.1rem}
li{margin:.35rem 0}
small,footer{color:#777}
footer{margin-top:3rem;font-size:.9rem}`, pal[0], pal[1], p.one(fonts), width, pal[2], 1.8+float64(p.intn(6))/10)
	year := time.Now().Year()
	files := map[string][]byte{"robots.txt": []byte("User-agent: *\nDisallow:\n")}
	switch p.intn(3) {
	case 0: // personal page with notes
		name := p.one(firstNames) + " " + p.one(lastNames)
		if title == "" {
			title = name
		}
		bio := fmt.Sprintf("I'm a %s based in %s. I write here now and then about %s, %s and whatever else I'm working on.",
			p.one(roles), p.one(places), p.one(interests), p.one(interests))
		var items strings.Builder
		day := time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, -p.intn(300))
		for _, t := range p.some(noteTitles, 3+p.intn(3)) {
			s := slug(t)
			when := day.Format("2 January 2006")
			fmt.Fprintf(&items, "<li><a href=\"/notes/%s.html\">%s</a> <small>%s</small></li>\n", s, html.EscapeString(t), when)
			bodyText := strings.Join(p.some(noteBodies, 2+p.intn(2)), "</p>\n<p>")
			files["notes/"+s+".html"] = page(t+" – "+title, css, fmt.Sprintf("<main>\n<p><a href=\"/\">%s</a></p>\n<h1>%s</h1>\n<p><small>%s</small></p>\n<p>%s</p>\n</main>",
				html.EscapeString(title), html.EscapeString(t), when, bodyText))
			day = day.AddDate(0, 0, -(9 + p.intn(50)))
		}
		files["index.html"] = page(title, css, fmt.Sprintf("<main>\n<h1>%s</h1>\n<p>%s</p>\n<h2>Notes</h2>\n<ul>\n%s</ul>\n<footer>&copy; %d %s</footer>\n</main>",
			html.EscapeString(title), html.EscapeString(bio), items.String(), year, html.EscapeString(name)))
	case 1: // hobby project
		proj := p.one(projectWords)
		if title == "" {
			title = proj
		}
		kind := p.one(projectKinds)
		var feats strings.Builder
		for _, f := range p.some([]string{"Plain files you can read and back up", "Works offline", "Starts in well under a second", "One small binary, no database to run", "Keyboard friendly", "Light and dark themes", "Imports from the usual formats"}, 3+p.intn(2)) {
			fmt.Fprintf(&feats, "<li>%s</li>\n", f)
		}
		files["index.html"] = page(title+" – "+kind, css, fmt.Sprintf("<main>\n<h1>%s</h1>\n<p>%s is %s. %s</p>\n<h2>Features</h2>\n<ul>\n%s</ul>\n<h2>Status</h2>\n<p>Version %d.%d is in daily use. Releases and documentation will be published here.</p>\n<footer>&copy; %d %s</footer>\n</main>",
			html.EscapeString(title), html.EscapeString(proj), kind, p.one(taglines), feats.String(), p.intn(2), 1+p.intn(9), year, html.EscapeString(title)))
	default: // being rebuilt
		if title == "" {
			title = p.one(firstNames) + " " + p.one(lastNames)
		}
		files["index.html"] = page(title, css, fmt.Sprintf("<main>\n<h1>%s</h1>\n<p>This site is being rebuilt. The old pages are gone for now; new ones will appear here over the next few weeks.</p>\n<p>Thanks for stopping by.</p>\n<footer>&copy; %d</footer>\n</main>",
			html.EscapeString(title), year))
	}
	return files, nil
}

// memFS serves generated files from memory, all dated to a seeded moment
// in the past (as if uploaded then), so no two servers share a date.
type memFS struct {
	files map[string][]byte
	mod   time.Time
}

func seededTime(seed []byte) time.Time {
	p := &pick{seed: append([]byte("mtime"), seed...)}
	return time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -(20 + p.intn(400))).Add(time.Duration(p.intn(86400)) * time.Second)
}

func (m memFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, fs.ErrNotExist
	}
	if b, ok := m.files[name]; ok {
		return &memFile{r: bytes.NewReader(b), info: memInfo{name: path.Base(name), size: int64(len(b)), mod: m.mod}}, nil
	}
	prefix := name + "/"
	if name == "." {
		prefix = ""
	}
	for k := range m.files {
		if strings.HasPrefix(k, prefix) {
			return &memFile{r: bytes.NewReader(nil), info: memInfo{name: path.Base(name), dir: true, mod: m.mod}}, nil
		}
	}
	return nil, fs.ErrNotExist
}

type memInfo struct {
	name string
	size int64
	dir  bool
	mod  time.Time
}

func (i memInfo) Name() string       { return i.name }
func (i memInfo) Size() int64        { return i.size }
func (i memInfo) ModTime() time.Time { return i.mod }
func (i memInfo) IsDir() bool        { return i.dir }
func (i memInfo) Sys() any           { return nil }
func (i memInfo) Mode() fs.FileMode {
	if i.dir {
		return fs.ModeDir | 0o755
	}
	return 0o644
}

type memFile struct {
	r    *bytes.Reader
	info memInfo
}

func (f *memFile) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f *memFile) Read(b []byte) (int, error) { return f.r.Read(b) }
func (f *memFile) Seek(o int64, w int) (int64, error) {
	return f.r.Seek(o, w)
}
func (f *memFile) Close() error { return nil }
func (f *memFile) ReadDir(int) ([]fs.DirEntry, error) {
	return nil, fs.ErrPermission
}
