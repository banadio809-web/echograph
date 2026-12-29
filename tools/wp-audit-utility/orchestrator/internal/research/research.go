package research

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type Handler struct {
	Plugin             string `json:"plugin"`
	Author             string `json:"author,omitempty"`
	Route              string `json:"route,omitempty"`
	Action             string `json:"action,omitempty"`
	File               string `json:"file,omitempty"`
	Line               int    `json:"line,omitempty"`
	RequiredCapability string `json:"required_capability,omitempty"`
	NonceDominates     bool   `json:"nonce_dominates,omitempty"`
}
type Observation struct {
	Plugin string `json:"plugin"`
	Role   string `json:"role"`
	URL    string `json:"url,omitempty"`
	Kind   string `json:"kind"`
	Action string `json:"action,omitempty"`
	Route  string `json:"route,omitempty"`
	Nonce  string `json:"nonce,omitempty"`
	Source string `json:"source,omitempty"`
}
type Finding struct {
	System   string `json:"system"`
	Plugin   string `json:"plugin,omitempty"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Evidence string `json:"evidence"`
}

func readJSONLines[T any](path string) ([]T, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []T
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 4096), 8<<20)
	for n := 1; s.Scan(); n++ {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		var v T
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, n, err)
		}
		out = append(out, v)
	}
	return out, s.Err()
}
func writeJSON(path string, value any) error {
	b, e := json.MarshalIndent(value, "", "  ")
	if e != nil {
		return e
	}
	return os.WriteFile(path, append(b, '\n'), 0644)
}
func files(root string, accept func(string) bool) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			if p != root && (d.Name() == "vendor" || d.Name() == "node_modules" || d.Name() == ".git") {
				return filepath.SkipDir
			}
			return nil
		}
		if accept(p) {
			out = append(out, p)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}
func rel(root, path string) string { r, _ := filepath.Rel(root, path); return filepath.ToSlash(r) }

// JoinExposure connects browser-harvested requests/nonces to statically indexed handlers.
// A nonce seen by a role below the sink capability is reported as exposed evidence, not proof of exploitability.
func JoinExposure(handlers []Handler, observations []Observation) []Finding {
	var out []Finding
	for _, o := range observations {
		for _, h := range handlers {
			if h.Plugin != "" && o.Plugin != "" && h.Plugin != o.Plugin {
				continue
			}
			match := o.Action != "" && h.Action != "" && o.Action == h.Action || o.Route != "" && h.Route != "" && normalizeRoute(o.Route) == normalizeRoute(h.Route)
			if !match {
				continue
			}
			required := roleRank(h.RequiredCapability)
			observed := roleRank(o.Role)
			if o.Nonce != "" && required > observed {
				out = append(out, Finding{System: "rendered-exposure", Plugin: h.Plugin, File: h.File, Line: h.Line, Kind: "lower-role-visible-nonce", Severity: "review", Evidence: fmt.Sprintf("role=%s source=%s handler=%s capability=%s action=%s route=%s", o.Role, o.Source, h.RequiredCapability, h.RequiredCapability, h.Action, h.Route)})
			}
		}
	}
	return out
}
func normalizeRoute(s string) string { return strings.Trim(strings.ToLower(strings.TrimSpace(s)), "/") }
func roleRank(s string) int {
	switch strings.ToLower(s) {
	case "manage_options", "install_plugins", "activate_plugins", "edit_users", "promote_users", "delete_users", "administrator", "admin":
		return 6
	case "edit_others_posts", "publish_pages", "edit_pages", "delete_pages", "editor":
		return 4
	case "publish_posts", "upload_files", "author":
		return 3
	case "edit_posts", "delete_posts", "contributor":
		return 2
	case "unauth", "anonymous", "guest":
		return 0
	case "subscriber":
		return 1
	case "shop_manager":
		return 5
	default:
		return 0
	}
}

var securityPattern = regexp.MustCompile(`(?i)(current_user_can|check_ajax_referer|check_admin_referer|wp_verify_nonce|sanitize_|esc_|prepare\s*\(|permission_callback|allowed_classes|capability|nonce|security|vulnerab|exploit|fix|security)`)

// DiffSnapshots compares two extracted plugin versions and highlights security-relevant changed lines.
func DiffSnapshots(before, after, plugin string) ([]Finding, error) {
	oldFiles, e := files(before, func(p string) bool { return true })
	if e != nil {
		return nil, e
	}
	newFiles, e := files(after, func(p string) bool { return true })
	if e != nil {
		return nil, e
	}
	old := map[string][]byte{}
	for _, p := range oldFiles {
		b, er := os.ReadFile(p)
		if er != nil {
			return nil, er
		}
		old[rel(before, p)] = b
	}
	now := map[string][]byte{}
	for _, p := range newFiles {
		b, er := os.ReadFile(p)
		if er != nil {
			return nil, er
		}
		now[rel(after, p)] = b
	}
	keys := map[string]bool{}
	for k := range old {
		keys[k] = true
	}
	for k := range now {
		keys[k] = true
	}
	var out []Finding
	for k := range keys {
		if string(old[k]) == string(now[k]) {
			continue
		}
		var changed []string
		for _, line := range strings.Split(string(now[k]), "\n") {
			if securityPattern.MatchString(line) {
				changed = append(changed, strings.TrimSpace(line))
			}
		}
		if len(changed) > 0 {
			out = append(out, Finding{System: "update-diff", Plugin: plugin, File: k, Kind: "security-relevant-change", Severity: "review", Evidence: strings.Join(changed, " | ")})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].File < out[j].File })
	return out, nil
}

type CorpusPlugin struct {
	Slug    string `json:"slug"`
	Author  string `json:"author,omitempty"`
	Version string `json:"version,omitempty"`
	Dir     string `json:"dir"`
}
type CloneCluster struct {
	Fingerprint string   `json:"fingerprint"`
	Plugins     []string `json:"plugins"`
	Authors     []string `json:"authors,omitempty"`
	Files       []string `json:"files,omitempty"`
}

var tokenRE = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*|\d+|[^\s]`)

// CloneClusters fingerprints normalized token 5-grams across PHP and JS corpus files.
func CloneClusters(plugins []CorpusPlugin) ([]CloneCluster, error) {
	owners := map[string]map[string]bool{}
	authors := map[string]map[string]bool{}
	paths := map[string]map[string]bool{}
	for _, p := range plugins {
		fsx, e := files(p.Dir, func(x string) bool {
			ext := strings.ToLower(filepath.Ext(x))
			return ext == ".php" || ext == ".js" || ext == ".jsx" || ext == ".ts" || ext == ".tsx"
		})
		if e != nil {
			return nil, e
		}
		for _, f := range fsx {
			b, er := os.ReadFile(f)
			if er != nil {
				return nil, er
			}
			toks := tokenRE.FindAllString(string(b), -1)
			if len(toks) < 5 {
				continue
			}
			for i := 0; i+5 <= len(toks); i++ {
				gram := strings.Join(toks[i:i+5], " ")
				sum := sha256.Sum256([]byte(gram))
				key := hex.EncodeToString(sum[:8])
				if owners[key] == nil {
					owners[key] = map[string]bool{}
					authors[key] = map[string]bool{}
					paths[key] = map[string]bool{}
				}
				owners[key][p.Slug] = true
				if p.Author != "" {
					authors[key][p.Author] = true
				}
				paths[key][p.Slug+":"+rel(p.Dir, f)] = true
			}
		}
	}
	var out []CloneCluster
	for fp, ps := range owners {
		if len(ps) < 2 {
			continue
		}
		pl := keys(ps)
		au := keys(authors[fp])
		fl := keys(paths[fp])
		out = append(out, CloneCluster{Fingerprint: fp, Plugins: pl, Authors: au, Files: fl})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Fingerprint < out[j].Fingerprint })
	return out, nil
}
func keys(m map[string]bool) []string {
	a := make([]string, 0, len(m))
	for k := range m {
		a = append(a, k)
	}
	sort.Strings(a)
	return a
}

var sensitivePatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"order-data", regexp.MustCompile(`(?i)(wc_get_order|get_customer_order|order->get_(billing|shipping|total|payment|data)|shop_order)`)},
	{"user-email", regexp.MustCompile(`(?i)(user_email|billing_email|email\b|get_userdata|get_user_by)`)},
	{"credential-or-secret", regexp.MustCompile(`(?i)(api[_-]?key|access[_-]?token|client_secret|password|secret)`)},
	{"private-content", regexp.MustCompile(`(?i)(post_status.{0,20}private|private.{0,20}post|get_post\s*\(|get_posts\s*\()`)},
}
var outputPattern = regexp.MustCompile(`(?i)(return\s+|wp_send_json|rest_ensure_response|echo\s+|wp_die\s*\()`)

func ScanReadExposure(root, plugin string) ([]Finding, error) {
	fsx, e := files(root, func(p string) bool { return strings.EqualFold(filepath.Ext(p), ".php") })
	if e != nil {
		return nil, e
	}
	var out []Finding
	for _, f := range fsx {
		b, er := os.ReadFile(f)
		if er != nil {
			return nil, er
		}
		lines := strings.Split(string(b), "\n")
		for i, l := range lines {
			if !outputPattern.MatchString(l) {
				continue
			}
			lo := i - 8
			if lo < 0 {
				lo = 0
			}
			hi := i + 1
			if hi > len(lines) {
				hi = len(lines)
			}
			ctx := strings.Join(lines[lo:hi], " ")
			for _, p := range sensitivePatterns {
				if p.re.MatchString(ctx) {
					out = append(out, Finding{System: "read-exposure", Plugin: plugin, File: rel(root, f), Line: i + 1, Kind: p.name, Severity: "review", Evidence: strings.TrimSpace(l)})
					break
				}
			}
		}
	}
	return out, nil
}

var jsRules = []struct {
	name string
	re   *regexp.Regexp
}{
	{"dom-xss-sink", regexp.MustCompile(`(?i)(innerHTML\s*=|outerHTML\s*=|document\.write\s*\(|insertAdjacentHTML\s*\()`)},
	{"postmessage-origin-check", regexp.MustCompile(`(?i)(addEventListener\s*\(\s*['"]message|\.onmessage\s*=)`)},
	{"web-storage-token", regexp.MustCompile(`(?i)(localStorage|sessionStorage)\s*\.\s*setItem\s*\([^\n]*(token|nonce|secret|key|auth)`)},
	{"wp-ajax-or-rest-surface", regexp.MustCompile(`(?i)(admin-ajax\.php|wp\.apiFetch|apiFetch\s*\(|wp_localize_script|wp_add_inline_script)`)},
	{"message-origin-wildcard", regexp.MustCompile(`(?i)postMessage\s*\([^\n]*,\s*['"]\*['"]`)},
}

func ScanJavaScript(root, plugin string) ([]Finding, error) {
	fsx, e := files(root, func(p string) bool {
		switch strings.ToLower(filepath.Ext(p)) {
		case ".js", ".jsx", ".ts", ".tsx":
			return true
		}
		return false
	})
	if e != nil {
		return nil, e
	}
	var out []Finding
	for _, f := range fsx {
		b, er := os.ReadFile(f)
		if er != nil {
			return nil, er
		}
		for i, l := range strings.Split(string(b), "\n") {
			for _, r := range jsRules {
				if r.re.MatchString(l) {
					out = append(out, Finding{System: "javascript-surface", Plugin: plugin, File: rel(root, f), Line: i + 1, Kind: r.name, Severity: "review", Evidence: strings.TrimSpace(l)})
				}
			}
		}
	}
	return out, nil
}

// BusinessLogicSignals surfaces money/state transitions; custom JSON rules are needed to assert domain-specific invariants.
var logicPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"price-or-quantity-input", regexp.MustCompile(`(?i)(price|amount|quantity|qty|discount|coupon|refund|wallet|balance)`)},
	{"payment-or-order-transition", regexp.MustCompile(`(?i)(payment_complete|process_payment|woocommerce_order_status|refund|checkout|complete_order|mark_paid|transaction)`)},
	{"concurrency-or-idempotency", regexp.MustCompile(`(?i)(transaction|lock|mutex|atomic|idempot|compare_and_swap)`)},
}

func ScanBusinessLogic(root, plugin string) ([]Finding, error) {
	fsx, e := files(root, func(p string) bool {
		return strings.EqualFold(filepath.Ext(p), ".php") || strings.EqualFold(filepath.Ext(p), ".js")
	})
	if e != nil {
		return nil, e
	}
	var out []Finding
	for _, f := range fsx {
		b, er := os.ReadFile(f)
		if er != nil {
			return nil, er
		}
		for i, l := range strings.Split(string(b), "\n") {
			for _, r := range logicPatterns {
				if r.re.MatchString(l) {
					out = append(out, Finding{System: "business-logic", Plugin: plugin, File: rel(root, f), Line: i + 1, Kind: r.name, Severity: "signal", Evidence: strings.TrimSpace(l)})
				}
			}
		}
	}
	return out, nil
}

type StatePlan struct {
	Plugin          string   `json:"plugin"`
	Gate            string   `json:"gate"`
	File            string   `json:"file"`
	Line            int      `json:"line"`
	SuggestedStates []string `json:"suggested_states"`
}

var gateRE = regexp.MustCompile(`(?i)(class_exists\s*\(|function_exists\s*\(|defined\s*\(|did_action\s*\(|is_multisite\s*\(|get_option\s*\(|get_site_option\s*\()`)

func ExploreStatePlan(root, plugin string) ([]StatePlan, error) {
	fsx, e := files(root, func(p string) bool { return strings.EqualFold(filepath.Ext(p), ".php") })
	if e != nil {
		return nil, e
	}
	var out []StatePlan
	for _, f := range fsx {
		b, er := os.ReadFile(f)
		if er != nil {
			return nil, er
		}
		for i, l := range strings.Split(string(b), "\n") {
			if gateRE.MatchString(l) {
				states := []string{"default", "dependency-enabled", "setting-enabled", "multisite"}
				out = append(out, StatePlan{Plugin: plugin, Gate: strings.TrimSpace(l), File: rel(root, f), Line: i + 1, SuggestedStates: states})
			}
		}
	}
	return out, nil
}
