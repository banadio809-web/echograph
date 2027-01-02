// EchoSpider controller daemon (Phase 0-2 slice).
// Go owns process/lab orchestration and event streaming; browser work is
// delegated to TypeScript Playwright workers, WordPress surface to the PHP
// introspection mu-plugin.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type Event struct {
	SchemaVersion string                 `json:"schema_version"`
	EventID       string                 `json:"event_id"`
	EventType     string                 `json:"event_type"`
	PluginSlug    string                 `json:"plugin_slug"`
	PluginVersion string                 `json:"plugin_version"`
	Role          string                 `json:"role"`
	ObservedAt    string                 `json:"observed_at"`
	Provenance    map[string]interface{} `json:"provenance"`
	Data          map[string]interface{} `json:"data"`
	Fingerprint   string                 `json:"fingerprint,omitempty"`
}

type IntrospectResponse struct {
	AjaxPriv   []string `json:"ajax_priv"`
	AjaxNopriv []string `json:"ajax_nopriv"`
	RestRoutes []struct {
		Route   string   `json:"route"`
		Methods []string `json:"methods"`
	} `json:"rest_routes"`
	Shortcodes []string                 `json:"shortcodes"`
	Blocks     []string                 `json:"blocks"`
	Cron       []map[string]interface{} `json:"cron"`
	Roles      map[string][]string      `json:"roles"`
}

var customRoleRE = regexp.MustCompile(`^custom:[a-z0-9][a-z0-9_-]{0,62}$`)

var standardRoles = map[string]bool{
	"anonymous": true, "subscriber": true, "contributor": true,
	"author": true, "editor": true, "administrator": true,
	"customer": true, "shop_manager": true,
}

func validRole(role string) bool {
	return standardRoles[role] || customRoleRE.MatchString(role)
}

func canonicalRole(role string) string {
	role = strings.ToLower(strings.TrimSpace(role))
	if standardRoles[role] {
		return role
	}
	return "custom:" + role
}

func validateSandboxURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return err
	}
	host := strings.ToLower(strings.Trim(parsed.Hostname(), "[]"))
	allowed := host == "localhost" || host == "127.0.0.1" || host == "::1" ||
		host == "wordpress" || host == "wp" || host == "db" || host == "mariadb" ||
		strings.HasSuffix(host, ".sandbox.local") || strings.HasSuffix(host, ".test")
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || !allowed ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("target must be an allowlisted local sandbox URL")
	}
	return nil
}

type Account struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func payloadHash(data map[string]interface{}) string {
	return sha256Hex(canonicalJSON(data))
}

func eventIdentityKey(e Event) string {
	source := ""
	if e.Provenance != nil {
		if s, ok := e.Provenance["source"].(string); ok {
			source = s
		}
	}
	parts := []string{e.PluginSlug, e.PluginVersion, e.Role, e.EventType,
		e.Fingerprint, payloadHash(e.Data), source}
	return strings.Join(parts, "\x00")
}

func mintEventID(plugin, version, role, eventType string, data map[string]interface{},
	provenance map[string]interface{}, fingerprint string, occurrence int) string {
	source := ""
	if provenance != nil {
		if s, ok := provenance["source"].(string); ok {
			source = s
		}
	}
	body := map[string]interface{}{
		"plugin_slug": plugin, "plugin_version": version, "role": role,
		"event_type": eventType, "fingerprint": fingerprint,
		"payload_hash": payloadHash(data), "source": source,
		"occurrence": occurrence,
	}
	return sha256Hex(canonicalJSON(body))[:24]
}

// canonicalJSON renders a value with recursively sorted map keys (matches
// Python contract.canonical_json and the TS worker stable stringify).
func canonicalJSON(v interface{}) string {
	switch value := v.(type) {
	case map[string]interface{}:
		keys := make([]string, 0, len(value))
		for k := range value {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, jsonString(k)+":"+canonicalJSON(value[k]))
		}
		return "{" + strings.Join(parts, ",") + "}"
	case []interface{}:
		parts := make([]string, 0, len(value))
		for _, item := range value {
			parts = append(parts, canonicalJSON(item))
		}
		return "[" + strings.Join(parts, ",") + "]"
	case nil:
		return "null"
	case string:
		return jsonString(value)
	case bool:
		if value {
			return "true"
		}
		return "false"
	case float64:
		return jsonNumber(value)
	default:
		raw, _ := json.Marshal(value)
		return string(raw)
	}
}

func jsonString(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}

func jsonNumber(f float64) string {
	raw, _ := json.Marshal(f)
	return string(raw)
}

// finalizeEventIDs assigns reproducible ids to a completed event slice.
// Occurrence indexes are derived by sorting on the identity key, so the ids
// do not depend on emission order or process restarts. seed counts events
// already present in a previous stream file (restart/append safety).
func finalizeEventIDs(events []Event, seed map[string]int) {
	counts := map[string]int{}
	for k, v := range seed {
		counts[k] = v
	}
	order := make([]int, len(events))
	for i := range events {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		return eventIdentityKey(events[order[a]]) < eventIdentityKey(events[order[b]])
	})
	for _, idx := range order {
		e := &events[idx]
		key := eventIdentityKey(*e)
		n := counts[key]
		e.EventID = mintEventID(e.PluginSlug, e.PluginVersion, e.Role,
			e.EventType, e.Data, e.Provenance, e.Fingerprint, n)
		counts[key] = n + 1
	}
}

// seedFromFile counts identity keys in an existing JSONL stream so appended
// events continue the occurrence sequence across restarts/processes.
func seedFromFile(path string) map[string]int {
	counts := map[string]int{}
	data, err := os.ReadFile(path)
	if err != nil {
		return counts
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var e Event
		if json.Unmarshal([]byte(line), &e) == nil {
			counts[eventIdentityKey(e)]++
		}
	}
	return counts
}

func makeEvent(plugin, version, role, eventType string, data map[string]interface{},
	provenance map[string]interface{}, fingerprint string) Event {
	return Event{
		SchemaVersion: "1.0.0",
		EventID:       "", // assigned by finalizeEventIDs on the completed stream
		EventType:     eventType,
		PluginSlug:    plugin,
		PluginVersion: version,
		Role:          role,
		ObservedAt:    time.Now().UTC().Format(time.RFC3339Nano),
		Provenance:    provenance,
		Data:          data,
		Fingerprint:   fingerprint,
	}
}

func introspect(baseURL, labToken, plugin, version string) ([]Event, error) {
	if err := validateSandboxURL(baseURL); err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 20 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	req, err := http.NewRequest(http.MethodGet,
		strings.TrimRight(baseURL, "/")+"/?rest_route=/echospider/v1/introspect", nil)
	if err != nil {
		return nil, err
	}
	if labToken != "" {
		req.Header.Set("X-Echospider-Lab-Token", labToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	const maxIntrospectionBytes = 1024 * 1024
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIntrospectionBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxIntrospectionBytes {
		return nil, fmt.Errorf("introspection response exceeds byte budget")
	}
	if resp.StatusCode != 200 {
		hint := ""
		if labToken == "" {
			hint = " (set --lab-token or ECHOSPIDER_LAB_TOKEN; the lab agent fails closed)"
		}
		return nil, fmt.Errorf("introspect HTTP %d%s: %s", resp.StatusCode, hint, string(body[:min(len(body), 200)]))
	}
	var data IntrospectResponse
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, err
	}
	var events []Event
	prov := func(handler string) map[string]interface{} {
		return map[string]interface{}{"source": "introspection_agent", "handler": handler}
	}
	for _, a := range data.AjaxPriv {
		events = append(events, makeEvent(plugin, version, "administrator",
			"surface.registered",
			map[string]interface{}{"surface": "ajax_priv", "action": a},
			prov("wp_ajax_"+a), ""))
	}
	for _, a := range data.AjaxNopriv {
		events = append(events, makeEvent(plugin, version, "anonymous",
			"surface.registered",
			map[string]interface{}{"surface": "ajax_nopriv", "action": a},
			prov("wp_ajax_nopriv_"+a), ""))
	}
	for _, r := range data.RestRoutes {
		events = append(events, makeEvent(plugin, version, "anonymous",
			"surface.registered",
			map[string]interface{}{"surface": "rest_route", "route": r.Route, "methods": r.Methods},
			prov(r.Route), ""))
	}
	for _, s := range data.Shortcodes {
		events = append(events, makeEvent(plugin, version, "anonymous",
			"surface.registered",
			map[string]interface{}{"surface": "shortcode", "name": s}, prov(s), ""))
	}
	for _, b := range data.Blocks {
		events = append(events, makeEvent(plugin, version, "anonymous",
			"surface.registered",
			map[string]interface{}{"surface": "block", "name": b}, prov(b), ""))
	}
	for _, c := range data.Cron {
		events = append(events, makeEvent(plugin, version, "anonymous",
			"surface.registered",
			map[string]interface{}{"surface": "cron", "hook": c["hook"], "schedule": c["schedule"]},
			prov(fmt.Sprint(c["hook"])), ""))
	}
	roleNames := make([]string, 0, len(data.Roles))
	for role := range data.Roles {
		roleNames = append(roleNames, role)
	}
	sort.Strings(roleNames)
	for _, role := range roleNames {
		canonical := canonicalRole(role)
		if !validRole(canonical) {
			continue
		}
		events = append(events, makeEvent(plugin, version, "administrator",
			"role.discovered",
			map[string]interface{}{"role": canonical,
				"capabilities": data.Roles[role]},
			prov("wp_roles:"+role), ""))
	}
	return events, nil
}

func labTokenFor(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return os.Getenv("ECHOSPIDER_LAB_TOKEN")
}

func writeJSONL(path string, events []Event) error {
	// Single ordering authority: ids are derived from the completed slice,
	// seeded with any events already in the target file (restart safety).
	seed := seedFromFile(path)
	finalizeEventIDs(events, seed)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	for _, e := range events {
		b, _ := json.Marshal(e)
		if _, err := w.WriteString(string(b) + "\n"); err != nil {
			return err
		}
	}
	return w.Flush()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func localRequestPath(raw string) bool {
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") ||
		strings.ContainsAny(raw, "\\\r\n\x00#") {
		return false
	}
	pathPart := strings.SplitN(raw, "?", 2)[0]
	for i := 0; i < 4; i++ {
		decoded, err := url.PathUnescape(pathPart)
		if err != nil {
			return false
		}
		if decoded == pathPart {
			break
		}
		pathPart = decoded
	}
	for _, part := range strings.Split(pathPart, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}

func frontierFromEvents(events []Event) []string {
	paths := []string{"/", "/wp-admin/profile.php"}
	seen := map[string]bool{"/": true, "/wp-admin/profile.php": true}
	for _, event := range events {
		if event.EventType != "surface.registered" ||
			event.Data["surface"] != "rest_route" {
			continue
		}
		methods := event.Data["methods"]
		getAllowed := false
		switch values := methods.(type) {
		case []string:
			for _, method := range values {
				if strings.EqualFold(method, "GET") {
					getAllowed = true
				}
			}
		case []interface{}:
			for _, value := range values {
				if strings.EqualFold(fmt.Sprint(value), "GET") {
					getAllowed = true
				}
			}
		}
		if !getAllowed {
			continue
		}
		route := strings.TrimSpace(fmt.Sprint(event.Data["route"]))
		if route == "" || route == "<nil>" {
			continue
		}
		path := route
		if !strings.HasPrefix(path, "/wp-json/") {
			path = "/wp-json" + path
		}
		if localRequestPath(path) && !seen[path] {
			seen[path] = true
			paths = append(paths, path)
		}
	}
	return paths
}

func runIntrospect(args []string) int {
	fs := flag.NewFlagSet("introspect", flag.ExitOnError)
	baseURL := fs.String("base-url", "http://localhost:8089", "WordPress lab base URL")
	labToken := fs.String("lab-token", "", "lab token for the introspection agent (or ECHOSPIDER_LAB_TOKEN env)")
	out := fs.String("out", "introspect.jsonl", "event output JSONL")
	fs.Parse(args)
	events, err := introspect(*baseURL, labTokenFor(*labToken), "unknown", "0.0.0")
	if err != nil {
		fmt.Fprintln(os.Stderr, "introspect error:", err)
		return 1
	}
	if err := writeJSONL(*out, events); err != nil {
		fmt.Fprintln(os.Stderr, "write error:", err)
		return 1
	}
	fmt.Printf("registered surface events: %d -> %s\n", len(events), *out)
	return 0
}

func runExplore(args []string) int {
	fs := flag.NewFlagSet("explore", flag.ExitOnError)
	baseURL := fs.String("base-url", "http://localhost:8089", "WordPress lab base URL")
	plugin := fs.String("plugin", "unknown", "plugin slug")
	version := fs.String("version", "0.0.0", "plugin version")
	rolesCSV := fs.String("roles", "anonymous,subscriber,contributor,author,editor,customer,shop_manager,administrator", "comma-separated roles")
	discoverRoles := fs.Bool("discover-roles", false, "include roles reported by local introspection")
	accountsPath := fs.String("accounts", "", "JSON map of role -> {username,password}")
	workerPath := fs.String("worker", "", "path to compiled TS worker (dist/worker.js)")
	nodeBin := fs.String("node", "node", "node binary")
	out := fs.String("out", "events.jsonl", "combined event output JSONL")
	outDir := fs.String("outdir", "", "directory for per-role outputs")
	path := fs.String("path", "/", "page path to crawl")
	budgetMs := fs.Int("budget-ms", 60000, "per-role crawl budget")
	labToken := fs.String("lab-token", "", "lab token for the introspection agent (or ECHOSPIDER_LAB_TOKEN env)")
	fs.Parse(args)
	if err := validateSandboxURL(*baseURL); err != nil {
		fmt.Fprintln(os.Stderr, "unsafe sandbox target:", err)
		return 2
	}
	if !localRequestPath(*path) {
		fmt.Fprintln(os.Stderr, "start path must be a local relative path")
		return 2
	}

	roles := make([]string, 0)
	seenRoles := make(map[string]bool)
	for _, role := range strings.Split(*rolesCSV, ",") {
		role = strings.TrimSpace(strings.ToLower(role))
		if role != "" && validRole(role) && !seenRoles[role] {
			roles = append(roles, role)
			seenRoles[role] = true
		}
	}
	accounts := map[string]Account{}
	if *accountsPath != "" {
		raw, err := os.ReadFile(*accountsPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "accounts read:", err)
			return 1
		}
		if err := json.Unmarshal(raw, &accounts); err != nil {
			fmt.Fprintln(os.Stderr, "accounts parse:", err)
			return 1
		}
	}
	if *outDir == "" {
		*outDir = filepath.Dir(*out)
	}
	_ = os.MkdirAll(*outDir, 0755)

	started := time.Now()
	all := make([]Event, 0, 64)
	// Introspection events (plugin identity is stamped from the explore request).
	if surfaced, err := introspect(*baseURL, labTokenFor(*labToken), *plugin, *version); err == nil {
		all = append(all, surfaced...)
	} else {
		fmt.Fprintln(os.Stderr, "introspect warning:", err)
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	if *discoverRoles {
		for _, event := range all {
			if event.EventType != "role.discovered" {
				continue
			}
			role, _ := event.Data["role"].(string)
			if role != "" && validRole(role) && !seenRoles[role] {
				roles = append(roles, role)
				seenRoles[role] = true
			}
		}
	}
	frontier := frontierFromEvents(all)
	if *workerPath == "" {
		fmt.Fprintln(os.Stderr, "explore requires --worker path to compiled JS worker")
		return 1
	}
	for _, role := range roles {
		if role == "" {
			continue
		}
		account, hasAccount := accounts[role]
		if !hasAccount && strings.HasPrefix(role, "custom:") {
			account, hasAccount = accounts[strings.TrimPrefix(role, "custom:")]
		}
		if role != "anonymous" && (!hasAccount || account.Username == "" || account.Password == "") {
			mu.Lock()
			all = append(all, makeEvent(*plugin, *version, role,
				"exploration.completed", map[string]interface{}{
					"status": "blocked_setup", "failure_code": "missing_role_account",
					"role": role,
				}, map[string]interface{}{"source": "daemon"}, ""))
			mu.Unlock()
			continue
		}
		roleFile := strings.ReplaceAll(role, ":", "_")
		roleOut := filepath.Join(*outDir, fmt.Sprintf("events_%s.jsonl", roleFile))
		frontierPath := filepath.Join(*outDir, fmt.Sprintf("frontier_%s.json", roleFile))
		frontierData, err := json.Marshal(frontier)
		if err != nil {
			fmt.Fprintln(os.Stderr, "frontier encode failed:", err)
			return 1
		}
		if err := os.WriteFile(frontierPath, frontierData, 0600); err != nil {
			fmt.Fprintf(os.Stderr, "frontier[%s] write failed: %v\n", role, err)
			return 1
		}
		wg.Add(1)
		go func(role string, account Account, roleOut string,
			frontierPath string) {
			defer wg.Done()
			cmdArgs := []string{*workerPath, "--base-url", *baseURL, "--role", role,
				"--plugin", *plugin, "--version", *version, "--out", roleOut,
				"--path", *path, "--budget-ms", fmt.Sprint(*budgetMs),
				"--frontier-file", frontierPath}
			// H3: credentials travel via env, never argv (argv is visible in
			// process listings on every OS). ECHOSPIDER_WORKER_PASSWORD is
			// read by the TS worker; username is not secret but rides along
			// for symmetry. Values are cleared from the child env after spawn
			// by the OS process exiting; the parent keeps them only in memory.
			workerEnv := os.Environ()
			if role != "anonymous" {
				workerEnv = append(workerEnv,
					"ECHOSPIDER_WORKER_USERNAME="+account.Username,
					"ECHOSPIDER_WORKER_PASSWORD="+account.Password)
			}
			// Workers self-bound by --budget-ms for crawling, but a hung browser
			// must not hang the whole explore: kill after budget + grace margin.
			workerCtx, cancel := context.WithTimeout(context.Background(),
				time.Duration(*budgetMs)*time.Millisecond+60*time.Second)
			defer cancel()
			cmd := exec.CommandContext(workerCtx, *nodeBin, cmdArgs...)
			cmd.Env = workerEnv
			outBytes, err := cmd.CombinedOutput()
			if workerCtx.Err() == context.DeadlineExceeded {
				fmt.Fprintf(os.Stderr, "worker[%s] killed after %dms budget + grace: %v\n", role, *budgetMs, err)
				mu.Lock()
				all = append(all, makeEvent(*plugin, *version, role,
					"exploration.completed", map[string]interface{}{
						"status": "failed", "failure_code": "worker_timeout",
						"error_excerpt": truncate(string(outBytes), 300),
					}, map[string]interface{}{"source": "daemon"}, ""))
				mu.Unlock()
				return
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "worker[%s] failed: %v: %s\n", role, err, string(outBytes))
				mu.Lock()
				all = append(all, makeEvent(*plugin, *version, role,
					"exploration.completed", map[string]interface{}{
						"status": "failed", "failure_code": "worker_failed",
						"error_excerpt": truncate(string(outBytes), 300),
					}, map[string]interface{}{"source": "daemon"}, ""))
				mu.Unlock()
				return
			}
			roleEvents, readErr := readJSONL(roleOut)
			mu.Lock()
			all = append(all, roleEvents...)
			if readErr != nil {
				all = append(all, makeEvent(*plugin, *version, role,
					"exploration.completed", map[string]interface{}{
						"status": "failed", "failure_code": "event_read_failed",
					}, map[string]interface{}{"source": "daemon"}, ""))
			}
			mu.Unlock()
			fmt.Printf("worker[%s]: %s", role, string(outBytes))
		}(role, account, roleOut, frontierPath)
	}
	wg.Wait()

	// Stable ordering for deterministic files.
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].EventType != all[j].EventType {
			return all[i].EventType < all[j].EventType
		}
		return all[i].EventID < all[j].EventID
	})
	all = append(all, makeEvent(*plugin, *version, "anonymous", "exploration.completed",
		map[string]interface{}{
			"roles": roles, "events": len(all),
			"duration_ms": time.Since(started).Milliseconds(),
		},
		map[string]interface{}{"source": "daemon"}, ""))
	if err := writeJSONL(*out, all); err != nil {
		fmt.Fprintln(os.Stderr, "write error:", err)
		return 1
	}
	fmt.Printf("explore complete: %d events -> %s\n", len(all), *out)
	return 0
}

func readJSONL(path string) ([]Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var events []Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			continue
		}
		events = append(events, e)
	}
	return events, sc.Err()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func runActivate(args []string) int {
	fs := flag.NewFlagSet("activate", flag.ExitOnError)
	container := fs.String("container", "eglab-wordpress-1", "WordPress lab container")
	zipPath := fs.String("plugin-zip", "", "plugin zip path on host")
	slug := fs.String("slug", "", "plugin slug")
	version := fs.String("version", "0.0.0", "plugin version")
	out := fs.String("out", "activation.jsonl", "event output JSONL")
	BestEffort := fs.Bool("already-active-continue", true, "treat already-active plugin as success")
	fs.Parse(args)
	if *zipPath == "" || *slug == "" {
		fmt.Fprintln(os.Stderr, "activate requires --plugin-zip and --slug")
		return 2
	}
	events := []Event{}
	success := false
	outputText := ""
	dest := "/tmp/echospider-plugin.zip"
	if outBytes, err := exec.Command("docker", "cp", *zipPath, *container+":"+dest).CombinedOutput(); err != nil {
		outputText = string(outBytes)
	} else {
		cmd := exec.Command("docker", "exec", *container, "wp", "plugin", "install", dest, "--activate", "--force", "--allow-root")
		b, err := cmd.CombinedOutput()
		outputText = string(b)
		lower := strings.ToLower(outputText)
		success = err == nil || (*BestEffort && strings.Contains(lower, "already active"))
		if strings.Contains(lower, "error:") && !strings.Contains(lower, "already") {
			success = false
		}
		if !success {
			act := exec.Command("docker", "exec", *container, "wp", "plugin", "activate", *slug, "--allow-root")
			ab, aerr := act.CombinedOutput()
			if aerr == nil {
				success = true
				outputText += "\n" + string(ab)
			}
		}
	}
	events = append(events, makeEvent(*slug, *version, "administrator", "plugin.activated",
		map[string]interface{}{"success": success, "output_excerpt": truncate(outputText, 600)},
		map[string]interface{}{"source": "lab_manager", "container": *container}, ""))
	if err := writeJSONL(*out, events); err != nil {
		fmt.Fprintln(os.Stderr, "write error:", err)
		return 1
	}
	fmt.Printf("activate: success=%v -> %s\n", success, *out)
	if !success {
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: echospider <activate|introspect|explore> [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "activate":
		os.Exit(runActivate(os.Args[2:]))
	case "introspect":
		os.Exit(runIntrospect(os.Args[2:]))
	case "explore":
		os.Exit(runExplore(os.Args[2:]))
	default:
		fmt.Fprintln(os.Stderr, "unknown command:", os.Args[1])
		os.Exit(2)
	}
}
