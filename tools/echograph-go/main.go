// echograph-go prototype scanner — parallel zip reading + scanning.
// Each goroutine handles one entire plugin (read zip → hash → analyze → merge),
// writes result to an indexed slot so output stays sorted by zip name.
package main

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const maxPHPBytes = 2_000_000

var skipDirs = []string{"/vendor/", "/node_modules/", "/tests/", "/test/", "/languages/"}

var (
	functionRe    = regexp.MustCompile(`(?m)\bfunction\s+([A-Za-z_]\w*)\s*\(`)
	hookRe        = regexp.MustCompile(`\b(?:add_action|add_filter)\s*\(\s*['"]([^'"]+)['"]`)
	restRe        = regexp.MustCompile(`\bregister_rest_route\s*\(\s*['"]([^'"]+)['"][^;]*?['"]([^'"]+)['"]`)
	sinkRe        = regexp.MustCompile(`\b(update_option|add_option|update_site_option|add_site_option|update_network_option|add_network_option)\s*\(`)
	sourceRe      = regexp.MustCompile(`\$_(?:POST|GET|REQUEST|COOKIE|FILES)\b`)
	nonceRe       = regexp.MustCompile(`\b(wp_create_nonce|wp_nonce_field|wp_nonce_url)\s*\(`)
	guardRe       = regexp.MustCompile(`\b(current_user_can|wp_verify_nonce|check_ajax_referer|check_admin_referer|hash_equals|is_user_logged_in)\s*\(`)
	nonceActionRe = regexp.MustCompile(`(?:wp_verify_nonce|check_ajax_referer|check_admin_referer|wp_create_nonce)\s*\([^)]*['"]([^'"]+)['"]`)
)

type SinkEvent struct {
	Function   string `json:"function,omitempty"`
	Sink       string `json:"sink"`
	Offset     int    `json:"offset"`
	GuardMask  string `json:"guard_mask,omitempty"`
	SourceMask string `json:"source_mask,omitempty"`
}

type FileSummary struct {
	Hash        string      `json:"hash"`
	Bytes       int         `json:"bytes"`
	Functions   []string    `json:"functions,omitempty"`
	Hooks       []string    `json:"hooks,omitempty"`
	Sinks       []SinkEvent `json:"sinks,omitempty"`
	Guards      []string    `json:"guards,omitempty"`
	NonceMints  []string    `json:"nonce_mints,omitempty"`
	Entrypoints []string    `json:"entrypoints,omitempty"`
	Candidates  int         `json:"candidates"`
}

// PluginFullSummary carries every function/hook/sink array for exact Python parity.
type PluginFullSummary struct {
	Slug          string      `json:"slug"`
	Zip           string      `json:"zip"`
	PHPFiles      int         `json:"php_files"`
	Bytes         int         `json:"bytes"`
	UniqueHashes  int         `json:"unique_hashes"`
	HashCacheHits int         `json:"hash_cache_hits"`
	Functions     []string    `json:"functions"`
	Hooks         []string    `json:"hooks"`
	Sinks         []SinkEvent `json:"sinks"`
	Nonces        []string    `json:"nonces"`
	Entrypoints   []string    `json:"entrypoints"`
	SinkEvents    int         `json:"sink_events"`
	Candidates    int         `json:"candidates"`
	ReadMS        float64     `json:"read_ms"`
	HashMS        float64     `json:"hash_ms"`
	ScanMS        float64     `json:"scan_ms"`
	TotalMS       float64     `json:"total_ms"`
}

type CorpusSummary struct {
	Plugins        int                `json:"plugins"`
	PHPFiles       int                `json:"php_files"`
	Bytes          int                `json:"bytes"`
	UniqueHashes   int                `json:"unique_hashes"`
	HashCacheHits  int                `json:"hash_cache_hits"`
	Candidates     int                `json:"candidates"`
	ReadMS         float64            `json:"read_ms"`
	HashMS         float64            `json:"hash_ms"`
	ScanMS         float64            `json:"scan_ms"`
	TotalMS        float64            `json:"total_ms"`
	WorkersUsed    int                `json:"concurrent_workers"`
	PluginsSummary []PluginFullSummary `json:"plugins_summary"`
}

func readZip(path string) (map[string][]byte, time.Duration, int, error) {
	start := time.Now()
	archive, err := zip.OpenReader(path)
	if err != nil {
		return nil, 0, 0, err
	}
	defer archive.Close()

	files := make(map[string][]byte)
	total := 0
	bufPool := &sync.Pool{New: func() interface{} { b := make([]byte, 32 * 1024); return &b }}

	for _, info := range archive.File {
		name := strings.ReplaceAll(info.Name, "\\", "/")
		lower := "/" + strings.ToLower(name)
		if !strings.HasSuffix(strings.ToLower(name), ".php") {
			continue
		}
		skip := false
		for _, d := range skipDirs {
			if strings.Contains(lower, d) {
				skip = true
				break
			}
		}
		if skip || info.UncompressedSize64 > maxPHPBytes {
			continue
		}
		rc, err := info.Open()
		if err != nil {
			continue
		}
		data := readAllBuffer(rc, bufPool)
		rc.Close()
		if len(data) > maxPHPBytes {
			continue
		}
		files[name] = data
		total += len(data)
	}
	return files, time.Since(start), total, nil
}

func readAllBuffer(r interface{ Read([]byte) (int, error) }, pool *sync.Pool) []byte {
	var out []byte
	pv := pool.Get().(*[]byte)
	buf := *pv
	for {
		n, err := r.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if err != nil {
			break
		}
	}
	pool.Put(pv)
	return out
}

func stripComments(src []byte) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	const (
		code = iota
		single
		double
		backtick
		lineComment
		blockComment
	)
	state := code
	for i := 0; i < len(out); i++ {
		c := out[i]
		switch state {
		case code:
			if c == '\'' {
				state = single
			} else if c == '"' {
				state = double
			} else if c == '`' {
				state = backtick
			} else if c == '/' && i+1 < len(out) && out[i+1] == '/' {
				out[i], out[i+1] = ' ', ' '
				i++
				state = lineComment
			} else if c == '#' {
				out[i] = ' '
				state = lineComment
			} else if c == '/' && i+1 < len(out) && out[i+1] == '*' {
				out[i], out[i+1] = ' ', ' '
				i++
				state = blockComment
			}
		case single:
			if c == '\\' {
				i++
			} else if c == '\'' {
				state = code
			}
		case double:
			if c == '\\' {
				i++
			} else if c == '"' {
				state = code
			}
		case backtick:
			if c == '`' {
				state = code
			}
		case lineComment:
			if c == '\n' {
				state = code
			} else {
				out[i] = ' '
			}
		case blockComment:
			if c == '*' && i+1 < len(out) && out[i+1] == '/' {
				out[i], out[i+1] = ' ', ' '
				i++
				state = code
			} else if c != '\n' {
				out[i] = ' '
			}
		}
	}
	return out
}

func matchBrace(src []byte, open int) int {
	depth := 0
	var quote byte
	for i := open; i < len(src); i++ {
		c := src[i]
		if quote != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func sortedUnique(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for v := range values {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func mergeArrays(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	for _, s := range a { seen[s] = true }
	out := make([]string, 0, len(a))
	for _, s := range a {
		out = append(out, s)
		seen[s] = true
	}
	for _, s := range b {
		if !seen[s] {
			out = append(out, s)
			seen[s] = true
		}
	}
	sort.Strings(out)
	return out
}

type bodyRange struct {
	name       string
	start, end int
}

func analyzeFile(data []byte) FileSummary {
	cleaned := stripComments(data)
	text := string(cleaned)
	summary := FileSummary{Bytes: len(data)}
	functions := map[string]bool{}
	hooks := map[string]bool{}
	guards := map[string]bool{}
	nonces := map[string]bool{}
	entrypoints := map[string]bool{}

	for _, m := range functionRe.FindAllStringSubmatch(text, -1) {
		functions[m[1]] = true
	}
	bodies := make([]bodyRange, 0)
	for _, idx := range functionRe.FindAllStringSubmatchIndex(text, -1) {
		name := text[idx[2]:idx[3]]
		brace := strings.IndexByte(text[idx[1]:], '{')
		if brace < 0 { continue }
		open := idx[1] + brace
		close := matchBrace(cleaned, open)
		if close > open {
			bodies = append(bodies, bodyRange{name: name, start: open, end: close})
		}
	}
	for _, m := range hookRe.FindAllStringSubmatch(text, -1) {
		hooks[m[1]] = true
		entrypoints["hook:"+m[1]] = true
	}
	for _, m := range restRe.FindAllStringSubmatch(text, -1) {
		entrypoints["rest:"+m[1]+m[2]] = true
	}
	for _, m := range nonceRe.FindAllStringSubmatch(text, -1) {
		nonces[m[1]] = true
	}
	for _, m := range nonceActionRe.FindAllStringSubmatch(text, -1) {
		nonces[m[1]] = true
	}
	for _, m := range guardRe.FindAllStringSubmatch(text, -1) {
		guards[m[1]] = true
	}
	for _, m := range sinkRe.FindAllStringSubmatchIndex(text, -1) {
		sinkName := text[m[2]:m[3]]
		fn := ""
		guardMask := map[string]bool{}
		for _, b := range bodies {
			if m[0] >= b.start && m[0] <= b.end {
				fn = b.name
				bodyGuards := guardRe.FindAllStringSubmatch(text[b.start:b.end], -1)
				for _, g := range bodyGuards {
					guardMask[g[1]] = true
				}
				break
			}
		}
		sourceMask := ""
		lo, hi := m[0]-500, m[1]+500
		if lo < 0 { lo = 0 }
		if hi > len(text) { hi = len(text) }
		if sourceRe.MatchString(text[lo:hi]) {
			sourceMask = "request"
		}
		summary.Sinks = append(summary.Sinks, SinkEvent{
			Function: fn, Sink: sinkName, Offset: m[0],
			GuardMask: strings.Join(sortedUnique(guardMask), ","), SourceMask: sourceMask,
		})
	}
	for _, b := range bodies {
		if sinkRe.MatchString(text[b.start:b.end]) {
			summary.Candidates++
		}
	}
	summary.Functions = sortedUnique(functions)
	summary.Hooks = sortedUnique(hooks)
	summary.Guards = sortedUnique(guards)
	summary.NonceMints = sortedUnique(nonces)
	summary.Entrypoints = sortedUnique(entrypoints)
	return summary
}

func slugFromZip(name string) string {
	base := strings.TrimSuffix(filepath.Base(name), ".zip")
	if idx := strings.Index(base, "."); idx > 0 { return base[:idx] }
	return base
}

func countCandidates(sinks []SinkEvent) int {
	collapsed := make(map[string]int)
	for _, s := range sinks {
		key := fmt.Sprintf("%s|%s|%s", s.Function, s.Sink, s.GuardMask)
		collapsed[key]++
	}
	return len(collapsed)
}

func main() {
	dir := flag.String("zips-dir", "", "directory of plugin zips")
	out := flag.String("out", "echograph-go-summary.json", "output JSON")
	limit := flag.Int("limit", 20, "maximum zips to scan")
	concurrency := flag.Int("concurrency", 4, "number of concurrent worker goroutines")
	flag.Parse()
	if *dir == "" {
		fmt.Fprintln(os.Stderr, "--zips-dir is required")
		os.Exit(2)
	}

	entries, err := os.ReadDir(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var zips []os.DirEntry
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".zip") {
			zips = append(zips, e)
		}
	}
	sort.Slice(zips, func(i, j int) bool { return zips[i].Name() < zips[j].Name() })
	if *limit > 0 && len(zips) > *limit {
		zips = zips[:*limit]
	}

	numWorkers := *concurrency
	if numWorkers < 1 { numWorkers = 1 }

	// Global hash cache — only written once per worker finishes a plugin
	var globalMu sync.Mutex // protects only the final merge step
	hashCache := make(map[string]FileSummary)

	// Pre-allocated result slots — one per zip index
	type slotResult struct { ok bool; ps PluginFullSummary }
	slots := make([]slotResult, len(zips))
	var slotsMu sync.Mutex

	// Index tracker for claiming jobs — also mutex-protected
	nextIdx := 0
	var nextMu sync.Mutex

	startAll := time.Now()

	// Launch workers: each goroutine pulls jobs until none left, writes to indexed slot
	var wg sync.WaitGroup
	wg.Add(numWorkers)
	for w := 0; w < numWorkers; w++ {
		go func() {
			defer wg.Done()
			for {
				// Claim next job index atomically
				nextMu.Lock()
				idx := nextIdx
				nextIdx++
				nextMu.Unlock()
				if idx >= len(zips) { return } // no more jobs

				e := zips[idx]
				zipPath := filepath.Join(*dir, e.Name())
				pluginStart := time.Now()

				// --- Phase 1: Read zip ---
				files, readDur, totalBytes, readErr := readZip(zipPath)
				readMS := float64(readDur.Microseconds()) / 1000.0

				if readErr != nil {
					slotsMu.Lock()
					slots[idx] = slotResult{ok: true, ps: PluginFullSummary{
						Slug:  slugFromZip(e.Name()),
						Zip:   e.Name(),
						ReadMS: readMS,
					}}
					slotsMu.Unlock()
					continue
				}

				// --- Phase 2: Scan & dedupe files ---
				scanStart := time.Now()
				allFuncs := make([]string, 0, 32)
				allHooks := make([]string, 0, 16)
				allSinks := make([]SinkEvent, 0, 16)
				allNonces := make([]string, 0, 16)
				allEntries := make([]string, 0, 16)
				pluginsCandidates := 0
				hashHits := 0

				// Per-worker local cache — no locks during scanning
				localCache := make(map[string]FileSummary)
				var pendingMerge []FileSummary

				for _, data := range files {
					sum := sha256.Sum256(data)
					hashStr := hex.EncodeToString(sum[:])

					if cached, ok := localCache[hashStr]; ok {
						hashHits++
						allFuncs = mergeArrays(allFuncs, cached.Functions)
						allHooks = mergeArrays(allHooks, cached.Hooks)
						allSinks = append(allSinks, cached.Sinks...)
						allNonces = mergeArrays(allNonces, cached.NonceMints)
						allEntries = mergeArrays(allEntries, cached.Entrypoints)
						pluginsCandidates += cached.Candidates
						continue
					}
					fs := analyzeFile(data)
					fs.Hash = hashStr
					localCache[hashStr] = fs
					pendingMerge = append(pendingMerge, fs)

					allFuncs = mergeArrays(allFuncs, fs.Functions)
					allHooks = mergeArrays(allHooks, fs.Hooks)
					allSinks = append(allSinks, fs.Sinks...)
					allNonces = mergeArrays(allNonces, fs.NonceMints)
					allEntries = mergeArrays(allEntries, fs.Entrypoints)
					pluginsCandidates += fs.Candidates
				}

				// Batch-merge local cache into global — single lock call per plugin
				globalMu.Lock()
				for _, fs := range pendingMerge {
					hashCache[fs.Hash] = fs
				}
				globalMu.Unlock()

				ps := PluginFullSummary{
					Slug:          slugFromZip(e.Name()),
					Zip:           e.Name(),
					PHPFiles:      len(files),
					Bytes:         totalBytes,
					Functions:     allFuncs,
					Hooks:         allHooks,
					Sinks:         allSinks,
					Nonces:        allNonces,
					Entrypoints:   allEntries,
					SinkEvents:    len(allSinks),
					Candidates:    pluginsCandidates,
					ReadMS:        readMS,
					HashMS:        float64(scanStart.Sub(pluginStart).Microseconds()) / 1000.0,
					ScanMS:        float64(time.Since(scanStart).Microseconds()) / 1000.0,
					TotalMS:       float64(time.Since(pluginStart).Microseconds()) / 1000.0,
					HashCacheHits: hashHits,
					UniqueHashes:  len(files) - hashHits,
				}

				slotsMu.Lock()
				slots[idx] = slotResult{ok: true, ps: ps}
				slotsMu.Unlock()
			}
		}()
	}

	wg.Wait()

	// Build corpus summary from sorted slots
	result := CorpusSummary{WorkersUsed: numWorkers}
	for _, sr := range slots {
		if !sr.ok { continue }
		ps := sr.ps
		result.Plugins++
		result.PHPFiles += ps.PHPFiles
		result.Bytes += ps.Bytes
		result.HashCacheHits += ps.HashCacheHits
		result.Candidates += ps.Candidates
		result.ReadMS += ps.ReadMS
		result.HashMS += ps.HashMS
		result.ScanMS += ps.ScanMS
		result.PluginsSummary = append(result.PluginsSummary, ps)
	}

	result.UniqueHashes = len(hashCache)
	result.TotalMS = float64(time.Since(startAll).Microseconds()) / 1000.0

	// Write JSON output
	outBytes, _ := json.MarshalIndent(result, "", "  ")
	if err := os.WriteFile(*out, outBytes, 0644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	fmt.Printf("plugins=%d php_files=%d bytes=%d unique_hashes=%d hash_hits=%d candidates=%d total_ms=%.1f workers=%d\n",
		result.Plugins, result.PHPFiles, result.Bytes, result.UniqueHashes,
		result.HashCacheHits, result.Candidates, result.TotalMS, result.WorkersUsed)
	fmt.Printf("wrote %s\n", *out)
}
