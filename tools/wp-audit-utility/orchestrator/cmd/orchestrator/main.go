// Command orchestrator is Tier 1: ingest a manifest of plugins, pre-filter
// by entry-point surface and install band, dispatch survivors to persistent
// PHP engine workers, and emit NDJSON + SARIF + summary ranked by expected
// value (CVSS first, then install count).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"wp-audit/orchestrator/internal/model"
	"wp-audit/orchestrator/internal/prefilter"
	"wp-audit/orchestrator/internal/report"
	"wp-audit/orchestrator/internal/worker"
)

type candidate struct {
	Slug     string
	Version  string
	Dir      string
	ZipPath  string
	Installs int
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	manifestPath := flag.String("manifest", "", "JSONL manifest: {slug, version, active_installs, zip_path|dir}")
	inputPath := flag.String("input", "", "single plugin directory or .zip")
	workers := flag.Int("workers", 4, "parallel PHP engine workers")
	phpBin := flag.String("php", "php", "PHP binary")
	enginePath := flag.String("engine", "../php-engine/bin/analyze.php", "path to php-engine/bin/analyze.php")
	outPath := flag.String("out", "findings.ndjson", "NDJSON findings output")
	sarifPath := flag.String("sarif", "findings.sarif", "SARIF output (empty to skip)")
	summaryPath := flag.String("summary", "summary.json", "summary JSON output (empty to skip)")
	minInstalls := flag.Int("min-installs", 0, "minimum active installs (0 = no minimum)")
	maxInstalls := flag.Int("max-installs", 0, "maximum active installs (0 = no maximum)")
	includeOOS := flag.Bool("include-oos", false, "include INFO/out-of-scope findings")
	timeout := flag.Duration("timeout", 30*time.Second, "per-plugin engine timeout")
	flag.Parse()

	candidates, err := loadCandidates(*manifestPath, *inputPath)
	if err != nil {
		return err
	}

	var tempDirs []string
	defer func() {
		for _, dir := range tempDirs {
			_ = os.RemoveAll(dir)
		}
	}()

	var jobs []model.Job
	skipped := []map[string]interface{}{}
	for _, cand := range candidates {
		if cand.Installs > 0 {
			if *minInstalls > 0 && cand.Installs < *minInstalls {
				skipped = append(skipped, map[string]interface{}{"slug": cand.Slug, "reason": "below_min_installs", "active_installs": cand.Installs})
				continue
			}
			if *maxInstalls > 0 && cand.Installs > *maxInstalls {
				skipped = append(skipped, map[string]interface{}{"slug": cand.Slug, "reason": "above_max_installs", "active_installs": cand.Installs})
				continue
			}
		}
		dir := cand.Dir
		if cand.ZipPath != "" {
			tempDir, err := os.MkdirTemp("", "wp-audit-*")
			if err != nil {
				return err
			}
			tempDirs = append(tempDirs, tempDir)
			if err := prefilter.ExtractZip(cand.ZipPath, tempDir); err != nil {
				skipped = append(skipped, map[string]interface{}{"slug": cand.Slug, "reason": "unzip_failed", "error": err.Error()})
				continue
			}
			dir = tempDir
		}
		if dir == "" {
			skipped = append(skipped, map[string]interface{}{"slug": cand.Slug, "reason": "no_dir_or_zip"})
			continue
		}
		dir = prefilter.FindPluginRoot(dir)
		meta, tokens, surface := prefilter.ScanPlugin(dir)
		if !surface {
			skipped = append(skipped, map[string]interface{}{"slug": cand.Slug, "reason": "no_entry_surface"})
			continue
		}
		slug := cand.Slug
		if slug == "" {
			slug = filepath.Base(dir)
		}
		version := cand.Version
		if version == "" {
			version = meta.Version
		}
		jobs = append(jobs, model.Job{
			Slug:     slug,
			Version:  version,
			Dir:      dir,
			Installs: cand.Installs,
			Index:    len(jobs),
			Tokens:   tokens,
		})
	}

	pool := &worker.Pool{
		PHPBin:     *phpBin,
		Engine:     *enginePath,
		Workers:    *workers,
		Timeout:    *timeout,
		IncludeOOS: *includeOOS,
	}
	results := pool.Run(jobs)

	findings := []report.OutputFinding{}
	errors := []map[string]interface{}{}
	byCategory := map[string]int{}
	byPrivilege := map[string]int{}
	for _, result := range results {
		if result.Err != "" {
			errors = append(errors, map[string]interface{}{"slug": result.Job.Slug, "error": result.Err})
			continue
		}
		for _, finding := range result.Output.Findings {
			findings = append(findings, report.OutputFinding{
				PluginSlug:     result.Job.Slug,
				PluginVersion:  result.Job.Version,
				ActiveInstalls: result.Job.Installs,
				Finding:        finding,
			})
			byCategory[finding.Category]++
			byPrivilege[finding.Privilege]++
		}
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].CVSSScore != findings[j].CVSSScore {
			return findings[i].CVSSScore > findings[j].CVSSScore
		}
		if findings[i].ActiveInstalls != findings[j].ActiveInstalls {
			return findings[i].ActiveInstalls > findings[j].ActiveInstalls
		}
		return findings[i].Confidence > findings[j].Confidence
	})

	if err := report.WriteNDJSON(*outPath, findings); err != nil {
		return err
	}
	if *sarifPath != "" {
		if err := report.WriteSARIF(*sarifPath, findings); err != nil {
			return err
		}
	}
	top := []map[string]interface{}{}
	for i, finding := range findings {
		if i >= 20 {
			break
		}
		top = append(top, map[string]interface{}{
			"plugin_slug":     finding.PluginSlug,
			"active_installs": finding.ActiveInstalls,
			"category":        finding.Category,
			"privilege":       finding.Privilege,
			"cvss_score":      finding.CVSSScore,
			"title":           finding.Title,
			"sink":            finding.Sink.File + ":" + fmt.Sprint(finding.Sink.Line),
		})
	}
	summary := map[string]interface{}{
		"candidates":    len(candidates),
		"jobs":          len(jobs),
		"skipped":       skipped,
		"errors":        errors,
		"findings":      len(findings),
		"by_category":   byCategory,
		"by_privilege":  byPrivilege,
		"top_findings":  top,
		"out":           *outPath,
		"sarif":         *sarifPath,
	}
	if *summaryPath != "" {
		if err := report.WriteSummary(*summaryPath, summary); err != nil {
			return err
		}
	}
	encoded, _ := json.MarshalIndent(summary, "", "  ")
	fmt.Println(string(encoded))
	return nil
}

func loadCandidates(manifestPath, inputPath string) ([]candidate, error) {
	if manifestPath != "" {
		data, err := os.ReadFile(manifestPath)
		if err != nil {
			return nil, err
		}
		var candidates []candidate
		for lineNo, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var entry model.ManifestEntry
			if err := json.Unmarshal([]byte(line), &entry); err != nil {
				return nil, fmt.Errorf("manifest line %d: %w", lineNo+1, err)
			}
			candidates = append(candidates, candidate{
				Slug:     entry.Slug,
				Version:  entry.Version,
				Dir:      entry.Dir,
				ZipPath:  entry.ZipPath,
				Installs: entry.ActiveInstalls,
			})
		}
		return candidates, nil
	}
	if inputPath != "" {
		base := filepath.Base(inputPath)
		slug := strings.TrimSuffix(base, filepath.Ext(base))
		if strings.HasSuffix(strings.ToLower(inputPath), ".zip") {
			return []candidate{{Slug: slug, ZipPath: inputPath}}, nil
		}
		return []candidate{{Slug: slug, Dir: inputPath}}, nil
	}
	return nil, fmt.Errorf("usage: orchestrator -manifest plugins.jsonl | -input plugin-dir-or-zip [-workers 8] [-min-installs 1000] [-max-installs 500000]")
}
