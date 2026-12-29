// Command research runs analysis modules over local snapshots and captured runtime evidence.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"wp-audit/orchestrator/internal/research"
)

func main() {
	mode := flag.String("mode", "", "exposure|diff|clones|read|js|logic|states")
	root := flag.String("root", "", "plugin directory")
	plugin := flag.String("plugin", "", "plugin slug")
	before := flag.String("before", "", "old extracted snapshot")
	after := flag.String("after", "", "new extracted snapshot")
	corpus := flag.String("corpus", "", "JSONL [{slug,author,version,dir}]")
	handlersPath := flag.String("handlers", "", "JSONL static handler inventory from engine output")
	observationsPath := flag.String("observations", "", "JSONL role crawl observations")
	out := flag.String("out", "", "optional JSON output path")
	flag.Parse()
	var result any
	var err error
	switch strings.ToLower(*mode) {
	case "exposure":
		if *handlersPath == "" || *observationsPath == "" {
			err = fmt.Errorf("exposure requires -handlers and -observations")
			break
		}
		var h []research.Handler
		var o []research.Observation
		h, err = readLines[research.Handler](*handlersPath)
		if err == nil {
			o, err = readLines[research.Observation](*observationsPath)
		}
		if err == nil {
			result = research.JoinExposure(h, o)
		}
	case "diff":
		if *before == "" || *after == "" {
			err = fmt.Errorf("diff requires -before and -after")
		} else {
			result, err = research.DiffSnapshots(*before, *after, *plugin)
		}
	case "clones":
		if *corpus == "" {
			err = fmt.Errorf("clones requires -corpus JSONL")
		} else {
			var p []research.CorpusPlugin
			p, err = readLines[research.CorpusPlugin](*corpus)
			if err == nil {
				result, err = research.CloneClusters(p)
			}
		}
	case "read":
		result, err = research.ScanReadExposure(*root, *plugin)
	case "js":
		result, err = research.ScanJavaScript(*root, *plugin)
	case "logic":
		result, err = research.ScanBusinessLogic(*root, *plugin)
	case "states":
		result, err = research.ExploreStatePlan(*root, *plugin)
	default:
		err = fmt.Errorf("choose -mode exposure|diff|clones|read|js|logic|states")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	b, e := json.MarshalIndent(result, "", "  ")
	if e != nil {
		fmt.Fprintln(os.Stderr, "error:", e)
		os.Exit(1)
	}
	b = append(b, '\n')
	if *out != "" {
		if e = os.WriteFile(*out, b, 0644); e != nil {
			fmt.Fprintln(os.Stderr, "error:", e)
			os.Exit(1)
		}
	} else {
		_, _ = os.Stdout.Write(b)
	}
}
func readLines[T any](path string) ([]T, error) {
	data, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	var out []T
	for n, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var v T
		if e = json.Unmarshal([]byte(line), &v); e != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, n+1, e)
		}
		out = append(out, v)
	}
	return out, nil
}
