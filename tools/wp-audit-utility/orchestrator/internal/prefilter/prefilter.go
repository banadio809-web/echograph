// Package prefilter is Tier 1: cheap byte-scan rejection and metadata
// extraction so the PHP AST engine only runs on plugins with a reachable
// entry-point surface.
package prefilter

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"wp-audit/orchestrator/internal/model"
)

var surfaceTokens = []string{
	"add_action", "add_filter", "add_shortcode",
	"register_rest_route", "register_block_type",
	"$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES",
	"php://input", "admin_post_", "wp_ajax_",
	"get_param", "get_json_params",
}

var (
	pluginNameRe    = regexp.MustCompile(`(?i)Plugin Name:\s*(.+)`)
	versionRe       = regexp.MustCompile(`(?im)^\s*\*?\s*Version:\s*(.+)$`)
	testedUpToRe    = regexp.MustCompile(`(?im)^Tested up to:\s*(.+)$`)
	requiresRe      = regexp.MustCompile(`(?im)^Requires at least:\s*(.+)$`)
	stableTagRe     = regexp.MustCompile(`(?im)^Stable tag:\s*(.+)$`)
)

// ScanPlugin returns metadata, surface tokens found, and whether the plugin
// has any entry-point surface worth AST analysis.
func ScanPlugin(root string) (model.Metadata, []string, bool) {
	var meta model.Metadata
	found := map[string]bool{}

	readme := filepath.Join(root, "readme.txt")
	if data, err := os.ReadFile(readme); err == nil {
		if m := testedUpToRe.FindSubmatch(data); m != nil {
			meta.TestedUpTo = strings.TrimSpace(string(m[1]))
		}
		if m := requiresRe.FindSubmatch(data); m != nil {
			meta.RequiresAtLeast = strings.TrimSpace(string(m[1]))
		}
		if m := stableTagRe.FindSubmatch(data); m != nil {
			meta.StableTag = strings.TrimSpace(string(m[1]))
		}
	}

	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case "vendor", "node_modules", ".git":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(strings.ToLower(d.Name()), ".php") {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 2_000_000 {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		for _, token := range surfaceTokens {
			if !found[token] && bytes.Contains(data, []byte(token)) {
				found[token] = true
			}
		}
		if filepath.Dir(path) == root && meta.Name == "" {
			head := data
			if len(head) > 8192 {
				head = head[:8192]
			}
			if m := pluginNameRe.FindSubmatch(head); m != nil {
				meta.Name = strings.TrimSpace(string(m[1]))
				if v := versionRe.FindSubmatch(head); v != nil {
					meta.Version = strings.TrimSpace(string(v[1]))
				}
			}
		}
		return nil
	})
	if meta.Version == "" {
		meta.Version = meta.StableTag
	}
	tokens := make([]string, 0, len(found))
	for _, token := range surfaceTokens {
		if found[token] {
			tokens = append(tokens, token)
		}
	}
	return meta, tokens, len(tokens) > 0
}

// ExtractZip safely extracts a plugin zip, rejecting zip-slip paths.
func ExtractZip(zipPath, dest string) error {
	reader, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer reader.Close()
	destClean := filepath.Clean(dest)
	for _, file := range reader.File {
		target := filepath.Join(destClean, file.Name)
		if target != destClean && !strings.HasPrefix(target, destClean+string(os.PathSeparator)) {
			return fmt.Errorf("unsafe zip path: %s", file.Name)
		}
		if file.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := file.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			rc.Close()
			return err
		}
		// LimitReader alone silently truncates oversized/corrupt entries —
		// a truncated extraction must be an ERROR, never a clean plugin.
		copied, copyErr := io.Copy(out, io.LimitReader(rc, 50<<20))
		if copyErr == nil && copied >= 50<<20 {
			_ = out.Close()
			rc.Close()
			return fmt.Errorf("zip entry %q exceeds 50MiB limit (truncated/corrupt?)", file.Name)
		}
		closeErr := out.Close()
		rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

// FindPluginRoot descends through single-directory wrappers common in
// wordpress.org zips (slug/slug.php inside an extraction folder).
func FindPluginRoot(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return dir
	}
	phpFiles := 0
	var dirs []string
	for _, entry := range entries {
		if entry.IsDir() {
			dirs = append(dirs, filepath.Join(dir, entry.Name()))
		} else if strings.HasSuffix(strings.ToLower(entry.Name()), ".php") {
			phpFiles++
		}
	}
	if phpFiles == 0 && len(dirs) == 1 {
		return FindPluginRoot(dirs[0])
	}
	return dir
}
