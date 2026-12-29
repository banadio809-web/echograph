package report

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"

	"wp-audit/orchestrator/internal/model"
)

// OutputFinding flattens plugin identity into the finding for NDJSON.
type OutputFinding struct {
	PluginSlug     string `json:"plugin_slug"`
	PluginVersion  string `json:"plugin_version,omitempty"`
	ActiveInstalls int    `json:"active_installs,omitempty"`
	model.Finding
}

func WriteNDJSON(path string, findings []OutputFinding) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()
	writer := bufio.NewWriter(file)
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	for _, finding := range findings {
		if err := encoder.Encode(finding); err != nil {
			return err
		}
	}
	return writer.Flush()
}

func WriteSummary(path string, summary map[string]interface{}) error {
	data, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	ShortDescription struct {
		Text string `json:"text"`
	} `json:"shortDescription"`
}

type sarifResult struct {
	RuleID  string `json:"ruleId"`
	Level   string `json:"level"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Locations []struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int `json:"startLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
	} `json:"locations"`
	PartialFingerprints map[string]string      `json:"partialFingerprints,omitempty"`
	Properties          map[string]interface{} `json:"properties,omitempty"`
}

func WriteSARIF(path string, findings []OutputFinding) error {
	rulesByID := map[string]sarifRule{}
	results := []sarifResult{}
	for _, finding := range findings {
		ruleID := strings.ReplaceAll(strings.ToLower(finding.Category), " ", "-")
		if _, ok := rulesByID[ruleID]; !ok {
			var rule sarifRule
			rule.ID = ruleID
			rule.Name = strings.ReplaceAll(finding.Category, " ", "")
			rule.ShortDescription.Text = finding.Category
			rulesByID[ruleID] = rule
		}
		var result sarifResult
		result.RuleID = ruleID
		switch finding.Severity {
		case "critical", "high":
			result.Level = "error"
		case "medium":
			result.Level = "warning"
		default:
			result.Level = "note"
		}
		result.Message.Text = finding.Title + " [" + finding.Privilege + " via " +
			finding.Entry.Kind + ":" + finding.Entry.Hook + "]"
		var location struct {
			PhysicalLocation struct {
				ArtifactLocation struct {
					URI string `json:"uri"`
				} `json:"artifactLocation"`
				Region struct {
					StartLine int `json:"startLine"`
				} `json:"region"`
			} `json:"physicalLocation"`
		}
		location.PhysicalLocation.ArtifactLocation.URI = finding.PluginSlug + "/" + finding.Sink.File
		location.PhysicalLocation.Region.StartLine = finding.Sink.Line
		result.Locations = append(result.Locations, location)
		result.PartialFingerprints = map[string]string{"findingId": finding.ID}
		result.Properties = map[string]interface{}{
			"plugin_slug":     finding.PluginSlug,
			"plugin_version":  finding.PluginVersion,
			"active_installs": finding.ActiveInstalls,
			"privilege":       finding.Privilege,
			"cvss_score":      finding.CVSSScore,
			"cvss_vector":     finding.CVSSVector,
			"confidence":      finding.Confidence,
			"entry":           finding.Entry,
			"guard_analysis":  finding.GuardAnalysis,
			"routing":         finding.Routing,
		}
		results = append(results, result)
	}
	rules := []sarifRule{}
	for _, rule := range rulesByID {
		rules = append(rules, rule)
	}
	log := sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:  "wp-audit",
				Rules: rules,
			}},
			Results: results,
		}},
	}
	data, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}
