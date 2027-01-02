package model

type Job struct {
	Slug     string   `json:"slug"`
	Version  string   `json:"version,omitempty"`
	Dir      string   `json:"dir"`
	Installs int      `json:"active_installs,omitempty"`
	Index    int      `json:"index"`
	Tokens   []string `json:"tokens,omitempty"`
}

type ManifestEntry struct {
	Slug           string `json:"slug"`
	Version        string `json:"version,omitempty"`
	ActiveInstalls int    `json:"active_installs,omitempty"`
	ZipPath        string `json:"zip_path,omitempty"`
	Dir            string `json:"dir,omitempty"`
	SHA256         string `json:"sha256,omitempty"`
	LastUpdated    string `json:"last_updated,omitempty"`
}

type Metadata struct {
	Name            string `json:"name,omitempty"`
	Version         string `json:"version,omitempty"`
	TestedUpTo      string `json:"tested_up_to,omitempty"`
	RequiresAtLeast string `json:"requires_at_least,omitempty"`
	StableTag       string `json:"stable_tag,omitempty"`
}

type Entry struct {
	Kind     string                 `json:"kind"`
	Hook     string                 `json:"hook"`
	File     string                 `json:"file"`
	Line     int                    `json:"line"`
	Callback map[string]interface{} `json:"callback,omitempty"`
	// PermissionCallback preserves the PHP entry's permission_callback
	// (null or {type,name,class,method}); []interface{} for array callables.
	PermissionCallback interface{}            `json:"permission_callback,omitempty"`
	Methods            []string               `json:"methods,omitempty"`
	Route              string                 `json:"route,omitempty"`
	Extra              map[string]interface{} `json:"extra,omitempty"`
}

type Sink struct {
	Name string `json:"name"`
	File string `json:"file"`
	Line int    `json:"line"`
}

type GuardAnalysis struct {
	CapsDominating     []string `json:"caps_dominating"`
	MetaCapsDominating []string `json:"meta_caps_dominating"`
	MetaCapObjects     []string `json:"meta_cap_objects_dominating"`
	NonceDominating    bool     `json:"nonce_dominating"`
	RefererDominating  bool     `json:"referer_dominating"`
	LoggedInOnly       bool     `json:"logged_in_only"`
	Traps              []string `json:"traps"`
	Missing            []string `json:"missing"`
}

type CallGraphNode struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Function string `json:"function"`
}

type Finding struct {
	ID             string                 `json:"id"`
	Category       string                 `json:"category"`
	Title          string                 `json:"title"`
	Severity       string                 `json:"severity"`
	BountyTier     string                 `json:"bounty_tier"`
	Privilege      string                 `json:"privilege"`
	PrivilegeRank  int                    `json:"privilege_rank"`
	CVSSScore      float64                `json:"cvss_score"`
	CVSSVector     string                 `json:"cvss_vector"`
	Confidence     float64                `json:"confidence"`
	Entry          Entry                  `json:"entry"`
	Sink           Sink                   `json:"sink"`
	GuardAnalysis  GuardAnalysis          `json:"guard_analysis"`
	CallGraph      []CallGraphNode        `json:"call_graph"`
	CodeSlice      string                 `json:"code_slice"`
	Evidence       map[string]interface{} `json:"evidence,omitempty"`
	Routing        map[string]string      `json:"routing,omitempty"`
}

type EngineOutput struct {
	Plugin   map[string]interface{}   `json:"plugin"`
	Stats    map[string]interface{}   `json:"stats"`
	Findings []Finding                `json:"findings"`
	Handlers []map[string]interface{} `json:"handlers,omitempty"`
	Settings []map[string]interface{} `json:"settings_registrations,omitempty"`
}

type Result struct {
	Job    Job
	Output EngineOutput
	Err    string
}
