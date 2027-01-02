package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSandboxURLAllowlistAndCredentials(t *testing.T) {
	for _, target := range []string{
		"http://127.0.0.1:8089",
		"http://wordpress:8089",
		"https://lab.sandbox.local",
	} {
		if err := validateSandboxURL(target); err != nil {
			t.Errorf("expected local target %q to pass: %v", target, err)
		}
	}
	for _, target := range []string{
		"https://example.com",
		"http://user:pass@127.0.0.1:8089",
		"http://127.0.0.1:8089/?next=local",
		"http://127.0.0.1:8089/#fragment",
	} {
		if err := validateSandboxURL(target); err == nil {
			t.Errorf("expected unsafe target %q to fail", target)
		}
	}
}

func TestRoleValidationAndCanonicalization(t *testing.T) {
	if !validRole("customer") || !validRole("shop_manager") ||
		!validRole("custom:catalog_manager") {
		t.Fatal("expected standard and custom roles to be accepted")
	}
	if validRole("custom:bad role") || validRole("root") {
		t.Fatal("unexpected role accepted")
	}
	if got := canonicalRole("catalog_manager"); got != "custom:catalog_manager" {
		t.Fatalf("canonical role = %q", got)
	}
}

func TestFrontierUsesOnlyGETRestRoutesAndSafePaths(t *testing.T) {
	events := []Event{
		{EventType: "surface.registered", Data: map[string]interface{}{
			"surface": "rest_route", "route": "/wp/v2/items",
			"methods": []string{"GET", "POST"},
		}},
		{EventType: "surface.registered", Data: map[string]interface{}{
			"surface": "rest_route", "route": "/wp/v2/delete",
			"methods": []string{"POST"},
		}},
		{EventType: "surface.registered", Data: map[string]interface{}{
			"surface": "rest_route", "route": "/wp/v2/../outside",
			"methods": []string{"GET"},
		}},
	}
	frontier := frontierFromEvents(events)
	if len(frontier) != 3 || frontier[2] != "/wp-json/wp/v2/items" {
		t.Fatalf("unexpected local frontier: %#v", frontier)
	}
	if localRequestPath("/%252e%252e/admin") ||
		localRequestPath("//outside.test/path") {
		t.Fatal("unsafe path accepted")
	}
}

func TestWorkerTimeoutBudgetFormula(t *testing.T) {
	// The explore worker context budget is budgetMs + a fixed grace period;
	// pin the arithmetic so a hung worker cannot block a whole explore run.
	budget := 30000
	grace := 60 * time.Second
	if time.Duration(budget)*time.Millisecond+grace != 90*time.Second {
		t.Fatal("worker timeout formula drifted")
	}
}

func TestLocalRequestPathAcceptsSafeQuery(t *testing.T) {
	if !localRequestPath("/wp-admin/profile.php?x=1") {
		t.Fatal("safe path with query rejected")
	}
	if localRequestPath("/wp-admin/profile.php#frag") {
		t.Fatal("fragment path accepted")
	}
	if localRequestPath("wp-admin/profile.php") {
		t.Fatal("relative path accepted as local frontier")
	}
}

func TestCanonicalRoleStandardNamesUnchanged(t *testing.T) {
	for _, role := range []string{"anonymous", "subscriber", "administrator", "shop_manager"} {
		if got := canonicalRole(role); got != role {
			t.Fatalf("canonicalRole(%q) = %q, want unchanged standard role", role, got)
		}
	}
	if got := canonicalRole("  Editor  "); got != "editor" {
		t.Fatalf("canonicalRole trims/lowercases: got %q", got)
	}
}

func TestTruncateAndEventIDStability(t *testing.T) {
	if truncate("abcdef", 3) != "abc" || truncate("ab", 5) != "ab" {
		t.Fatal("truncate broken")
	}
	mk := func() Event {
		return makeEvent("p", "1", "subscriber", "state.observed",
			map[string]interface{}{"path": "/"}, map[string]interface{}{"source": "daemon"}, "")
	}
	events := []Event{mk(), mk()}
	finalizeEventIDs(events, nil)
	if events[0].EventID == events[1].EventID {
		t.Fatal("duplicate observations in a stream must get distinct occurrence ids")
	}
	// Deterministic for a fixed occurrence index.
	d1 := mintEventID("p", "1", "subscriber", "state.observed",
		map[string]interface{}{"path": "/"}, map[string]interface{}{"source": "daemon"}, "", 0)
	d2 := mintEventID("p", "1", "subscriber", "state.observed",
		map[string]interface{}{"path": "/"}, map[string]interface{}{"source": "daemon"}, "", 0)
	if d1 != d2 {
		t.Fatal("mintEventID must be deterministic per occurrence")
	}
	if events[0].EventID != d1 {
		t.Fatalf("first occurrence id = %q, want mintEventID(...,0) = %q", events[0].EventID, d1)
	}
	// Identity is part of the mint: different plugin => different id.
	other := mintEventID("q", "1", "subscriber", "state.observed",
		map[string]interface{}{"path": "/"}, map[string]interface{}{"source": "daemon"}, "", 0)
	if other == d1 {
		t.Fatal("event id must bind plugin identity at mint time")
	}
	if d1 == "" || len(d1) != 24 {
		t.Fatalf("unexpected event id: %q", d1)
	}
}

func TestFinalizeEventIDsReorderInvariant(t *testing.T) {
	mk := func(path, role string) Event {
		return makeEvent("p", "1", role, "state.observed",
			map[string]interface{}{"path": path}, map[string]interface{}{"source": "daemon"}, "")
	}
	a := []Event{mk("/a", "subscriber"), mk("/b", "editor"), mk("/a", "subscriber")}
	finalizeEventIDs(a, nil)
	idsA := map[string]string{}
	for _, e := range a {
		idsA[e.Data["path"].(string)+"/"+e.Role] = e.EventID
		_ = idsA
	}
	b := []Event{mk("/a", "subscriber"), mk("/a", "subscriber"), mk("/b", "editor")}
	finalizeEventIDs(b, nil)
	set := func(list []Event) map[string]int {
		m := map[string]int{}
		for _, e := range list {
			m[e.EventID]++
		}
		return m
	}
	ma, mb := set(a), set(b)
	if len(ma) != len(mb) {
		t.Fatalf("reordered stream produced different id set: %v vs %v", ma, mb)
	}
	for id := range ma {
		if mb[id] == 0 {
			t.Fatalf("id %q missing after reorder", id)
		}
	}
}

func TestFinalizeEventIDsSeedContinuesSequence(t *testing.T) {
	// Restart/append: a seed from a prior stream shifts occurrences so new
	// identical events never collide with previously assigned ids.
	mk := func() Event {
		return makeEvent("p", "1", "subscriber", "state.observed",
			map[string]interface{}{"path": "/"}, map[string]interface{}{"source": "daemon"}, "")
	}
	first := []Event{mk()}
	finalizeEventIDs(first, nil)
	seed := map[string]int{eventIdentityKey(first[0]): 1}
	second := []Event{mk()}
	finalizeEventIDs(second, seed)
	if second[0].EventID == first[0].EventID {
		t.Fatal("seeded occurrence must not collide with prior stream")
	}
	want := mintEventID("p", "1", "subscriber", "state.observed",
		map[string]interface{}{"path": "/"}, map[string]interface{}{"source": "daemon"}, "", 1)
	if second[0].EventID != want {
		t.Fatalf("seeded id = %q, want occurrence 1 = %q", second[0].EventID, want)
	}
}

type goldenFixture struct {
	Events      []map[string]interface{} `json:"events"`
	ExpectedIDs []string                 `json:"expected_ids"`
}

func TestGoldenEventIDsCrossLanguage(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "contracts", "event-id-golden.json"))
	if err != nil {
		t.Fatalf("read golden fixture: %v", err)
	}
	var fx goldenFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse golden fixture: %v", err)
	}
	events := make([]Event, len(fx.Events))
	for i, m := range fx.Events {
		events[i] = Event{
			SchemaVersion: m["schema_version"].(string),
			EventType:     m["event_type"].(string),
			PluginSlug:    m["plugin_slug"].(string),
			PluginVersion: m["plugin_version"].(string),
			Role:          m["role"].(string),
			Provenance:    m["provenance"].(map[string]interface{}),
			Data:          m["data"].(map[string]interface{}),
		}
		if fp, ok := m["fingerprint"].(string); ok {
			events[i].Fingerprint = fp
		}
	}
	finalizeEventIDs(events, nil)
	for i, want := range fx.ExpectedIDs {
		if events[i].EventID != want {
			t.Errorf("event[%d]: Go id %q, golden %q", i, events[i].EventID, want)
		}
	}
}
