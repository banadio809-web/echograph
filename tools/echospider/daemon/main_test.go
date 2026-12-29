package main

import "testing"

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
