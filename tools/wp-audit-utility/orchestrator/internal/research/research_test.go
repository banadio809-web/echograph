package research

import (
	"os"
	"path/filepath"
	"testing"
)

func TestJoinExposureFindsLowerRoleNonce(t *testing.T) {
	h := []Handler{{Plugin: "demo", Action: "save_settings", RequiredCapability: "manage_options", File: "plugin.php", Line: 12}}
	o := []Observation{{Plugin: "demo", Role: "subscriber", Kind: "form", Action: "save_settings", Nonce: "abc", Source: "hidden input"}}
	got := JoinExposure(h, o)
	if len(got) != 1 || got[0].Kind != "lower-role-visible-nonce" {
		t.Fatalf("unexpected result: %#v", got)
	}
}
func TestDiffSnapshotsFlagsSecurityLineChanges(t *testing.T) {
	base := t.TempDir()
	old := filepath.Join(base, "old")
	now := filepath.Join(base, "new")
	if e := os.MkdirAll(old, 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.MkdirAll(now, 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(old, "plugin.php"), []byte("<?php\nupdate_option('x', $v);\n"), 0644); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(now, "plugin.php"), []byte("<?php\nif (!current_user_can('manage_options')) return;\nupdate_option('x', $v);\n"), 0644); e != nil {
		t.Fatal(e)
	}
	got, e := DiffSnapshots(old, now, "demo")
	if e != nil {
		t.Fatal(e)
	}
	if len(got) != 1 {
		t.Fatalf("want changed security signal, got %#v", got)
	}
}
func TestCloneClusterAcrossPlugins(t *testing.T) {
	base := t.TempDir()
	dirs := []string{filepath.Join(base, "one"), filepath.Join(base, "two")}
	src := "function shared_sample($request) { return update_option('sample_key', $request); }"
	for _, d := range dirs {
		if e := os.MkdirAll(d, 0755); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(d, "shared.php"), []byte(src), 0644); e != nil {
			t.Fatal(e)
		}
	}
	got, e := CloneClusters([]CorpusPlugin{{Slug: "one", Author: "same", Dir: dirs[0]}, {Slug: "two", Author: "same", Dir: dirs[1]}})
	if e != nil {
		t.Fatal(e)
	}
	if len(got) == 0 {
		t.Fatal("expected shared-code fingerprint cluster")
	}
}
func TestJSAndStateScans(t *testing.T) {
	d := t.TempDir()
	if e := os.WriteFile(filepath.Join(d, "app.js"), []byte("target.innerHTML = location.hash;\nwindow.addEventListener('message', receive);\nlocalStorage.setItem('auth_token', token);\n"), 0644); e != nil {
		t.Fatal(e)
	}
	findings, e := ScanJavaScript(d, "demo")
	if e != nil {
		t.Fatal(e)
	}
	if len(findings) < 3 {
		t.Fatalf("expected JS surface findings, got %#v", findings)
	}
	if e = os.WriteFile(filepath.Join(d, "plugin.php"), []byte("if (class_exists('WooCommerce')) { add_action('init', 'x'); }"), 0644); e != nil {
		t.Fatal(e)
	}
	states, e := ExploreStatePlan(d, "demo")
	if e != nil {
		t.Fatal(e)
	}
	if len(states) == 0 {
		t.Fatal("expected state exploration plan")
	}
}
func TestReadExposureAndBusinessLogicSignals(t *testing.T) {
	d := t.TempDir()
	code := "<?php\n$email = $order->get_billing_email();\nreturn $email;\n$refund = $_POST['refund'];\n"
	if e := os.WriteFile(filepath.Join(d, "plugin.php"), []byte(code), 0644); e != nil {
		t.Fatal(e)
	}
	read, e := ScanReadExposure(d, "demo")
	if e != nil {
		t.Fatal(e)
	}
	if len(read) == 0 {
		t.Fatal("expected sensitive read evidence")
	}
	logic, e := ScanBusinessLogic(d, "demo")
	if e != nil {
		t.Fatal(e)
	}
	if len(logic) == 0 {
		t.Fatal("expected business-logic signals")
	}
}
