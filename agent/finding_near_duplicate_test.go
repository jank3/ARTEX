package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestFindingFingerprintNearDuplicateDistinctness verifies that findings on
// the same host and path but with different query parameters are NOT collapsed
// into a single fingerprint: the endpoint key differs, so the SHA-256 digest
// differs, and the dedup falls through to LLM triage (which can decide they
// are distinct defects).
func TestFindingFingerprintNearDuplicateDistinctness(t *testing.T) {
	base := db.RecordFindingInput{
		VulnClass: "SQLi",
		Name:      "SQL Injection on product search",
		Summary:   "GET https://shop.example.test/api/products/search?q=1&sort=asc is injectable via the q parameter",
		AssetIDs:  []int64{7},
	}

	// Near-duplicate A: same host, same path, different param (sort→page).
	// The fingerprint must differ from base.
	nearA := db.RecordFindingInput{
		VulnClass: "SQLi",
		Name:      "SQL Injection on product search (page param)",
		Summary:   "GET https://shop.example.test/api/products/search?page=1&sort=asc is injectable via the page parameter",
		AssetIDs:  []int64{7},
	}

	// Near-duplicate B: same host, same path, different param (q→limit).
	nearB := db.RecordFindingInput{
		VulnClass: "SQLi",
		Name:      "SQL Injection on product search (limit param)",
		Summary:   "GET https://shop.example.test/api/products/search?limit=1&sort=asc is injectable via the limit parameter",
		AssetIDs:  []int64{7},
	}

	// Near-duplicate C: different host (different subdomain), same path, same params,
	// but NO shared asset IDs (so the asset key falls back to the URL host).
	nearC := db.RecordFindingInput{
		VulnClass: "SQLi",
		Name:      "SQL Injection on admin search",
		Summary:   "GET https://admin.example.test/api/products/search?q=1&sort=asc is injectable",
	}

	fpBase := FindingFingerprint(base)
	if fpBase == "" {
		t.Fatal("base fingerprint must be non-empty")
	}

	for name, in := range map[string]db.RecordFindingInput{
		"near-duplicate-different-param-a": nearA,
		"near-duplicate-different-param-b": nearB,
		"near-duplicate-different-host":    nearC,
	} {
		fp := FindingFingerprint(in)
		if fp == "" {
			t.Fatalf("%s: fingerprint must be non-empty, got %q", name, fp)
		}
		if fp == fpBase {
			t.Fatalf("%s: must NOT collide with base fingerprint %q (near-duplicate is a distinct defect)", name, fpBase)
		}
	}

	// Near-duplicates A and B must also differ from each other.
	if fpA := FindingFingerprint(nearA); fpA == FindingFingerprint(nearB) {
		t.Fatal("near-duplicate A and B (different params) must have distinct fingerprints")
	}
}

// TestNearDuplicateEndToEnd verifies the full addFinding() flow: a near-
// duplicate (same host, same path, different query param) is NOT suppressed
// by deterministic fingerprint and falls through to LLM triage, where it
// registers as a distinct finding.
func TestNearDuplicateEndToEnd(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("near-dup e2e", "verify near-duplicate is not collapsed", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-near-dup")
	ts.SetTaskID(task.ID)

	// Triage client: always says "distinct" (so the near-duplicate registers).
	triage := &countingTriageClient{}
	ts.SetTriageClient(triage)

	// 1. Register the original finding.
	orig := `{"vulnclass":"SQLi","severity":"high","name":"Product search SQLi (q)","summary":"GET https://shop.lab.test/api/products/search?q=1 is injectable"}`
	if res := callGuardTool(t, ts.addFinding(), orig); res.IsError {
		t.Fatalf("original report_finding failed: %s", res.Flatten())
	}
	if got := len(findingNodes(t, ts)); got != 1 {
		t.Fatalf("expected 1 finding, got %d", got)
	}

	// 2. Near-duplicate: same host, same path, different param (page instead of q).
	//    Fingerprint must NOT suppress it (different endpoint key).
	//    LLM triage (mock) says "distinct" → it registers.
	nearDup := `{"vulnclass":"SQLi","severity":"high","name":"Product search SQLi (page)","summary":"GET https://shop.lab.test/api/products/search?page=1 is injectable"}`
	res := callGuardTool(t, ts.addFinding(), nearDup)
	if res.IsError {
		t.Fatalf("near-duplicate report_finding failed: %s", res.Flatten())
	}
	text := res.Flatten()
	if strings.Contains(text, "duplicate_not_registered") {
		t.Fatalf("near-duplicate (different param) must NOT be suppressed as duplicate, got: %s", text)
	}
	if triage.calls.Load() != 1 {
		t.Fatalf("near-duplicate must fall through to LLM triage (fingerprint miss), got %d triage calls", triage.calls.Load())
	}
	if got := len(findingNodes(t, ts)); got != 2 {
		t.Fatalf("expected 2 findings after near-duplicate registers, got %d", got)
	}

	// 3. True duplicate: same host, same path, same params, reworded summary.
	//    Fingerprint MUST suppress it without triage.
	dup := `{"vulnclass":"sqli","severity":"high","name":"Product search SQLi re-verified","summary":"Re-confirmed SQLi on https://shop.lab.test/api/products/search?q=2"}`
	res = callGuardTool(t, ts.addFinding(), dup)
	if res.IsError {
		t.Fatalf("true duplicate report_finding failed: %s", res.Flatten())
	}
	dtext := res.Flatten()
	if !strings.Contains(dtext, "duplicate_not_registered") {
		t.Fatalf("true duplicate must be suppressed by fingerprint, got: %s", dtext)
	}
	// Triage must NOT have been called for the true duplicate (fingerprint short-circuits).
	if triage.calls.Load() != 1 {
		t.Fatalf("true duplicate must short-circuit before triage, got %d triage calls (expected 1 from near-duplicate only)", triage.calls.Load())
	}
	if got := len(findingNodes(t, ts)); got != 2 {
		t.Fatalf("expected still 2 findings after true duplicate suppressed, got %d", got)
	}

	// Sanity: the two registered findings have different fingerprints.
	nodes := findingNodes(t, ts)
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(nodes))
	}
	fp0 := ""
	fp1 := ""
	for _, n := range nodes {
		var p struct {
			VulnClass string `json:"vulnclass"`
			Name      string `json:"name"`
			Summary   string `json:"summary"`
		}
		if err := json.Unmarshal(n.Payload, &p); err != nil {
			continue
		}
		fp := FindingFingerprint(db.RecordFindingInput{VulnClass: p.VulnClass, Name: p.Name, Summary: p.Summary})
		if fp == "" {
			continue
		}
		if fp0 == "" {
			fp0 = fp
		} else if fp1 == "" {
			fp1 = fp
		}
	}
	if fp0 == "" || fp1 == "" || fp0 == fp1 {
		t.Fatalf("the two registered findings must have distinct fingerprints: fp0=%q fp1=%q", fp0, fp1)
	}
}
