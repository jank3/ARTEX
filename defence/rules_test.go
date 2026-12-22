package defence

import (
	"strings"
	"testing"
	"time"
)

func sampleReport() *Report {
	d := NewDetector()
	base := time.Now()
	// Generate some detections.
	d.OnToolUse(ToolEvent{
		ToolName:  "Bash",
		InputJSON: `{"command":"curl -A 'artex-scanner/1.0' http://victim.example.com/api/v1"}`,
		At:        base,
	})
	d.OnToolUse(ToolEvent{
		ToolName:  "WebFetch",
		InputJSON: `{"url":"http://victim.example.com/verify?alg=none","method":"GET"}`,
		At:        base.Add(time.Second),
	})
	rep := d.Report("test-123")
	return &rep
}

func TestGenerateSigma(t *testing.T) {
	rep := sampleReport()
	rs := GenerateRules(rep, FormatSigma)
	if len(rs.Rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rs.Rules))
	}
	r := rs.Rules[0]
	if r.Format != FormatSigma {
		t.Errorf("format = %q", r.Format)
	}
	if r.Filename != "artexjan-agentic-detections.yml" {
		t.Errorf("filename = %q", r.Filename)
	}
	// Check content has expected fields.
	for _, want := range []string{"artexjan-001", "artexjan-002", "artexjan-003", "artexjan-005"} {
		if !strings.Contains(r.Content, want) {
			t.Errorf("sigma content missing rule id %q", want)
		}
	}
	if !strings.Contains(r.Content, "victim.example.com") {
		t.Error("sigma should include observed target")
	}
}

func TestGenerateSuricata(t *testing.T) {
	rep := sampleReport()
	rs := GenerateRules(rep, FormatSuricata)
	if len(rs.Rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rs.Rules))
	}
	content := rs.Rules[0].Content
	for _, want := range []string{"sid:2000001", "artex-", "ARTEX-Assessment", "alg=none"} {
		if !strings.Contains(content, want) {
			t.Errorf("suricata content missing %q", want)
		}
	}
}

func TestGenerateZeek(t *testing.T) {
	rep := sampleReport()
	rs := GenerateRules(rep, FormatZeek)
	if len(rs.Rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rs.Rules))
	}
	content := rs.Rules[0].Content
	for _, want := range []string{"@load base/protocols/http", "ARTExJan_Agent_UA", "NOTICE"} {
		if !strings.Contains(content, want) {
			t.Errorf("zeek content missing %q", want)
		}
	}
}

func TestGenerateKQL(t *testing.T) {
	rep := sampleReport()
	rs := GenerateRules(rep, FormatKQL)
	if len(rs.Rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rs.Rules))
	}
	content := rs.Rules[0].Content
	for _, want := range []string{"HTTP", "user_agent", "artex-", "alg=none"} {
		if !strings.Contains(content, want) {
			t.Errorf("KQL content missing %q", want)
		}
	}
}

func TestGenerateYARA(t *testing.T) {
	rep := sampleReport()
	rs := GenerateRules(rep, FormatYARA)
	if len(rs.Rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rs.Rules))
	}
	content := rs.Rules[0].Content
	for _, want := range []string{"rule artexjan_agent_user_agent", "strings:", "condition:"} {
		if !strings.Contains(content, want) {
			t.Errorf("YARA content missing %q", want)
		}
	}
}

func TestGenerateSTIX(t *testing.T) {
	rep := sampleReport()
	rs := GenerateRules(rep, FormatSTIX)
	if len(rs.Rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rs.Rules))
	}
	content := rs.Rules[0].Content
	for _, want := range []string{`"type":"bundle"`, `"indicator"`, `"stix"`} {
		if !strings.Contains(content, want) {
			t.Errorf("STIX content missing %q", want)
		}
	}
}

func TestGenerateCloudflare(t *testing.T) {
	rep := sampleReport()
	rs := GenerateRules(rep, FormatCloudflare)
	if len(rs.Rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rs.Rules))
	}
	content := rs.Rules[0].Content
	for _, want := range []string{`"rules"`, `"action":"block"`, `"artex-"`} {
		if !strings.Contains(content, want) {
			t.Errorf("Cloudflare content missing %q", want)
		}
	}
}

func TestGenerateCSV(t *testing.T) {
	rep := sampleReport()
	rs := GenerateRules(rep, FormatCSV)
	if len(rs.Rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(rs.Rules))
	}
	lines := strings.Split(strings.TrimSpace(rs.Rules[0].Content), "\n")
	if len(lines) < 2 {
		t.Errorf("CSV should have header + at least one data row, got %d lines", len(lines))
	}
	if !strings.Contains(lines[0], "rule_id") {
		t.Errorf("CSV header missing rule_id: %q", lines[0])
	}
}

func TestGenerateAllFormats(t *testing.T) {
	rep := sampleReport()
	all := []RuleFormat{FormatSigma, FormatSuricata, FormatZeek, FormatKQL, FormatYARA, FormatSTIX, FormatCloudflare, FormatCSV}
	rs := GenerateRules(rep, all...)
	if len(rs.Rules) != len(all) {
		t.Errorf("expected %d rules, got %d", len(all), len(rs.Rules))
	}
	for i, r := range rs.Rules {
		if r.Content == "" {
			t.Errorf("rule[%d] (%s) has empty content", i, r.Format)
		}
		if r.Filename == "" {
			t.Errorf("rule[%d] (%s) has empty filename", i, r.Format)
		}
	}
}

func TestEmptyReportRules(t *testing.T) {
	// Empty report should still produce base rules.
	rep := &Report{
		TaskID:      "empty",
		GeneratedAt: time.Now(),
		Detections:  []Detection{},
		Score:       0,
	}
	rs := GenerateRules(rep, FormatSigma, FormatSuricata)
	if len(rs.Rules) != 2 {
		t.Fatalf("expected 2 rules even for empty report, got %d", len(rs.Rules))
	}
	// Base rules should still be present.
	if !strings.Contains(rs.Rules[0].Content, "artexjan-001") {
		t.Error("empty report sigma should still have base rules")
	}
}
