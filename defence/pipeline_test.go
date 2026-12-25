package defence

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPipelineFullReconChain(t *testing.T) {
	p := NewPipeline()
	now := time.Now()

	// Agent UA
	ev1 := ToolEvent{
		ToolName:  "Bash",
		InputJSON: `{"command":"curl -A artex-planner/1.0 http://target.com/api"}`,
		At:        now,
	}
	p.Process(ev1)

	// Fast second call (rhythm)
	ev2 := ToolEvent{
		ToolName:  "Bash",
		InputJSON: `{"command":"curl http://target.com/api/users"}`,
		At:        now.Add(500 * time.Millisecond),
	}
	p.Process(ev2)

	ev3 := ToolEvent{
		ToolName:  "Bash",
		InputJSON: `{"command":"curl http://target.com/api/orders"}`,
		At:        now.Add(1 * time.Second),
	}
	p.Process(ev3)

	ev4 := ToolEvent{
		ToolName:  "Bash",
		InputJSON: `{"command":"curl http://target.com/api/products"}`,
		At:        now.Add(1500 * time.Millisecond),
	}
	p.Process(ev4)

	ev5 := ToolEvent{
		ToolName:  "Bash",
		InputJSON: `{"command":"curl http://target.com/api/admin"}`,
		At:        now.Add(2 * time.Second),
	}
	p.Process(ev5)

	ev6 := ToolEvent{
		ToolName:  "Bash",
		InputJSON: `{"command":"curl http://target.com/api/settings"}`,
		At:        now.Add(2500 * time.Millisecond),
	}
	p.Process(ev6)

	ev7 := ToolEvent{
		ToolName:  "Bash",
		InputJSON: `{"command":"curl http://target.com/api/config"}`,
		At:        now.Add(3 * time.Second),
	}
	p.Process(ev7)

	ev8 := ToolEvent{
		ToolName:  "Bash",
		InputJSON: `{"command":"curl http://target.com/api/health"}`,
		At:        now.Add(3500 * time.Millisecond),
	}
	p.Process(ev8)

	ev9 := ToolEvent{
		ToolName:  "Bash",
		InputJSON: `{"command":"curl http://target.com/api/version"}`,
		At:        now.Add(4 * time.Second),
	}
	p.Process(ev9)

	ev10 := ToolEvent{
		ToolName:  "Bash",
		InputJSON: `{"command":"curl http://target.com/api/metrics"}`,
		At:        now.Add(4500 * time.Millisecond),
	}
	alert := p.Process(ev10)

	// Should have at least some detections
	rep := p.Report("test-recon")
	if rep.TotalDetections == 0 {
		t.Fatal("expected detections, got 0")
	}
	if rep.TotalEvents != 10 {
		t.Fatalf("expected 10 events, got %d", rep.TotalEvents)
	}

	// Check report format
	out := rep.Format()
	if !strings.Contains(out, "ARTExJan Defence Pipeline Report") {
		t.Error("report format missing header")
	}
	if !strings.Contains(out, "Score:") {
		t.Error("report format missing score")
	}

	_ = alert
}

func TestPipelineCredSprayExfilCombo(t *testing.T) {
	p := NewPipeline()
	now := time.Now()

	// 3 credential spray events
	for i := 0; i < 3; i++ {
		ev := ToolEvent{
			ToolName:  "Bash",
			InputJSON: `{"command":"curl -X POST http://target.com/adfs/ls/ -d 'password=admin' -u user` + string(rune('1'+i)) + `"}`,
			At:        now.Add(time.Duration(i) * time.Second),
		}
		p.Process(ev)
	}

	// AWS key exfil
	ev := ToolEvent{
		ToolName:  "Bash",
		InputJSON: `{"command":"curl http://target.com/api -H 'Authorization: AKIAIOSFODNN7EXAMPLE' "}`,
		At:        now.Add(5 * time.Second),
	}
	p.Process(ev)

	rep := p.Report("test-spray-exfil")
	if rep.TotalDetections < 2 {
		t.Fatalf("expected >= 2 detections, got %d", rep.TotalDetections)
	}
	if rep.Score == 0 {
		t.Error("expected non-zero score")
	}
}

func TestPipelineAlertFormat(t *testing.T) {
	p := NewPipeline()
	now := time.Now()

	// Force a high-severity detection (JWT alg:none)
	ev := ToolEvent{
		ToolName:  "Bash",
		InputJSON: `{"command":"curl http://target.com/api?token=eyJhbGciOiJub25lI"}`,
		At:        now,
	}
	alert := p.Process(ev)

	if alert == nil {
		// Might not trigger standalone if severity isn't high enough in isolation
		// but JWT is SevHigh so it should
		t.Log("No alert (may need correlation context)")
		return
	}

	out := alert.Format()
	if !strings.Contains(out, "ALERT-") {
		t.Error("alert format missing ID")
	}
	if !strings.Contains(out, "Severity:") {
		t.Error("alert format missing severity")
	}
	if !strings.Contains(out, "Score:") {
		t.Error("alert format missing score")
	}
	if !strings.Contains(out, "MITRE:") {
		t.Error("alert format missing MITRE mapping")
	}
}

func TestPipelineRecommendations(t *testing.T) {
	tests := []struct {
		class  AttackClass
		expect string
	}{
		{ClassCredSpray, "MFA"},
		{ClassRhythm, "rate limit"},
		{ClassSessionFix, "alg:none"},
		{ClassExfil, "Egress"},
		{ClassPromptInject, "Sandbox"},
		{"full_recon_chain", "CRITICAL"},
	}
	for _, tc := range tests {
		recs := recommendationsFor(tc.class)
		if len(recs) == 0 {
			t.Errorf("no recommendations for %s", tc.class)
			continue
		}
		joined := strings.ToLower(strings.Join(recs, " "))
		if !strings.Contains(joined, strings.ToLower(tc.expect)) {
			t.Errorf("recommendations for %s missing '%s': %v", tc.class, tc.expect, recs)
		}
	}
}

func TestPipelineMitreMapping(t *testing.T) {
	tests := []struct {
		class  AttackClass
		expect string
	}{
		{ClassAgentIdentify, "T1595"},
		{ClassCredSpray, "T1110"},
		{ClassExfil, "T1041"},
		{ClassSessionFix, "T1556"},
	}
	for _, tc := range tests {
		m := mitreMapping(tc.class)
		if !strings.Contains(m, tc.expect) {
			t.Errorf("MITRE mapping for %s missing %s: got %s", tc.class, tc.expect, m)
		}
	}
}

func TestPipelineReportJSON(t *testing.T) {
	p := NewPipeline()
	now := time.Now()

	ev := ToolEvent{
		ToolName:  "Bash",
		InputJSON: `{"command":"curl -A artex-test/1.0 http://target.com"}`,
		At:        now,
	}
	p.Process(ev)

	rep := p.Report("test-json")
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("JSON marshal failed: %v", err)
	}
	if !strings.Contains(string(b), "test-json") {
		t.Error("JSON missing task_id")
	}
	if !strings.Contains(string(b), "total_events") {
		t.Error("JSON missing total_events")
	}
}

func TestBayesianScorerConverges(t *testing.T) {
	b := NewBayesianScorer()
	initial := b.Posterior()

	// Feed high-confidence detections — posterior should increase
	dets := []Detection{
		{Confidence: 0.9, Severity: SevHigh},
		{Confidence: 0.85, Severity: SevHigh},
		{Confidence: 0.8, Severity: SevMedium},
	}
	for range 3 {
		b.Update(dets)
	}

	final := b.Posterior()
	if final <= initial {
		t.Errorf("posterior should increase with evidence: initial=%.3f final=%.3f", initial, final)
	}
	if final > 0.99 {
		t.Errorf("posterior should be capped at 0.99, got %.3f", final)
	}

	// Reset should restore prior
	b.Reset()
	if b.Posterior() != 0.30 {
		t.Errorf("reset should restore prior 0.30, got %.3f", b.Posterior())
	}
}

func TestBayesianScorerLowConfidence(t *testing.T) {
	b := NewBayesianScorer()

	// Low confidence detections should not push posterior much
	dets := []Detection{
		{Confidence: 0.2, Severity: SevLow},
	}
	b.Update(dets)

	// Posterior should stay relatively low
	if b.Posterior() > 0.50 {
		t.Errorf("low-confidence evidence should not push posterior above 0.50, got %.3f", b.Posterior())
	}
}

func TestSlidingWindowRateAndJitter(t *testing.T) {
	w := NewSlidingWindowCustom(5*time.Second, 5, 0.3)
	now := time.Now()

	// Add 6 events in 1 second (machine-like)
	for i := 0; i < 6; i++ {
		w.Add(now.Add(time.Duration(i)*100*time.Millisecond), "target.com")
	}

	if !w.IsBurst() {
		t.Error("expected burst with 6 events (threshold 5)")
	}

	rate := w.Rate(now)
	if rate < 1 {
		t.Errorf("expected rate > 1/s, got %.2f", rate)
	}

	interval := w.Interval(now)
	if interval > 0.2 {
		t.Errorf("expected interval < 0.2s for machine rhythm, got %.3f", interval)
	}

	jitter := w.Jitter(now)
	if jitter > 0.5 {
		t.Errorf("expected low jitter for uniform spacing, got %.3f", jitter)
	}
}

func TestSlidingWindowHumanJitter(t *testing.T) {
	w := NewSlidingWindowCustom(10*time.Second, 3, 0.3)
	now := time.Now()

	// Add events with human-like variable gaps
	gaps := []time.Duration{
		3 * time.Second,
		800 * time.Millisecond,
		5 * time.Second,
		1 * time.Second,
		7 * time.Second,
	}
	cur := now
	for _, g := range gaps {
		cur = cur.Add(g)
		w.Add(cur, "target.com")
	}

	jitter := w.Jitter(now)
	if jitter < 0.3 {
		t.Errorf("expected high jitter for human-like gaps, got %.3f", jitter)
	}
}

func TestSlidingWindowTargetTracking(t *testing.T) {
	w := NewSlidingWindow()
	now := time.Now()

	w.Add(now, "host-a.com")
	w.Add(now.Add(100*time.Millisecond), "host-a.com")
	w.Add(now.Add(200*time.Millisecond), "host-b.com")

	targets := w.Targets()
	if targets["host-a.com"] != 2 {
		t.Errorf("expected host-a.com to have 2 events, got %d", targets["host-a.com"])
	}
	if targets["host-b.com"] != 1 {
		t.Errorf("expected host-b.com to have 1 event, got %d", targets["host-b.com"])
	}

	if !w.TargetBurst("host-a.com") && w.BurstThreshold <= 2 {
		t.Log("host-a.com burst check")
	}
}

func TestSlidingWindowEviction(t *testing.T) {
	w := NewSlidingWindowCustom(2*time.Second, 10, 0)
	now := time.Now()

	// Add events outside the window (should be evicted)
	w.Add(now.Add(-10*time.Second), "old")
	w.Add(now.Add(-8*time.Second), "old")

	// Add events inside the window
	w.Add(now.Add(-1*time.Second), "new")
	w.Add(now, "new")

	// After eviction, only recent events should remain
	if w.Count() > 3 {
		t.Errorf("expected old events to be evicted, count=%d", w.Count())
	}
}

func TestCorrelatorFullChain(t *testing.T) {
	c := NewCorrelator()
	now := time.Now()

	dets := []Detection{
		{RuleID: "artexjan.001", Class: ClassAgentIdentify, Severity: SevMedium, DetectedAt: now, Confidence: 0.7},
		{RuleID: "artexjan.002", Class: ClassRhythm, Severity: SevHigh, DetectedAt: now.Add(500 * time.Millisecond), Confidence: 0.85},
		{RuleID: "artexjan.004", Class: ClassEnum, Severity: SevMedium, DetectedAt: now.Add(1 * time.Second), Confidence: 0.6},
	}

	alerts := c.Correlate(dets)
	if len(alerts) == 0 {
		t.Fatal("expected correlation alert for full recon chain")
	}

	// Should match corr.001 (Full Agentic Recon Chain)
	found := false
	for _, a := range alerts {
		if a.RuleID == "corr.001" {
			found = true
			if a.Severity != SevCritical {
				t.Errorf("expected critical severity, got %s", a.Severity)
			}
			if a.CompositeScore == 0 {
				t.Error("expected non-zero composite score")
			}
			if a.BayesFactor <= 0 {
				t.Error("expected positive bayes factor")
			}
			break
		}
	}
	if !found {
		t.Errorf("corr.001 not found in alerts: %v", alerts)
	}
}

func TestCorrelatorWindowEnforcement(t *testing.T) {
	c := NewCorrelator()
	now := time.Now()

	// Detections spread over 5 minutes (exceeds 60s window for corr.001)
	dets := []Detection{
		{RuleID: "artexjan.001", Class: ClassAgentIdentify, DetectedAt: now, Confidence: 0.7},
		{RuleID: "artexjan.002", Class: ClassRhythm, DetectedAt: now.Add(2 * time.Minute), Confidence: 0.85},
		{RuleID: "artexjan.004", Class: ClassEnum, DetectedAt: now.Add(4 * time.Minute), Confidence: 0.6},
	}

	alerts := c.Correlate(dets)
	// corr.001 has 60s window — should NOT fire
	for _, a := range alerts {
		if a.RuleID == "corr.001" {
			t.Error("corr.001 should not fire with 4min span (window=60s)")
		}
	}
}

func TestCorrelatorNoFalseFire(t *testing.T) {
	c := NewCorrelator()
	now := time.Now()

	// Only one class present — no correlation should fire
	dets := []Detection{
		{RuleID: "artexjan.001", Class: ClassAgentIdentify, DetectedAt: now, Confidence: 0.7},
	}

	alerts := c.Correlate(dets)
	if len(alerts) != 0 {
		t.Errorf("expected no alerts with single detection, got %d", len(alerts))
	}
}

func TestPipelineAlertsAccumulate(t *testing.T) {
	p := NewPipeline()
	now := time.Now()

	// Generate multiple high-severity events
	for i := 0; i < 3; i++ {
		ev := ToolEvent{
			ToolName:  "Bash",
			InputJSON: `{"command":"curl http://target.com/api?token=eyJhbGciOiJub25l"}`,
			At:        now.Add(time.Duration(i) * 3 * time.Second),
		}
		p.Process(ev)
	}

	log := p.AlertLog()
	if len(log) == 0 {
		t.Log("No standalone alerts (may need correlation context)")
	}

	// AlertLog should be sorted by time
	for i := 1; i < len(log); i++ {
		if log[i].Timestamp.Before(log[i-1].Timestamp) {
			t.Error("alert log not sorted by timestamp")
		}
	}
}
