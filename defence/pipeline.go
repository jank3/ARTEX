package defence

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// Pipeline is the full SIEM-style defence pipeline:
//
//	ToolEvent → Detector (per-rule) → SlidingWindow (rate/jitter)
//	    → Correlator (composite patterns) → BayesianScorer → Alert
//
// It orchestrates all defence components into a single Process() call
// that returns a fully enriched alert (or nil if nothing notable).
//
// Usage:
//
//	p := NewPipeline()
//	alert := p.Process(ToolEvent{...})
//	if alert != nil {
//	    log.Print(alert.Format())
//	}
//
// At end of session:
//
//	report := p.Report("task-id")
type Pipeline struct {
	detector  *Detector
	window    *SlidingWindow
	correlator *Correlator
	bayes     *BayesianScorer

	// alerts accumulates all generated alerts for the session.
	alerts []Alert

	// stats for the report
	totalEvents     int
	totalDetections int
}

// NewPipeline creates a fully-configured SIEM pipeline with all
// default thresholds tuned for agentic-AI detection (IC3 PSA261205).
func NewPipeline() *Pipeline {
	return &Pipeline{
		detector:   NewDetector(),
		window:     NewSlidingWindow(),
		correlator: NewCorrelator(),
		bayes:      NewBayesianScorer(),
		alerts:     make([]Alert, 0, 16),
	}
}

// Alert is the top-level output of the pipeline: a fully enriched,
// correlated, scored detection with full context for the blue team.
type Alert struct {
	// ID is a unique alert identifier.
	ID string
	// Title is a one-line summary (e.g. "Full Agentic Recon Chain on target.com").
	Title string
	// Description provides context and IC3/ThreatDefence reference.
	Description string
	// Severity is the final severity (may be elevated by correlation).
	Severity Severity
	// Class is the (composite or individual) attack class.
	Class AttackClass
	// Score is the final 0-100 risk score.
	Score int
	// Probability is the Bayesian posterior P(agentic | evidence).
	Probability float64
	// Target is the primary affected host/endpoint.
	Target string
	// Evidence contains the raw data that triggered this alert.
	Evidence []string
	// Detections are the individual rule matches that composed this alert.
	Detections []Detection
	// CorrelatedAlert is set if this came from the correlation engine.
	CorrelatedAlert *CorrelatedAlert
	// WindowStats captures the rate/jitter context at alert time.
	WindowStats WindowStats
	// Timestamp when the alert was generated.
	Timestamp time.Time
	// Recommendations are actionable blue-team responses (from IC3 PSA).
	Recommendations []string
	// MITRE ATT&CK mapping for SIEM integration.
	MitreMapping string
}

// WindowStats captures the sliding window state at the moment an alert fires.
type WindowStats struct {
	EventsInWindow int     `json:"events_in_window"`
	RatePerSec     float64 `json:"rate_per_sec"`
	AvgInterval    float64 `json:"avg_interval_sec"`
	Jitter         float64 `json:"jitter"`
	TargetBurst    bool    `json:"target_burst"`
}

// Process ingests one tool event and runs it through the full pipeline.
// Returns an Alert if the event (or accumulated state) triggers a finding.
// May return nil if the event is below threshold.
func (p *Pipeline) Process(ev ToolEvent) *Alert {
	if ev.At.IsZero() {
		ev.At = time.Now()
	}

	p.totalEvents++

	// Phase 1: Per-rule detection
	detections := p.detector.OnToolUse(ev)
	p.totalDetections += len(detections)

	// Phase 2: Sliding window update (rate + jitter tracking)
	target := extractHost(ev.InputJSON)
	p.window.Add(ev.At, target)

	// Phase 3: Check if we have enough detections to correlate
	if len(p.detector.detections) >= 2 {
		alerts := p.correlator.Correlate(p.detector.detections)
		for i := range alerts {
			ca := &alerts[i]
			// Phase 4: Bayesian scoring
			ca.BayesFactor = p.bayes.Update(ca.MemberDetections)

			// Build the final Alert
			alert := p.buildAlert(ca, ev, target)
			p.alerts = append(p.alerts, alert)
			return &alert
		}
	}

	// Phase 5: Standalone high-severity detections (no correlation needed)
	for i := range detections {
		det := &detections[i]
		if det.Severity >= SevHigh {
			alert := p.buildStandaloneAlert(det, ev, target)
			p.alerts = append(p.alerts, alert)
			return &alert
		}
	}

	return nil
}

// buildAlert constructs a fully-enriched alert from a correlated finding.
func (p *Pipeline) buildAlert(ca *CorrelatedAlert, ev ToolEvent, target string) Alert {
	now := time.Now()

	// Gather evidence strings
	evidence := make([]string, 0, len(ca.MemberDetections))
	for _, m := range ca.MemberDetections {
		if m.Evidence != "" {
			evidence = append(evidence, fmt.Sprintf("%s: %s", m.RuleID, m.Evidence))
		} else {
			evidence = append(evidence, m.Summary)
		}
	}

	// Window stats at alert time
	ws := p.windowStats(target, now)

	// Score: combine composite score with window rate factor
	score := ca.CompositeScore
	if ws.RatePerSec > 5 {
		score += 20 // high-rate bonus
	}
	if ws.Jitter < 0.2 {
		score += 10 // low-jitter bonus (machine-like)
	}
	if score > 100 {
		score = 100
	}

	// Recommendations from IC3 PSA261205
	recs := recommendationsFor(ca.Class)

	// MITRE mapping
	mitre := mitreMapping(ca.Class)

	return Alert{
		ID:              fmt.Sprintf("ALERT-%s-%d", ca.RuleID, len(p.alerts)),
		Title:           fmt.Sprintf("%s on %s", ca.Name, targetOrDefault(target)),
		Description:     ca.Description,
		Severity:        ca.Severity,
		Class:           ca.Class,
		Score:           score,
		Probability:     ca.BayesFactor,
		Target:          targetOrDefault(target),
		Evidence:        evidence,
		Detections:      ca.MemberDetections,
		CorrelatedAlert: ca,
		WindowStats:     ws,
		Timestamp:       now,
		Recommendations: recs,
		MitreMapping:    mitre,
	}
}

// buildStandaloneAlert creates an alert for a single high-severity detection
// that doesn't need correlation.
func (p *Pipeline) buildStandaloneAlert(det *Detection, ev ToolEvent, target string) Alert {
	now := time.Now()
	ws := p.windowStats(target, now)

	score := severityWeight(det.Severity) * 10
	if ws.RatePerSec > 5 {
		score += 10
	}

	evidence := []string{det.Summary}
	if det.Evidence != "" {
		evidence = append(evidence, det.Evidence)
	}

	return Alert{
		ID:              fmt.Sprintf("ALERT-%s-%d", det.RuleID, len(p.alerts)),
		Title:           fmt.Sprintf("%s on %s", det.Summary, targetOrDefault(target)),
		Description:     det.Summary,
		Severity:        det.Severity,
		Class:           det.Class,
		Score:           min(score, 100),
		Probability:     det.Confidence,
		Target:          targetOrDefault(target),
		Evidence:        evidence,
		Detections:      []Detection{*det},
		WindowStats:     ws,
		Timestamp:       now,
		Recommendations: recommendationsFor(det.Class),
		MitreMapping:    mitreMapping(det.Class),
	}
}

// windowStats captures current window state for alert enrichment.
func (p *Pipeline) windowStats(target string, now time.Time) WindowStats {
	return WindowStats{
		EventsInWindow: p.window.Count(),
		RatePerSec:     round2(p.window.Rate(now)),
		AvgInterval:    round2(p.window.Interval(now)),
		Jitter:         round2(p.window.Jitter(now)),
		TargetBurst:    p.window.TargetBurst(target),
	}
}

// AlertLog returns all alerts generated during this session, sorted by time.
func (p *Pipeline) AlertLog() []Alert {
	sorted := make([]Alert, len(p.alerts))
	copy(sorted, p.alerts)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Timestamp.Before(sorted[j].Timestamp)
	})
	return sorted
}

// Report produces the full session report enriched with pipeline stats.
func (p *Pipeline) Report(taskID string) PipelineReport {
	rep := p.detector.Report(taskID)
	return PipelineReport{
		Report:       rep,
		Alerts:       p.AlertLog(),
		TotalEvents:  p.totalEvents,
		TotalDetections: p.totalDetections,
		Window:       p.window.Targets(),
	}
}

// PipelineReport extends the base Report with pipeline-specific data.
type PipelineReport struct {
	Report
	// Alerts are all generated alerts during the session.
	Alerts []Alert `json:"alerts,omitempty"`
	// TotalEvents is the total number of tool calls processed.
	TotalEvents int `json:"total_events"`
	// TotalDetections is the total number of individual rule matches.
	TotalDetections int `json:"total_detections"`
	// Window is a snapshot of per-target event counts.
	Window map[string]int `json:"window_targets,omitempty"`
}

// Format renders the pipeline report as a human-readable string.
func (r *PipelineReport) Format() string {
	out := fmt.Sprintf("═══ ARTExJan Defence Pipeline Report ═══\n")
	out += fmt.Sprintf("Task: %s | Events: %d | Detections: %d | Alerts: %d\n\n",
		r.TaskID, r.TotalEvents, r.TotalDetections, len(r.Alerts))
	out += fmt.Sprintf("Score: %d | Top classes: %v\n\n", r.Score, r.TopClasses)

	for i, a := range r.Alerts {
		out += fmt.Sprintf("--- Alert %d: %s ---\n", i+1, a.Title)
		out += fmt.Sprintf("  Severity: %s | Score: %d | P(agentic): %.1f%%\n",
			a.Severity, a.Score, a.Probability*100)
		out += fmt.Sprintf("  Target: %s\n", a.Target)
		out += fmt.Sprintf("  Window: %d events, rate %.1f/s, jitter %.2f\n\n",
			a.WindowStats.EventsInWindow, a.WindowStats.RatePerSec, a.WindowStats.Jitter)
		if len(a.Recommendations) > 0 {
			out += "  Recommendations:\n"
			for _, rec := range a.Recommendations {
				out += fmt.Sprintf("    → %s\n", rec)
			}
			out += "\n"
		}
	}
	return out
}

// MarshalJSON provides stable JSON output for the pipeline report.
func (r *PipelineReport) MarshalJSON() ([]byte, error) {
	type alias PipelineReport
	// Ensure Detections is non-nil for JSON
	if r.Detections == nil {
		r.Detections = []Detection{}
	}
	return json.Marshal((*alias)(r))
}

// Format renders a single Alert as a multi-line string.
func (a *Alert) Format() string {
	out := fmt.Sprintf("┌─ %s ─────────────────────────────────\n", a.ID)
	out += fmt.Sprintf("│ %s\n", a.Title)
	out += fmt.Sprintf("│ Severity: %-8s | Score: %3d/100 | P: %5.1f%%\n", a.Severity, a.Score, a.Probability*100)
	out += fmt.Sprintf("│ Target: %s\n", a.Target)
	out += fmt.Sprintf("│ MITRE: %s\n", a.MitreMapping)
	out += fmt.Sprintf("│ Window: %d events @ %.1f/s (jitter %.2f)\n",
		a.WindowStats.EventsInWindow, a.WindowStats.RatePerSec, a.WindowStats.Jitter)
	if len(a.Evidence) > 0 {
		out += "│ Evidence:\n"
		for _, e := range a.Evidence {
			out += fmt.Sprintf("│   • %s\n", e)
		}
	}
	if len(a.Recommendations) > 0 {
		out += "│ Actions:\n"
		for _, rec := range a.Recommendations {
			out += fmt.Sprintf("│   → %s\n", rec)
		}
	}
	out += "└──────────────────────────────────────────\n"
	return out
}

// --- Bayesian Scorer ---

// BayesianScorer maintains a running posterior probability that observed
// traffic is agent-generated, updated incrementally as new evidence arrives.
//
// Model:
//   P(agentic | E₁...Eₙ) = P(Eₙ | agentic) × P(agentic | E₁...Eₙ₋₁) / P(Eₙ)
//
// Simplified with confidence values as likelihood proxies and a fixed
// prior of 0.30 (30% baseline agentic traffic in pentest environments).
type BayesianScorer struct {
	// prior is the initial P(agentic).
	prior float64
	// posterior is the running P(agentic | evidence).
	posterior float64
	// evidenceCount tracks how many updates have been applied.
	evidenceCount int
}

// NewBayesianScorer initializes with the default prior.
func NewBayesianScorer() *BayesianScorer {
	return &BayesianScorer{
		prior:     0.30,
		posterior: 0.30,
	}
}

// Update refines the posterior given a new set of member detections.
// Each detection's Confidence acts as P(evidence | agentic).
func (b *BayesianScorer) Update(detections []Detection) float64 {
	if len(detections) == 0 {
		return b.posterior
	}

	// Joint likelihood: product of individual confidences
	likelihood := 1.0
	for _, d := range detections {
		likelihood *= d.Confidence
	}

	// Bayesian update (simplified, avoiding full marginalization)
	// P(H|E) = P(E|H)*P(H) / [P(E|H)*P(H) + P(E|¬H)*P(¬H)]
	// P(E|¬H) ≈ (1 - avg_confidence) * 0.3 (lower likelihood under null)
	avgConf := 0.0
	for _, d := range detections {
		avgConf += d.Confidence
	}
	avgConf /= float64(len(detections))
	nullLikelihood := (1 - avgConf) * 0.3

	denominator := likelihood*b.posterior + nullLikelihood*(1-b.posterior)
	if denominator == 0 {
		return b.posterior
	}
	b.posterior = (likelihood * b.posterior) / denominator
	b.evidenceCount += len(detections)

	// Clamp
	if b.posterior > 0.99 {
		b.posterior = 0.99
	}
	if b.posterior < 0.01 {
		b.posterior = 0.01
	}
	return b.posterior
}

// Posterior returns the current P(agentic | all evidence).
func (b *BayesianScorer) Posterior() float64 {
	return b.posterior
}

// Reset restores the prior (start a fresh analysis).
func (b *BayesianScorer) Reset() {
	b.posterior = b.prior
	b.evidenceCount = 0
}

// EvidenceCount returns how many detections have been processed.
func (b *BayesianScorer) EvidenceCount() int {
	return b.evidenceCount
}

// --- Lookup tables ---

func recommendationsFor(class AttackClass) []string {
	switch class {
	case ClassAgentIdentify:
		return []string{
			"Block or challenge UA 'artex-*' at WAF edge",
			"Log and alert on ARTEX-Assessment legacy UA",
			"Require JS challenge for non-browser UAs",
		}
	case ClassRhythm:
		return []string{
			"Enable rate limiting: max 10 req/s per source IP",
			"Add CAPTCHA after 5 consecutive rapid requests",
			"IC3 PSA261205: implement automated rate limiting",
		}
	case ClassCredSpray:
		return []string{
			"Enforce MFA on all interactive logins",
			"Lock account after 5 failed attempts (15min cooldown)",
			"IC3 PSA261205: automated credential revocation",
			"Alert on >3 password attempts from same source in 60s",
		}
	case ClassEnum:
		return []string{
			"Enable 404 randomization for unauthenticated paths",
			"Rate limit directory traversal patterns",
			"Monitor for >10 distinct 404s from same IP in 30s",
		}
	case ClassSessionFix:
		return []string{
			"Reject JWT tokens with alg:none at API gateway",
			"Enforce HS256/RS256 allowlist in token validation",
			"Rotate signing keys on detection of alg:none",
		}
	case ClassExfil:
		return []string{
			"Egress filter: block S3/Azure Blob PUT from app subnets",
			"Scan responses for AKIA/ASIA patterns",
			"IC3 PSA261205: egress filtering for credential patterns",
		}
	case ClassPromptInject:
		return []string{
			"Sandbox LLM tool outputs before processing",
			"Strip meta-instructions from tool responses",
			"Add output validator: reject 'ignore all previous' patterns",
		}
	case "full_recon_chain":
		return []string{
			"CRITICAL: Auto-block source IP for 15min",
			"Escalate to on-call: full recon cycle detected",
			"IC3 PSA261205: human validation for compound attacks",
			"Capture full session pcap for forensic analysis",
		}
	case "cred_exfil_combo":
		return []string{
			"CRITICAL: Revoke all active sessions for targeted user",
			"Rotate AWS credentials if AKIA pattern matched",
			"Enable full audit logging for next 24h",
		}
	case "session_manipulation":
		return []string{
			"Invalidate all JWTs issued in last 10min",
			"Force re-authentication for affected users",
			"Check for anomalous token claims (alg, iss, aud)",
		}
	case "blind_sweep":
		return []string{
			"CRITICAL: Stealth agent detected — no UA fingerprint",
			"Correlate with netflow for full session reconstruction",
			"Enable deep packet inspection for source IP",
		}
	default:
		return []string{"Investigate and update ruleset"}
	}
}

func mitreMapping(class AttackClass) string {
	switch class {
	case ClassAgentIdentify:
		return "T1595 (Active Scanning) / T1071 (Application Layer Protocol)"
	case ClassRhythm:
		return "T1136 (Account Discovery) / T1046 (Network Service Discovery)"
	case ClassCredSpray:
		return "T1110 (Brute Force) / T1556 (Modify Authentication Process)"
	case ClassEnum:
		return "T1087 (Account Discovery) / T1046 (Network Service Discovery)"
	case ClassSessionFix:
		return "T1556 (Modify Authentication Process) / T1078 (Valid Accounts)"
	case ClassExfil:
		return "T1041 (Exfiltration Over C2) / T1567 (Exfiltration Over Web Service)"
	case ClassPromptInject:
		return "T1059 (Command and Scripting) / T1071 (Application Layer Protocol)"
	case "full_recon_chain":
		return "T1595 + T1136 + T1046 (Full Recon Chain)"
	case "cred_exfil_combo":
		return "T1110 + T1041 (Credential Harvest + Exfil)"
	case "session_manipulation":
		return "T1556 + T1059 (Auth Modify + Command Exec)"
	case "blind_sweep":
		return "T1136 + T1046 + T1110 (Stealth Sweep)"
	default:
		return "TBD"
	}
}

// --- Helpers ---

func targetOrDefault(t string) string {
	if t == "" {
		return "unknown"
	}
	return t
}

func round2(f float64) float64 {
	return float64(int(f*100)) / 100
}
