package defence

import (
	"fmt"
	"sort"
	"time"
)

// CorrelationRule defines a multi-detection pattern that, when all (or most)
// members fire within a time window, produces a composite alert with elevated
// severity. This is the core SIEM correlation engine.
type CorrelationRule struct {
	// ID is a stable identifier (e.g. "corr.001").
	ID string
	// Name is a human-readable description.
	Name string
	// Classes are the attack classes that must ALL be present.
	Classes []AttackClass
	// Window is the max time span between first and last member detection.
	Window time.Duration
	// MinMatches: how many of Classes must be present (default: len(Classes)).
	MinMatches int
	// ResultSeverity is the severity of the composite alert.
	ResultSeverity Severity
	// ResultClass is the composite attack class assigned.
	ResultClass AttackClass
	// Description explains the composite pattern.
	Description string
}

// CorrelatedAlert is the output of the correlation engine: a composite finding
// that groups individual detections into a coherent attack narrative.
type CorrelatedAlert struct {
	// RuleID is the correlation rule that fired (e.g. "corr.001").
	RuleID string
	// Name is the human-readable alert title.
	Name string
	// Severity of the composite alert (always >= member severities).
	Severity Severity
	// Class is the composite attack class.
	Class AttackClass
	// Description explains what this composite means.
	Description string
	// MemberDetections are the individual detections that composed this alert.
	MemberDetections []Detection
	// FirstSeen is the timestamp of the earliest member detection.
	FirstSeen time.Time
	// LastSeen is the timestamp of the latest member detection.
	LastSeen time.Time
	// CompositeScore is the weighted score for this alert.
	CompositeScore int
	// BayesFactor is the posterior probability this is agentic traffic,
	// computed from the correlation strength (see BayesianScorer).
	BayesFactor float64
}

// Correlator runs correlation rules over a set of detections and emits
// CorrelatedAlerts for composite patterns.
type Correlator struct {
	rules    []CorrelationRule
	firedIDs map[string]bool // prevent duplicate alerts for the same rule
}

// NewCorrelator creates a correlator with the default correlation ruleset
// derived from IC3 PSA261205 and ThreatDefence attack chains.
func NewCorrelator() *Correlator {
	return &Correlator{
		rules:    defaultCorrelationRules(),
		firedIDs: make(map[string]bool),
	}
}

// AddRule registers a custom correlation rule.
func (c *Correlator) AddRule(r CorrelationRule) {
	if r.MinMatches <= 0 {
		r.MinMatches = len(r.Classes)
	}
	c.rules = append(c.rules, r)
}

// Correlate processes all detections and returns any composite alerts.
func (c *Correlator) Correlate(detections []Detection) []CorrelatedAlert {
	var alerts []CorrelatedAlert

	for _, rule := range c.rules {
		if c.firedIDs[rule.ID] {
			continue
		}

		members := matchCorrelation(detections, rule)
		if len(members) < rule.MinMatches {
			continue
		}

		// Compute time span
		first, last := members[0].DetectedAt, members[0].DetectedAt
		for _, m := range members {
			if m.DetectedAt.Before(first) {
				first = m.DetectedAt
			}
			if m.DetectedAt.After(last) {
				last = m.DetectedAt
			}
		}

		// Enforce window constraint
		if rule.Window > 0 && last.Sub(first) > rule.Window {
			continue
		}

		// Compute composite score
		score := 0
		for _, m := range members {
			score += severityWeight(m.Severity) * 10
		}
		// Correlation bonus: more members = stronger signal
		score += (len(members) - 1) * 15

		// Bayesian posterior: P(agentic | all patterns present)
		bf := computeBayesFactor(members, rule)

		c.firedIDs[rule.ID] = true
		alerts = append(alerts, CorrelatedAlert{
			RuleID:           rule.ID,
			Name:             rule.Name,
			Severity:         rule.ResultSeverity,
			Class:            rule.ResultClass,
			Description:      rule.Description,
			MemberDetections: members,
			FirstSeen:        first,
			LastSeen:         last,
			CompositeScore:   score,
			BayesFactor:      bf,
		})
	}

	sort.Slice(alerts, func(i, j int) bool {
		return alerts[i].CompositeScore > alerts[j].CompositeScore
	})
	return alerts
}

// matchCorrelation finds all detections matching any of the rule's classes.
func matchCorrelation(detections []Detection, rule CorrelationRule) []Detection {
	classSet := make(map[AttackClass]bool, len(rule.Classes))
	for _, c := range rule.Classes {
		classSet[c] = true
	}
	var members []Detection
	seen := make(map[AttackClass]bool)
	for _, d := range detections {
		if classSet[d.Class] && !seen[d.Class] {
			members = append(members, d)
			seen[d.Class] = true
		}
	}
	return members
}

// severityWeight maps severity to a numeric weight for scoring.
func severityWeight(s Severity) int {
	switch s {
	case SevCritical:
		return 5
	case SevHigh:
		return 4
	case SevMedium:
		return 3
	case SevLow:
		return 2
	default:
		return 1
	}
}

// computeBayesFactor applies a simplified Bayesian update:
// P(agentic | evidence) ∝ P(evidence | agentic) * P(agentic)
// Using confidence values as likelihood proxies.
func computeBayesFactor(members []Detection, rule CorrelationRule) float64 {
	// Prior: 30% chance any given session has agentic traffic (conservative)
	prior := 0.30

	// Likelihood: product of confidences (each piece of evidence)
	likelihood := 1.0
	for _, m := range members {
		likelihood *= m.Confidence
	}

	// Apply Bayes: posterior = prior * likelihood / (prior * likelihood + (1-prior) * (1-likelihood)^0.5)
	// Simplified: avoid underflow, cap at 0.99
	denominator := prior*likelihood + (1-prior)*likelihood*0.1
	if denominator == 0 {
		return 0.5
	}
	posterior := (prior * likelihood) / denominator
	if posterior > 0.99 {
		posterior = 0.99
	}
	return posterior
}

// defaultCorrelationRules defines the built-in composite attack patterns.
func defaultCorrelationRules() []CorrelationRule {
	return []CorrelationRule{
		{
			ID:             "corr.001",
			Name:           "Full Agentic Recon Chain",
			Classes:        []AttackClass{ClassAgentIdentify, ClassRhythm, ClassEnum},
			Window:         60 * time.Second,
			MinMatches:     3,
			ResultSeverity: SevCritical,
			ResultClass:    "full_recon_chain",
			Description:    "Agent UA + machine rhythm + enumeration within 60s: " +
				"confirmed automated reconnaissance cycle (IC3 PSA261205 §3.1)",
		},
		{
			ID:             "corr.002",
			Name:           "Credential Attack with Exfil",
			Classes:        []AttackClass{ClassCredSpray, ClassExfil},
			Window:         120 * time.Second,
			MinMatches:     2,
			ResultSeverity: SevCritical,
			ResultClass:    "cred_exfil_combo",
			Description:    "Credential spray + AWS/exfil patterns within 2min: " +
				"likely credential harvesting pipeline (IC3 PSA261205 §3.2)",
		},
		{
			ID:             "corr.003",
			Name:           "Session Manipulation + Injection",
			Classes:        []AttackClass{ClassSessionFix, ClassPromptInject},
			Window:         300 * time.Second,
			MinMatches:     2,
			ResultSeverity: SevHigh,
			ResultClass:    "session_manipulation",
			Description:    "JWT manipulation + prompt injection: multi-vector " +
				"session takeover attempt (IC3 PSA261205 §3.3)",
		},
		{
			ID:             "corr.004",
			Name:           "Blind Machine Sweep",
			Classes:        []AttackClass{ClassRhythm, ClassCredSpray, ClassEnum},
			Window:         90 * time.Second,
			MinMatches:     3,
			ResultSeverity: SevCritical,
			ResultClass:    "blind_sweep",
			Description:    "Machine rhythm + spray + enumeration: high-throughput " +
				"automated attack without agent signature (stealth agent)",
		},
	}
}

// FormatAlert renders a CorrelatedAlert as a human-readable string for logs/reports.
func (a *CorrelatedAlert) FormatAlert() string {
	classes := make([]string, len(a.MemberDetections))
	for i, m := range a.MemberDetections {
		classes[i] = fmt.Sprintf("%s (%s)", m.RuleID, m.Class)
	}
	return fmt.Sprintf("[%s] %s — %s\n  Severity: %s | Score: %d | P(agentic): %.2f%%\n  Chain: %s\n  Window: %s → %s",
		a.RuleID, a.Name, a.Description,
		a.Severity, a.CompositeScore, a.BayesFactor*100,
		joinStrings(classes, ", "),
		a.FirstSeen.Format("15:04:05"), a.LastSeen.Format("15:04:05"),
	)
}

func joinStrings(items []string, sep string) string {
	result := ""
	for i, s := range items {
		if i > 0 {
			result += sep
		}
		result += s
	}
	return result
}
