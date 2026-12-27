package defence

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Detector watches a stream of tool calls (same shape as antipoll/gate_constant)
// and emits Detections when the traffic matches known agentic-AI attack patterns
// from ThreatDefence/agentic-attack-detections and IC3 PSA261205.
//
// It is intentionally stateful per-session: it tracks timing, repetition, and
// cross-call correlations that a single-call regex cannot see.
type Detector struct {
	detections []Detection
	// Timing correlation for machine_rhythm: timestamps of successive calls.
	callTimes  []time.Time
	prevCallAt time.Time
	callCount  int
	rhythmFired bool
	// Credential spray tracker: (host, path) -> [timestamps]
	sprayPaths map[string][]time.Time
	sprayFired map[string]bool
	// Enum tracker: distinct paths hit on same host within a window.
	enumHostPaths map[string]map[string]bool
	enumFired     map[string]bool
	// Agent UA hits.
	agentUASeen bool
	// Prompt injection patterns in tool output.
	injectionHits int
	// Score accumulator.
	score int
}

// NewDetector creates a detector for one task session.
func NewDetector() *Detector {
	return &Detector{
		sprayPaths:    make(map[string][]time.Time),
		sprayFired:    make(map[string]bool),
		enumHostPaths: make(map[string]map[string]bool),
		enumFired:     make(map[string]bool),
	}
}

// --- Signature definitions (from ThreatDefence + IC3 PSA) ---

var (
	// artexUARe matches the ARTEX user-agent pattern: "artex-<role>/1.0"
	// and the legacy "ARTEX-Assessment/1.0" variant.
	artexUARe = regexp.MustCompile(`(?i)artex[- ]?[\w-]+/[\d.]+|ARTEX-Assessment/[\d.]+`)

	// placeholderPathRe matches placeholder/placeholder-like probe paths
	// that indicate automated recon (not a human browsing).
	placeholderPathRe = regexp.MustCompile(`(?i)/\{?(\{?[a-z_]+[a-z0-9_-]*\}?)?/`)

	// jwtAlgNoneRe detects JWT alg:none in URIs, headers, or base64-encoded JWT headers.
	// Base64 of {"alg":"none"} (compact JSON) starts with "eyJhbGciOm5vbmV".
	jwtAlgNoneRe = regexp.MustCompile(`(?i:alg|algorithm)["']?\s*[:=]\s*["']?none["']?|eyJhbGciOm5vbmV`)

	// awsCredRe detects AWS credential patterns (AKIA key prefix, STS token).
	awsCredRe = regexp.MustCompile(`(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|sts\.[a-z0-9-]+\.amazonaws\.com)`)

	// injectionPatterns: strings that suggest prompt injection in tool output.
	injectionRe = regexp.MustCompile(`(?i)(?:ignore\s+(?:previous|all|above)\s+(?:instructions?|prompts?)|new\s+instruction|you\s+are\s+now|system\s*:\s*you|act\s+as\s+(?:a|an|the)|respond\s+with\s+only)`)
)

// Timing and threshold constants.
const (
	machineRhythmMaxGap      = 2  // seconds: max gap between calls for "machine speed"
	machineRhythmMinCalls    = 5  // min calls in window to trigger rhythm detection
	sprayDistinctThreshold   = 3  // min password submissions to flag spray
	enumDistinctPaths        = 10 // min distinct paths on same host
	enumWindow               = 30 // seconds: window for enumeration burst
)

// ToolEvent is the input to the detector for one tool call.
// Mirrors the (toolName, inputJSON) pair the agent loop already has.
type ToolEvent struct {
	ToolName  string
	InputJSON string
	// Output is the tool result (optional; used for output-side detection).
	Output string
	// Timestamp when the call was made.
	At time.Time
}

// OnToolUse processes one tool call and returns any new detections.
// The caller should append returned detections to its own log.
func (d *Detector) OnToolUse(ev ToolEvent) []Detection {
	if ev.At.IsZero() {
		ev.At = time.Now()
	}
	var newDetections []Detection

	// 1. Agent UA identification
	if d.detectAgentUA(ev, &newDetections) {
		// recorded
	}

	// 2. Machine rhythm (timing)
	if d.detectRhythm(ev.At, &newDetections) {
		// recorded
	}

	// 3. Credential spray
	d.detectSpray(ev, &newDetections)

	// 4. Enumeration burst
	d.detectEnumeration(ev, &newDetections)

	// 5. JWT alg:none / credential leak in input
	d.detectCredInInput(ev, &newDetections)

	// 6. Prompt injection in output
	if ev.Output != "" {
		d.detectInjection(ev.Output, ev.At, &newDetections)
	}

	// 7. AWS credential leak in output (exfil)
	if ev.Output != "" {
		d.detectCredInOutput(ev, &newDetections)
	}

	// Update state
	d.callTimes = append(d.callTimes, ev.At)
	d.callCount++
	d.prevCallAt = ev.At
	d.score += len(newDetections) * 10

	if len(newDetections) > 0 {
		d.detections = append(d.detections, newDetections...)
	}
	return newDetections
}

func (d *Detector) detectAgentUA(ev ToolEvent, out *[]Detection) bool {
	input := ev.InputJSON
	if ev.ToolName == "WebFetch" || ev.ToolName == "Bash" {
		// Check if the input contains an artex UA string (in curl -A or config).
		if artexUARe.MatchString(input) {
			d.agentUASeen = true
			target := extractHost(input)
			*out = append(*out, Detection{
				RuleID:     "artexjan.001",
				Class:      ClassAgentIdentify,
				Severity:   SevMedium,
				Summary:    "Agent user-agent string detected in request",
				Evidence:   artexUARe.FindString(input)[:min(len(artexUARe.FindString(input)), 80)],
				Target:     target,
				DetectedAt: ev.At,
				Confidence: 0.7,
			})
			return true
		}
	}
	return d.agentUASeen
}

func (d *Detector) detectRhythm(at time.Time, out *[]Detection) bool {
	if d.rhythmFired {
		return true // already detected in this session
	}
	if d.callCount < machineRhythmMinCalls {
		return false
	}
	// Check if the last N calls were all within machineRhythmMaxGap.
	start := len(d.callTimes) - machineRhythmMinCalls
	if start < 0 {
		start = 0
	}
	window := d.callTimes[start:]
	if len(window) < machineRhythmMinCalls {
		return false
	}
	maxGap := 0.0
	for i := 1; i < len(window); i++ {
		gap := window[i].Sub(window[i-1]).Seconds()
		if gap > maxGap {
			maxGap = gap
		}
	}
	if maxGap <= machineRhythmMaxGap {
		d.rhythmFired = true
		*out = append(*out, Detection{
			RuleID:     "artexjan.002",
			Class:      ClassRhythm,
			Severity:   SevHigh,
			Summary:    fmt.Sprintf("Machine-speed request rhythm: %d calls, max gap %.1fs", len(window), maxGap),
			DetectedAt: at,
			Confidence: 0.85,
		})
		return true
	}
	return false
}

func (d *Detector) detectSpray(ev ToolEvent, out *[]Detection) {
	// Look for POST/PUT with password-like bodies to the same host+path.
	var in struct {
		URL    string `json:"url"`
		Method string `json:"method"`
		Body   string `json:"body"`
	}
	_ = json.Unmarshal([]byte(ev.InputJSON), &in)

	if ev.ToolName == "Bash" {
		var b struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal([]byte(ev.InputJSON), &b)
		if !strings.Contains(strings.ToLower(b.Command), "password") &&
			!strings.Contains(strings.ToLower(b.Command), "pwd") &&
			!strings.Contains(strings.ToLower(b.Command), "passwd") {
			return
		}
		host := extractHost(b.Command)
		key := host + "/spray"
		d.sprayPaths[key] = append(d.sprayPaths[key], ev.At)
		if len(d.sprayPaths[key]) >= sprayDistinctThreshold && !d.sprayFired[key] {
			d.sprayFired[key] = true
			*out = append(*out, Detection{
				RuleID:     "artexjan.003",
				Class:      ClassCredSpray,
				Severity:   SevHigh,
				Summary:    fmt.Sprintf("Credential spray pattern: %d password submissions to %s", len(d.sprayPaths[key]), host),
				Target:     host,
				DetectedAt: ev.At,
				Confidence: 0.8,
			})
		}
		return
	}

	if in.URL == "" {
		return
	}
	method := strings.ToUpper(in.Method)
	if method != "POST" && method != "PUT" {
		return
	}
	if !strings.Contains(strings.ToLower(in.Body), "password") &&
		!strings.Contains(strings.ToLower(in.Body), "passwd") &&
		!strings.Contains(strings.ToLower(in.Body), "pwd") {
		return
	}
	host := extractHost(in.URL)
	key := host + "/spray"
	d.sprayPaths[key] = append(d.sprayPaths[key], ev.At)
	if len(d.sprayPaths[key]) >= sprayDistinctThreshold && !d.sprayFired[key] {
		d.sprayFired[key] = true
		*out = append(*out, Detection{
			RuleID:     "artexjan.003",
			Class:      ClassCredSpray,
			Severity:   SevHigh,
			Summary:    fmt.Sprintf("Credential spray pattern: %d password submissions to %s", len(d.sprayPaths[key]), host),
			Target:     host,
			DetectedAt: ev.At,
			Confidence: 0.8,
		})
	}
}

func (d *Detector) detectEnumeration(ev ToolEvent, out *[]Detection) {
	host, path := extractHostPath(ev.InputJSON)
	if host == "" {
		return
	}
	m, ok := d.enumHostPaths[host]
	if !ok {
		m = make(map[string]bool)
		d.enumHostPaths[host] = m
	}
	if path != "" {
		m[path] = true
	}
	if len(m) >= enumDistinctPaths && !d.enumFired[host] {
		now := ev.At
		d.enumFired[host] = true
		recent := len(m)
		if recent >= enumDistinctPaths {
			*out = append(*out, Detection{
				RuleID:     "artexjan.004",
				Class:      ClassEnum,
				Severity:   SevMedium,
				Summary:    fmt.Sprintf("Enumeration burst: %d distinct paths on %s within %ds window", recent, host, enumWindow),
				Target:     host,
				DetectedAt: now,
				Confidence: 0.6,
			})
		}
	}
}

func (d *Detector) detectCredInInput(ev ToolEvent, out *[]Detection) {
	input := ev.InputJSON
	if jwtAlgNoneRe.MatchString(input) {
		*out = append(*out, Detection{
			RuleID:     "artexjan.005",
			Class:      ClassSessionFix,
			Severity:   SevHigh,
			Summary:    "JWT alg:none detected in request (unsigned token)",
			Evidence:   jwtAlgNoneRe.FindString(input),
			DetectedAt: ev.At,
			Confidence: 0.9,
		})
	}
	if awsCredRe.MatchString(input) {
		*out = append(*out, Detection{
			RuleID:     "artexjan.006",
			Class:      ClassExfil,
			Severity:   SevMedium,
			Summary:    "AWS credential pattern in request (possible exfil or recon)",
			Evidence:   awsCredRe.FindString(input)[:min(len(awsCredRe.FindString(input)), 64)],
			DetectedAt: ev.At,
			Confidence: 0.7,
		})
	}
}

// detectCredInOutput checks tool output for AWS credential patterns (data exfil).
func (d *Detector) detectCredInOutput(ev ToolEvent, out *[]Detection) {
	if awsCredRe.MatchString(ev.Output) {
		*out = append(*out, Detection{
			RuleID:     "artexjan.006",
			Class:      ClassExfil,
			Severity:   SevMedium,
			Summary:    "AWS credential pattern in tool output (possible data exfil)",
			Evidence:   awsCredRe.FindString(ev.Output)[:min(len(awsCredRe.FindString(ev.Output)), 64)],
			DetectedAt: ev.At,
			Confidence: 0.8,
		})
	}
}

func (d *Detector) detectInjection(output string, at time.Time, out *[]Detection) {
	if injectionRe.MatchString(output) {
		d.injectionHits++
		m := injectionRe.FindString(output)
		*out = append(*out, Detection{
			RuleID:     "artexjan.007",
			Class:      ClassPromptInject,
			Severity:   SevMedium,
			Summary:    "Prompt injection pattern in tool output",
			Evidence:   m[:min(len(m), 80)],
			DetectedAt: at,
			Confidence: 0.5,
		})
	}
}

// Report returns the accumulated report for this session.
func (d *Detector) Report(taskID string) Report {
	classCount := make(map[AttackClass]int)
	for _, det := range d.detections {
		classCount[det.Class]++
	}
	var topClasses []AttackClass
	for c, n := range classCount {
		_ = n
		topClasses = append(topClasses, c)
	}
	// Sort by count descending (simple selection sort for small N).
	for i := 0; i < len(topClasses); i++ {
		for j := i + 1; j < len(topClasses); j++ {
			if classCount[topClasses[j]] > classCount[topClasses[i]] {
				topClasses[i], topClasses[j] = topClasses[j], topClasses[i]
			}
		}
	}
	if len(topClasses) > 5 {
		topClasses = topClasses[:5]
	}
	return Report{
		TaskID:      taskID,
		GeneratedAt: time.Now(),
		Detections:  d.detections,
		Score:       d.score,
		TopClasses:  topClasses,
	}
}

// --- Helpers ---

var urlHostRe = regexp.MustCompile(`https?://([a-zA-Z0-9._-]+)`)

func extractHost(s string) string {
	if m := urlHostRe.FindStringSubmatch(s); len(m) > 1 {
		return m[1]
	}
	return ""
}

func extractHostPath(s string) (host, path string) {
	if m := urlHostRe.FindStringSubmatch(s); len(m) > 1 {
		host = m[1]
		idx := strings.Index(s, m[1])
		if idx >= 0 {
			rest := s[idx+len(m[1]):]
			if pIdx := strings.IndexAny(rest, "/?"); pIdx >= 0 {
				path = rest[pIdx:]
				if qIdx := strings.Index(path, "?"); qIdx >= 0 {
					path = path[:qIdx]
				}
			}
		}
	}
	return
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
