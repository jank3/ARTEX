package defence

import (
	"encoding/json"
	"time"
)

// Severity ranks a detected agentic-attack signature.
type Severity int

const (
	SevInfo    Severity = iota // informational, likely benign
	SevLow                     // noteworthy but common
	SevMedium                  // matches a known agentic-attack pattern
	SevHigh                    // strong indicator of automated agent activity
	SevCritical                // compound signature: multiple patterns converge
)

func (s Severity) String() string {
	switch s {
	case SevInfo:
		return "info"
	case SevLow:
		return "low"
	case SevMedium:
		return "medium"
	case SevHigh:
		return "high"
	case SevCritical:
		return "critical"
	default:
		return "unknown"
	}
}

// MarshalJSON encodes Severity as a string for human-friendly JSON.
func (s Severity) MarshalJSON() ([]byte, error) {
	return []byte(`"` + s.String() + `"`), nil
}

// UnmarshalJSON accepts both string and int representations.
func (s *Severity) UnmarshalJSON(data []byte) error {
	// Try string first
	if len(data) > 0 && data[0] == '"' {
		str := string(data[1 : len(data)-1])
		switch str {
		case "info":
			*s = SevInfo
		case "low":
			*s = SevLow
		case "medium":
			*s = SevMedium
		case "high":
			*s = SevHigh
		case "critical":
			*s = SevCritical
		default:
			*s = SevInfo
		}
		return nil
	}
	// Fallback: int
	var n int
	if err := json.Unmarshal(data, &n); err != nil {
		return err
	}
	*s = Severity(n)
	return nil
}

// AttackClass is a coarse category of agentic AI attack vector (from IC3 PSA261205
// and ThreatDefence/agentic-attack-detections).
type AttackClass string

const (
	ClassRecon         AttackClass = "automated_recon"
	ClassCredSpray     AttackClass = "credential_spray"
	ClassEnum          AttackClass = "enumeration"
	ClassSessionFix    AttackClass = "session_fixation"
	ClassExfil         AttackClass = "data_exfiltration"
	ClassPromptInject  AttackClass = "prompt_injection"
	ClassAgentIdentify AttackClass = "agent_identification"
	ClassRhythm        AttackClass = "machine_rhythm"
)

// Detection is a single matched agentic-attack signature.
type Detection struct {
	// RuleID is a stable identifier (e.g. "artexjan.001").
	RuleID string `json:"rule_id"`
	// Class groups the detection into a coarse attack category.
	Class AttackClass `json:"attack_class"`
	// Severity of this individual match.
	Severity Severity `json:"severity"`
	// Summary is a one-line human-readable description.
	Summary string `json:"summary"`
	// Evidence is the raw data that triggered the match.
	Evidence string `json:"evidence,omitempty"`
	// Target is the host/path/endpoint affected.
	Target string `json:"target,omitempty"`
	// DetectedAt is when the match was recorded.
	DetectedAt time.Time `json:"detected_at"`
	// Confidence: 0.0–1.0 heuristic confidence this is agent traffic.
	Confidence float64 `json:"confidence"`
}

// Report is the accumulated defence output for one session or task.
type Report struct {
	// TaskID links this report to an ARTEX task.
	TaskID string `json:"task_id,omitempty"`
	// GeneratedAt is when the report was produced.
	GeneratedAt time.Time `json:"generated_at"`
	// Detections are all matches, in order.
	Detections []Detection `json:"detections"`
	// Score is an aggregate 0-100 "agentic-attack likelihood" for this session.
	Score int `json:"score"`
	// TopClasses are the most frequent attack classes.
	TopClasses []AttackClass `json:"top_classes,omitempty"`
}

// RuleFormat enumerates the output formats the rules generator supports.
type RuleFormat string

const (
	FormatSigma     RuleFormat = "sigma"
	FormatSuricata  RuleFormat = "suricata"
	FormatZeek      RuleFormat = "zeek"
	FormatKQL       RuleFormat = "kql"
	FormatYARA      RuleFormat = "yara"
	FormatSTIX      RuleFormat = "stix21"
	FormatCloudflare RuleFormat = "cloudflare_waf"
	FormatCSV       RuleFormat = "csv"
)

// GeneratedRule is one detection rule in a specific format.
type GeneratedRule struct {
	Format   RuleFormat `json:"format"`
	Content  string     `json:"content"`
	Filename string     `json:"filename"`
}

// RuleSet is the full output of the rules generator for one Report.
type RuleSet struct {
	Report  *Report        `json:"-"`
	Rules   []GeneratedRule `json:"rules"`
}
