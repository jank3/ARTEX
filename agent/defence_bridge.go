package agent

import (
	"context"
	"time"

	"github.com/Autumn-27/artex/defence"
)

// defenceDetector is the per-session defence detector that observes tool calls
// and accumulates agentic-AI attack detections. It is created alongside the
// poll-loop and gate-constant detectors in captureRunSession.
//
// Unlike the other detectors, it does NOT abort the run — it records findings
// for post-hoc reporting and rule generation. The blue team gets the rules
// after the pentest completes.

type defenceDetector struct {
	det *defence.Detector
}

func newDefenceDetector() *defenceDetector {
	return &defenceDetector{det: defence.NewDetector()}
}

// onToolUse feeds a tool call into the defence detector.
func (d *defenceDetector) onToolUse(toolName, inputJSON string) []defence.Detection {
	ev := defence.ToolEvent{
		ToolName:  toolName,
		InputJSON: inputJSON,
		At:        time.Now(),
	}
	return d.det.OnToolUse(ev)
}

// onToolResult feeds a tool result (output text) into the detector for
// prompt-injection detection.
func (d *defenceDetector) onToolResult(output string) {
	if output == "" {
		return
	}
	ev := defence.ToolEvent{
		ToolName: "result",
		Output:   output,
		At:       time.Now(),
	}
	d.det.OnToolUse(ev)
}

// Report returns the accumulated report.
func (d *defenceDetector) Report(taskID string) defence.Report {
	return d.det.Report(taskID)
}

// --- Context plumbing ---

type defenceDetectorKey struct{}

func withDefenceDetector(ctx context.Context, dd *defenceDetector) context.Context {
	return context.WithValue(ctx, defenceDetectorKey{}, dd)
}

func defenceDetectorFromContext(ctx context.Context) *defenceDetector {
	dd, _ := ctx.Value(defenceDetectorKey{}).(*defenceDetector)
	return dd
}
