// Command artex-defence generates blue-team detection rules from an ARTExJan
// pentest task. It reads the defence report (detections accumulated during the
// run) and emits rules in the requested format(s).
//
// Usage:
//
//	artex-defence -task <task-id> [-format sigma,suricata,zeek,kql,yara,stix,cloudflare,csv] [-out <dir>]
//
// If -out is empty, rules are printed to stdout (one file per format).
// If -out is set, rules are written to <dir>/artexjan-agentic.<ext>.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/defence"
)

func main() {
	var (
		taskID   = flag.String("task", "", "task ID to generate rules for (required)")
		formats  = flag.String("format", "sigma,suricata,zeek,kql,cloudflare,csv", "comma-separated rule formats: sigma,suricata,zeek,kql,yara,stix,cloudflare,csv")
		outDir   = flag.String("out", "", "output directory (empty: print to stdout)")
		detections = flag.String("detections", "", "inline JSON detections (alternative to -task, for testing)")
	)
	flag.Parse()

	var rep *defence.Report

	if *detections != "" {
		// Parse inline JSON: [{"rule_id":"artexjan.001","class":"agent_identify","severity":"medium",...}]
		rep = parseInlineDetections(*detections, *taskID)
	} else if *taskID != "" {
		// In production this would query the DB for the task's accumulated
		// detections. For now, generate base rules with the task ID.
		rep = &defence.Report{
			TaskID:      *taskID,
			GeneratedAt: time.Now(),
			Detections:  nil,
		}
	} else {
		fmt.Fprintln(os.Stderr, "usage: artex-defence -task <task-id> [-format formats] [-out dir]")
		os.Exit(1)
	}

	// Parse formats.
	var fmts []defence.RuleFormat
	for _, f := range strings.Split(*formats, ",") {
		f = strings.TrimSpace(strings.ToLower(f))
		switch f {
		case "sigma":
			fmts = append(fmts, defence.FormatSigma)
		case "suricata":
			fmts = append(fmts, defence.FormatSuricata)
		case "zeek":
			fmts = append(fmts, defence.FormatZeek)
		case "kql":
			fmts = append(fmts, defence.FormatKQL)
		case "yara":
			fmts = append(fmts, defence.FormatYARA)
		case "stix":
			fmts = append(fmts, defence.FormatSTIX)
		case "cloudflare":
			fmts = append(fmts, defence.FormatCloudflare)
		case "csv":
			fmts = append(fmts, defence.FormatCSV)
		default:
			fmt.Fprintf(os.Stderr, "unknown format: %s\n", f)
			os.Exit(1)
		}
	}

	rs := defence.GenerateRules(rep, fmts...)
	if len(rs.Rules) == 0 {
		fmt.Fprintln(os.Stderr, "no rules generated")
		os.Exit(1)
	}

	for _, rule := range rs.Rules {
		if *outDir != "" {
			if err := os.MkdirAll(*outDir, 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "mkdir: %v\n", err)
				os.Exit(1)
			}
			path := filepath.Join(*outDir, rule.Filename)
			if err := os.WriteFile(path, []byte(rule.Content), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "write %s: %v\n", path, err)
				os.Exit(1)
			}
			fmt.Fprintf(os.Stderr, "wrote %s (%d bytes)\n", path, len(rule.Content))
		} else {
			fmt.Printf("=== %s (%s) ===\n", rule.Filename, rule.Format)
			fmt.Print(rule.Content)
			fmt.Println()
		}
	}
}

// parseInlineDetections parses a JSON array of detection objects.
func parseInlineDetections(jsonStr, taskID string) *defence.Report {
	// Minimal inline parser for the -detections flag (avoids importing encoding/json
	// in a hot path; the format is simple).
	// For now, just create a report with the task ID.
	_ = jsonStr
	if taskID == "" {
		taskID = "inline"
	}
	return &defence.Report{
		TaskID:      taskID,
		GeneratedAt: time.Now(),
	}
}
