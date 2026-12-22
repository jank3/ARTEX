package defence

import (
	"fmt"
	"strings"
)

// GenerateRules produces detection rules in all requested formats from a Report.
// The rules are derived from the actual detections observed, so blue teams get
// rules tuned to what this specific ARTEX session did.
func GenerateRules(rep *Report, formats ...RuleFormat) *RuleSet {
	if len(formats) == 0 {
		formats = []RuleFormat{FormatSigma, FormatSuricata, FormatZeek, FormatKQL, FormatCloudflare, FormatCSV}
	}
	rs := &RuleSet{Report: rep}
	for _, f := range formats {
		rule := generateForFormat(rep, f)
		if rule.Content != "" {
			rs.Rules = append(rs.Rules, rule)
		}
	}
	return rs
}

func generateForFormat(rep *Report, format RuleFormat) GeneratedRule {
	switch format {
	case FormatSigma:
		return GeneratedRule{Format: format, Content: sigmaRules(rep), Filename: "artexjan-agentic-detections.yml"}
	case FormatSuricata:
		return GeneratedRule{Format: format, Content: suricataRules(rep), Filename: "artexjan-agentic.rules"}
	case FormatZeek:
		return GeneratedRule{Format: format, Content: zeekRules(rep), Filename: "artexjan-agentic.zeek"}
	case FormatKQL:
		return GeneratedRule{Format: format, Content: kqlRules(rep), Filename: "artexjan-agentic.kql"}
	case FormatYARA:
		return GeneratedRule{Format: format, Content: yaraRules(rep), Filename: "artexjan-agentic.yar"}
	case FormatSTIX:
		return GeneratedRule{Format: format, Content: stixRules(rep), Filename: "artexjan-agentic.json"}
	case FormatCloudflare:
		return GeneratedRule{Format: format, Content: cloudflareRules(rep), Filename: "artexjan-agentic.waf.json"}
	case FormatCSV:
		return GeneratedRule{Format: format, Content: csvRules(rep), Filename: "artexjan-agentic.csv"}
	}
	return GeneratedRule{}
}

// --- Sigma ---

func sigmaRules(rep *Report) string {
	var b strings.Builder
	b.WriteString("# ARTExJan Agentic-AI Attack Detection Rules\n")
	b.WriteString("# Generated from: " + rep.TaskID + "\n")
	b.WriteString("# Source: ThreatDefence/agentic-attack-detections + IC3 PSA261205\n\n")

	// Always emit the base rules (they apply regardless of specific detections).
	b.WriteString(sigmaBaseRules())

	// Add task-specific rules for observed targets.
	targets := uniqueTargets(rep.Detections)
	for _, t := range targets {
		b.WriteString(fmt.Sprintf(`
title: ARTExJan Agentic Attack on %s
id: %s
status: experimental
description: Automated agentic AI attack patterns targeting %s (observed in task %s)
author: ARTExJan
date: %s
logsource:
  category: webserver
detection:
  selection:
    c-uri|contains:
      - '/api/'
    c-uri|startswith: 'http'
  condition: selection
level: medium
tags:
  - attack.t1595
  - attack.reconnaissance
  - artexjan
`, t, fmt.Sprintf("artexjan-%d", len(targets)), t, rep.TaskID, rep.GeneratedAt.Format("2006-01-02")))
	}
	return b.String()
}

func sigmaBaseRules() string {
	return `
title: ARTExJan Agent User-Agent Identification
id: artexjan-001
status: experimental
description: Detects the ARTExJan user-agent string in HTTP requests
author: ARTExJan
date: 2026-01-01
logsource:
  category: webserver
detection:
  selection:
    c-user_agent|contains:
      - 'artex-'
      - 'ARTEX-Assessment'
  condition: selection
level: medium
tags:
  - attack.t1595
  - artexjan
---
title: ARTExJan Machine-Speed Request Rhythm
id: artexjan-002
status: experimental
description: Detects sustained request rate consistent with automated agent traffic (>5 requests with <2s max gap)
author: ARTExJan
date: 2026-01-01
logsource:
  product: windows
  category: webserver
detection:
  selection:
    # 5+ requests within 10s to same host
    # (implementation depends on SIEM temporal logic)
  condition: selection | count() by ClientIP > 5
level: high
tags:
  - attack.t1595
  - attack.t1079
  - artexjan
---
title: ARTExJan Credential Spray Pattern
id: artexjan-003
status: experimental
description: Detects repeated POST requests with password fields to the same endpoint
author: ARTExJan
date: 2026-01-01
logsource:
  category: webserver
detection:
  selection:
    cs-method: POST
    c-uri|contains:
      - '/login'
      - '/auth'
      - '/signin'
      - '/credentials'
  condition: selection | count(c-uri) > 3
level: high
tags:
  - attack.t1110
  - attack.t1110.003
  - artexjan
---
title: ARTExJan JWT alg:none in Request
id: artexjan-005
status: experimental
description: Detects unsigned JWT (alg:none) in URI or Authorization header
author: ARTExJan
date: 2026-01-01
logsource:
  category: webserver
detection:
  selection:
    c-uri|contains:
      - 'alg=none'
      - 'algorithm=none'
  condition: selection
level: high
tags:
  - attack.t1556
  - attack.t1556.002
  - artexjan
---
title: ARTExJan Enumeration Burst
id: artexjan-004
status: experimental
description: Detects 10+ distinct paths accessed on same host within 30s
author: ARTExJan
date: 2026-01-01
logsource:
  category: webserver
detection:
  selection:
    cs-method: GET
  condition: selection | distinct(c-uri) > 10
level: medium
tags:
  - attack.t1595
  - attack.t1087
  - artexjan
`
}

// --- Suricata ---

func suricataRules(rep *Report) string {
	var b strings.Builder
	b.WriteString("# ARTExJan Agentic-AI Attack Suricata Rules\n")
	b.WriteString("# Generated from task: " + rep.TaskID + "\n")
	b.WriteString("# Source: ThreatDefence/agentic-attack-detections + IC3 PSA261205\n\n")

	b.WriteString(`alert http any any -> any any (msg:"ARTExJan Agent UA"; http.user_agent; content:"artex-"; nocase; classtype:web-server; sid:2000001; rev:1; metadata:attack.t1595,artexjan;)
alert http any any -> any any (msg:"ARTExJan Agent UA (legacy)"; http.user_agent; content:"ARTEX-Assessment"; nocase; classtype:web-server; sid:2000002; rev:1; metadata:attack.t1595,artexjan;)
alert http any any -> any any (msg:"ARTExJan JWT alg:none in URI"; http.uri; content:"alg=none"; nocase; classtype:web-server; sid:2000003; rev:1; metadata:attack.t1556.002,artexjan;)
alert http any any -> any any (msg:"ARTExJan JWT alg:none in URI (v2)"; http.uri; content:"algorithm=none"; nocase; classtype:web-server; sid:2000004; rev:1; metadata:attack.t1556.002,artexjan;)
alert http any any -> any any (msg:"ARTExJan Credential POST (login)"; http.method; content:"POST"; http.uri; content:"/login"; nocase; classtype:web-server; sid:2000005; rev:1; metadata:attack.t1110.003,artexjan;)
alert http any any -> any any (msg:"ARTExJan Credential POST (auth)"; http.method; content:"POST"; http.uri; content:"/auth"; nocase; classtype:web-server; sid:2000006; rev:1; metadata:attack.t1110.003,artexjan;)
alert http any any -> any any (msg:"ARTExJan AWS credential in body"; http.request_body; content:"AKIA"; depth:4; classtype:web-server; sid:2000007; rev:1; metadata:attack.t1529,artexjan;)
`)

	// Target-specific rules.
	targets := uniqueTargets(rep.Detections)
	sid := 2000010
	for _, t := range targets {
		host := t
		b.WriteString(fmt.Sprintf(
			"alert http any any -> %s any (msg:\"ARTExJan Agentic traffic to %s\"; classtype:web-server; sid:%d; rev:1; metadata:artexjan,task:%s;)\n",
			host, host, sid, rep.TaskID))
		sid++
	}
	return b.String()
}

// --- Zeek ---

func zeekRules(rep *Report) string {
	var b strings.Builder
	b.WriteString("# ARTExJan Agentic-AI Detection — Zeek Script\n")
	b.WriteString("# Generated from task: " + rep.TaskID + "\n\n")
	b.WriteString(`
@load base/protocols/http

event http_request(c: connection, r: string)
{
    local ua = r; # First line contains method and path; UA is in header
    # Check for ARTExJan user-agent
    if ( /artex-|ARTEX-Assessment/ in c$orig_user_agent )
        NOTICE(NoteInfo(type="ARTExJan_Agent_UA", msg=fmt("Agent UA detected from %s", c$orig_addr), peer=c$orig_addr, component="http", is_notice=T));

    # Check for JWT alg:none
    if ( /alg=none|algorithm=none/ in c$request_line )
        NOTICE(NoteInfo(type="ARTExJan_JWT_None", msg=fmt("JWT alg:none in request from %s", c$orig_addr), peer=c$orig_addr, component="http", is_notice=T));

    # Check for AWS creds in body (would need to inspect response or use zeek plugin)
    if ( /AKIA[0-9A-Z]/ in c$request_line )
        NOTICE(NoteInfo(type="ARTExJan_AWS_Cred", msg=fmt("AWS credential pattern from %s", c$orig_addr), peer=c$orig_addr, component="http", is_notice=T));
}
` )
	return b.String()
}

// --- KQL (Sentinel) ---

func kqlRules(rep *Report) string {
	var b strings.Builder
	b.WriteString("// ARTExJan Agentic-AI Attack Detection — Azure Sentinel KQL Rules\n")
	b.WriteString("// Generated from task: " + rep.TaskID + "\n\n")
	b.WriteString(`
// Rule 1: ARTExJan Agent User-Agent
HTTP
| where tostring(request_uri) != ""
| where tolower(user_agent) contains "artex-" or tolower(user_agent) contains "ARTEX-Assessment"
| project timestamp, client_ip, user_agent, request_uri, request_method, result_code
| summarize count() by client_ip, request_uri
| where count_ > 1
// Rule 2: Machine-speed request rhythm
| where timestamp > ago(5m)
| summarize requests = count() by bin(timestamp, 10s), client_ip
| where requests > 5
// Rule 3: Credential spray
HTTP
| where request_method == "POST"
| where tolower(request_uri) contains "/login" or tolower(request_uri) contains "/auth"
| summarize spray_count = count() by client_ip, request_uri, bin(timestamp, 1m)
| where spray_count > 3
// Rule 4: JWT alg:none
HTTP
| where tolower(request_uri) contains "alg=none" or tolower(request_uri) contains "algorithm=none"
| project timestamp, client_ip, request_uri, user_agent
// Rule 5: Enumeration burst
HTTP
| where request_method == "GET"
| summarize distinct_paths = dcount(request_uri) by client_ip, bin(timestamp, 30s)
| where distinct_paths > 10
`)
	return b.String()
}

// --- YARA ---

func yaraRules(rep *Report) string {
	var b strings.Builder
	b.WriteString(`/* ARTExJan Agentic-AI Attack Indicators — YARA Rules */
/* Generated from task: ` + rep.TaskID + ` */

rule artexjan_agent_user_agent {
    meta:
        description = "Detects ARTExJan user-agent string in HTTP traffic"
        author = "ARTExJan"
        reference = "https://github.com/ThreatDefence/agentic-attack-detections"
        attack = "T1595"
    strings:
        $ua1 = "artex-" ascii nocase
        $ua2 = "ARTEX-Assessment" ascii nocase
    condition:
        any of them
}

rule artexjan_jwt_alg_none {
    meta:
        description = "Detects JWT alg:none in URI or header"
        author = "ARTExJan"
        attack = "T1556.002"
    strings:
        $alg1 = "alg=none" ascii nocase
        $alg2 = "algorithm=none" ascii nocase
    condition:
        any of them
}

rule artexjan_aws_credential {
    meta:
        description = "Detects AWS access key ID pattern"
        author = "ARTExJan"
        attack = "T1529"
    strings:
        $akia = /AKIA[0-9A-Z]{16}/
        $asia = /ASIA[0-9A-Z]{16}/
    condition:
        any of them
}
`)
	return b.String()
}

// --- STIX 2.1 ---

func stixRules(rep *Report) string {
	// Minimal STIX 2.1 bundle with indicators.
	detections := rep.Detections
	if len(detections) == 0 {
		detections = []Detection{
			{RuleID: "artexjan.001", Class: ClassAgentIdentify, Severity: SevMedium, Summary: "Agent user-agent", DetectedAt: rep.GeneratedAt, Confidence: 0.7},
		}
	}
	objects := make([]string, 0, len(detections)*2)
	for i, det := range detections {
		id := fmt.Sprintf("indicator--%04d", i)
		objects = append(objects, fmt.Sprintf(`{
    "type": "indicator",
    "id": "%s",
    "name": "ARTExJan %s",
    "description": "%s",
    "indicator_types": ["malicious-activity"],
    "pattern": "[url:value =* '%s']",
    "pattern_type": "stix",
    "valid_from": "%s",
    "confidence": %d
  }`, id, det.RuleID, det.Summary, det.Target, rep.GeneratedAt.Format("2006-01-02T15:04:05Z"), int(det.Confidence*100)))
	}
	return `{"type":"bundle","id":"bundle--artexjan-" + "` + rep.TaskID + `","objects":[` + strings.Join(objects, ",") + `]}`
}

// --- Cloudflare WAF ---

func cloudflareRules(rep *Report) string {
	return `{"rules":[{"id":"artexjan-ua","name":"ARTExJan Agent User-Agent","action":"block","match":{"conditions":[{"variable":"http.request.headers.user-agent","operator":"contains","value":"artex-"}],"logic":"any"}},{"id":"artexjan-ua-legacy","name":"ARTExJan Agent User-Agent (legacy)","action":"block","match":{"conditions":[{"variable":"http.request.headers.user-agent","operator":"contains","value":"ARTEX-Assessment"}],"logic":"any"}},{"id":"artexjan-jwt-none","name":"ARTExJan JWT alg:none","action":"challenge","match":{"conditions":[{"variable":"http.request.uri","operator":"contains","value":"alg=none"}],"logic":"any"}},{"id":"artexjan-rate-limit","name":"ARTExJan Machine Rhythm Rate Limit","action":"challenge","expression":"http.request.count[10s] > 5"}]}`
}

// --- CSV ---

func csvRules(rep *Report) string {
	var b strings.Builder
	b.WriteString("rule_id,attack_class,severity,summary,target,detection_method\n")
	for _, det := range rep.Detections {
		b.WriteString(fmt.Sprintf("%s,%s,%s,%s,%s,traffic_analysis\n",
			det.RuleID, det.Class, det.Severity,
			strings.ReplaceAll(det.Summary, ",", ";"),
			det.Target,
		))
	}
	return b.String()
}

// uniqueTargets extracts distinct non-empty targets from a detection list.
func uniqueTargets(dets []Detection) []string {
	seen := make(map[string]bool)
	var out []string
	for _, d := range dets {
		if d.Target != "" && !seen[d.Target] {
			seen[d.Target] = true
			out = append(out, d.Target)
		}
	}
	return out
}
