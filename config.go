package main

import (
	"os"
	"path/filepath"
	"strings"
)

// ====================================================================
//  TOOL-SPECIFIC EXTRA ENGINE
// ====================================================================

// parseKeyValueLines parses "key=value" / "key: value" style config lines.
func parseKeyValueLines(text string) map[string]string {
	out := map[string]string{}
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "//") || strings.HasPrefix(ln, ";") {
			continue
		}
		sep := "="
		if i := strings.Index(ln, ":"); i > 0 && (strings.Index(ln, "=") < 0 || i < strings.Index(ln, "=")) {
			sep = ":"
		}
		parts := strings.SplitN(ln, sep, 2)
		if len(parts) == 2 {
			out[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	return out
}

// scoreConfigMap grades a set of config key=value pairs against expected hardening.
type configRule struct {
	Key      string
	BadVals  []string
	GoodVals []string
	Sev      string
	Title    string
	Tech     string
	Detail   string
}

func auditConfigMap(src string, cfg map[string]string, rules []configRule) []Finding {
	var fs []Finding
	for _, r := range rules {
		v, ok := cfg[r.Key]
		if !ok {
			continue
		}
		low := strings.ToLower(v)
		bad := false
		for _, b := range r.BadVals {
			if strings.Contains(low, strings.ToLower(b)) {
				bad = true
				break
			}
		}
		if !bad && len(r.GoodVals) > 0 {
			good := false
			for _, g := range r.GoodVals {
				if strings.EqualFold(v, g) {
					good = true
					break
				}
			}
			if !good {
				bad = true
			}
		}
		if !bad {
			continue
		}
		fs = append(fs, Finding{
			RuleID: "CFG-" + r.Key, Title: r.Title, Severity: r.Sev,
			Score: sevWeight[strings.ToLower(r.Sev)], Tactic: "Defense Evasion",
			Technique: r.Tech, File: src, Evidence: r.Key + "=" + v,
			Detail: r.Detail, Fprint: fingerprint(r.Key, v),
		})
	}
	return fs
}

// parseImplantConfig extracts implant config keys and emits IOC findings.
func parseImplantConfig(path string) (Report, error) {
	fs, err := scanFile(path)
	if err != nil {
		return Report{}, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Report{}, err
	}
	cfg := parseKeyValueLines(string(b))
	// Promote interesting keys to findings
	interesting := map[string]string{
		"psk": "critical", "shared_key": "critical", "aes_key": "critical",
		"callback_hosts": "high", "c2_hosts": "high", "stager_url": "high",
		"amsi_bypass": "high", "etw_bypass": "high", "killdate": "medium",
		"persist": "high", "persistence": "high", "protocol": "medium",
	}
	for k, v := range cfg {
		sev := interesting[strings.ToLower(k)]
		if sev == "" {
			continue
		}
		fs = append(fs, Finding{RuleID: "IMP-KEY-" + k, Title: "Implant config key: " + k,
			Severity: sev, Score: sevWeight[sev], Tactic: "Command and Control", Technique: "T1071",
			File: filepath.Base(path), Evidence: k + "=" + trunc(v, 80),
			Detail: "Sensitive implant configuration value.", Fprint: fingerprint(k, v)})
	}
	// Decode base64 config if present
	if v, ok := cfg["config"]; ok {
		if d, ok2 := tryBase64(v); ok2 {
			fs = append(fs, scanReader(filepath.Base(path)+"#config-b64", strings.NewReader(d))...)
		}
	}
	return buildReport("implant-config", path, fs), nil
}
