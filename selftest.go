package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ====================================================================
//  SELF-TEST — verifies the catalog, scanner, search and exporters.
// ====================================================================

func runSelfTest() int {
	banner()
	fmt.Println("  " + col("⬡  Self-Test — "+APPNAME+" engine", B+CY))
	rule()
	fmt.Println()
	pass, fail := 0, 0
	check := func(name string, cond bool) {
		if cond {
			pass++
			fmt.Println("  " + col("[✔] ", GRN) + col(name, W))
		} else {
			fail++
			fmt.Println("  " + col("[✘] ", R) + col(name, W))
		}
	}

	check("catalog is non-empty", len(catalog) > 0)
	idset := map[string]bool{}
	fieldsOK, dup := true, false
	for _, e := range catalog {
		if e.ID == "" || e.Name == "" || e.Category == "" || e.Technique == "" {
			fieldsOK = false
		}
		if idset[e.ID] {
			dup = true
		}
		idset[e.ID] = true
	}
	check("every entry has ID/Name/Category/Technique", fieldsOK)
	check("catalog IDs are unique", !dup)

	check("fingerprint is deterministic", fingerprint("a", "b") == fingerprint("a", "b"))
	check("fingerprint differs on input", fingerprint("a", "b") != fingerprint("a", "c"))
	check("fingerprint is 16 hex chars", len(fingerprint("x")) == 16)

	check("sevWeight ordered crit>high>med>low>info",
		sevWeight["critical"] > sevWeight["high"] &&
			sevWeight["high"] > sevWeight["medium"] &&
			sevWeight["medium"] > sevWeight["low"] &&
			sevWeight["low"] > sevWeight["info"])

	check("searchCatalog(\"\") = nil", searchCatalog("") == nil)
	check("searchCatalog(\"sleep\") finds entries", len(searchCatalog("sleep")) > 0)
	check("searchCatalog(\"zzzznomatch\") = empty", len(searchCatalog("zzzznomatch")) == 0)
	check("filterByCategory(ImplantConfig) non-empty", len(filterByCategory("ImplantConfig")) > 0)

	// scanner: feed a synthetic implant config carrying known markers.
	sample := "sleep = 60\njitter_percent = 25\nkilldate=2025-12-31\nuser_agent: Mozilla/5.0\nnothing here\n"
	fs := scanReader("beacon.conf", strings.NewReader(sample))
	check("scanReader detects config markers", len(fs) >= 2)
	gotSleep, gotKill := false, false
	for _, f := range fs {
		if strings.Contains(f.RuleID, "SLEEP") {
			gotSleep = true
		}
		if strings.Contains(f.RuleID, "KILLDATE") {
			gotKill = true
		}
	}
	check("scanner flags the sleep interval", gotSleep)
	check("scanner flags the kill date", gotKill)

	rep := buildReport("selftest", "beacon.conf", fs)
	for _, fmtName := range []string{"txt", "md", "json", "csv", "sarif"} {
		out := renderReport(rep, fmtName)
		check("renderReport("+fmtName+") produces output", len(strings.TrimSpace(out)) > 0)
	}
	var js interface{}
	check("JSON export is valid JSON", json.Unmarshal([]byte(renderReport(rep, "json")), &js) == nil)
	var sarif map[string]interface{}
	check("SARIF export is valid JSON", json.Unmarshal([]byte(renderReport(rep, "sarif")), &sarif) == nil)

	check("generateSigma produces rules", len(strings.TrimSpace(generateSigma())) > 0)
	check("attackCoverageText produces a matrix", len(strings.TrimSpace(attackCoverageText())) > 0)

	check("stripANSI removes colour", stripANSI(col("hi", CY)) == "hi")
	check("visw counts runes", visw("abc") == 3)

	// v1.1: profile scoring.
	loud := map[string]string{"sleep": "2", "protocol": "http"}
	quiet := map[string]string{"sleep": "600", "jitter": "40", "killdate": "2025-01-01", "working_hours": "9-17", "protocol": "https"}
	sLoud, gLoud, nLoud := profileScore(loud)
	sQuiet, _, _ := profileScore(quiet)
	check("profileScore rates a loud config higher", sLoud > sQuiet)
	check("profileScore gives a worse grade to loud config", gLoud == "F" || gLoud == "D")
	check("profileScore lists contributing factors", len(nLoud) > 0)
	check("atoiLoose parses '60s' → 60", func() bool { n, ok := atoiLoose("60s"); return ok && n == 60 }())

	// v1.1: config diff.
	a := []Finding{{Fprint: "x"}, {Fprint: "y"}}
	b := []Finding{{Fprint: "y"}, {Fprint: "z"}}
	add, res := diffFindings(a, b)
	check("diffFindings finds 1 new / 1 resolved", len(add) == 1 && len(res) == 1)

	// v1.1: YARA-like export.
	y := generateYara()
	check("generateYara emits rule blocks", strings.Contains(y, "rule ") && strings.Contains(y, "condition:"))

	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("all %d self-tests passed", pass))
		return 0
	}
	errMsg(fmt.Sprintf("%d passed, %d FAILED", pass, fail))
	return 1
}
