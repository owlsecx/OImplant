// OImplant — Implant config builder/analyzer (benign simulated configs).
// Author: khaled.s.haddad   Website: owlsec.org   Language: Go (stdlib only)
// Generate/parse benign simulated implant configs (sleep, kill-date, channels),
// decode strings, extract IOCs. For authorized lab and detection engineering.
// AUTHORIZED TESTING ONLY. MITRE ATT&CK TA0011 / related.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

const APPNAME = "OImplant"

const SUITE = "Owl Offensive Suite"

const TAGLINE = "Implant config builder/analyzer — sleep, kill-date, channels, IOCs"

const SUBLINE = "Sleep · Jitter · Kill-date · Working-hours · Channels · IOCs (benign, offline)"

const VERSION = "2.2.0"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

const PRIMARY_MITRE = "TA0011"

// ====================================================================
//  CLI
// ====================================================================

func usage() {
	banner()
	fmt.Println("  " + col("USAGE", CY+B) + col("  "+APPNAME+" [flags]", W))
	fmt.Println()
	fmt.Println("  Run with no flags for the interactive TUI.")
	fmt.Println()
	fmt.Println("  " + col("FLAGS", CY+B))
	flags := [][]string{
		{"-h, --help", "Show this help"},
		{"--version", "Print version and exit"},
		{"--howto", "Print the HOW TO USE screen (legal, steps, navigation)"},
		{"--demo", "Run a synthetic, self-contained demonstration"},
		{"--list", "List the full technique/binary catalog"},
		{"--search Q", "Search the catalog for Q"},
		{"--category C", "Filter catalog by category"},
		{"--platform P", "Filter catalog by platform"},
		{"--id ID", "Show a single catalog entry by ID"},
		{"--scan FILE", "Scan FILE for catalog markers -> findings"},
		{"--input FILE", "Alias for --scan"},
		{"--plan", "Run the tool's planner / graph / builder"},
		{"--sigma", "Generate Sigma-style detection rules from the catalog"},
		{"--coverage", "Print an ATT&CK tactic coverage matrix"},
		{"--stats", "Print catalog statistics"},
		{"--format F", "Output format: txt|md|json|csv|sarif (default txt)"},
		{"--output FILE", "Write output to FILE instead of stdout"},
		{"--score FILE", "Rate a sample config's detectability (hunting aid)"},
		{"--yara", "Export detection (YARA-like) rules from the marker catalog"},
		{"--diff OLD.json", "Diff a scanned config against a previous JSON report"},
		{"--no-color", "Disable ANSI colors"},
	}
	for _, f := range flags {
		fmt.Printf("    %s  %s\n", col(pad(f[0], 16), W), col(f[1], GY))
	}
	fmt.Println()
	fmt.Println("  " + col("EXAMPLES", CY+B))
	fmt.Println("    " + col(APPNAME+" --scan sample.conf --format sarif --output out.sarif", GY))
	fmt.Println("    " + col(APPNAME+" --score sample.conf        # detectability grade", GY))
	fmt.Println("    " + col(APPNAME+" --yara --output rules.yar  # hunting rules", GY))
	fmt.Println("    " + col(APPNAME+" --scan sample.conf --diff last.json", GY))
	fmt.Println()
	fmt.Println("  " + col("Primary MITRE: ", DIM) + col(PRIMARY_MITRE, CY) + col("   Authorized testing only.", GY))
}

func main() {
	var (
		fHelp    = flag.Bool("help", false, "")
		fH       = flag.Bool("h", false, "")
		fVersion = flag.Bool("version", false, "")
		fHowto   = flag.Bool("howto", false, "")
		fDemo    = flag.Bool("demo", false, "")
		fList    = flag.Bool("list", false, "")
		fStats   = flag.Bool("stats", false, "")
		fPlan    = flag.Bool("plan", false, "")
		fSigma   = flag.Bool("sigma", false, "")
		fCover   = flag.Bool("coverage", false, "")
		fSearch  = flag.String("search", "", "")
		fCat     = flag.String("category", "", "")
		fPlat    = flag.String("platform", "", "")
		fID      = flag.String("id", "", "")
		fScan    = flag.String("scan", "", "")
		fInput   = flag.String("input", "", "")
		fFormat  = flag.String("format", "txt", "")
		fOutput  = flag.String("output", "", "")
		fNoColor = flag.Bool("no-color", false, "")
		fSelf    = flag.Bool("selftest", false, "")
		fScore   = flag.String("score", "", "")
		fYara    = flag.Bool("yara", false, "")
		fDiff    = flag.String("diff", "", "")
	)
	flag.Usage = usage
	flag.Parse()

	if *fNoColor {
		noColor = true
	}

	switch {
	case *fHelp || *fH:
		usage()
		return
	case *fVersion:
		fmt.Printf("%s %s — %s\n", APPNAME, VERSION, TAGLINE)
		fmt.Println("Author khaled.s.haddad | owlsec.org | Primary MITRE " + PRIMARY_MITRE)
		return
	case *fHowto:
		if noColor {
			fmt.Print(howtoText())
		} else {
			showHowto()
			fmt.Println()
		}
		return
	case *fDemo:
		runDemo()
		fmt.Println()
		return
	case *fSelf:
		os.Exit(runSelfTest())
	}

	scanTarget := *fScan
	if scanTarget == "" {
		scanTarget = *fInput
	}

	// CLI data operations that honor --format/--output
	if *fList {
		rep := buildReport("catalog", "catalog", catalogAsFindings())
		writeOut(renderReport(rep, *fFormat), *fOutput)
		return
	}
	if *fStats {
		printCatalogStatsText()
		return
	}
	if *fSearch != "" {
		entries := searchCatalog(*fSearch)
		rep := buildReport("search:"+*fSearch, "catalog", entriesToFindings(entries))
		writeOut(renderReport(rep, *fFormat), *fOutput)
		return
	}
	if *fCat != "" {
		entries := filterByCategory(*fCat)
		rep := buildReport("category:"+*fCat, "catalog", entriesToFindings(entries))
		writeOut(renderReport(rep, *fFormat), *fOutput)
		return
	}
	if *fPlat != "" {
		entries := filterByPlatform(*fPlat)
		rep := buildReport("platform:"+*fPlat, "catalog", entriesToFindings(entries))
		writeOut(renderReport(rep, *fFormat), *fOutput)
		return
	}
	if *fID != "" {
		if e, ok := catalogByID(*fID); ok {
			rep := buildReport("entry:"+*fID, "catalog", entriesToFindings([]CatalogEntry{e}))
			writeOut(renderReport(rep, *fFormat), *fOutput)
		} else {
			fmt.Fprintln(os.Stderr, "no entry with ID "+*fID)
			os.Exit(1)
		}
		return
	}
	if *fYara {
		writeOut(generateYara(), *fOutput)
		return
	}
	if *fScore != "" {
		b, err := os.ReadFile(*fScore)
		if err != nil {
			fmt.Fprintln(os.Stderr, "score error: "+err.Error())
			os.Exit(2)
		}
		sc, grade, notes := profileScore(parseKeyValueLines(string(b)))
		fmt.Printf("detectability score: %d/100  grade %s\n", sc, grade)
		for _, n := range notes {
			fmt.Println("  - " + n)
		}
		return
	}
	if scanTarget != "" {
		fs, err := scanFile(scanTarget)
		if err != nil {
			fmt.Fprintln(os.Stderr, "scan error: "+err.Error())
			os.Exit(1)
		}
		if *fDiff != "" {
			old, err := loadReport(*fDiff)
			if err != nil {
				fmt.Fprintln(os.Stderr, "diff error: "+err.Error())
				os.Exit(2)
			}
			added, resolved := diffFindings(old.Findings, fs)
			fmt.Printf("# config diff vs %s\n", *fDiff)
			for _, f := range added {
				fmt.Printf("+ [%s] %s (%s)\n", strings.ToUpper(f.Severity), f.Title, f.Technique)
			}
			for _, f := range resolved {
				fmt.Printf("- [%s] %s (%s)\n", strings.ToUpper(f.Severity), f.Title, f.Technique)
			}
			fmt.Printf("# %d new, %d resolved\n", len(added), len(resolved))
			if len(added) > 0 {
				os.Exit(1)
			}
			return
		}
		rep := buildReport("scan", scanTarget, fs)
		writeOut(renderReport(rep, *fFormat), *fOutput)
		return
	}
	if *fSigma {
		writeOut(generateSigma(), *fOutput)
		return
	}
	if *fCover {
		writeOut(attackCoverageText(), *fOutput)
		return
	}
	if *fPlan {
		rep := planReport()
		writeOut(renderReport(rep, *fFormat), *fOutput)
		return
	}

	// No flags -> interactive UI
	if noColor && !isatty() {
		// Non-interactive without flags: print help so piping is useful.
		usage()
		return
	}
	mainMenu()
}
