package mcp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/snyk/studio-mcp/internal/types"
)

// TestAXIEval compares the current (main) JSON serialization against the AXI
// formatter for byte size, estimated tokens, and serialization time.
//
//	go test ./internal/mcp -run TestAXIEval -v
//
// It also writes both payloads to /tmp/axi_eval/ so they can be tokenized
// precisely with a real tokenizer (e.g. `python -c "import tiktoken; ..."`).
func TestAXIEval(t *testing.T) {
	const iters = 2000
	sizes := []int{10, 50, 200}
	outDir := filepath.Join(os.TempDir(), "axi_eval")
	_ = os.MkdirAll(outDir, 0o755)

	fmt.Printf("\n%-8s | %-10s %-10s %-9s | %-10s %-10s %-9s | %-7s %-7s\n",
		"issues", "main B", "main tok~", "main µs", "axi B", "axi tok~", "axi µs", "B save", "tok save")
	fmt.Println("---------+--------------------------------+--------------------------------+----------------")

	for _, n := range sizes {
		issues := genIssues(n)
		res := &EnhancedScanResult{Success: true, IssueCount: n, Issues: issues}

		// main: json.Marshal(EnhancedScanResult) — exactly what mapScanResponse returns
		mainBytes, _ := json.Marshal(res)
		axiStr := formatAXI(res, "")
		axiBytes := []byte(axiStr)

		mainMicros := timeMarshalJSON(res, iters)
		axiMicros := timeFormatAXI(res, iters)

		mainTok := estTokens(len(mainBytes))
		axiTok := estTokens(len(axiBytes))

		bSave := pct(len(mainBytes), len(axiBytes))
		tokSave := pct(mainTok, axiTok)

		fmt.Printf("%-8d | %-10d %-10d %-9.2f | %-10d %-10d %-9.2f | %-6.1f%% %-6.1f%%\n",
			n, len(mainBytes), mainTok, mainMicros, len(axiBytes), axiTok, axiMicros, bSave, tokSave)

		_ = os.WriteFile(filepath.Join(outDir, fmt.Sprintf("main_%d.json", n)), mainBytes, 0o644)
		_ = os.WriteFile(filepath.Join(outDir, fmt.Sprintf("axi_%d.txt", n)), axiBytes, 0o644)
	}
	fmt.Printf("\npayloads written to %s (tokenize precisely there)\n", outDir)
	fmt.Println("tok~ = estimate (bytes/4); save% = (main-axi)/main")
}

func timeMarshalJSON(res *EnhancedScanResult, iters int) float64 {
	start := time.Now()
	for i := 0; i < iters; i++ {
		_, _ = json.Marshal(res)
	}
	return float64(time.Since(start).Microseconds()) / float64(iters)
}

func timeFormatAXI(res *EnhancedScanResult, iters int) float64 {
	start := time.Now()
	for i := 0; i < iters; i++ {
		_ = formatAXI(res, "")
	}
	return float64(time.Since(start).Microseconds()) / float64(iters)
}

func estTokens(bytes int) int { return bytes / 4 }

func pct(base, other int) float64 {
	if base == 0 {
		return 0
	}
	return float64(base-other) / float64(base) * 100
}

// genIssues builds n realistic SCA issues (the heavy, common case).
func genIssues(n int) []types.IssueData {
	sev := []string{"critical", "high", "medium", "low"}
	pkgs := []string{"lodash", "axios", "minimist", "node-fetch", "qs", "ws", "tar", "y18n"}
	out := make([]types.IssueData, n)
	for i := 0; i < n; i++ {
		out[i] = types.IssueData{
			ID:          fmt.Sprintf("SNYK-JS-%s-%06d", pkgs[i%len(pkgs)], 100000+i),
			Title:       "Prototype Pollution in " + pkgs[i%len(pkgs)],
			Severity:    sev[i%len(sev)],
			CWEs:        []string{"CWE-1321", "CWE-915"},
			CVEs:        []string{fmt.Sprintf("CVE-2021-%05d", 23000+i)},
			PackageName: pkgs[i%len(pkgs)],
			Version:     "4.17.4",
			Ecosystem:   "npm",
			FixedIn:     []string{"4.17.21"},
			Remediation: "Upgrade " + pkgs[i%len(pkgs)] + " to version 4.17.21 or higher to resolve this issue.",
			IntroducedThrough: []string{
				"my-app@1.0.0", "express@4.17.1", pkgs[i%len(pkgs)] + "@4.17.4",
			},
		}
	}
	return out
}
