/*
 * © 2024 Snyk Limited
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package mcp

import (
	"fmt"
	"strings"

	"github.com/rs/zerolog"
	"github.com/snyk/studio-mcp/internal/types"
)

// AXI (Agent eXperience Interface) output formatter — see https://axi.md
//
// Applies AXI principles to scan output:
//   - minimal schema (4 fields per list row, not the full IssueData struct)
//   - pre-computed aggregates (severity breakdown + fixable count) so the agent
//     never re-counts
//   - definitive empty state
//   - TOON-style tabular body (one header, comma rows) instead of repeating
//     JSON keys on every element
//
// All issues are emitted — the table is uncapped. Agents need the full finding
// set (mirrors `snyk-axi test --full`); a row cap would silently drop findings
// the caller asked about.
//
// The expensive part (CLI JSON -> []IssueData) is unchanged; this only changes
// how that slice is serialized back to the agent.

// mapScanResponseAXI mirrors mapScanResponse but emits AXI-formatted text.
// outputDirHint is currently unused (reserved for a future file-pointer line).
func mapScanResponseAXI(logger *zerolog.Logger, toolDef SnykMcpToolsDefinition, output string, success bool, workDir string, includeIgnores bool, outputDirHint string) string {
	mapperFunc, ok := outputMapperMap[toolDef.OutputMapper]
	if !ok || !IsJSON(output) {
		return output
	}

	result := EnhancedScanResult{OriginalOutput: output, Success: success, Issues: []types.IssueData{}}
	mapperFunc(logger, &result, workDir, includeIgnores)

	return formatAXI(&result, outputDirHint)
}

// formatAXI renders an EnhancedScanResult as AXI text.
func formatAXI(result *EnhancedScanResult, outputDirHint string) string {
	status := "fail"
	if result.Success {
		status = "ok"
	}

	crit, high, med, low, fixable := aggregate(result.Issues)

	var b strings.Builder
	// content-first header line carrying pre-computed aggregates
	fmt.Fprintf(&b, "scan=%s issues=%d critical=%d high=%d medium=%d low=%d fixable=%d\n",
		status, len(result.Issues), crit, high, med, low, fixable)

	// definitive empty state
	if len(result.Issues) == 0 {
		b.WriteString("no issues found\n")
		return b.String()
	}

	// TOON-style table: single header, then comma-delimited rows. Uncapped.
	rows := result.Issues
	fmt.Fprintf(&b, "issues[%d]{id,sev,loc,fix}:\n", len(rows))
	for i := range rows {
		writeAXIRow(&b, &rows[i])
	}

	// contextual next-step suggestion (AXI principle #10)
	if fixable > 0 {
		b.WriteString("next: upgrade fixable deps; run snyk_breakability_check before upgrading\n")
	}
	return b.String()
}

func aggregate(issues []types.IssueData) (crit, high, med, low, fixable int) {
	for i := range issues {
		switch strings.ToLower(issues[i].Severity) {
		case "critical":
			crit++
		case "high":
			high++
		case "medium":
			med++
		case "low":
			low++
		}
		if len(issues[i].FixedIn) > 0 {
			fixable++
		}
	}
	return
}

// writeAXIRow emits one slim row. loc/fix adapt to scan type:
//   - SCA: loc=pkg@version, fix=fixedIn versions
//   - SAST: loc=file:line,  fix=(empty)
func writeAXIRow(b *strings.Builder, iss *types.IssueData) {
	loc := iss.FilePath
	if iss.PackageName != "" {
		loc = iss.PackageName
		if iss.Version != "" {
			loc += "@" + iss.Version
		}
	} else if iss.Line > 0 {
		loc = fmt.Sprintf("%s:%d", iss.FilePath, iss.Line)
	}

	fix := strings.Join(iss.FixedIn, "|")

	b.WriteString(axiEscape(iss.ID))
	b.WriteByte(',')
	b.WriteString(axiEscape(strings.ToLower(iss.Severity)))
	b.WriteByte(',')
	b.WriteString(axiEscape(loc))
	b.WriteByte(',')
	b.WriteString(axiEscape(fix))
	b.WriteByte('\n')
}

// axiEscape protects the comma/newline delimiters. Quotes only when needed.
func axiEscape(s string) string {
	if strings.ContainsAny(s, ",\n\"") {
		return "\"" + strings.ReplaceAll(s, "\"", "\"\"") + "\""
	}
	return s
}
