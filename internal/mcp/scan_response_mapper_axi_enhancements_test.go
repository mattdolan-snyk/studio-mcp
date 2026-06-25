package mcp

import (
	"strings"
	"testing"
)

func TestFormatAXIError(t *testing.T) {
	got := formatAXIError("scan_failed", "boom happened", "try again")
	want := "error=scan_failed\nmessage=boom happened\nhint=try again\n"
	if got != want {
		t.Errorf("with hint:\n got %q\nwant %q", got, want)
	}

	got = formatAXIError("auth_required", "not authenticated", "")
	want = "error=auth_required\nmessage=not authenticated\n"
	if got != want {
		t.Errorf("no hint:\n got %q\nwant %q", got, want)
	}

	// multi-line CLI messages collapse onto one parseable line
	got = formatAXIError("scan_failed", "line one\nline two", "")
	if strings.Count(got, "\n") != 2 { // message= line + trailing newline
		t.Errorf("expected message flattened to one line, got %q", got)
	}
}

func TestAXITruncate(t *testing.T) {
	short := "lodash@4.17.4"
	if got := axiTruncate(short); got != short {
		t.Errorf("short value should pass through, got %q", got)
	}

	long := strings.Repeat("a", axiMaxFieldLen+50)
	got := axiTruncate(long)
	if !strings.Contains(got, "…(+50)") {
		t.Errorf("expected size hint …(+50), got %q", got)
	}
	if len(got) >= len(long) {
		t.Errorf("truncated value should be shorter, got len %d", len(got))
	}
}

func TestAXISlimDescription(t *testing.T) {
	// keeps first sentence
	if got := axiSlimDescription("Does the thing. Then more detail here."); got != "Does the thing." {
		t.Errorf("first-sentence: got %q", got)
	}
	// drops everything after the first newline
	if got := axiSlimDescription("First line\nWhen to use: blah\nHow to use: blah"); got != "First line" {
		t.Errorf("multiline: got %q", got)
	}
	// caps very long single sentences
	long := strings.Repeat("x", axiMaxDescLen+100)
	got := axiSlimDescription(long)
	if !strings.HasSuffix(got, "…") || len([]rune(got)) > axiMaxDescLen+1 {
		t.Errorf("cap: got len %d", len([]rune(got)))
	}
}

func TestCreateToolFromDefinition_AXISlimsSchema(t *testing.T) {
	def := &SnykMcpToolsDefinition{
		Name:        "snyk_demo",
		Description: "Short gist. A long second sentence that should be dropped when AXI is on.",
		Params: []SnykMcpToolParameter{
			{
				Name:        "path",
				Type:        "string",
				IsRequired:  true,
				Description: "The absolute path. With a lot of extra guidance that AXI should trim away.",
			},
		},
	}

	// AXI off: full description retained.
	t.Setenv("SNYK_MCP_AXI", "")
	full := createToolFromDefinition(def)
	if !strings.Contains(full.Description, "second sentence") {
		t.Errorf("AXI off should keep full description, got %q", full.Description)
	}

	// AXI on: description slimmed to first sentence.
	t.Setenv("SNYK_MCP_AXI", "1")
	slim := createToolFromDefinition(def)
	if strings.Contains(slim.Description, "second sentence") {
		t.Errorf("AXI on should drop later sentences, got %q", slim.Description)
	}
	if slim.Description != "Short gist." {
		t.Errorf("AXI on tool description: got %q", slim.Description)
	}
}
