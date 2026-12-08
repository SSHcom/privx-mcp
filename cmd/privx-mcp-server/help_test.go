package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/pmsshintegration/privx-mcp/internal/config"
)

func TestPrintHelpListsFlagsAndConfigSources(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	if err := printHelp(&buf); err != nil {
		t.Fatal(err)
	}

	got := buf.String()
	for _, want := range []string{
		config.ConfigFlagName,
		"--help",
		"--version",
		"PRIVX_MCP_CONFIG",
		config.SystemConfigPath,
		config.DefaultConfigFileName,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("help missing %q:\n%s", want, got)
		}
	}

	if !strings.HasSuffix(got, "\n") {
		t.Fatal("help missing trailing newline")
	}
}
