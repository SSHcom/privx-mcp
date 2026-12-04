package main

import (
	_ "embed"
	"io"
)

//go:embed help.txt
var helpText string

// printHelp writes the embedded --help document to w.
func printHelp(w io.Writer) error {
	_, err := io.WriteString(w, helpText)

	return err
}
