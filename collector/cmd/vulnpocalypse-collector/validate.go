package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"strings"

	"vulnpocalypse-collector/internal/report"
)

// validateFiles checks payload files (JSON or .json.gz) against the schema.
func validateFiles(schemaFile string, files []string, stdout, stderr io.Writer) int {
	if schemaFile == "" || len(files) == 0 {
		fmt.Fprintln(stderr, "usage: vulnpocalypse-collector validate --schema report-v1.schema.json FILE...")
		return 2
	}
	schema, err := os.ReadFile(schemaFile)
	if err != nil {
		fmt.Fprintln(stderr, "vulnpocalypse-collector:", err)
		return 1
	}
	status := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err == nil && strings.HasSuffix(f, ".gz") {
			var zr *gzip.Reader
			if zr, err = gzip.NewReader(bytes.NewReader(b)); err == nil {
				b, err = io.ReadAll(zr)
			}
		}
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", f, err)
			status = 1
			continue
		}
		errs, err := report.Validate(schema, b)
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", f, err)
			status = 1
			continue
		}
		if len(errs) > 0 {
			for _, e := range errs {
				fmt.Fprintf(stdout, "%s: %s\n", f, e)
			}
			status = 1
			continue
		}
		fmt.Fprintf(stdout, "%s: valid\n", f)
	}
	return status
}
