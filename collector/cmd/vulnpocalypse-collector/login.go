package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"time"

	"vulnpocalypse-collector/internal/report"
	"vulnpocalypse-collector/internal/upload"
)

// runLogin signs the installer in (install.sh): the owner opens the link,
// logs in and confirms the code; the new collector key goes to stdout.
func runLogin(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(stderr)
	url := fs.String("url", "", "the service")
	name := fs.String("name", "", "the name of the server")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	stderr = report.TermWriter(stderr)
	c := upload.Client{URL: *url, UserAgent: "vulnpocalypse-collector/" + version}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	d, err := c.StartSignIn(ctx, *name)
	if err != nil {
		fmt.Fprintln(stderr, "vulnpocalypse-collector login:", err)
		return 1
	}
	fmt.Fprintf(stderr, "\nOpen this link in a browser, log in and confirm the code %s:\n\n  %s\n\nWaiting for the confirmation…\n",
		report.Printable(d.UserCode), report.Printable(d.URL))
	key, err := c.WaitSignIn(ctx, d, time.Sleep)
	if err != nil {
		fmt.Fprintln(stderr, "vulnpocalypse-collector login:", err)
		return 1
	}
	fmt.Fprintln(stderr, "Confirmed.")
	fmt.Fprintln(stdout, key)
	return 0
}
