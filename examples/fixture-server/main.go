// Command fixture-server serves local directories as revisions of one
// Hugging Face compatible repository on 127.0.0.1, GET only, so that the real
// `modelgate check --api-url` pipeline can run fully offline (demos, audits).
//
// Usage:
//
//	fixture-server --id demo/model --rev <sha>=<dir> [--rev <sha>=<dir> ...] --current <sha>
//
// It prints one line "FIXTURE_URL=<url>" and serves until stdin is closed.
// Files are served as bytes; nothing is parsed or executed.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/trungminhdo4-glitch/modelgate/internal/testserver"
)

type revFlags []string

func (r *revFlags) String() string     { return strings.Join(*r, ",") }
func (r *revFlags) Set(v string) error { *r = append(*r, v); return nil }

func main() {
	var revs revFlags
	id := flag.String("id", "", "repository id, e.g. demo/model")
	repoType := flag.String("type", "model", "model or dataset")
	current := flag.String("current", "", "revision served as the default branch")
	flag.Var(&revs, "rev", "revision=directory (repeatable)")
	flag.Parse()
	if *id == "" || *current == "" || len(revs) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fixture-server --id ID --rev SHA=DIR [--rev ...] --current SHA")
		os.Exit(2)
	}
	cfg := testserver.Config{ID: *id, RepoType: *repoType, Current: *current, Revisions: map[string][]testserver.File{}}
	for _, r := range revs {
		name, dir, ok := strings.Cut(r, "=")
		if !ok {
			fmt.Fprintf(os.Stderr, "bad --rev %q (want SHA=DIR)\n", r)
			os.Exit(2)
		}
		c, err := testserver.FromDir(*repoType, *id, name, dir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "load", dir, ":", err)
			os.Exit(1)
		}
		cfg.Revisions[name] = c.Revisions[name]
	}
	srv, err := testserver.New(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer srv.Close()
	fmt.Printf("FIXTURE_URL=%s\n", srv.URL())
	_, _ = io.Copy(io.Discard, os.Stdin) // serve until the caller closes stdin
	if bad := srv.NonGET(); len(bad) > 0 {
		fmt.Fprintln(os.Stderr, "non-GET requests seen:", bad)
		os.Exit(3)
	}
}
