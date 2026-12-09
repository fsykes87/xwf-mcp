// Command xwf-mcp is a strictly read-only MCP server for X-Ways Forensics.
//
// Subcommands:
//
//	xwf-mcp import --case <dir> [--files <dir>] [--tz <offset>]
//	xwf-mcp serve  --offline <case.sqlite> [--audit <path>]
//	xwf-mcp serve  --live [--audit <path>]
//
// stdout is reserved for the MCP stdio protocol; all human-facing messages are
// written to stderr so they never corrupt the protocol stream.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/fsykes87/xwf-mcp/internal/audit"
	"github.com/fsykes87/xwf-mcp/internal/backend"
	"github.com/fsykes87/xwf-mcp/internal/offline"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "import":
		err = runImport(os.Args[2:])
	case "serve":
		err = runServe(os.Args[2:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `xwf-mcp — read-only MCP server for X-Ways Forensics

Usage:
  xwf-mcp import --case <dir> [--files <dir>] [--tz <offset>] [--case-name <n>] [--examiner <n>] [--db <path>]
  xwf-mcp serve  --offline <case.sqlite> [--audit <path>]
  xwf-mcp serve  --live [--session <path>] [--audit <path>]

import builds a case.sqlite from X-Ways TSV exports in --case.
serve runs the MCP server over stdio against an offline database or a live X-Tension session.
`)
}

func runImport(args []string) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	caseDir := fs.String("case", "", "directory containing X-Ways TSV exports (required)")
	filesDir := fs.String("files", "", "directory of exported/recovered files enabling offline reads")
	tz := fs.String("tz", "", "case display timezone as UTC or a fixed offset like +02:00 (required if exports carry timestamps)")
	caseName := fs.String("case-name", "", "override the case name")
	examiner := fs.String("examiner", "", "examiner name to record")
	db := fs.String("db", "", "output database path (default <case>/case.sqlite)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *caseDir == "" {
		return fmt.Errorf("--case is required")
	}
	stats, err := offline.Import(offline.ImportOptions{
		CaseDir: *caseDir, FilesRoot: *filesDir, TZ: *tz,
		CaseName: *caseName, Examiner: *examiner, DBPath: *db,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "imported %s\n  evidence objects: %d\n  items: %d\n  report tables: %d\n  events: %d\n  search hits: %d\n",
		stats.DBPath, stats.EvidenceObjects, stats.Items, stats.ReportTables, stats.Events, stats.SearchHits)
	return nil
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	offlineDB := fs.String("offline", "", "path to a case.sqlite to serve")
	live := fs.Bool("live", false, "serve a live X-Tension session over the named pipe")
	session := fs.String("session", "", "path to the live session.json (default %LOCALAPPDATA%\\xwf-mcp\\session.json)")
	auditPath := fs.String("audit", "", "audit log path (default <config>/xwf-mcp/audit.jsonl)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (*offlineDB == "") == (!*live) {
		return fmt.Errorf("exactly one of --offline <db> or --live is required")
	}

	log, err := audit.Open(resolveAuditPath(*auditPath))
	if err != nil {
		return err
	}
	defer log.Close()
	fmt.Fprintf(os.Stderr, "xwf-mcp %s starting (read-only)\naudit log: %s\n", version, log.Path())

	var be backend.Backend
	var backendName string
	if *offlineDB != "" {
		store, err := offline.Open(*offlineDB)
		if err != nil {
			return err
		}
		be, backendName = store, "offline"
	} else {
		be, backendName, err = openLiveBackend(*session)
		if err != nil {
			return err
		}
	}
	defer be.Close()

	srv := newServer(be, backendName, log)
	fmt.Fprintln(os.Stderr, "serving MCP over stdio; press Ctrl+C to stop")
	return srv.Run(context.Background(), &mcp.StdioTransport{})
}

// resolveAuditPath returns the configured audit path or a per-user default.
func resolveAuditPath(configured string) string {
	if configured != "" {
		return configured
	}
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		return filepath.Join(".", "xwf-mcp-audit.jsonl")
	}
	return filepath.Join(dir, "xwf-mcp", "audit.jsonl")
}
