xwf-mcp — deployment bundle
===========================

A strictly read-only MCP server for X-Ways Forensics. Exposes an X-Ways case to
an MCP client (Claude Desktop, Gemini CLI, OpenAI Agents SDK, etc.) through
read-only tools. It never modifies the case or the evidence.

FILES IN THIS BUNDLE
--------------------
  xwf-mcp.exe            The MCP server. Run it wherever your MCP client is.
                         Self-contained (static Go build, no dependencies).
  xwf-mcp-xtension.dll   The X-Tension bridge for LIVE mode. Load this inside
                         X-Ways. Self-contained (static CRT; depends only on
                         Windows system DLLs). x64.

REQUIREMENTS
------------
  - Windows x64.
  - For LIVE mode: X-Ways Forensics x64 (16.5+), licensed.
  - Nothing else — no Go, no Visual C++ redistributable, no MSYS2.

VERIFY
------
  SHA256SUMS.txt lists the SHA-256 of each binary. Check before running:

    PowerShell:  Get-FileHash -Algorithm SHA256 xwf-mcp.exe
                 (compare the hash against SHA256SUMS.txt)

    Linux/macOS: sha256sum -c SHA256SUMS.txt

INSTALL
-------
  1. Copy both files to a folder on the target machine, e.g.  C:\xwf-mcp\
  2. Configure your MCP client (see below), pointing at that path.


MODE 1 — OFFLINE (no running X-Ways needed)
-------------------------------------------
Build a case database from X-Ways TSV exports, then serve it.

  In X-Ways, export to one folder (tab-separated .txt):
    - Directory browser listing (include internal item ID, parent ID,
      evidence object, name, path, size, type, category, timestamps,
      deletion state, hashes, report tables, comment).
    - Event list (optional).
    - Search hits (optional).

  Build the database (--tz is required if the exports contain timestamps;
  use the case display timezone, e.g. +00:00 or +02:00):

    C:\xwf-mcp\xwf-mcp.exe import --case C:\path\to\exports --tz +00:00
    (optionally add:  --files C:\path\to\exported_files   to enable reads)

  This writes case.sqlite into the exports folder. Then serve:

    C:\xwf-mcp\xwf-mcp.exe serve --offline C:\path\to\exports\case.sqlite


MODE 2 — LIVE (talks to a running X-Ways)
-----------------------------------------
  1. In X-Ways: open the case + the evidence object/volume you want. Make sure
     its volume snapshot is populated (Specialist > Refine Volume Snapshot).
  2. Tools > Run X-Tensions... > add C:\xwf-mcp\xwf-mcp-xtension.dll > run it
     against that volume. A progress window "xwf-mcp bridge active" appears.
     (Press Abort to stop the bridge cleanly.)
  3. Start the server:  C:\xwf-mcp\xwf-mcp.exe serve --live


CLIENT CONFIG
-------------
Claude Desktop  ->  %APPDATA%\Claude\claude_desktop_config.json
  {
    "mcpServers": {
      "xwf-offline": {
        "command": "C:\\xwf-mcp\\xwf-mcp.exe",
        "args": ["serve", "--offline", "C:\\path\\to\\case.sqlite"]
      },
      "xwf-live": {
        "command": "C:\\xwf-mcp\\xwf-mcp.exe",
        "args": ["serve", "--live"]
      }
    }
  }
  (Fully quit and reopen Claude Desktop after editing. xwf-live will show an
  error at startup unless the X-Tension bridge is running — that's expected.)

Gemini CLI  ->  %USERPROFILE%\.gemini\settings.json
  {
    "mcpServers": {
      "xwf-offline": {
        "command": "C:\\xwf-mcp\\xwf-mcp.exe",
        "args": ["serve", "--offline", "C:\\path\\to\\case.sqlite"],
        "trust": false
      }
    }
  }
  (Run `gemini` in a terminal; sign in; trust the folder so MCP servers enable.)


NOTES
-----
  - Tools: xwf_case_info, xwf_list_evidence, xwf_list_items (filterable),
    xwf_get_item, xwf_list_children, xwf_read_item, xwf_search,
    xwf_list_report_tables, xwf_list_report_table_items, xwf_list_events,
    xwf_backend_status; plus resource xwf://case/summary.
  - Live search / report tables / events are offline-only in this build.
  - Limits: 64 KiB max per read, 1000 rows max per page.
  - Audit log (append-only JSONL) is written per tool call; its path is printed
    at startup and returned by xwf_backend_status. Default:
    %APPDATA%\xwf-mcp\audit.jsonl  (override with --audit <path>).
  - DATA EGRESS: when a cloud LLM client calls these tools, evidence metadata
    and read_item content are sent to that provider. Weigh this for real cases.
  - ev_obj_id / item_id are X-Ways internal volume-snapshot IDs, NOT MFT numbers.
