# Live X-Ways verification checklist

This procedure verifies the live backend and X-Tension end-to-end against a real
X-Ways Forensics installation. It **requires a licensed X-Ways x64 host** and
cannot be performed in CI. Work top to bottom; do not skip steps. Record the
result of each step.

Legend: `PS>` = PowerShell on the X-Ways host.

## Prerequisites

- X-Ways Forensics x64 (16.5+), licensed with a working dongle/license file.
- `xwf-mcp.exe` built (`go build -o xwf-mcp.exe ./cmd/xwf-mcp`).
- `xwf-mcp-xtension.dll` built per `scripts/build-xtension.md`.
- An MCP client (Claude Desktop / Claude Code) or a raw stdio JSON-RPC harness.

## Steps

1. **Prepare a small known E01.** Create or copy a small test image
   (`test.e01`) whose contents you know (a handful of files, one deleted).

2. **Hash the case directory before testing.** With X-Ways closed:
   ```
   PS> Get-ChildItem -Recurse "C:\cases\livetest" -File |
         Get-FileHash -Algorithm SHA256 |
         Sort-Object Path | Export-Csv "C:\cases\livetest-before.csv" -NoTypeInformation
   ```

3. **Load/install the x64 X-Tension.** Copy `xwf-mcp-xtension.dll` somewhere
   X-Ways can reach, e.g. `C:\tools\xwf-mcp-xtension.dll`.

4. **Start the X-Tension.** Open the case and evidence object in X-Ways, then
   **Tools ▸ Run X-Tensions…**, add `xwf-mcp-xtension.dll`, and run it against
   the evidence object. Expect the message *"xwf-mcp bridge active, press Abort
   to stop"* and X-Ways to remain busy on that operation.

5. **Verify `session.json` exists.**
   ```
   PS> Get-Content "$env:LOCALAPPDATA\xwf-mcp\session.json"
   ```
   Confirm it contains `pipe_name`, a 64-hex-character `token`, `pid`,
   `session_start_time`, and `case_name`. (Do not paste the token anywhere.)

6. **Verify the pipe session is active.**
   ```
   PS> [System.IO.Directory]::GetFiles("\\.\pipe\") -match "xwf-mcp"
   ```
   Expect `\\.\pipe\xwf-mcp-<pid>` matching the PID in `session.json`.

7. **Connect an MCP client.** Configure it to run `xwf-mcp.exe serve --live`
   (see README) and start it. Confirm the client lists the `xwf_*` tools.

8. **Run `xwf_case_info`.** Expect the case name and `"backend":"live"`.

9. **Run `xwf_list_evidence`.** Expect your evidence object with a plausible
   size and filesystem.

10. **Run `xwf_list_items`** with `limit: 10`. Expect real item rows with
    X-Ways internal item IDs (not MFT numbers).

11. **Run `xwf_get_item`** for a known file's item ID. Verify name/size/type.

12. **Run `xwf_list_children`** for a known directory's item ID. Verify only its
    direct children appear (no grandchildren).

13. **Run `xwf_read_item`** for a small known text file (`offset:0`). Verify the
    hex/text under `content`, the `total_size`, and the fixed evidence note.

14. **Run search/report/event tools when implemented.** In this build these are
    served offline; if you later enable live search/report/events, verify them
    here. Otherwise confirm they return the documented "not available from the
    live bridge" error.

15. **Test invalid item IDs.** Call `xwf_get_item` with a nonexistent item ID.
    Expect `{"error":..., "hint":...}` and no crash.

16. **Test invalid evidence-object IDs.** Call `xwf_get_item` with a bogus
    `ev_obj_id`. Expect a structured error.

17. **Test oversized reads.** Call `xwf_read_item` with `length: 200000`. Expect
    rejection (max 64 KiB), not a truncated silent read.

18. **Test invalid authentication.** Temporarily edit a copy of the client
    config to point at the pipe with a wrong token (or use a raw harness sending
    a bad `token`). Expect `"unauthorized"` and the session to keep running for
    the legitimate client.

19. **Press Abort in X-Ways.** Use the progress window's Abort button.

20. **Verify the MCP connection terminates cleanly.** The client should see the
    live backend disconnect; `xwf_backend_status` reports `disconnected`.

21. **Verify `session.json` is removed.**
    ```
    PS> Test-Path "$env:LOCALAPPDATA\xwf-mcp\session.json"   # expect False
    ```

22. **Hash the case directory again.**
    ```
    PS> Get-ChildItem -Recurse "C:\cases\livetest" -File |
          Get-FileHash -Algorithm SHA256 |
          Sort-Object Path | Export-Csv "C:\cases\livetest-after.csv" -NoTypeInformation
    ```

23. **Compare before/after hashes.**
    ```
    PS> Compare-Object (Import-Csv "C:\cases\livetest-before.csv") `
                       (Import-Csv "C:\cases\livetest-after.csv") -Property Hash,Path
    ```

24. **Confirm no case files changed.** Step 23 must produce **no output**. Any
    difference means the case was modified and must be investigated before the
    tool is used on real evidence.

## Recording results

For each step note PASS / FAIL and paste the relevant (token-free) output into
`NOTES.md` under "Live X-Ways verification", replacing the current
`UNVERIFIED — LIVE X-WAYS REQUIRED` marker only for the steps actually observed.
