# NOTES

Verification log for `xwf-mcp`. Each entry is tagged **VERIFIED**, **UNVERIFIED —
LIVE X-WAYS REQUIRED**, or **BLOCKED**. Raw command output is evidence; the
conclusions drawn from it are recorded here.

---

## Environment

**VERIFIED** on 2026-09-26, Windows 10 Pro 19045, via `go version`, `git
--version`, `go env`, `gcc --version`:

| Tool | Result |
|------|--------|
| Go | `go1.23.2 windows/amd64` (installed base) |
| Go toolchain (auto) | `go1.25.0` auto-downloaded via `GOTOOLCHAIN=auto` |
| git | `2.23.0.windows.1` |
| gcc | `15.2.0` (MSYS2 `mingw64` + `ucrt64`) — works via PowerShell/cmd |
| cgo | **works via the PowerShell tool** (fails only under the Bash/MSYS shell) |
| golangci-lint | **NOT INSTALLED** — `command not found` |
| clang | **NOT INSTALLED** — `command not found` |

Consequences and decisions:

- The official MCP Go SDK v1.8.0 declares `go 1.25.0` in its `go.mod`, above the
  installed base (1.23.2). Verified empirically that `GOTOOLCHAIN=local go get`
  **fails** (`requires go >= 1.25.0`) while the default `GOTOOLCHAIN=auto`
  **succeeds**, upgrading the module to `go 1.25.0` and auto-downloading the
  1.25.0 toolchain. A subsequent `go build` of an SDK-using program compiled
  cleanly under 1.25.0. Decision: `go.mod` pins `go 1.25.0`; builds rely on
  Go's toolchain auto-download. This is an implementation fact, not an
  architectural departure. The prompt's "Go 1.22+" floor is superseded by the
  SDK's own hard requirement.
- `golangci-lint` is unavailable. It will **not** be claimed as passing.
  Fallback static checks: `go vet ./...` and `gofmt -l`. Recorded per the
  "do not claim the unavailable validation passed" rule.
- `clang` is unavailable; `gcc` 15.2.0 is the C toolchain. **cgo works, but only
  when the build is driven from PowerShell/cmd, not from the Bash-tool MSYS2
  shell.** Diagnosis (2026-09-26): under the MSYS2 bash the driver `gcc` runs but
  the spawned `cc1.exe` dies instantly (exit 1, empty stderr, no `-v` banner, no
  temp files) — reproduced on both `mingw64` and `ucrt64`, from clean paths, with
  and without the sandbox. The same `cc1.exe`/`gcc` compile and link correctly
  when launched from `cmd`/PowerShell (verified: `gcc hello.c` links and runs; a
  real `cgo go build` prints its result). Root cause is the MSYS2 bash process
  environment breaking the gcc→cc1 grandchild spawn (handle/env inheritance), not
  the toolchain, Defender (real-time on, no ASR rules, no detections), or paths.
  Consequences:
  - Pure-Go server + tests build/test with `CGO_ENABLED=0` from either shell.
  - `go test -race ./...` **PASSES** when run via PowerShell (mingw64 on PATH).
    Verified 2026-09-26.
  - The X-Tension DLL (`-buildmode=c-shared`) **compiles and links cleanly via
    PowerShell**, producing a 6 MB DLL that exports `XT_Init/About/Prepare/
    ProcessItem/ProcessItemEx/Finalize/Done` as undecorated names (confirmed with
    `nm`). Its *runtime* behavior against live X-Ways remains
    `UNVERIFIED — LIVE X-WAYS REQUIRED`. Defender may quarantine the freshly-built
    unsigned DLL; add an exclusion / allow it, and set `GOTMPDIR` to the excluded
    dir (Go links the DLL in TEMP first). See `scripts/build-xtension.md`.
    **SUPERSEDED:** this Go `-buildmode=c-shared` DLL was abandoned after it
    crashed X-Ways on load; the shipping X-Tension is a native C++ DLL. See
    "Live X-Ways verification → Native C++ bridge" and "Original crash
    investigation (Go c-shared)" below.

---

## MCP SDK verification

**VERIFIED** on 2026-09-26 against `github.com/modelcontextprotocol/go-sdk`
tag **v1.8.0** (README, source tree, pkg.go.dev), and confirmed by compiling a
sample program against the pinned dependency (`go build` exit 0).

- Module path: `github.com/modelcontextprotocol/go-sdk`; pinned version `v1.8.0`
  in `go.mod`/`go.sum`.
- Import path used: `github.com/modelcontextprotocol/go-sdk/mcp`.
- Server construction: `mcp.NewServer(*mcp.Implementation, *mcp.ServerOptions) *mcp.Server`
  (`ServerOptions` may be `nil`).
- Tool registration: generic top-level
  `mcp.AddTool[In, Out any](s *mcp.Server, t *mcp.Tool, h mcp.ToolHandlerFor[In, Out])`.
  Handler signature `func(context.Context, *mcp.CallToolRequest, In) (*mcp.CallToolResult, Out, error)`.
  Input JSON Schema is inferred from the `In` struct via `jsonschema:"..."` tags
  when `Tool.InputSchema` is nil.
- Result semantics: returning `(nil, out, nil)` makes the SDK synthesize the
  result, placing `out` in `StructuredContent` plus a text fallback. A non-nil
  `error` becomes a JSON-RPC/transport error; a tool-level failure the model
  should read is expressed with `*CallToolResult{IsError:true}` and `nil` error.
- Resource registration: `(*mcp.Server).AddResource(*mcp.Resource, mcp.ResourceHandler)`
  (returns nothing). Handler `func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error)`.
  Contents built as `[]*mcp.ResourceContents{{URI, MIMEType, Text}}`.
- stdio transport: `(*mcp.Server).Run(ctx, &mcp.StdioTransport{})` blocks until
  the client disconnects or ctx is cancelled.
- Discrepancy noted: a transient pkg.go.dev read suggested `AddResource` returns
  `error`; the authoritative source shows it returns nothing. The void form
  compiled — confirmed correct.

---

## X-Tensions API verification

**VERIFIED (documentation review)** on 2026-09-26 against the current official
pages `x-ways.net/forensics/x-tensions.html`, `.../x-tensions/api.html`,
`.../x-tensions/XT_functions.html`, `.../x-tensions/XWF_functions.html`,
`.../x-tensions/Image_IO_API.html`. Behavior of the compiled DLL against a
running X-Ways is separately **UNVERIFIED — LIVE X-WAYS REQUIRED** (see below).

Availability: the X-Tensions API exists in X-Ways Forensics 16.5+ (32- and
64-bit). Per-function version annotations on the pages are the authoritative
availability markers.

Lifecycle exports (undecorated `extern "C"` names are mandatory, else X-Ways
cannot find them):

| Export | Signature | Read-only-relevant semantics |
|--------|-----------|------------------------------|
| `XT_Init` | `LONG XT_Init(DWORD nVersion, DWORD nFlags, HANDLE hMainWnd, struct LicenseInfo*)` | Return `-1` to refuse; `0x01` = ready, not thread-safe; `0x02` = ready + thread-safe. |
| `XT_About` | `LONG XT_About(HANDLE, PVOID)` | Return 0. |
| `XT_Prepare` | `LONG XT_Prepare(HANDLE hVolume, HANDLE hEvidence, DWORD nOpType, PVOID)` | Return `0x01 XT_PREPARE_CALLPI` to receive per-item callbacks; negatives abort. |
| `XT_ProcessItem` | `LONG XT_ProcessItem(LONG nItemID, PVOID)` | Metadata-only per item; return 0. |
| `XT_ProcessItemEx` | `LONG XT_ProcessItemEx(LONG nItemID, HANDLE hItem, PVOID)` | Item pre-opened for reading; use for content reads via `XWF_Read`. |
| `XT_Finalize` | `LONG XT_Finalize(HANDLE, HANDLE, DWORD nOpType, PVOID)` | Read-only returns 0; MUST NOT return `0x02` (would save the volume snapshot). |
| `XT_Done` | `LONG XT_Done(PVOID)` | Release resources; return 0. |

Thread/callback restrictions (verbatim where quoted):

- `XWF_Search` — "Must only be called from XT_Prepare() or XT_Finalize()." A
  strictly read-only tool avoids initiating searches entirely.
- Progress functions — "You must not use any of the progress indicator
  functions when implementing XT_ProcessItem()/XT_ProcessItemEx() or when
  calling XWF_* functions that create a progress bar themselves."
- Event list is "accessible only if the evidence object is open."
- **UNVERIFIED**: the pages contain no blanket rule that arbitrary getters are
  confined to a specific thread. The project therefore enforces the stricter
  structural rule that all `XWF_*` calls happen on the X-Tension execution
  thread and never on the pipe thread, rather than relying on an unstated
  guarantee.

Read-only functions selected for use (function / purpose / availability /
context / restriction), all from `XWF_functions.html`:

- `XWF_GetCaseProp` (v17.2+) — case name/examiner. **UNVERIFIED**: exact
  `nPropType` constants not captured verbatim; confirm against the SDK header.
- `XWF_GetFirstEvObj`/`XWF_GetNextEvObj` (v17.6+) — enumerate evidence objects.
- `XWF_GetEvObjProp` (v17.6+) — evidence-object name/size/fs/hashes; does not
  require the object open. **UNVERIFIED**: exact per-field `nPropType` numbers.
- `XWF_SelectVolumeSnapshot`, `XWF_GetVSProp` (read property types only).
- `XWF_GetItemName`/`XWF_GetItemSize`/`XWF_GetItemType`/`XWF_GetItemParent`/
  `XWF_GetItemInformation` — item metadata. `XWF_GetItemInformation` with
  `XWF_ITEM_INFO_ORIG_ID (=1)` yields the defining-FS ID (NTFS MFT number),
  which is DISTINCT from the snapshot item ID.
- `XWF_OpenItem`/`XWF_Read`/`XWF_Close` (v16.5+) — read content. Returned
  HANDLEs are X-Ways handles, not OS handles.
- `XWF_GetHashValue` (v16.8+, retrieve-only) / `XWF_GetHashSetAssocs`.
- `XWF_GetLabels` (v21.4+, formerly `XWF_GetReportTableAssocs`) /
  `XWF_GetEvObjReportTableAssocs` / `XWF_GetReportTableInfo`.
- `XWF_GetComment`, `XWF_GetExtractedMetadata`, `XWF_GetItemOfs`.
- `XWF_GetEvent` (v18.1+, evidence object must be open) — timeline events.
- `XWF_ShouldStop`, `XWF_OutputMessage`.

Symbol resolution: **UNVERIFIED** from the three requested pages. The pages
confirm the X-Tension "runs in the address space of the application itself" but
do not state the XWF_* binding mechanism. The SDK header/samples conventionally
use `GetModuleHandle(NULL)` + `GetProcAddress`. The project uses that documented
Win32 pattern and fails safely on any unresolved required symbol. Marked
UNVERIFIED pending header inspection on the live build machine.

Item-ID vs MFT: **VERIFIED** — the API's `nItemID` is an internal
volume-snapshot ID. The defining-file-system ID (MFT record number on NTFS) is a
separate value obtained only via `XWF_GetItemInformation(..., XWF_ITEM_INFO_ORIG_ID, ...)`.
The two must never be conflated. Enforced in the item data contract and README.

Mutating functions excluded from the build (never resolved/called):
`XWF_AddComment`, `XWF_AddExtractedMetadata`, `XWF_Label`/`XWF_AddToReportTable`,
`XWF_SetItemInformation`, `XWF_SetItemSize`, `XWF_SetItemOfs`,
`XWF_SetItemParent`, `XWF_SetItemType`, `XWF_SetHashValue`, `XWF_CreateItem`,
`XWF_CreateFile`, `XWF_AddEvent`, `XWF_CreateEvObj`, `XWF_CloseEvObj`,
`XWF_CreateContainer`/`XWF_CopyToContainer`, `XWF_SectorIO` (write bit),
`XWF_SetBlock`, `XWF_Mount`/`XWF_Unmount`, `XWF_AddSearchTerm`,
`XWF_ManageSearchTerm`, `XWF_Search`. Also avoided: `XWF_GetVSProp` write
property types 25/26/30, and returning `0x02` from `XT_Finalize`.

---

## Phase 0 verification

**VERIFIED** on 2026-09-26 by `go test ./internal/offline/ ./internal/policy/`
(PASS) and `go vet ./internal/...` (clean). Evidence: the offline test suite
imports the committed `testdata/case-alpha` and `case-bravo` fixtures into a
temp `case.sqlite` and exercises every offline operation.

Phase 0 gate:

- [x] repository compiles — `go build ./...` (CGO_ENABLED=0).
- [x] importer works against committed fixtures — `TestImportAlphaStats`
      (2 evidence objects, 9 items, 4 report tables, 5 events, 3 hits).
- [x] `case.sqlite` created successfully — every test opens it via `Open`.
- [x] expected tables exist — `TestSchemaHasExpectedTablesAndIndexes`.
- [x] expected indexes exist — same test asserts the item/event/hit indexes.
- [x] offline backend satisfies Backend — compile-time `var _ backend.Backend`.
- [x] applicable MCP tools work against fixtures — verified at the backend level
      here; end-to-end MCP tool tests are in the server layer (Phase-3 task).
- [x] pagination tests pass — `TestPaginationNoDuplicatesNoSkips`,
      `TestEventsPaginationNoDup`, malformed-cursor and >1000 cap tests.
- [x] filtering tests pass — path/name/category/size/date/deleted/hash/report
      table filter tests.
- [x] error-contract tests pass — unknown evObj/item/report-table tests assert
      the typed hinted errors.
- [x] path traversal tests pass — `TestEvidencePathCannotEscapeFilesRoot`
      (rejects `../` and absolute/rooted paths).
- [x] size caps pass — `TestReadItemCapsLengthAt64KiB`, policy tests.
- [x] `go test ./...` passes for Phase 0 code.
- [x] `NOTES.md` contains this Phase 0 verification entry.

Timezone handling (VERIFIED): `TestImportRequiresTimezoneForTimestamps` proves a
timestamped import without `--tz` fails rather than assuming local time;
`TestTimestampsConvertedToUTC` proves `12:30 +02:00` is stored as `10:30Z`.

## Phase 1 verification

> **SUPERSEDED (X-Tension portion).** This entry (2026-09-26) describes the
> *initial* X-Tension as a Go `-buildmode=c-shared` DLL under `xtension/`
> (`//go:build windows && cgo`, `xtension_windows.go`, `xwf_windows.go`, a
> non-cgo `stub.go`, `crypto/rand` token). That implementation was abandoned the
> next day: it crashed X-Ways on load (see "Original crash investigation (Go
> c-shared)"). **The shipping X-Tension is a native C++ DLL** (`xtension/
> xtension.cpp`, built with MSVC; `BCryptGenRandom` token; SEH crash-guards) —
> see "Live X-Ways verification → Native C++ bridge — VERIFIED live". The Go
> files named here no longer exist, which is why `CGO_ENABLED=0` builds stay
> green (there is nothing Go in `xtension/`, not because of a stub). The Go
> *client* portion of this entry (below) is current and unchanged.

Live **Go backend**: **VERIFIED** by `go test ./internal/live/` (PASS). The
protocol, auth, single-reconnect and error paths are exercised against an
in-memory fake bridge (net.Pipe), covering: successful request, structured
remote error (no reconnect), wrong-token rejection surfaced as a hinted error,
connection failure (exactly 2 dials — one reconnect, never more),
reconnect-once-and-succeed, malformed response, response-id mismatch, shutdown
(idempotent Close), context cancellation, and client-side limit-cap
enforcement. Test names map to gate items (e.g. `TestLiveBackendReconnectsOnce`,
`TestPipeRejectsWrongToken`).

X-Tension **DLL**: **UNVERIFIED — LIVE X-WAYS REQUIRED.** Source is complete
under `xtension/` (`//go:build windows && cgo`): lifecycle exports
(`XT_Init/About/Prepare/ProcessItem/ProcessItemEx/Finalize/Done`), CSPRNG
32-byte token, `session.json` write/remove, per-process named pipe
`\\.\pipe\xwf-mcp-<pid>` with a protected DACL granting only the current user's
SID, a request queue, and dispatch for `case/evidence/item/children/items/read`.
It **compiles and links cleanly** via PowerShell (`CGO_ENABLED=1
go build -buildmode=c-shared`), producing a 6 MB DLL whose exports
(`XT_Init/About/Prepare/ProcessItem/ProcessItemEx/Finalize/Done`) are undecorated
per X-Ways' requirement — confirmed with `nm` on 2026-09-26. Compiling it also
caught and fixed a real bug (`windows.GetModuleHandle` is not exported by this
`x/sys/windows`; replaced with a kernel32 `GetModuleHandleW` lazy proc). Its
*runtime* behavior against live X-Ways is still `UNVERIFIED — LIVE X-WAYS
REQUIRED`. A non-cgo `stub.go` keeps `go build ./...` / `go test ./...` green
under `CGO_ENABLED=0`.

Phase 1 gate:

- [x] current X-Tensions API documentation reviewed — see X-Tensions API section.
- [x] callback/thread restrictions recorded — same section.
- [x] selected Phase 1 XWF calls documented in NOTES.
- [x] DLL source exists — `xtension/`, and **compiles to a c-shared DLL**.
- [x] required exports implemented — verified undecorated via `nm` on the built
      DLL: `XT_Init/About/Prepare/ProcessItem/ProcessItemEx/Finalize/Done`.
- [x] session token uses a CSPRNG — `crypto/rand` 32 bytes.
- [x] session file lifecycle implemented — write on start, remove on shutdown.
- [x] named pipe is per-process — `\\.\pipe\xwf-mcp-<pid>`.
- [x] pipe ACL restricted to current user — protected DACL from the user SID.
- [x] pipe thread cannot directly perform XWF calls — structural: the pipe
      goroutine only enqueues jobs; XWF_* run solely on the OS-thread-locked XT
      goroutine. See the threading invariant in `xtension_windows.go`.
- [x] token validation tested — `TestPipeRejectsWrongToken` (client side);
      DLL-side constant-time check present but **UNVERIFIED** (cgo/X-Ways).
- [x] fake-pipe tests pass.
- [x] reconnect-once behavior tested — `TestLiveBackendReconnectsOnce`,
      `TestLiveConnectionFailure` (asserts exactly 2 dials).
- [x] `case`/`evidence`/`item`/`children`/`items`/`read` implemented in the DLL
      dispatch (runtime behavior UNVERIFIED).
- [x] `go test ./...` passes.
- [~] live tests marked `UNVERIFIED — LIVE X-WAYS REQUIRED` — see
      `scripts/live-test.md`.
- [x] Phase 1 findings recorded here.

Known live UNVERIFIED items: `XWF_GetCaseProp`/`XWF_GetEvObjProp` property-type
constants; the assumption that item IDs occupy `[0,count)` in a volume snapshot
(used by `items`/`children` enumeration); the `GetModuleHandle(NULL)`+
`GetProcAddress` resolution mechanism. Live `search`/`report_tables`/`events`
return a structured "not available from the live bridge in this build" error
rather than fabricated data; offline covers them fully.

## Phase 2 verification

Offline search/report-tables/events/hashes: **VERIFIED** (`go test
./internal/offline/`). Search keyword + regex + invalid-regex + pagination
(`TestSearch*`); report tables with counts and membership + unknown-table hint;
events with type/source/evidence/time filters and pagination; hash filter with
case normalization. Extracted-metadata behavior: the offline importer maps a
comment column; per-item extracted-metadata beyond comment is not part of the
directory-browser export and is documented as out of offline scope.

Offline search semantics (documented + tested): offline search matches the
recorded search-term/preview text from imported search-hit exports, NOT raw item
content. The tool description and README state this so no false impression of
content search is given.

Live search/report-tables/events: **UNVERIFIED — LIVE X-WAYS REQUIRED**, and
deliberately not implemented in the live bridge build (returns a structured
error). Live keyword/regex content search would require initiating an X-Ways
search, which creates hits (a state change) and is therefore inappropriate for a
strictly read-only tool; this is a principled limitation, not a stub.

Backend parity: both backends implement the identical `backend.Backend`
interface (compile-time assertions in each package), so the MCP tool schemas are
backend-independent. Shared semantics (limits, cursors, read cap) run through
`internal/policy` for both.

## Phase 3 verification

**VERIFIED** by tests + static inspection on 2026-09-26.

- [x] no write mode exists — `grep` for `--write/--allow-write/--unsafe` and
      write-enable flags returns nothing.
- [x] mutating XWF functions absent — the X-Tension resolves only read-only
      symbols; no `XWF_Add/Set/Create/Delete/Label/Mount/SectorIO/Search/Write`
      is referenced anywhere. (In the shipping native C++ bridge this is the
      `Xwf` pointer table in `xtension/xtension.cpp`, resolved by `resolveXwf`;
      the Go `xwf_windows.go`/`requiredSymbols` named here were part of the
      superseded Go DLL — see the Phase 1 note above.)
- [x] 64 KiB read cap enforced — `policy.ValidateReadLength` + offline
      `TestReadItemCapsLengthAt64KiB` + live client re-clamp.
- [x] 1000-row page cap enforced — `policy.ValidateLimit` + tests in both
      offline and live.
- [x] search pagination enforced — `TestSearchPaginationNoDup`.
- [x] audit records are append-only JSONL — `internal/audit` + tests; server
      logs one record per tool call including error paths (`TestEveryToolCallIsAudited`).
- [x] token never written to logs — `TestLogNeverContainsToken`; the DLL never
      logs the token and compares it in constant time.
- [x] raw evidence never in audit — `TestReadItemAuditOmitsEvidenceContent`
      (audit stores only a byte count).
- [x] evidence text under `content` with the fixed note —
      `TestToolReadItemNestsEvidenceWithNote`, `TestToolReadItemOmitsTextForBinary`.
- [x] no TCP listener — `grep` for `net.Listen`/`http.Serve`/port literals
      returns nothing; transports are stdio (server) and a Windows named pipe.
- [x] session file per-user (0600) and pipe per-user (protected DACL to the
      current user SID).
- [x] malformed/untrusted input cannot panic — malformed cursor, invalid regex,
      unknown ids, bad params all return structured errors; user-controlled
      input is never used to panic.
- [x] security-sensitive negative tests exist — path traversal, wrong token,
      over-cap limit, offset-past-EOF, files-root-unavailable.

Audit failure policy (documented): **fail-closed**. If appending an audit record
fails, the tool call is reported as an error (`auditFailure`) rather than
completing unaudited — losing a forensic record silently is unacceptable.

## Version-dependent behavior

- MCP Go SDK v1.8.0 requires Go >= 1.25.0 (see Environment).
- `go test -race ./...`: **PASS** via PowerShell with mingw64 on PATH
  (2026-09-26). Requires cgo, so it must be run from PowerShell, not the
  Bash/MSYS shell.
- `XWF_GetLabels` was named `XWF_GetReportTableAssocs` before v21.4 SR-11.
- Several evidence/case property accessors were introduced across v17.2–v17.7;
  the live backend targets a current X-Ways and documents this dependency.

## Live X-Ways verification

### Native C++ bridge — VERIFIED live (2026-09-27)

On the licensed X-Ways host (X-Ways `xwforensics64`, case `Test`, NTFS evidence
object from `SAMPLE.E01`), the **native C++ X-Tension** loads and
runs, and the full MCP stack (server → live client → named pipe → bridge →
`XWF_*`) was exercised end to end. **VERIFIED live:**

- DLL loads without crashing; bridge starts; `session.json` written to
  `%LOCALAPPDATA%\xwf-mcp` with pipe name/pid/case name and a 64-hex token;
  per-process pipe `\\.\pipe\xwf-mcp-<pid>` present.
- `xwf_case_info` → correct case name ("Test").
- `xwf_list_evidence` → 3 evidence objects enumerated (disk + 2 partitions).
- `xwf_list_items` → real NTFS items with correct names/sizes (`$MFT` 262144,
  `$LogFile`, `$Boot`, `(Root directory)`, …) and working cursor pagination.
- `xwf_get_item` → single item metadata.
- `xwf_list_children` → direct children of the root only, paginated.
- `xwf_read_item` → real content: reading `$MFT` offset 0 returned bytes whose
  ASCII head is `FILE0` (the NTFS MFT record signature), nested under `content`
  with the fixed untrusted-evidence note and `truncated:true`.
- Error contract live: read past EOF → `{"error":"offset is beyond end of
  item","hint":"total_size=262144"}`.
- Token auth, SEH crash-protection (a faulting `XWF_*` becomes a structured
  error, no host crash), and append-only JSONL audit all confirmed working.
- **Read-only proven:** the source E01 SHA256 is identical before and after a
  full session of live content reads
  (`REDACTED-SHA256`).

Bugs found and fixed during live bring-up (each caught by the test, not shipped
broken): Go server read `session.json` from `%APPDATA%` (Roaming) while the
bridge writes `%LOCALAPPDATA%` (Local) — fixed to LOCALAPPDATA; the bridge threw
on an explicit JSON `null` for an unset optional filter — fixed with a
null-tolerant integer reader; no Abort UI — added `XWF_ShowProgress`.

Metadata refinements — VERIFIED live (2026-09-27, second round): after
correcting the property/info-type constants (cross-confirmed vs official docs +
`xwf-api-rs` + `chadgough/x-tensions`), these now populate correctly:
- Case `examiner` (`XWF_GetCaseProp` type 3) → "REDACTED-EXAMINER".
- Evidence `id`/`name`/`size` (`XWF_GetEvObjProp` types 1/6→7 fallback/16) →
  e.g. "SAMPLE-VOLUME, Partition 1", 367 MB.
- Item `type` + `type_category` (`XWF_GetItemType` flags 0x20000000 /
  0x40000000) → "NTFS journal" / "Windows Internals".
- Item timestamps (`XWF_GetItemInformation` 32/33/34/35, FILETIME→UTC RFC3339)
  → `2020-09-17T16:47:51Z`.
- Item `full_path` (parent walk via `XWF_GetItemParent`+`XWF_GetItemName`) →
  `(Root directory)\$MFT`.
The `[0,count)` item-ID enumeration assumption is **confirmed valid** on this
NTFS volume.

Live filters + multi-volume — VERIFIED live (2026-09-27, third round):
- **Filters** in `xwf_list_items` now applied bridge-side: `name_glob "$B*"`
  returned exactly the `$B…` items; `min_size>=1MB` returned only large items
  (and surfaced the populated Windows volume — `$MFT` 89 MB, `.evtx`, `.ni.dll`,
  AD files). Also `path_prefix`/`type_category`/`max_size`/`modified_from/to`/
  `deleted`/`hash` implemented (`report_table` is offline-only). Glob/prefix/
  category matching is case-insensitive. Performance note: each candidate item
  is fully materialized (incl. the parent-walk full_path) to filter, so a very
  restrictive filter over a huge volume scans many items per page.
- **Multi-volume** via `ev_obj_id`: `XWF_OpenEvObj(hEvObj, 0x02)` (read-only) is
  used to resolve and select the requested evidence object's volume (cached);
  `ev_obj_id<=0` falls back to the launched volume. Partition 1 vs Partition 2
  now return distinct volumes (`$MFT` 262 KB vs 89 MB). Opened evidence objects
  are left for X-Ways to close on unload (no `XWF_CloseEvObj` call — handle
  semantics unverified and the examiner may share the handle). Read-only
  confirmed: source E01 SHA256 unchanged across this round too.

Small remaining gaps (non-critical): evidence `filesystem` shows blank
(`XWF_GetEvObjProp` type 19 returned 0 here — fs-code→name mapping is a further
refinement); item hashes are empty because this volume snapshot has no computed
hash values (the code reads them via `XWF_GetVSProp` 20/21 + `XWF_GetHashValue`
when present; the hash-buffer offset assumption is untested against a snapshot
that actually has hashes).

**Clean teardown — VERIFIED:** pressing Abort on the `XWF_ShowProgress` window
ended the operation, removed `session.json`, closed the pipe, and left X-Ways
alive and responsive (no zombie/hang), with the evidence hash still unchanged.

### Toolchain note

The C++ DLL is built with **MSVC** (VS2019, `cl /LD /MT /EHsc`), not MinGW g++:
g++ rejects the `__try/__except` SEH syntax used for crash-protection, whereas
MSVC supports it and is the natural X-Tension toolchain. Static CRT (`/MT`) makes
the DLL self-contained (deps: bcrypt/advapi32/user32/kernel32 only).

### Original crash investigation (Go c-shared)

Attempted 2026-09-26 on a licensed X-Ways host (case `Test.xfc`, evidence object
`SAMPLE.E01`, 2.4 GB).

**RESULT: the Go `-buildmode=c-shared` X-Tension crashes X-Ways on load.**

Evidence:
- Loading `xwf-mcp-xtension.dll` via Tools ▸ Run X-Tensions terminated X-Ways
  immediately (host process gone afterward; no bridge message shown).
- No Windows Error Reporting `APPCRASH` event and no WER report were produced —
  X-Ways' own exception handler caught the fault on load. (Verified via
  `Get-WinEvent` Application/System logs and the WER ReportArchive/ReportQueue.)
- The DLL itself is sound at the ABI level: it links and exports
  `XT_Init/About/Prepare/ProcessItem/ProcessItemEx/Finalize/Done` undecorated
  (confirmed with `nm`), so this is not a missing/misnamed-export problem.
- **Evidence integrity preserved:** E01 SHA256 is identical before and after
  (`REDACTED-SHA256`). The
  crash happened at load, before any `XWF_*`/read code ran.

Diagnosis: this matches the well-known incompatibility between Go c-shared DLLs
and host applications that load them as synchronous plugins. On DLL attach the
Go runtime starts its scheduler threads and installs its own
vectored/structured exception handler and signal handling; X-Ways calls the
`XT_*` entry points during/immediately after load and has its own SEH, and the
two conflict. This is precisely the runtime-evidence contingency the project
brief anticipated:

> "If current toolchain/runtime evidence shows cgo cannot reliably satisfy
> X-Ways' calling convention or export requirements, do NOT force the design.
> The permitted fallback is: thin C++ DLL hosting the same bridge/session
> logic."

Confirming probe (2026-09-26): a **minimal** Go c-shared DLL — identical export
signatures, but `XT_Init` returns −1 and every other export is a no-op, with no
symbol resolution and no bridge — **also crashed X-Ways on load**. Since that
DLL contains none of the real logic, this conclusively isolates the cause to the
Go runtime initialization on DLL attach, not project code. The Go
`-buildmode=c-shared` approach is therefore unusable for X-Ways X-Tensions.

**Decision (confirmed by evidence):** switch the X-Tension implementation to a
native C++ DLL
that hosts the same bridge/session logic (named pipe + DACL, CSPRNG token,
`session.json` lifecycle, request queue, `XWF_*` calls confined to the XT
thread). This changes only the DLL implementation mechanism inside the
already-specified fallback; the external architecture (offline/live backends,
pipe protocol, MCP tool surface) is unchanged. The Go live *client* and its
tests remain valid as-is. All other live behavior remains
`UNVERIFIED — LIVE X-WAYS REQUIRED` until the C++ DLL is built and re-tested via
`scripts/live-test.md`.

## Open questions

1. Exact `nPropType`/`nInfoType` constant values for `XWF_GetCaseProp` and
   `XWF_GetEvObjProp` (name/examiner/filesystem/hashes) — resolve from the SDK
   header on the build machine before relying on specific numbers.
2. Confirm the XWF_* symbol-resolution mechanism against the shipped SDK header.
3. Whether snapshot item IDs are 0-based/consecutive — not stated in the docs;
   the code does not assume it.
