# Building the xwf-mcp X-Tension DLL

The X-Tension is a **native C++ x64 DLL** (`xtension/xtension.cpp`, using the
vendored `xtension/json.hpp`). It hosts the read-only bridge inside X-Ways.

> Why native C++ and not Go: a Go `-buildmode=c-shared` DLL brings up the Go
> runtime on load, which **crashes X-Ways** when it loads the X-Tension
> synchronously. A native DLL has no such runtime and loads cleanly. This was
> confirmed on a live host (both the full Go DLL and a do-nothing Go probe
> crashed X-Ways; the native C++ equivalent loaded fine). See `NOTES.md`.

## Toolchain: MSVC (not MinGW)

Build with **MSVC** (Visual Studio 2019+ or Build Tools). The bridge uses SEH
(`__try/__except`) to turn a faulting `XWF_*` call into a structured error
instead of crashing X-Ways; **MinGW g++ rejects `__try/__except`**, so MSVC is
required (and is the natural X-Tension toolchain anyway).

## Build

From a **Developer PowerShell** (or after importing the VS dev environment):

```powershell
# Enter the VS x64 dev environment (adjust the install path to your VS edition):
Import-Module "C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\Common7\Tools\Microsoft.VisualStudio.DevShell.dll"
Enter-VsDevShell -VsInstallPath "C:\Program Files (x86)\Microsoft Visual Studio\2019\Community" -SkipAutomaticLocation -DevCmdArguments "-arch=x64 -host_arch=x64"

# Build the DLL (static CRT => self-contained; C++17 for json.hpp):
cd <repo>\xtension
cl /nologo /O2 /MT /EHsc /std:c++17 /DNDEBUG /LD xtension.cpp `
   /Fe:xwf-mcp-xtension.dll /link bcrypt.lib advapi32.lib user32.lib
```

Output: `xwf-mcp-xtension.dll`. `/MT` links the CRT statically so the only
dependencies are `bcrypt.dll`, `advapi32.dll`, `user32.dll`, `kernel32.dll` —
all present on every Windows install (no VC++ redistributable needed).

## Verify the exports

```powershell
dumpbin /nologo /exports xwf-mcp-xtension.dll | Select-String "XT_"
```

Expect the seven lifecycle functions, undecorated: `XT_Init`, `XT_About`,
`XT_Prepare`, `XT_ProcessItem`, `XT_ProcessItemEx`, `XT_Finalize`, `XT_Done`.

## Install and run

Copy `xwf-mcp-xtension.dll` somewhere X-Ways can load it, then **Tools ▸ Run
X-Tensions…**, add it, and run it against an open evidence object. It shows a
progress window titled *"xwf-mcp bridge active — press Abort (or Esc) to stop"*;
press **Abort** to end the session cleanly (removes `session.json`, closes the
pipe). Then start the server with `xwf-mcp serve --live`.

## Verified live (2026-09-27)

Loading, the session/pipe lifecycle, `case_info`, `list_evidence`,
`list_items`, `get_item`, `list_children`, `read_item` (real `$MFT` content),
the error contract, token auth, SEH crash-protection, clean Abort teardown, and
the read-only guarantee (source E01 hash unchanged) were all confirmed on a
licensed X-Ways host. See `NOTES.md` → "Live X-Ways verification".

## Known refinements still open (live)

- Evidence-object `name`/`size` and item `type`/`type_category`/timestamps/
  hashes/`full_path` return empty: the `XWF_GetEvObjProp` property-type
  constants and the extra item-metadata `XWF_*` calls/flags need correcting
  against the shipped `X-Tension.h`.
- Live `search`/`report_tables`/`events` return a structured "use offline"
  error by design (see `NOTES.md`).
