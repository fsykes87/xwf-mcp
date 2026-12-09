// xwf-mcp X-Tension — native C++ read-only bridge for X-Ways Forensics.
//
// This replaces the earlier Go -buildmode=c-shared implementation, which
// crashed X-Ways on load (the Go runtime's on-attach initialization is
// incompatible with X-Ways loading it as a synchronous plugin — see NOTES.md
// "Live X-Ways verification"). A native DLL has no such runtime and loads
// cleanly (validated with a probe).
//
// Threading invariant (structural): the pipe thread NEVER calls any XWF_*
// function. It only moves bytes and hands parsed requests to the X-Tension
// execution thread (the thread X-Ways calls XT_Prepare on) via a job queue;
// that thread alone invokes XWF_*.
//
// Read-only: only read-only XWF_* symbols are ever resolved; no mutating
// function is referenced. XT_Finalize never requests a volume-snapshot save.

#include <windows.h>
#include <sddl.h>
#include <bcrypt.h>
#include <strsafe.h>
#include <string>
#include <vector>
#include <queue>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <atomic>
#include <cstdint>
#include <cstdlib>

#include "json.hpp"

using json = nlohmann::json;

// ---------- XWF_* function pointer table (read-only subset only) ----------

typedef int64_t (*XWF_GetCaseProp_t)(void*, LONG, void*, LONG);
typedef HANDLE  (*XWF_GetFirstEvObj_t)(void*);
typedef HANDLE  (*XWF_GetNextEvObj_t)(HANDLE, void*);
typedef int64_t (*XWF_GetEvObjProp_t)(HANDLE, DWORD, void*);
typedef LONG    (*XWF_SelectVolumeSnapshot_t)(HANDLE);
typedef LPWSTR  (*XWF_GetItemName_t)(DWORD);
typedef int64_t (*XWF_GetItemSize_t)(LONG);
typedef LONG    (*XWF_GetItemType_t)(LONG, LPWSTR, DWORD);
typedef LONG    (*XWF_GetItemParent_t)(LONG);
typedef int64_t (*XWF_GetItemInformation_t)(LONG, LONG, LPBOOL);
typedef int64_t (*XWF_GetVSProp_t)(LONG, void*);
typedef BOOL    (*XWF_GetHashValue_t)(LONG, void*);
typedef HANDLE  (*XWF_OpenEvObj_t)(HANDLE, DWORD);
typedef HANDLE  (*XWF_OpenItem_t)(HANDLE, LONG, DWORD);
typedef DWORD   (*XWF_Read_t)(HANDLE, int64_t, void*, DWORD);
typedef void    (*XWF_Close_t)(HANDLE);
typedef BOOL    (*XWF_ShouldStop_t)();
typedef void    (*XWF_OutputMessage_t)(LPWSTR, DWORD);
typedef void    (*XWF_ShowProgress_t)(LPWSTR, DWORD);

struct Xwf {
    XWF_GetCaseProp_t          GetCaseProp = nullptr;
    XWF_GetFirstEvObj_t        GetFirstEvObj = nullptr;
    XWF_GetNextEvObj_t         GetNextEvObj = nullptr;
    XWF_GetEvObjProp_t         GetEvObjProp = nullptr;
    XWF_SelectVolumeSnapshot_t SelectVolumeSnapshot = nullptr;
    XWF_GetItemName_t          GetItemName = nullptr;
    XWF_GetItemSize_t          GetItemSize = nullptr;
    XWF_GetItemType_t          GetItemType = nullptr;
    XWF_GetItemParent_t        GetItemParent = nullptr;
    XWF_GetItemInformation_t   GetItemInformation = nullptr;
    XWF_GetVSProp_t            GetVSProp = nullptr;
    XWF_GetHashValue_t         GetHashValue = nullptr;
    XWF_OpenEvObj_t            OpenEvObj = nullptr;  // optional (multi-volume)
    XWF_OpenItem_t             OpenItem = nullptr;
    XWF_Read_t                 Read = nullptr;
    XWF_Close_t                Close = nullptr;
    XWF_ShouldStop_t           ShouldStop = nullptr;
    XWF_OutputMessage_t        OutputMessage = nullptr;
    XWF_ShowProgress_t         ShowProgress = nullptr; // optional (for an Abort window)
};

static Xwf g_xwf;

// Item-information nInfoType values (cross-confirmed: official docs + xwf-api-rs
// + chadgough/x-tensions). Timestamps 32-35 return a Windows FILETIME (INT64,
// 100ns since 1601 UTC), stored as-is from the source metadata (UTC for NTFS).
static const LONG XWF_ITEM_INFO_DELETION   = 4;
static const LONG XWF_ITEM_INFO_CREATION   = 32;
static const LONG XWF_ITEM_INFO_MODIFY     = 33;
static const LONG XWF_ITEM_INFO_ACCESS     = 34;
static const LONG XWF_ITEM_INFO_RECORDMOD  = 35; // MFT record-changed on NTFS

// XWF_GetItemType flag bits (high bits of nBufferLenAndFlags).
static const DWORD XWF_TYPE_DESCRIPTION = 0x20000000;
static const DWORD XWF_TYPE_CATEGORY    = 0x40000000;

// Case property nPropType (XWF_GetCaseProp).
static const LONG PROP_CASE_NAME  = 1; // title
static const LONG PROP_CASE_EXMNR = 3; // examiner (was mis-set to 2)

// Evidence-object nPropType (XWF_GetEvObjProp).
static const DWORD PROP_EVOBJ_ID   = 1;  // stable ID
static const DWORD PROP_EVOBJ_NAME = 6;  // title/name into buffer (was 1)
static const DWORD PROP_EVOBJ_SIZE = 16; // size in bytes (was 5)
static const DWORD PROP_EVOBJ_FS   = 19; // file-system identifier

// Volume-snapshot hash-type property numbers; hash algo codes.
static const LONG XWF_VSPROP_HASHTYPE1 = 20;
static const LONG XWF_VSPROP_HASHTYPE2 = 21;
static const int  HASH_MD5 = 7, HASH_SHA1 = 8, HASH_SHA256 = 9;

// resolveXwf resolves the read-only symbols from the host X-Ways module. Any
// missing required symbol fails so no unresolved pointer is ever called.
static bool resolveXwf() {
    HMODULE host = GetModuleHandleW(nullptr); // the X-Ways .exe
    if (!host) return false;
    auto R = [&](const char* name, void** slot) -> bool {
        FARPROC p = GetProcAddress(host, name);
        if (!p) return false;
        *slot = reinterpret_cast<void*>(p);
        return true;
    };
    bool ok =
        R("XWF_GetCaseProp",          (void**)&g_xwf.GetCaseProp) &&
        R("XWF_GetFirstEvObj",        (void**)&g_xwf.GetFirstEvObj) &&
        R("XWF_GetNextEvObj",         (void**)&g_xwf.GetNextEvObj) &&
        R("XWF_GetEvObjProp",         (void**)&g_xwf.GetEvObjProp) &&
        R("XWF_SelectVolumeSnapshot", (void**)&g_xwf.SelectVolumeSnapshot) &&
        R("XWF_GetItemName",          (void**)&g_xwf.GetItemName) &&
        R("XWF_GetItemSize",          (void**)&g_xwf.GetItemSize) &&
        R("XWF_GetItemType",          (void**)&g_xwf.GetItemType) &&
        R("XWF_GetItemParent",        (void**)&g_xwf.GetItemParent) &&
        R("XWF_GetItemInformation",   (void**)&g_xwf.GetItemInformation) &&
        R("XWF_GetVSProp",            (void**)&g_xwf.GetVSProp) &&
        R("XWF_GetHashValue",         (void**)&g_xwf.GetHashValue) &&
        R("XWF_OpenItem",             (void**)&g_xwf.OpenItem) &&
        R("XWF_Read",                 (void**)&g_xwf.Read) &&
        R("XWF_Close",                (void**)&g_xwf.Close) &&
        R("XWF_ShouldStop",           (void**)&g_xwf.ShouldStop) &&
        R("XWF_OutputMessage",        (void**)&g_xwf.OutputMessage);
    // Optional: a progress window gives the examiner an Abort button so
    // XWF_ShouldStop can report a stop request. Not required for operation.
    R("XWF_ShowProgress", (void**)&g_xwf.ShowProgress);
    // Optional: opening other evidence objects read-only lets requests target a
    // specific ev_obj_id's volume. Without these, the bridge serves only the
    // launched volume.
    R("XWF_OpenEvObj", (void**)&g_xwf.OpenEvObj);
    return ok;
}

// ---------- small helpers ----------

static std::string toUtf8(const wchar_t* w) {
    if (!w) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return "";
    std::string s(n - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, &s[0], n, nullptr, nullptr);
    return s;
}

// rtrim strips trailing CR/LF/tab/space — X-Ways string properties sometimes
// carry a trailing newline (e.g. the examiner field).
static std::string rtrim(std::string s) {
    while (!s.empty()) {
        char c = s.back();
        if (c == '\r' || c == '\n' || c == '\t' || c == ' ') s.pop_back();
        else break;
    }
    return s;
}

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static std::string base64(const unsigned char* d, size_t n) {
    std::string o;
    o.reserve((n + 2) / 3 * 4);
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = d[i] << 16;
        if (i + 1 < n) v |= d[i + 1] << 8;
        if (i + 2 < n) v |= d[i + 2];
        o.push_back(B64[(v >> 18) & 63]);
        o.push_back(B64[(v >> 12) & 63]);
        o.push_back(i + 1 < n ? B64[(v >> 6) & 63] : '=');
        o.push_back(i + 2 < n ? B64[v & 63] : '=');
    }
    return o;
}

static void outMsg(const std::string& s) {
    if (!g_xwf.OutputMessage) return;
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    std::wstring w(n > 0 ? n - 1 : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, &w[0], n);
    g_xwf.OutputMessage(&w[0], 0);
}

// constantTimeEq compares two strings without early-out on the first differing
// byte, avoiding trivial timing leakage on the session token.
static bool constantTimeEq(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

// ---------- session ----------

struct Session {
    std::string pipeName;
    std::string token;
    int pid = 0;
    std::string startTime;
    std::string caseName;
    std::string path; // session.json path
};

static Session g_session;
static HANDLE g_evidence = nullptr;
static HANDLE g_volume = nullptr;        // the volume the X-Tension was launched on
static HANDLE g_currentVolume = nullptr; // volume selected for the current request

// Cache of ev_obj_id -> volume handle for evidence objects opened read-only, so
// requests can target a specific evidence object (multi-volume) without
// re-opening. Populated lazily by safeVolumeForEvObj.
struct VolCacheEntry { int64_t evObjId; HANDLE vol; };
static VolCacheEntry g_volCache[64];
static int g_volCacheN = 0;

static std::string genTokenHex() {
    unsigned char buf[32];
    BCryptGenRandom(nullptr, buf, sizeof(buf), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    static const char* hexd = "0123456789abcdef";
    std::string s;
    s.reserve(64);
    for (unsigned char c : buf) { s.push_back(hexd[c >> 4]); s.push_back(hexd[c & 15]); }
    return s;
}

static std::string caseName() {
    if (!g_xwf.GetCaseProp) return "";
    wchar_t buf[512] = {0};
    g_xwf.GetCaseProp(nullptr, PROP_CASE_NAME, buf, (LONG)sizeof(buf));
    return rtrim(toUtf8(buf));
}

static std::string nowIso() {
    SYSTEMTIME st;
    GetSystemTime(&st);
    char b[32];
    wsprintfA(b, "%04d-%02d-%02dT%02d:%02d:%02dZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return b;
}

// startSession creates the token, session file (0600-equivalent via a
// per-user path) and returns false on failure.
static bool startSession() {
    g_session.pid = (int)GetCurrentProcessId();
    g_session.token = genTokenHex();
    char pipe[64];
    wsprintfA(pipe, "\\\\.\\pipe\\xwf-mcp-%d", g_session.pid);
    g_session.pipeName = pipe;
    g_session.startTime = nowIso();
    g_session.caseName = caseName();

    const char* local = std::getenv("LOCALAPPDATA");
    std::string dir = (local && *local) ? std::string(local) + "\\xwf-mcp" : std::string(".\\xwf-mcp");
    CreateDirectoryA(dir.c_str(), nullptr);
    g_session.path = dir + "\\session.json";

    json j = {
        {"pipe_name", g_session.pipeName},
        {"token", g_session.token},
        {"pid", g_session.pid},
        {"session_start_time", g_session.startTime},
        {"case_name", g_session.caseName},
    };
    std::string data = j.dump();
    HANDLE f = CreateFileA(g_session.path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    DWORD wrote = 0;
    WriteFile(f, data.data(), (DWORD)data.size(), &wrote, nullptr);
    CloseHandle(f);
    return true;
}

static void cleanupSession() {
    if (!g_session.path.empty()) DeleteFileA(g_session.path.c_str());
}

// buildUserOnlySA builds SECURITY_ATTRIBUTES with a protected DACL granting the
// current user only. Caller frees sd via LocalFree.
static bool buildUserOnlySA(SECURITY_ATTRIBUTES* sa, PSECURITY_DESCRIPTOR* sd) {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    DWORD len = 0;
    GetTokenInformation(tok, TokenUser, nullptr, 0, &len);
    std::vector<unsigned char> buf(len);
    bool ok = len && GetTokenInformation(tok, TokenUser, buf.data(), len, &len);
    CloseHandle(tok);
    if (!ok) return false;
    PSID sid = reinterpret_cast<TOKEN_USER*>(buf.data())->User.Sid;
    LPSTR sidStr = nullptr;
    if (!ConvertSidToStringSidA(sid, &sidStr)) return false;
    std::string sddl = std::string("D:P(A;;GA;;;") + sidStr + ")";
    LocalFree(sidStr);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl.c_str(), SDDL_REVISION_1, sd, nullptr))
        return false;
    sa->nLength = sizeof(SECURITY_ATTRIBUTES);
    sa->lpSecurityDescriptor = *sd;
    sa->bInheritHandle = FALSE;
    return true;
}

// ---------- job queue (pipe thread <-> XT thread) ----------

struct Job {
    std::string request;
    std::string response;
    bool done = false;
    std::mutex m;
    std::condition_variable cv;
};

static std::queue<Job*> g_jobs;
static std::mutex g_qm;
static std::condition_variable g_qcv;
static std::atomic<bool> g_running{false};

static std::string dispatch(const std::string& line); // XT thread only

// submitJob is called on the pipe thread. It enqueues and blocks for the reply.
static std::string submitJob(const std::string& request) {
    Job job;
    job.request = request;
    {
        std::lock_guard<std::mutex> lk(g_qm);
        if (!g_running) return R"({"id":0,"error":{"error":"bridge shutting down","hint":"the X-Tension is stopping"}})";
        g_jobs.push(&job);
    }
    g_qcv.notify_one();
    std::unique_lock<std::mutex> jl(job.m);
    job.cv.wait(jl, [&] { return job.done; });
    return job.response;
}

// ---------- pipe server (pipe thread; no XWF_* calls) ----------

static HANDLE g_pipe = INVALID_HANDLE_VALUE;

static void serveConnection(HANDLE h) {
    std::string buf;
    char chunk[8192];
    for (;;) {
        // Extract any complete newline-delimited requests already buffered.
        size_t nl;
        while ((nl = buf.find('\n')) != std::string::npos) {
            std::string line = buf.substr(0, nl);
            buf.erase(0, nl + 1);
            if (!line.empty()) {
                std::string resp = submitJob(line);
                resp.push_back('\n');
                DWORD wrote = 0;
                if (!WriteFile(h, resp.data(), (DWORD)resp.size(), &wrote, nullptr)) return;
            }
        }
        DWORD got = 0;
        if (!ReadFile(h, chunk, sizeof(chunk), &got, nullptr) || got == 0) return;
        if (buf.size() + got > (8u << 20)) return; // bound a single unterminated request
        buf.append(chunk, got);
    }
}

static void pipeThread() {
    SECURITY_ATTRIBUTES sa{};
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!buildUserOnlySA(&sa, &sd)) {
        outMsg("xwf-mcp: failed to build pipe security descriptor");
        return;
    }
    while (g_running) {
        HANDLE h = CreateNamedPipeA(
            g_session.pipeName.c_str(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1, 64 * 1024, 64 * 1024, 0, &sa);
        if (h == INVALID_HANDLE_VALUE) { break; }
        g_pipe = h;
        BOOL connected = ConnectNamedPipe(h, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (connected && g_running) {
            serveConnection(h);
        }
        DisconnectNamedPipe(h);
        g_pipe = INVALID_HANDLE_VALUE;
        CloseHandle(h);
    }
    if (sd) LocalFree(sd);
}

// ---------- dispatch (XT thread only — all XWF_* calls happen here) ----------

static json wireError(const std::string& msg, const std::string& hint) {
    return json{{"error", msg}, {"hint", hint}};
}

// jint reads an integer field, treating a missing key OR an explicit JSON null
// as the default. The Go client sends null for unset optional filters (e.g. a
// nil *int64 ev_obj_id), which json::value() would reject with a type error.
static int64_t jint(const json& p, const char* key, int64_t def) {
    auto it = p.find(key);
    if (it == p.end() || it->is_null() || !it->is_number_integer()) return def;
    return it->get<int64_t>();
}

// ----- SEH-guarded XWF access (POD only). A faulting XWF_* call is caught and
// turned into a structured error rather than crashing the X-Ways host. All
// std::string/json work happens in the callers, outside these __try scopes
// (C++ objects requiring unwinding may not live in a frame that uses __try). -----

struct ItemRaw {
    wchar_t name[520];
    wchar_t type[264];
    wchar_t category[264];
    wchar_t path[4096];
    long long size;
    int deleted;
    long long ftC, ftM, ftA, ftR; // FILETIMEs (0 = absent)
    char md5[72], sha1[72], sha256[72]; // hex; empty = none
    int ok;
};
struct EvRaw { wchar_t name[520]; long long id; long long size; long long fs; };

// hexLower writes 2*len lowercase hex chars + NUL into dst (POD; no allocation).
static void hexLower(const unsigned char* src, int len, char* dst) noexcept {
    static const char* h = "0123456789abcdef";
    int i = 0;
    for (; i < len; i++) { dst[i * 2] = h[src[i] >> 4]; dst[i * 2 + 1] = h[src[i] & 15]; }
    dst[i * 2] = 0;
}

static void safeItem(LONG id, ItemRaw* r) noexcept {
    r->name[0] = 0; r->type[0] = 0; r->category[0] = 0; r->path[0] = 0;
    r->size = -1; r->deleted = 0; r->ftC = r->ftM = r->ftA = r->ftR = 0;
    r->md5[0] = r->sha1[0] = r->sha256[0] = 0; r->ok = 0;
    __try {
        if (g_xwf.GetItemName) { LPWSTR n = g_xwf.GetItemName((DWORD)id); if (n) lstrcpynW(r->name, n, 519); }
        if (g_xwf.GetItemType) {
            g_xwf.GetItemType(id, r->type, 263 | XWF_TYPE_DESCRIPTION);
            g_xwf.GetItemType(id, r->category, 263 | XWF_TYPE_CATEGORY);
        }
        if (g_xwf.GetItemSize) r->size = g_xwf.GetItemSize(id);
        if (g_xwf.GetItemInformation) {
            BOOL ok = FALSE;
            long long d = g_xwf.GetItemInformation(id, XWF_ITEM_INFO_DELETION, &ok); r->deleted = (ok && d) ? 1 : 0;
            r->ftC = g_xwf.GetItemInformation(id, XWF_ITEM_INFO_CREATION,  &ok); if (!ok) r->ftC = 0;
            r->ftM = g_xwf.GetItemInformation(id, XWF_ITEM_INFO_MODIFY,    &ok); if (!ok) r->ftM = 0;
            r->ftA = g_xwf.GetItemInformation(id, XWF_ITEM_INFO_ACCESS,    &ok); if (!ok) r->ftA = 0;
            r->ftR = g_xwf.GetItemInformation(id, XWF_ITEM_INFO_RECORDMOD, &ok); if (!ok) r->ftR = 0;
        }
        // Hashes: only when the volume snapshot defines a supported hash type.
        if (g_xwf.GetVSProp && g_xwf.GetHashValue) {
            int htypes[2] = { (int)g_xwf.GetVSProp(XWF_VSPROP_HASHTYPE1, nullptr),
                              (int)g_xwf.GetVSProp(XWF_VSPROP_HASHTYPE2, nullptr) };
            DWORD flags[2] = { 0x01, 0x02 };
            for (int k = 0; k < 2; k++) {
                int ht = htypes[k];
                int len = (ht == HASH_MD5) ? 16 : (ht == HASH_SHA1) ? 20 : (ht == HASH_SHA256) ? 32 : 0;
                if (!len) continue;
                unsigned char hb[96]; ZeroMemory(hb, sizeof(hb));
                *reinterpret_cast<DWORD*>(hb) = flags[k];
                if (g_xwf.GetHashValue(id, hb)) {
                    char* dst = (ht == HASH_MD5) ? r->md5 : (ht == HASH_SHA1) ? r->sha1 : r->sha256;
                    hexLower(hb, len, dst); // hash bytes assumed at buffer start
                }
            }
        }
        // Full path: walk parents (bounded), then join root->leaf.
        {
            wchar_t stack[32][264]; int depth = 0; LONG cur = id;
            for (int i = 0; i < 32; i++) {
                LPWSTR nm = g_xwf.GetItemName ? g_xwf.GetItemName((DWORD)cur) : nullptr;
                if (nm) lstrcpynW(stack[depth], nm, 263); else stack[depth][0] = 0;
                depth++;
                LONG p = g_xwf.GetItemParent ? g_xwf.GetItemParent(cur) : -1;
                if (p < 0 || p == cur) break;
                cur = p;
            }
            for (int i = depth - 1; i >= 0; i--) {
                StringCchCatW(r->path, 4096, stack[i]);
                if (i > 0) StringCchCatW(r->path, 4096, L"\\");
            }
        }
        r->ok = 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) { r->ok = 0; }
}
static LONG safeParent(LONG id) noexcept {
    __try { return g_xwf.GetItemParent ? g_xwf.GetItemParent(id) : -1; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return -2; }
}
static HANDLE safeFirstEv() noexcept {
    __try { return g_xwf.GetFirstEvObj ? g_xwf.GetFirstEvObj(nullptr) : nullptr; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return nullptr; }
}
static HANDLE safeNextEv(HANDLE h) noexcept {
    __try { return g_xwf.GetNextEvObj ? g_xwf.GetNextEvObj(h, nullptr) : nullptr; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return nullptr; }
}
static void safeEvProps(HANDLE h, EvRaw* r) noexcept {
    r->name[0] = 0; r->id = 0; r->size = 0; r->fs = 0;
    __try {
        if (g_xwf.GetEvObjProp) {
            r->id = g_xwf.GetEvObjProp(h, PROP_EVOBJ_ID, nullptr);
            r->size = g_xwf.GetEvObjProp(h, PROP_EVOBJ_SIZE, nullptr);
            r->fs = g_xwf.GetEvObjProp(h, PROP_EVOBJ_FS, nullptr);
            // Try title(6), then extended title(7), then internal name(9);
            // some evidence objects populate only one of these.
            const DWORD nameProps[3] = { PROP_EVOBJ_NAME, 7, 9 };
            for (int i = 0; i < 3 && r->name[0] == 0; i++) {
                r->name[0] = 0;
                g_xwf.GetEvObjProp(h, nameProps[i], r->name);
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}
static void safeCaseProp(LONG prop, wchar_t* buf, int capChars) noexcept {
    buf[0] = 0;
    __try { if (g_xwf.GetCaseProp) g_xwf.GetCaseProp(nullptr, prop, buf, capChars * 2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { buf[0] = 0; }
}
static void safeShowProgress(const wchar_t* caption) noexcept {
    __try { if (g_xwf.ShowProgress) g_xwf.ShowProgress((LPWSTR)caption, 0); }
    __except (EXCEPTION_EXECUTE_HANDLER) {}
}
static bool safeReadRaw(LONG id, long long offset, unsigned char* buf, DWORD cap, DWORD* got, long long* total) noexcept {
    *got = 0; *total = -1;
    __try {
        if (g_xwf.GetItemSize) *total = g_xwf.GetItemSize(id);
        HANDLE vol = g_currentVolume ? g_currentVolume : g_volume;
        HANDLE h = g_xwf.OpenItem ? g_xwf.OpenItem(vol, id, 0x0002) : nullptr;
        if (!h) return false;
        if (cap > 0 && g_xwf.Read) *got = g_xwf.Read(h, offset, buf, cap);
        if (g_xwf.Close) g_xwf.Close(h);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

// filetimeToIso converts a Windows FILETIME (100ns since 1601 UTC) to an
// RFC3339 UTC string, or null when absent. NTFS stores timestamps in UTC, so
// this is correct for NTFS; timestamps from FAT-family volumes would be in
// local time and are not adjusted here (documented in NOTES.md).
static json filetimeToIso(long long ft) {
    if (ft <= 0) return nullptr;
    FILETIME f;
    f.dwLowDateTime = (DWORD)(ft & 0xFFFFFFFFULL);
    f.dwHighDateTime = (DWORD)((unsigned long long)ft >> 32);
    SYSTEMTIME st;
    if (!FileTimeToSystemTime(&f, &st)) return nullptr;
    char b[32];
    wsprintfA(b, "%04d-%02d-%02dT%02d:%02d:%02dZ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return std::string(b);
}

static json hashOrEmpty(const char* s) { return json(std::string(s)); }

static json itemJsonFromRaw(int64_t evObjID, LONG itemID, const ItemRaw& r) {
    return json{
        {"ev_obj_id", evObjID},
        {"item_id", itemID},
        {"full_path", toUtf8(r.path)},
        {"name", toUtf8(r.name)},
        {"size", r.size},
        {"type", toUtf8(r.type)},
        {"type_category", toUtf8(r.category)},
        {"created", filetimeToIso(r.ftC)},
        {"modified", filetimeToIso(r.ftM)},
        {"accessed", filetimeToIso(r.ftA)},
        {"record_changed", filetimeToIso(r.ftR)},
        {"deleted", r.deleted != 0},
        {"md5", hashOrEmpty(r.md5)},
        {"sha1", hashOrEmpty(r.sha1)},
        {"sha256", hashOrEmpty(r.sha256)},
        {"report_tables", json::array()},
    };
}

static json itemJson(int64_t evObjID, LONG itemID) {
    ItemRaw r;
    safeItem(itemID, &r);
    return itemJsonFromRaw(evObjID, itemID, r);
}

// parseCursor reads our opaque live cursor (a plain decimal start item id).
static LONG parseCursor(const json& page) {
    if (page.contains("cursor") && page["cursor"].is_string()) {
        const std::string& c = page["cursor"].get_ref<const std::string&>();
        if (!c.empty()) { try { return (LONG)std::stol(c); } catch (...) {} }
    }
    return 0;
}

static int pageLimit(const json& page) {
    int limit = 100;
    if (page.contains("limit") && page["limit"].is_number_integer()) {
        int v = page["limit"].get<int>();
        if (v > 0) limit = v;
    }
    if (limit > 1000) limit = 1000; // hard cap; client also enforces it
    return limit;
}

// ---- filter helpers (A) ----

static std::string toLowerAscii(std::string s) {
    for (char& c : s) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    return s;
}

// globMatchCI does case-insensitive '*'/'?' glob matching (used for name_glob).
static bool globMatchCI(const std::string& patIn, const std::string& strIn) {
    std::string pat = toLowerAscii(patIn), s = toLowerAscii(strIn);
    size_t p = 0, si = 0, star = std::string::npos, ss = 0;
    while (si < s.size()) {
        if (p < pat.size() && (pat[p] == s[si] || pat[p] == '?')) { p++; si++; }
        else if (p < pat.size() && pat[p] == '*') { star = p++; ss = si; }
        else if (star != std::string::npos) { p = star + 1; si = ++ss; }
        else return false;
    }
    while (p < pat.size() && pat[p] == '*') p++;
    return p == pat.size();
}

static bool startsWithCI(const std::string& s, const std::string& prefix) {
    if (prefix.size() > s.size()) return false;
    return toLowerAscii(s.substr(0, prefix.size())) == toLowerAscii(prefix);
}

// ftToUnix converts a FILETIME to Unix seconds; valid only when ft > 0.
static long long ftToUnix(long long ft) { return (ft - 116444736000000000LL) / 10000000LL; }

// itemFilter holds the parsed list_items filters and applies them to one item.
struct itemFilter {
    std::string pathPrefix, nameGlob, typeCat, hash;
    bool hasMin = false, hasMax = false, hasFrom = false, hasTo = false, hasDeleted = false;
    int64_t minSize = 0, maxSize = 0, fromUnix = 0, toUnix = 0;
    bool wantDeleted = false;

    void parse(const json& p) {
        pathPrefix = p.value("path_prefix", std::string());
        nameGlob = p.value("name_glob", std::string());
        typeCat = p.value("type_category", std::string());
        hash = toLowerAscii(p.value("hash", std::string()));
        auto in = [&](const char* k, int64_t* out) -> bool {
            auto it = p.find(k);
            if (it == p.end() || it->is_null() || !it->is_number_integer()) return false;
            *out = it->get<int64_t>(); return true;
        };
        hasMin = in("min_size", &minSize);
        hasMax = in("max_size", &maxSize);
        hasFrom = in("modified_from", &fromUnix); // client sends Unix seconds
        hasTo = in("modified_to", &toUnix);
        auto d = p.find("deleted");
        if (d != p.end() && d->is_boolean()) { hasDeleted = true; wantDeleted = d->get<bool>(); }
    }

    // matches applies every set filter to an already-gathered item.
    bool matches(const ItemRaw& r) const {
        if (!nameGlob.empty() && !globMatchCI(nameGlob, toUtf8(r.name))) return false;
        if (!pathPrefix.empty() && !startsWithCI(toUtf8(r.path), pathPrefix)) return false;
        if (!typeCat.empty() && toLowerAscii(toUtf8(r.category)) != toLowerAscii(typeCat)) return false;
        if (hasMin && r.size < minSize) return false;
        if (hasMax && r.size > maxSize) return false;
        if (hasDeleted && (r.deleted != 0) != wantDeleted) return false;
        if (hasFrom || hasTo) {
            if (r.ftM <= 0) return false; // no modified time -> excluded when filtering by it
            long long u = ftToUnix(r.ftM);
            if (hasFrom && u < fromUnix) return false;
            if (hasTo && u > toUnix) return false;
        }
        if (!hash.empty() && hash != toLowerAscii(std::string(r.md5)) &&
            hash != toLowerAscii(std::string(r.sha1)) && hash != toLowerAscii(std::string(r.sha256)))
            return false;
        return true;
    }
};

static json doCase() {
    wchar_t ex[512];
    safeCaseProp(PROP_CASE_EXMNR, ex, 512);
    return json{{"name", g_session.caseName}, {"examiner", rtrim(toUtf8(ex))}, {"backend", "live"}, {"xways_version", ""}};
}

static json doEvidence() {
    json objs = json::array();
    int64_t idx = 0;
    for (HANDLE h = safeFirstEv(); h != nullptr; h = safeNextEv(h)) {
        idx++;
        EvRaw r;
        safeEvProps(h, &r);
        int64_t id = r.id > 0 ? r.id : idx;
        // r.fs is the X-Ways file-system identifier code; surfaced numerically
        // (name mapping against the SDK table is a further refinement).
        std::string fs = r.fs > 0 ? ("fs-code " + std::to_string(r.fs)) : "";
        objs.push_back(json{
            {"id", id}, {"name", toUtf8(r.name)}, {"size", r.size},
            {"filesystem", fs}, {"md5", ""}, {"sha1", ""}, {"sha256", ""}, {"volume_info", ""}});
        if (idx > 10000) break; // safety bound
    }
    return json{{"evidence_objects", objs}};
}

// safeVolumeForEvObj returns a volume handle for ev_obj_id, opening the
// evidence object read-only (and caching it) on first use. ev_obj_id <= 0, an
// unresolvable id, or an X-Ways build without XWF_OpenEvObj falls back to the
// launched volume.
static HANDLE safeVolumeForEvObj(int64_t evObjId) noexcept {
    if (evObjId <= 0) return g_volume;
    __try {
        for (int i = 0; i < g_volCacheN; i++)
            if (g_volCache[i].evObjId == evObjId) return g_volCache[i].vol;
        if (!g_xwf.OpenEvObj || !g_xwf.GetEvObjProp || !g_xwf.GetFirstEvObj) return g_volume;
        for (HANDLE h = g_xwf.GetFirstEvObj(nullptr); h != nullptr; h = g_xwf.GetNextEvObj(h, nullptr)) {
            if (g_xwf.GetEvObjProp(h, PROP_EVOBJ_ID, nullptr) == evObjId) {
                HANDLE vol = g_xwf.OpenEvObj(h, 0x0002 /* read-only */);
                if (!vol) return g_volume;
                if (g_volCacheN < 64) { g_volCache[g_volCacheN].evObjId = evObjId; g_volCache[g_volCacheN].vol = vol; g_volCacheN++; }
                return vol;
            }
        }
        return g_volume;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return g_volume; }
}

// selectVol resolves+selects the volume for ev_obj_id, records it as the current
// volume (used by reads), and returns the item count (<0 on error).
static LONG selectVol(int64_t evObjId) noexcept {
    HANDLE vol = safeVolumeForEvObj(evObjId);
    g_currentVolume = vol;
    __try { return (vol && g_xwf.SelectVolumeSnapshot) ? g_xwf.SelectVolumeSnapshot(vol) : -1; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return -1; }
}

static json doItem(const json& p, json& errOut, bool& isErr) {
    int64_t evObjID = jint(p, "ev_obj_id", 0);
    LONG itemID = (LONG)jint(p, "item_id", -1);
    LONG count = selectVol(evObjID);
    if (count < 0 || itemID < 0 || itemID >= count) {
        isErr = true;
        errOut = wireError("item " + std::to_string(itemID) + " was not found in evidence object " + std::to_string(evObjID),
                           "verify the X-Ways internal item ID via xwf_list_items");
        return json();
    }
    return itemJson(evObjID, itemID);
}

// NOTE (UNVERIFIED): item enumeration assumes IDs occupy [0,count) in the
// selected volume snapshot; confirm on the live host.
static json doChildren(const json& p) {
    int64_t evObjID = jint(p, "ev_obj_id", 0);
    LONG parentID = (LONG)jint(p, "parent_id", -1);
    json page = p.value("page", json::object());
    int limit = pageLimit(page);
    LONG start = parseCursor(page);
    LONG count = selectVol(evObjID);
    json items = json::array();
    std::string next;
    for (LONG id = start; id < count; id++) {
        if (safeParent(id) != parentID) continue;
        if ((int)items.size() == limit) { next = std::to_string(id); break; }
        items.push_back(itemJson(evObjID, id));
    }
    return json{{"items", items}, {"next_cursor", next}};
}

static json doItems(const json& p) {
    int64_t evObjID = jint(p, "ev_obj_id", 0);
    json page = p.value("page", json::object());
    int limit = pageLimit(page);
    LONG start = parseCursor(page);
    LONG count = selectVol(evObjID);
    itemFilter filt;
    filt.parse(p);
    json items = json::array();
    std::string next;
    for (LONG id = start; id < count; id++) {
        ItemRaw r;
        safeItem(id, &r);
        if (!filt.matches(r)) continue;
        if ((int)items.size() == limit) { next = std::to_string(id); break; }
        items.push_back(itemJsonFromRaw(evObjID, id, r));
    }
    return json{{"items", items}, {"next_cursor", next}};
}

static json doRead(const json& p, json& errOut, bool& isErr) {
    int64_t evObjID = jint(p, "ev_obj_id", 0);
    LONG itemID = (LONG)jint(p, "item_id", -1);
    int64_t offset = jint(p, "offset", 0);
    int64_t length = jint(p, "length", 0);
    const int64_t MAXR = 64 * 1024;
    if (length <= 0 || length > MAXR) length = MAXR;
    if (offset < 0) offset = 0;
    selectVol(evObjID); // resolve + select the volume (sets g_currentVolume)

    // Allocate the buffer outside the SEH scope, then read under __try.
    std::vector<unsigned char> buf((size_t)length);
    DWORD got = 0;
    int64_t total = -1;
    bool opened = safeReadRaw(itemID, offset, buf.data(), (DWORD)buf.size(), &got, &total);

    if (total >= 0 && offset >= total) {
        isErr = true;
        errOut = wireError("offset is beyond end of item", "total_size=" + std::to_string(total));
        return json();
    }
    if (!opened) {
        isErr = true;
        errOut = wireError("item " + std::to_string(itemID) + " could not be opened for reading", "verify the item ID");
        return json();
    }
    // Field names match Go's backend.ReadResult (no json tags => Go-cased keys).
    bool truncated = (total >= 0) && (offset + (int64_t)got < total);
    return json{{"Bytes", base64(buf.data(), got)}, {"TotalSize", total}, {"Truncated", truncated}};
}

static std::string dispatch(const std::string& line) {
    json req;
    try { req = json::parse(line); }
    catch (...) { return json{{"id", 0}, {"error", wireError("malformed request JSON", "send newline-delimited JSON objects")}}.dump(); }

    int64_t id = req.value("id", (int64_t)0);
    std::string token = req.value("token", std::string());
    std::string method = req.value("method", std::string());
    json params = req.value("params", json::object());

    if (!constantTimeEq(token, g_session.token))
        return json{{"id", id}, {"error", wireError("unauthorized", "the request token does not match the current session")}}.dump();

    json result;
    json err;
    bool isErr = false;
    try {
        if (method == "case")            result = doCase();
        else if (method == "evidence")   result = doEvidence();
        else if (method == "item")       result = doItem(params, err, isErr);
        else if (method == "children")   result = doChildren(params);
        else if (method == "items")      result = doItems(params);
        else if (method == "read")       result = doRead(params, err, isErr);
        else if (method == "report_tables" || method == "report_table_items" || method == "events" || method == "search")
            { isErr = true; err = wireError(std::string("\"") + method + "\" is not available from the live bridge in this build",
                                            "Use the offline backend for search, report tables and events (see NOTES.md)."); }
        else { isErr = true; err = wireError("unknown method " + method, "valid live methods: case, evidence, item, children, items, read"); }
    } catch (const std::exception& e) {
        isErr = true; err = wireError(std::string("bridge error: ") + e.what(), "check the request parameters");
    } catch (...) {
        isErr = true; err = wireError("unknown bridge error", "check the request parameters");
    }

    if (isErr) return json{{"id", id}, {"error", err}}.dump();
    return json{{"id", id}, {"result", result}}.dump();
}

// ---------- bridge run loop (XT execution thread) ----------

static void runBridge() {
    if (!startSession()) { outMsg("xwf-mcp: failed to start session"); return; }
    g_running = true;
    std::thread pt(pipeThread);

    safeShowProgress(L"xwf-mcp bridge active - press Abort (or Esc) to stop");
    outMsg("xwf-mcp bridge active, press Abort to stop");
    for (;;) {
        Job* job = nullptr;
        {
            std::unique_lock<std::mutex> lk(g_qm);
            g_qcv.wait_for(lk, std::chrono::milliseconds(200), [] { return !g_jobs.empty() || !g_running; });
            if (!g_jobs.empty()) { job = g_jobs.front(); g_jobs.pop(); }
        }
        if (job) {
            job->response = dispatch(job->request); // XWF_* calls happen here
            { std::lock_guard<std::mutex> jl(job->m); job->done = true; }
            job->cv.notify_one();
            continue;
        }
        if (g_xwf.ShouldStop && g_xwf.ShouldStop()) break;
    }

    // Shutdown: stop accepting, wake any waiter, break the pipe thread out of
    // its blocking call, drain, and clean up.
    {
        std::lock_guard<std::mutex> lk(g_qm);
        g_running = false;
    }
    g_qcv.notify_all();
    HANDLE p = g_pipe;
    if (p != INVALID_HANDLE_VALUE) CancelIoEx(p, nullptr);
    if (pt.joinable()) pt.join();
    // Fail any jobs still queued so no pipe waiter blocks forever.
    {
        std::lock_guard<std::mutex> lk(g_qm);
        while (!g_jobs.empty()) {
            Job* j = g_jobs.front(); g_jobs.pop();
            j->response = R"({"id":0,"error":{"error":"bridge stopped","hint":""}})";
            { std::lock_guard<std::mutex> jl(j->m); j->done = true; }
            j->cv.notify_one();
        }
    }
    cleanupSession();
}

// ---------- X-Tension exports (undecorated x64 names) ----------

extern "C" {

__declspec(dllexport) LONG XT_Init(DWORD nVersion, DWORD nFlags, HANDLE hMainWnd, void* pLicInfo) {
    if (!resolveXwf()) return -1; // decline: a required read-only symbol is missing
    return 0x01;                  // ready, not thread-safe (all XWF_* on one thread)
}

__declspec(dllexport) LONG XT_About(HANDLE hParentWnd, void* lpReserved) {
    outMsg("xwf-mcp read-only MCP bridge X-Tension");
    return 0;
}

__declspec(dllexport) LONG XT_Prepare(HANDLE hVolume, HANDLE hEvidence, DWORD nOpType, void* lpReserved) {
    if ((nOpType & 0xFF) != 0 /*XT_ACTION_RUN*/) return 0;
    g_volume = hVolume;
    g_evidence = hEvidence;
    runBridge(); // blocks on the X-Ways thread until Abort/stop
    return 0;    // no per-item iteration requested
}

__declspec(dllexport) LONG XT_ProcessItem(LONG nItemID, void* lpReserved) { return 0; }
__declspec(dllexport) LONG XT_ProcessItemEx(LONG nItemID, HANDLE hItem, void* lpReserved) { return 0; }
__declspec(dllexport) LONG XT_Finalize(HANDLE hVolume, HANDLE hEvidence, DWORD nOpType, void* lpReserved) { return 0; }
__declspec(dllexport) LONG XT_Done(void* lpReserved) { return 0; }

} // extern "C"

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) { return TRUE; }
