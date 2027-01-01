#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <type_traits>
#include <tlhelp32.h>
#include <process.h>
#include <filesystem>
#include <string>
#include <vector>
#include <memory>
#include <stdexcept>
#include "center.h"
#include "center_policy.h"

namespace fs = std::filesystem;
namespace center {
using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
constexpr wchar_t leaderName[] = L"Local\\QQPinyinFix.UserCenter.Owner";
constexpr wchar_t stateKey[] = L"Software\\QQPinyinFix\\Guard";
constexpr wchar_t requestName[] = L"Tencent_QQPYUserCenter_Event_79893B0D-00CF-440B-931D-1E4647127CAE";
constexpr wchar_t imageName[] = L"QQPYUserCenter.exe";

DWORD features() noexcept {
    DWORD mask = 0;
    DWORD size = sizeof mask;
    if (RegGetValueW(HKEY_CURRENT_USER, stateKey, L"Features", RRF_RT_REG_DWORD,
                     nullptr, &mask, &size) || mask > 3) return 1; // Legacy Terminal fix.
    return mask;
}
bool terminalEnabled() noexcept { return (features() & 1) != 0; }
bool enabled() noexcept { return (features() & 2) != 0; }

Stamp stamp(FILETIME t) {
    return (static_cast<Stamp>(t.dwHighDateTime) << 32) | t.dwLowDateTime;
}
Stamp now() {
    FILETIME t{};
    GetSystemTimeAsFileTime(&t);
    return stamp(t);
}

std::wstring registeredImage() {
    const auto read = [](const wchar_t* value) {
        wchar_t buf[1024]{};
        DWORD size = sizeof buf;
        if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Tencent\\QQPinyin", value,
                RRF_RT_REG_SZ | RRF_SUBKEY_WOW6432KEY, nullptr, buf, &size) || !*buf)
            throw std::runtime_error("registration-unknown");
        return std::wstring(buf);
    };
    fs::path root(read(L"InstallDir"));
    auto version = read(L"Version");
    if (!root.is_absolute() || version.find_first_not_of(L"0123456789.") != std::wstring::npos ||
        version == L"." || version == L"..")
        throw std::runtime_error("registration-invalid");
    return (root / version / imageName).wstring();
}

bool sameUser(HANDLE process) {
    auto user = [](HANDLE p) {
        HANDLE token = nullptr;
        if (!OpenProcessToken(p, TOKEN_QUERY, &token)) throw std::runtime_error("token-unknown");
        Handle owned(token, CloseHandle);
        std::vector<BYTE> buf(sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE);
        DWORD bytes = 0;
        if (!GetTokenInformation(token, TokenUser, buf.data(), static_cast<DWORD>(buf.size()), &bytes))
            throw std::runtime_error("owner-unknown");
        return buf;
    };
    auto a = user(GetCurrentProcess()), b = user(process);
    return EqualSid(reinterpret_cast<TOKEN_USER*>(a.data())->User.Sid,
                    reinterpret_cast<TOKEN_USER*>(b.data())->User.Sid) != FALSE;
}

DWORD sessionOf(DWORD pid) {
    DWORD session = 0;
    if (!ProcessIdToSessionId(pid, &session)) throw std::runtime_error("session-unknown");
    return session;
}

bool expected(HANDLE p, const std::wstring& path) {
    wchar_t buf[2048]{};
    DWORD size = ARRAYSIZE(buf);
    return QueryFullProcessImageNameW(p, 0, buf, &size) && !_wcsicmp(buf, path.c_str()) &&
        sameUser(p) && WaitForSingleObject(p, 0) == WAIT_TIMEOUT;
}

struct Target {
    Handle process{nullptr, CloseHandle};
    DWORD pid = 0;
    Stamp created = 0;
};

Target findCenter() {
    Target target;
    const auto session = sessionOf(GetCurrentProcessId());
    const auto path = registeredImage();
    HANDLE raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (raw == INVALID_HANDLE_VALUE) throw std::runtime_error("snapshot-failed");
    Handle list(raw, CloseHandle);
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof entry;
    if (!Process32FirstW(raw, &entry)) throw std::runtime_error("snapshot-empty");
    do {
        if (_wcsicmp(entry.szExeFile, imageName)) continue;
        DWORD pid = entry.th32ProcessID;
        if (sessionOf(pid) != session) continue;
        if (target.process) throw std::runtime_error("multiple-centers");
        target.process.reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid));
        FILETIME created{}, exit{}, kernel{}, user{};
        if (!target.process || !expected(target.process.get(), path) ||
            !GetProcessTimes(target.process.get(), &created, &exit, &kernel, &user))
            throw std::runtime_error("identity-unknown");
        target.pid = pid;
        target.created = stamp(created);
    } while (Process32NextW(raw, &entry));
    if (GetLastError() != ERROR_NO_MORE_FILES) throw std::runtime_error("snapshot-incomplete");
    return target;
}

struct Windows {
    DWORD pid;
    bool found = false;
    bool visible = false;
};
BOOL CALLBACK inspect(HWND hwnd, LPARAM arg) {
    auto& w = *reinterpret_cast<Windows*>(arg);
    DWORD pid = 0;
    if (!GetWindowThreadProcessId(hwnd, &pid)) return !IsWindow(hwnd);
    if (pid == w.pid) {
        w.found = true;
        if (IsWindowVisible(hwnd)) w.visible = true;
    }
    return TRUE;
}
bool hidden(DWORD pid) {
    Windows w{pid};
    return EnumWindows(inspect, reinterpret_cast<LPARAM>(&w)) && w.found && !w.visible;
}

Stamp lastAction() {
    Stamp t = 0;
    DWORD size = sizeof t;
    const auto rc = RegGetValueW(HKEY_CURRENT_USER, stateKey, L"LastAttempt",
                                 RRF_RT_REG_QWORD, nullptr, &t, &size);
    if (rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND) return 0;
    if (rc != ERROR_SUCCESS || size != sizeof t || !t) throw std::runtime_error("cooldown-unknown");
    return t;
}

bool reserve(Stamp t) {
    return RegSetKeyValueW(HKEY_CURRENT_USER, stateKey, L"LastAttempt", REG_QWORD, &t, sizeof t)
        == ERROR_SUCCESS;
}

// Windows can report zero process I/O for socket transfers. Sample endpoint
// ownership during the short recheck. Never store peer addresses or payloads.
struct Network {
    struct Channel {
        unsigned sockets = 0;
        DWORD received = 0;
        DWORD sent = 0;
    };
    Channel tcp4, tcp6, udp4, udp6;
    ULONG64 cycles = 0;

    template<class Table, class Query, class Kind>
    static bool count(Channel& row, DWORD pid, ULONG family, Query query, Kind kind) {
        DWORD size = 0;
        if (query(nullptr, &size, FALSE, family, kind, 0) != ERROR_INSUFFICIENT_BUFFER ||
            size < sizeof(DWORD)) return false;
        std::vector<BYTE> buf(size);
        if (query(buf.data(), &size, FALSE, family, kind, 0) != NO_ERROR) return false;
        const auto* list = reinterpret_cast<const Table*>(buf.data());
        row.sockets = 0;
        for (DWORD i = 0; i < list->dwNumEntries; ++i)
            if (list->table[i].dwOwningPid == pid) ++row.sockets;
        if (!row.sockets) return true;
        if constexpr (std::is_same_v<Kind, TCP_TABLE_CLASS>) {
            MIB_TCPSTATS s{};
            if (GetTcpStatisticsEx(&s, family)) return false;
            row.received = s.dwInSegs;
            row.sent = s.dwOutSegs;
        } else {
            MIB_UDPSTATS s{};
            if (GetUdpStatisticsEx(&s, family)) return false;
            row.received = s.dwInDatagrams;
            row.sent = s.dwOutDatagrams;
        }
        return true;
    }

    bool read(const Target& t) {
        return count<MIB_TCPTABLE_OWNER_PID>(tcp4,t.pid,AF_INET,GetExtendedTcpTable,TCP_TABLE_OWNER_PID_ALL)
            && count<MIB_TCP6TABLE_OWNER_PID>(tcp6,t.pid,AF_INET6,GetExtendedTcpTable,TCP_TABLE_OWNER_PID_ALL)
            && count<MIB_UDPTABLE_OWNER_PID>(udp4,t.pid,AF_INET,GetExtendedUdpTable,UDP_TABLE_OWNER_PID)
            && count<MIB_UDP6TABLE_OWNER_PID>(udp6,t.pid,AF_INET6,GetExtendedUdpTable,UDP_TABLE_OWNER_PID)
            && QueryProcessCycleTime(t.process.get(), &cycles);
    }

    bool quiet(const Target& t) const {
        Network current;
        if (!current.read(t)) return false;
        // System counters cannot attribute bytes to one socket. Treat coincident
        // traffic and target execution as ambiguous, never as proof of a sync.
        auto stable = [&](const Channel& a, const Channel& b) {
            return a.sockets == b.sockets && (!a.sockets || cycles == current.cycles ||
                   (a.sent == b.sent && a.received == b.received));
        };
        return stable(tcp4,current.tcp4) && stable(tcp6,current.tcp6) &&
               stable(udp4,current.udp4) && stable(udp6,current.udp6);
    }
};

bool unchanged(HANDLE p, const IO_COUNTERS& before) {
    IO_COUNTERS current{};
    return GetProcessIoCounters(p, &current)
        && current.ReadOperationCount == before.ReadOperationCount
        && current.WriteOperationCount == before.WriteOperationCount
        && current.ReadTransferCount == before.ReadTransferCount
        && current.WriteTransferCount == before.WriteTransferCount;
}


// Only the elected worker receives notifications, out of process, for this PID.
// A brief display between samples must invalidate the entire hidden interval.
static thread_local unsigned changes;
static void CALLBACK onShow(HWINEVENTHOOK, DWORD, HWND window, LONG object, LONG,
                            DWORD, DWORD) noexcept {
    if (object == OBJID_WINDOW && (!window || !IsWindow(window) ||
                                   GetAncestor(window, GA_ROOT) == window))
        ++changes;
}

class Visibility {
    HWINEVENTHOOK hook = nullptr;
    Stamp created = 0;
    unsigned observed = 0;
public:
    void reset() {
        if (hook) UnhookWinEvent(hook);
        hook = nullptr;
        created = 0;
    }
    ~Visibility() { reset(); }

    bool check(const Target& t, History& samples) {
        if (!hook || created != t.created) {
            reset();
            samples.hiddenSince = 0;
            hook = SetWinEventHook(EVENT_OBJECT_SHOW, EVENT_OBJECT_SHOW, nullptr, onShow,
                                    t.pid, 0, WINEVENT_OUTOFCONTEXT);
            if (!hook) return false;
            created = t.created;
        }
        if (observed != changes) {
            samples.hiddenSince = 0;
            observed = changes;
        }
        const bool invisible = hidden(t.pid);
        samples.visibility(invisible, GetTickCount64());
        return invisible;
    }
};

// This thread owns no UI. Pump only its own notification queue.
bool until(Stamp deadline) {
    for (;;) {
        MSG msg{};
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) return false;
            DispatchMessageW(&msg);
        }
        const auto tick = GetTickCount64();
        if (tick >= deadline) return true;
        auto rc = MsgWaitForMultipleObjectsEx(0, nullptr, static_cast<DWORD>(deadline - tick),
                                              QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        if (rc == WAIT_FAILED) return false;
    }
}

void report(const wchar_t* result, DWORD pid, DWORD gdi, unsigned count) {
    wchar_t line[256]{};
    SYSTEMTIME t{};
    GetLocalTime(&t);
    const int n = swprintf_s(line, L"%04u-%02u-%02u %02u:%02u:%02u owner=%lu pid=%lu gdi=%lu samples=%u %ls",
        t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute,t.wSecond,GetCurrentProcessId(),pid,gdi,count,result);
    const bool requestResult = !wcscmp(result, L"requested") || !wcscmp(result, L"exited")
        || !wcscmp(result, L"exit-unconfirmed") || !wcscmp(result, L"request-failed");
    if (n > 0) RegSetKeyValueW(HKEY_CURRENT_USER, stateKey,
                                requestResult ? L"LastRequest" : L"LastCheck", REG_SZ, line,
                                static_cast<DWORD>((n + 1) * sizeof(wchar_t)));
}

const wchar_t* request(const Target& t, Visibility& windows, History& samples) {
    if (cooling(lastAction(), now())) return L"cooldown";
    Network network;
    if (!network.read(t)) return L"network-unknown";
    IO_COUNTERS baseline{};
    if (!GetProcessIoCounters(t.process.get(), &baseline)) return L"io-unknown";
    const auto deadline = GetTickCount64() + 3000;
    while (GetTickCount64() < deadline) {
        const auto wake = GetTickCount64() + 250;
        if (!until(wake < deadline ? wake : deadline) || !enabled()) return L"cancelled";
        if (!network.quiet(t)) return L"network-active-or-unknown";
    }
    if (GetTickCount64() - deadline >= interval || !enabled())
        return L"cancelled";
    const auto check = findCenter();
    if (check.pid != t.pid || check.created != t.created) {
        samples = {};
        return L"target-changed";
    }
    Handle event(OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, FALSE, requestName), CloseHandle);
    if (!event || WaitForSingleObject(event.get(), 0) != WAIT_TIMEOUT) return L"request-unavailable";
    const auto gdi = GetGuiResources(t.process.get(), GR_GDIOBJECTS);
    if (gdi <= limit) {
        samples = {};
        return L"below-limit-or-unknown";
    }
    if (!until(0) || !windows.check(t, samples) || !samples.due(GetTickCount64()))
        return L"window-changed";
    if (!unchanged(t.process.get(), baseline)) return L"io-active-or-unknown";
    const auto previous = lastAction();
    const auto time = now();
    if (cooling(previous, time) || !enabled() || !reserve(time)) return L"skipped";
    // Never create the QQ event, touch its internal state or terminate the process.
    if (WaitForSingleObject(t.process.get(), 0) != WAIT_TIMEOUT || !SetEvent(event.get())) {
        if (previous) reserve(previous);
        else RegDeleteKeyValueW(HKEY_CURRENT_USER, stateKey, L"LastAttempt");
        return L"request-failed";
    }
    event.reset();
    report(L"requested", t.pid, gdi, samples.count);
    auto result = WaitForSingleObject(t.process.get(), 35000);
    samples = {};
    return result == WAIT_OBJECT_0 ? L"exited" : L"exit-unconfirmed";
}

void monitor() {
    Visibility windows;
    History samples;
    while (enabled()) {
        const Stamp started = GetTickCount64();
        try {
            const auto t = findCenter();
            const DWORD gdi = t.process ? GetGuiResources(t.process.get(), GR_GDIOBJECTS) : 0;
            samples.sample(t.created, gdi, started);
            const wchar_t* result = !t.pid ? L"absent" : !gdi ? L"gdi-unknown" : L"normal";
            if (samples.count == 0) windows.reset();
            else if (!windows.check(t, samples)) result = L"visible-or-unknown";
            else if (!samples.due(GetTickCount64())) result = L"observing";
            else result = request(t, windows, samples);
            report(result, t.pid, gdi, samples.count);
        } catch (...) {
            windows.reset();
            samples = {};
            report(L"check-failed", 0, 0, 0);
        }
        if (!until(started + interval)) return;
    }
}

static unsigned __stdcall run(void* owner) noexcept {
    Handle lease(owner, CloseHandle);
    try { monitor(); } catch (...) { /* Don't affect the host. */ }
    return 0;
}

static void CALLBACK elect(PTP_CALLBACK_INSTANCE, void*, PTP_TIMER) noexcept {
    if (!enabled()) return;
    // A session-local kernel object disappears automatically on host exit.
    HANDLE lease = CreateEventW(nullptr, TRUE, FALSE, leaderName);
    if (!lease) return;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(lease);
        return;
    }
    const auto worker = _beginthreadex(nullptr, 0, run, lease, 0, nullptr);
    if (worker) CloseHandle(reinterpret_cast<HANDLE>(worker));
    else CloseHandle(lease);
}

void start() noexcept {
    // Called once, after the original engine has loaded, never from DllMain.
    if (!enabled()) return;
    BOOL container = TRUE;
    DWORD size = 0;
    if (!GetTokenInformation(GetCurrentProcessToken(), TokenIsAppContainer,
                             &container, sizeof container, &size) || container) return;
    DWORD level[64]{};
    if (!GetTokenInformation(GetCurrentProcessToken(), TokenIntegrityLevel,
                             level, sizeof level, &size)) return;
    auto sid = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(level)->Label.Sid;
    if (*GetSidSubAuthority(sid, *GetSidSubAuthorityCount(sid) - 1) < SECURITY_MANDATORY_MEDIUM_RID)
        return;
    // The pool can call back until host exit, so retain the implementing module.
    auto timer = CreateThreadpoolTimer(elect, nullptr, nullptr);
    if (!timer) return;
    HMODULE module = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                            reinterpret_cast<LPCWSTR>(&start), &module)) {
        CloseThreadpoolTimer(timer);
        return;
    }
    FILETIME immediate{};
    SetThreadpoolTimer(timer, &immediate, interval, 0);
}

} // namespace center
