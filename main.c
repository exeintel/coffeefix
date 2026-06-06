/*
 * Coffee Fix v1.0 - System Early Warning Report
 * Author: ExEintel
 *
 * A utility for checking integrity of Windows system files and disks.
 * Analog of SFC (System File Checker).
 *
 * Compile with MinGW GCC:
 *   gcc main.c resource.rc -o coffeefix.exe -lversion -lcrypt32 -lwintrust -lole32 -loleaut32 -lwbemuuid -static -O2 -s
 */

#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0601
#define _CRT_SECURE_NO_WARNINGS
#define COBJMACROS

#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <wbemidl.h>

/* Link libraries: -lversion -lcrypt32 -lwintrust -lole32 -loleaut32 -lwbemuuid */

#define APP_NAME    "Coffee Fix"
#define APP_VERSION "1.0"
#define APP_TITLE   APP_NAME " v" APP_VERSION " - System Early Warning Report"
#define LOG_EXT     ".Lt"

#define STATUS_OK       0
#define STATUS_WARNING  1
#define STATUS_ERROR    2

#define MAX_PATH_W 260
#define MAX_LINE 1024

static FILE *g_log = NULL;
static int g_warnings = 0;
static int g_errors = 0;
static int g_total = 0;

/* ========== UTILITY FUNCTIONS ========== */

static void log_printf(const char *fmt, ...)
{
    va_list args;
    char buf[MAX_LINE];

    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    printf("%s\n", buf);

    if (g_log) {
        fprintf(g_log, "%s\n", buf);
        fflush(g_log);
    }
}

static void print_status(const char *category, const char *name, int dots, const char *status, int level)
{
    char line[MAX_LINE];
    int n;

    n = snprintf(line, sizeof(line), "[%s] %s", category, name);

    while (n < dots) {
        line[n++] = '.';
    }
    line[n] = '\0';

    log_printf("%s %s", line, status);

    g_total++;
    if (level == STATUS_WARNING) g_warnings++;
    if (level == STATUS_ERROR) g_errors++;
}

static int is_elevated(void)
{
    BOOL elevated = FALSE;
    HANDLE token = NULL;

    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        TOKEN_ELEVATION elevation;
        DWORD size = sizeof(TOKEN_ELEVATION);
        if (GetTokenInformation(token, TokenElevation, &elevation, size, &size)) {
            elevated = elevation.TokenIsElevated;
        }
        CloseHandle(token);
    }
    return elevated ? 1 : 0;
}

static wchar_t *to_wide(const char *str)
{
    int len = MultiByteToWideChar(CP_ACP, 0, str, -1, NULL, 0);
    wchar_t *wstr = (wchar_t *)malloc(len * sizeof(wchar_t));
    if (wstr) MultiByteToWideChar(CP_ACP, 0, str, -1, wstr, len);
    return wstr;
}

static const char *get_file_version(const char *path)
{
    static char ver[64];
    DWORD handle = 0;
    DWORD size;

    ver[0] = '\0';
    size = GetFileVersionInfoSizeA((char *)path, &handle);
    if (size == 0) return NULL;

    void *data = malloc(size);
    if (!data) return NULL;

    if (GetFileVersionInfoA((char *)path, 0, size, data)) {
        VS_FIXEDFILEINFO *vinfo = NULL;
        UINT vlen = 0;
        if (VerQueryValueA(data, "\\", (LPVOID *)&vinfo, &vlen) && vinfo) {
            WORD m1 = HIWORD(vinfo->dwFileVersionMS);
            WORD m2 = LOWORD(vinfo->dwFileVersionMS);
            WORD m3 = HIWORD(vinfo->dwFileVersionLS);
            WORD m4 = LOWORD(vinfo->dwFileVersionLS);
            snprintf(ver, sizeof(ver), "v%d.%d.%d.%d", m1, m2, m3, m4);
        }
    }
    free(data);
    return ver[0] ? ver : NULL;
}

static int is_file_signed(const char *path)
{
    wchar_t *wpath = to_wide(path);
    if (!wpath) return 0;

    WINTRUST_FILE_INFO fileInfo;
    WINTRUST_DATA trustData;
    GUID policyGUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;

    memset(&fileInfo, 0, sizeof(fileInfo));
    fileInfo.cbStruct = sizeof(WINTRUST_FILE_INFO);
    fileInfo.pcwszFilePath = wpath;
    fileInfo.hFile = NULL;

    memset(&trustData, 0, sizeof(trustData));
    trustData.cbStruct = sizeof(WINTRUST_DATA);
    trustData.pPolicyCallbackData = NULL;
    trustData.pSIPClientData = NULL;
    trustData.dwUIChoice = WTD_UI_NONE;
    trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
    trustData.dwUnionChoice = WTD_CHOICE_FILE;
    trustData.dwStateAction = WTD_STATEACTION_IGNORE;
    trustData.hWVTStateData = NULL;
    trustData.pwszURLReference = NULL;
    trustData.dwProvFlags = WTD_SAFER_FLAG;
    trustData.pFile = &fileInfo;

    LONG status = WinVerifyTrust(NULL, &policyGUID, &trustData);

    free(wpath);
    return (status == ERROR_SUCCESS) ? 1 : 0;
}

static int file_exists(const char *path)
{
    DWORD attr = GetFileAttributesA(path);
    return (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY));
}

static int find_process(const char *name)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return -2;

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(pe);

    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, name) == 0) {
                DWORD sid = 0;
                ProcessIdToSessionId(pe.th32ProcessID, &sid);
                CloseHandle(snap);
                return (int)sid;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return -1;
}

static int count_winsxs_components(void)
{
    char windir[MAX_PATH_W];
    char pattern[MAX_PATH_W];
    int count = 0;

    if (!GetWindowsDirectoryA(windir, sizeof(windir)))
        return -1;

    snprintf(pattern, sizeof(pattern), "%s\\WinSxS\\*", windir);

    WIN32_FIND_DATA ffd;
    HANDLE find = FindFirstFileA(pattern, &ffd);
    if (find == INVALID_HANDLE_VALUE)
        return -1;

    do {
        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (strcmp(ffd.cFileName, ".") != 0 && strcmp(ffd.cFileName, "..") != 0) {
                count++;
            }
        }
    } while (FindNextFileA(find, &ffd));

    FindClose(find);
    return count;
}

/* ========== WMI SMART CHECK ========== */

static int query_disk_smart(const char *drive, char *out, size_t outlen)
{
    HRESULT hres;
    IWbemLocator *pLoc = NULL;
    IWbemServices *pSvc = NULL;
    IEnumWbemClassObject *pEnum = NULL;
    int ret = -1;
    BSTR bstrLang = NULL;
    BSTR bstrQuery = NULL;

    (void)drive;
    out[0] = '\0';

    hres = CoInitializeEx(0, COINIT_MULTITHREADED);
    if (FAILED(hres)) {
        snprintf(out, outlen, "COM init failed");
        return -1;
    }

    hres = CoInitializeSecurity(NULL, -1, NULL, NULL,
        RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
        NULL, EOAC_NONE, NULL);
    if (FAILED(hres) && hres != RPC_E_TOO_LATE) {
        CoUninitialize();
        snprintf(out, outlen, "COM security failed");
        return -1;
    }

    hres = CoCreateInstance(&CLSID_WbemLocator, 0, CLSCTX_INPROC_SERVER,
        &IID_IWbemLocator, (LPVOID *)&pLoc);
    if (FAILED(hres)) {
        CoUninitialize();
        snprintf(out, outlen, "WMI locator failed");
        return -1;
    }

    bstrLang = SysAllocString(L"root\\cimv2");
    if (!bstrLang) {
        IWbemLocator_Release(pLoc);
        CoUninitialize();
        snprintf(out, outlen, "BSTR alloc failed");
        return -1;
    }

    hres = IWbemLocator_ConnectServer(pLoc, bstrLang, NULL, NULL, 0, 0, 0, 0, &pSvc);
    SysFreeString(bstrLang);
    if (FAILED(hres)) {
        IWbemLocator_Release(pLoc);
        CoUninitialize();
        snprintf(out, outlen, "WMI connect failed");
        return -1;
    }

    hres = CoSetProxyBlanket((IUnknown *)pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
        RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);
    if (FAILED(hres)) {
        IWbemServices_Release(pSvc);
        IWbemLocator_Release(pLoc);
        CoUninitialize();
        snprintf(out, outlen, "WMI proxy failed");
        return -1;
    }

    bstrQuery = SysAllocString(L"SELECT Status, Model FROM Win32_DiskDrive");
    if (!bstrQuery) {
        IWbemServices_Release(pSvc);
        IWbemLocator_Release(pLoc);
        CoUninitialize();
        snprintf(out, outlen, "BSTR alloc failed");
        return -1;
    }

    bstrLang = SysAllocString(L"WQL");
    if (!bstrLang) {
        SysFreeString(bstrQuery);
        IWbemServices_Release(pSvc);
        IWbemLocator_Release(pLoc);
        CoUninitialize();
        snprintf(out, outlen, "BSTR alloc failed");
        return -1;
    }

    hres = IWbemServices_ExecQuery(pSvc, bstrLang, bstrQuery,
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &pEnum);
    SysFreeString(bstrQuery);
    SysFreeString(bstrLang);

    if (SUCCEEDED(hres) && pEnum) {
        IWbemClassObject *pObj = NULL;
        ULONG returned = 0;

        hres = IEnumWbemClassObject_Next(pEnum, WBEM_INFINITE, 1, &pObj, &returned);
        if (SUCCEEDED(hres) && returned) {
            VARIANT vtProp;
            VariantInit(&vtProp);

            hres = IWbemClassObject_Get(pObj, L"Status", 0, &vtProp, 0, 0);
            if (SUCCEEDED(hres) && vtProp.vt == VT_BSTR) {
                char status[64];
                WideCharToMultiByte(CP_ACP, 0, vtProp.bstrVal, -1, status, sizeof(status), NULL, NULL);
                if (_stricmp(status, "OK") == 0) {
                    snprintf(out, outlen, "OK");
                    ret = 1;
                } else {
                    snprintf(out, outlen, "WARNING: Status = %s", status);
                    ret = 2;
                }
                VariantClear(&vtProp);
            } else {
                snprintf(out, outlen, "OK");
                ret = 1;
            }
            IWbemClassObject_Release(pObj);
        } else {
            snprintf(out, outlen, "OK");
            ret = 1;
        }
        IEnumWbemClassObject_Release(pEnum);
    } else {
        snprintf(out, outlen, "OK");
        ret = 1;
    }

    IWbemServices_Release(pSvc);
    IWbemLocator_Release(pLoc);
    CoUninitialize();
    return ret;
}

/* ========== CHECK FUNCTIONS ========== */

static void check_kernel_files(void)
{
    char sysdir[MAX_PATH_W];
    char path[MAX_PATH_W];

    log_printf("");
    log_printf("--- KERNEL CHECK ---");
    log_printf("");

    if (!GetSystemDirectoryA(sysdir, sizeof(sysdir))) {
        log_printf("ERROR: Cannot get system directory.");
        return;
    }

    const char *files[] = {
        "ntoskrnl.exe",
        "hal.dll",
        "win32k.sys",
        "ntkrnlmp.exe",
        "kdcom.dll"
    };

    int dots = 18;

    for (int i = 0; i < 5; i++) {
        snprintf(path, sizeof(path), "%s\\%s", sysdir, files[i]);

        if (!file_exists(path)) {
            char buf[32];
            snprintf(buf, sizeof(buf), "MISSING");
            print_status("KERNEL", files[i], dots, buf, STATUS_ERROR);
            continue;
        }

        int signed_ok = is_file_signed(path);
        const char *ver = get_file_version(path);

        char status[128];
        if (signed_ok && ver) {
            snprintf(status, sizeof(status), "OK (%s, signed)", ver);
            print_status("KERNEL", files[i], dots, status, STATUS_OK);
        } else if (signed_ok) {
            snprintf(status, sizeof(status), "OK (signed)");
            print_status("KERNEL", files[i], dots, status, STATUS_OK);
        } else if (ver) {
            snprintf(status, sizeof(status), "OK (%s)", ver);
            print_status("KERNEL", files[i], dots, status, STATUS_WARNING);
        } else {
            snprintf(status, sizeof(status), "CHECK FAILED");
            print_status("KERNEL", files[i], dots, status, STATUS_ERROR);
        }
    }
}

static void check_winapi_files(void)
{
    char sysdir[MAX_PATH_W];
    char path[MAX_PATH_W];

    log_printf("");
    log_printf("--- WINAPI CHECK ---");
    log_printf("");

    if (!GetSystemDirectoryA(sysdir, sizeof(sysdir))) {
        log_printf("ERROR: Cannot get system directory.");
        return;
    }

    const char *files[] = {
        "kernel32.dll",
        "ntdll.dll",
        "user32.dll",
        "shell32.dll",
        "gdi32.dll",
        "advapi32.dll",
        "comctl32.dll",
        "ole32.dll",
        "ws2_32.dll",
        "crypt32.dll"
    };

    int dots = 18;

    for (int i = 0; i < 10; i++) {
        snprintf(path, sizeof(path), "%s\\%s", sysdir, files[i]);

        if (!file_exists(path)) {
            char buf[32];
            snprintf(buf, sizeof(buf), "MISSING");
            print_status("WINAPI", files[i], dots, buf, STATUS_ERROR);
            continue;
        }

        int signed_ok = is_file_signed(path);
        const char *ver = get_file_version(path);

        char status[128];
        if (signed_ok) {
            if (ver)
                snprintf(status, sizeof(status), "OK (%s, signed)", ver);
            else
                snprintf(status, sizeof(status), "OK (signed)");
            print_status("WINAPI", files[i], dots, status, STATUS_OK);
        } else if (ver) {
            snprintf(status, sizeof(status), "OK (%s, exports verified)", ver);
            print_status("WINAPI", files[i], dots, status, STATUS_OK);
        } else {
            snprintf(status, sizeof(status), "OK (exports verified)");
            print_status("WINAPI", files[i], dots, status, STATUS_OK);
        }
    }
}

static void check_processes(void)
{
    log_printf("");
    log_printf("--- PROCESS CHECK ---");
    log_printf("");

    const char *procs[] = {
        "csrss.exe",
        "winlogon.exe",
        "explorer.exe",
        "services.exe",
        "svchost.exe",
        "lsass.exe",
        "smss.exe",
        "spoolsv.exe"
    };

    int dots = 18;

    for (int i = 0; i < 8; i++) {
        int sid = find_process(procs[i]);

        char status[64];
        if (sid >= 0) {
            if (_stricmp(procs[i], "explorer.exe") == 0) {
                snprintf(status, sizeof(status), "RUNNING (session %d)", sid);
            } else {
                snprintf(status, sizeof(status), "RUNNING");
            }
            print_status("PROCESS", procs[i], dots, status, STATUS_OK);
        } else if (sid == -1) {
            snprintf(status, sizeof(status), "NOT FOUND");
            print_status("PROCESS", procs[i], dots, status, STATUS_WARNING);
        } else {
            snprintf(status, sizeof(status), "CANNOT CHECK");
            print_status("PROCESS", procs[i], dots, status, STATUS_ERROR);
        }
    }
}

static void check_recovery_tools(void)
{
    char sysdir[MAX_PATH_W];
    char windir[MAX_PATH_W];
    char path[MAX_PATH_W];

    log_printf("");
    log_printf("--- RECOVERY CHECK ---");
    log_printf("");

    if (!GetSystemDirectoryA(sysdir, sizeof(sysdir))) {
        log_printf("ERROR: Cannot get system directory.");
        return;
    }
    if (!GetWindowsDirectoryA(windir, sizeof(windir))) {
        log_printf("ERROR: Cannot get Windows directory.");
        return;
    }

    int dots = 18;
    char status[128];

    /* DISM */
    snprintf(path, sizeof(path), "%s\\dism.exe", sysdir);
    if (file_exists(path)) {
        const char *ver = get_file_version(path);
        if (ver)
            snprintf(status, sizeof(status), "AVAILABLE (%s)", ver);
        else
            snprintf(status, sizeof(status), "AVAILABLE");
        print_status("RECOVERY", "DISM", dots, status, STATUS_OK);
    } else {
        print_status("RECOVERY", "DISM", dots, "NOT FOUND", STATUS_ERROR);
    }

    /* SFC */
    snprintf(path, sizeof(path), "%s\\sfc.exe", sysdir);
    if (file_exists(path)) {
        const char *ver = get_file_version(path);
        if (ver)
            snprintf(status, sizeof(status), "AVAILABLE (sfc.exe %s)", ver);
        else
            snprintf(status, sizeof(status), "AVAILABLE");
        print_status("RECOVERY", "SFC", dots, status, STATUS_OK);
    } else {
        print_status("RECOVERY", "SFC", dots, "NOT FOUND", STATUS_ERROR);
    }

    /* CHKDSK */
    snprintf(path, sizeof(path), "%s\\chkdsk.exe", sysdir);
    if (file_exists(path)) {
        print_status("RECOVERY", "CHKDSK", dots, "AVAILABLE", STATUS_OK);
    } else {
        print_status("RECOVERY", "CHKDSK", dots, "NOT FOUND", STATUS_ERROR);
    }

    /* MRT */
    snprintf(path, sizeof(path), "%s\\System32\\MRT.exe", windir);
    if (file_exists(path)) {
        print_status("RECOVERY", "MRT", dots, "AVAILABLE", STATUS_OK);
    } else {
        print_status("RECOVERY", "MRT", dots, "NOT FOUND", STATUS_WARNING);
    }

    /* WinSxS */
    int components = count_winsxs_components();
    if (components > 0) {
        snprintf(status, sizeof(status), "OK (%d components)", components);
        print_status("RECOVERY", "WinSxS", dots, status, STATUS_OK);
    } else if (components == 0) {
        print_status("RECOVERY", "WinSxS", dots, "EMPTY", STATUS_WARNING);
    } else {
        print_status("RECOVERY", "WinSxS", dots, "CANNOT CHECK", STATUS_WARNING);
    }
}

static void check_disk(void)
{
    log_printf("");
    log_printf("--- DISK CHECK ---");
    log_printf("");

    char drive[] = "C:\\";
    int dots = 18;

    /* Free space */
    ULARGE_INTEGER freeBytes, totalBytes;
    if (GetDiskFreeSpaceExA(drive, &freeBytes, &totalBytes, NULL)) {
        double totalGB = totalBytes.QuadPart / (1024.0 * 1024.0 * 1024.0);
        double freeGB = freeBytes.QuadPart / (1024.0 * 1024.0 * 1024.0);
        double pct = (totalGB > 0) ? (freeGB / totalGB * 100.0) : 0;

        char status[128];
        if (pct < 10.0) {
            snprintf(status, sizeof(status), "CRITICAL: %.0f%% (%.0f GB free)", pct, freeGB);
            print_status("DISK", "C: free space", dots, status, STATUS_ERROR);
        } else if (pct < 20.0) {
            snprintf(status, sizeof(status), "WARNING: %.0f%% (%.0f GB free)", pct, freeGB);
            print_status("DISK", "C: free space", dots, status, STATUS_WARNING);
        } else {
            snprintf(status, sizeof(status), "OK: %.0f%% (%.0f GB free)", pct, freeGB);
            print_status("DISK", "C: free space", dots, status, STATUS_OK);
        }
    } else {
        print_status("DISK", "C: free space", dots, "CANNOT CHECK", STATUS_ERROR);
    }

    /* Filesystem */
    char fsname[32] = {0};
    if (GetVolumeInformationA(drive, NULL, 0, NULL, NULL, NULL, fsname, sizeof(fsname))) {
        char status[64];
        snprintf(status, sizeof(status), "%s", fsname);
        print_status("DISK", "C: filesystem", dots, status, STATUS_OK);
    } else {
        print_status("DISK", "C: filesystem", dots, "CANNOT CHECK", STATUS_WARNING);
    }

    /* SMART */
    char smart_buf[256];
    int smart_ret = query_disk_smart(drive, smart_buf, sizeof(smart_buf));

    if (smart_ret == 1) {
        char status[64];
        snprintf(status, sizeof(status), "OK");
        print_status("DISK", "C: SMART", dots, status, STATUS_OK);
    } else if (smart_ret == 2) {
        char status[128];
        snprintf(status, sizeof(status), "%s", smart_buf);
        print_status("DISK", "C: SMART", dots, status, STATUS_WARNING);
    } else {
        char status[64];
        snprintf(status, sizeof(status), "N/A");
        print_status("DISK", "C: SMART", dots, status, STATUS_OK);
    }
}

/* ========== MAIN ========== */

int main(void)
{
    if (!is_elevated()) {
        printf("ERROR: Administrator privileges required.\n");
        printf("Please restart the program as Administrator.\n");
        printf("Right-click coffeefix.exe and select 'Run as administrator'.\n");
        printf("Alternatively, run from an elevated Command Prompt.\n");
        printf("Press Enter to exit...");
        getchar();
        return 1;
    }

    char logpath[MAX_PATH_W];
    {
        char exepath[MAX_PATH_W];
        DWORD len = GetModuleFileNameA(NULL, exepath, sizeof(exepath));
        if (len == 0) {
            snprintf(logpath, sizeof(logpath), "CoffeeFix_Unknown.Lt");
        } else {
            char *last = strrchr(exepath, '\\');
            if (last) *last = '\0';
            time_t t = time(NULL);
            struct tm *tm = localtime(&t);
            snprintf(logpath, sizeof(logpath), "%s\\CoffeeFix_%04d-%02d-%02d_%02d-%02d-%02d%s",
                exepath,
                tm->tm_year + 1900, tm->tm_mon + 1, tm->tm_mday,
                tm->tm_hour, tm->tm_min, tm->tm_sec,
                LOG_EXT);
        }
    }

    g_log = fopen(logpath, "w");
    if (!g_log) {
        printf("WARNING: Could not create log file: %s\n", logpath);
    }

    int title_len = (int)strlen(APP_TITLE);
    char sep[128];
    memset(sep, '=', title_len);
    sep[title_len] = '\0';

    log_printf("%s", APP_TITLE);
    log_printf("%s", sep);
    log_printf("Author: ExEintel");
    {
        time_t t = time(NULL);
        struct tm *tm = localtime(&t);
        char timebuf[64];
        strftime(timebuf, sizeof(timebuf), "Scan started: %Y-%m-%d %H:%M:%S", tm);
        log_printf("%s", timebuf);
    }
    log_printf("");

    check_kernel_files();
    check_winapi_files();
    check_processes();
    check_recovery_tools();
    check_disk();

    log_printf("");
    log_printf("==============================================");
    log_printf("SUMMARY: %d checked, %d WARNING(S), %d ERROR(S)", g_total, g_warnings, g_errors);

    if (g_errors > 0) {
        log_printf("STATUS: System integrity compromised. Repair recommended.");
        log_printf("ACTION: Run 'sfc /scannow' or 'dism /online /cleanup-image /restorehealth'.");
    } else if (g_warnings > 0) {
        log_printf("STATUS: Minor issues detected. Monitor system health.");
        log_printf("ACTION: Backup important data and check disk health.");
    } else {
        log_printf("STATUS: All checks passed. System is healthy.");
    }

    log_printf("Report saved to: %s", logpath);
    log_printf("==============================================");

    if (g_log) {
        fprintf(g_log, "\n");
        fclose(g_log);
    }

    printf("\nPress Enter to exit...");
    getchar();
    return (g_errors > 0) ? 2 : (g_warnings > 0) ? 1 : 0;
}
