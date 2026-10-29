/*
 * smbioshook.dll - rewrites the SMBIOS table a process reads.
 *
 * two layers, because one was not enough:
 *
 *  1. inline hook on ntdll!NtQuerySystemInformation. ntdll exists in every
 *     process from birth, so the hook is in place before the WMI provider is
 *     even loaded. class 76 is SystemFirmwareTableInformation; the call is
 *     forwarded through a raw syscall stub and the RSMB table is patched on the
 *     way back.
 *  2. IAT patch for GetSystemFirmwareTable, kept as a fallback.
 *
 * values come from C:\HWSpoof\smbios.ini (or %HWD_SMBIOS_INI%, or
 * %LOCALAPPDATA%\HWSpoof\smbios.ini), five lines:
 *   manufacturer / product / serial / board / board-serial
 *
 * HWD_SMBIOS_OFF=1 disables everything for an A/B read.
 * log: C:\HWSpoof\hook.log
 *
 * build: build-dll.bat
 */

#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>

#ifndef NT_SUCCESS
#define NT_SUCCESS(s) (((LONG)(s)) >= 0)
#endif

#define RSMB_SIG 0x52534D42u        /* 'RSMB' big endian - what windows wants */
#define CLASS_FIRMWARE 76u
#define MAX_STR 64

typedef NTSTATUS (NTAPI *PFN_NTQSI)(ULONG, PVOID, ULONG, PULONG);
typedef UINT (WINAPI *PFN_GSFT)(DWORD, DWORD, PVOID, DWORD);

static PFN_NTQSI g_forward = NULL;
static PFN_GSFT g_origGsft = NULL;
static char g_Vendor[MAX_STR];
static char g_Product[MAX_STR];
static char g_Serial[MAX_STR];
static char g_Board[MAX_STR];
static char g_BoardSerial[MAX_STR];

/* ------------------------------------------------------------------ log */

static void logline(const char* msg)
{
    char path[MAX_PATH];
    FILE* f = NULL;

    if (fopen_s(&f, "C:\\HWSpoof\\hook.log", "a") == 0 && f != NULL) {
        fprintf(f, "%s\n", msg);
        fclose(f);
        return;
    }
    if (GetEnvironmentVariableA("LOCALAPPDATA", path, MAX_PATH) == 0) return;
    strcat_s(path, MAX_PATH, "\\HWSpoof\\hook.log");
    if (fopen_s(&f, path, "a") == 0 && f != NULL) {
        fprintf(f, "%s\n", msg);
        fclose(f);
    }
}

/* ------------------------------------------------------------------ ini */

static void trim(char* s)
{
    size_t n;
    if (s == NULL) return;
    n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ')) s[--n] = 0;
}

static FILE* open_ini(void)
{
    FILE* f = NULL;
    char path[MAX_PATH];

    if (fopen_s(&f, "C:\\HWSpoof\\smbios.ini", "r") == 0 && f != NULL) return f;
    if (GetEnvironmentVariableA("HWD_SMBIOS_INI", path, MAX_PATH) > 0) {
        if (fopen_s(&f, path, "r") == 0 && f != NULL) return f;
    }
    if (GetEnvironmentVariableA("LOCALAPPDATA", path, MAX_PATH) > 0) {
        strcat_s(path, MAX_PATH, "\\HWSpoof\\smbios.ini");
        if (fopen_s(&f, path, "r") == 0 && f != NULL) return f;
    }
    return NULL;
}

static void load_values(void)
{
    FILE* f = open_ini();
    char line[256];
    char* slots[5];
    int i = 0;

    slots[0] = g_Vendor; slots[1] = g_Product; slots[2] = g_Serial;
    slots[3] = g_Board;  slots[4] = g_BoardSerial;

    if (f == NULL) { logline("no ini"); return; }
    while (fgets(line, sizeof(line), f) != NULL && i < 5) {
        trim(line);
        strncpy_s(slots[i], MAX_STR, line, _TRUNCATE);
        i++;
    }
    fclose(f);
    logline("ini loaded");
}

/* --------------------------------------------------------- table surgery */

static ULONG lenA(const char* s)
{
    ULONG n = 0;
    while (s[n] != '\0' && n < 128) n++;
    return n;
}

static BYTE* strings_end(BYTE* s, BYTE* limit)
{
    BYTE* p = s + s[1];
    BYTE* cap = p + 512;

    if (cap > limit) cap = limit;
    while (p + 1 < cap) {
        if (p[0] == 0 && p[1] == 0) return p;
        p++;
    }
    return p;
}

static char* nth_string(BYTE* s, BYTE* end, int index)
{
    BYTE* p = s + s[1];
    int n = 1;

    if (s[1] < 4 || p > end) return NULL;
    while (p < end && *p != 0) {
        if (n == index) return (char*)p;
        p += lenA((char*)p) + 1;
        n++;
    }
    return NULL;
}

static void overwrite(char* dst, const char* value)
{
    size_t cap, len;

    if (dst == NULL || value == NULL || value[0] == '\0') return;
    cap = lenA(dst);
    if (cap == 0) return;
    len = lenA(value);
    if (len > cap) len = cap;
    memset(dst, ' ', cap);
    memcpy(dst, value, len);
}

static int patch_table(BYTE* buf, ULONG len)
{
    BYTE* p = buf;
    BYTE* end = buf + len;
    int guard = 0;
    int patched = 0;

    while (p + 4 < end && guard++ < 512) {
        BYTE* q;

        if (p[0] == 127) break;
        if (p[1] < 4) { p++; continue; }

        if (p[0] == 1 || p[0] == 2) {
            BYTE* send = strings_end(p, end);
            if (p[0] == 1) {
                overwrite(nth_string(p, send, 1), g_Vendor);
                overwrite(nth_string(p, send, 2), g_Product);
                overwrite(nth_string(p, send, 4), g_Serial);
            } else {
                overwrite(nth_string(p, send, 1), g_Board);
                overwrite(nth_string(p, send, 2), g_Board);
                overwrite(nth_string(p, send, 4), g_BoardSerial);
            }
            patched++;
        }

        q = p + p[1];
        while (q + 1 < end && !(q[0] == 0 && q[1] == 0)) q++;
        p = q + 2;
    }
    return patched;
}

/* ------------------------------------------------- ntdll inline hook */

static PFN_NTQSI build_forward(BYTE* stubAddr, ULONG serviceNumber)
{
    stubAddr[0] = 0x4C;             /* mov r10, rcx */
    stubAddr[1] = 0x8B;
    stubAddr[2] = 0xD1;
    stubAddr[3] = 0xB8;             /* mov eax, imm32 */
    memcpy(stubAddr + 4, &serviceNumber, 4);
    stubAddr[8] = 0x0F;             /* syscall */
    stubAddr[9] = 0x05;
    stubAddr[10] = 0xC3;            /* ret */
    return (PFN_NTQSI)(void*)stubAddr;
}

static NTSTATUS NTAPI HookNtQuery(ULONG cls, PVOID info, ULONG len, PULONG retLen)
{
    NTSTATUS st;

    if (g_forward == NULL) return (NTSTATUS)0xC0000001L;
    st = g_forward(cls, info, len, retLen);

    if (cls == CLASS_FIRMWARE && NT_SUCCESS(st) && info != NULL) {
        ULONG sig = *(ULONG*)info;
        ULONG action = *((ULONG*)info + 1);
        ULONG tblLen = *((ULONG*)info + 2);
        BYTE* tbl = (BYTE*)info + 12;

        if (sig == RSMB_SIG && action == 0 && tblLen > 32) {
            __try {
                if (patch_table(tbl, tblLen) > 0) logline("ntdll hook patched");
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                logline("ntdll patch fault");
            }
        }
    }
    return st;
}

static void install_ntdll_hook(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    BYTE* fn;
    BYTE* stub;
    DWORD old;
    BYTE patch[12];
    ULONG nr;

    if (nt == NULL) { logline("no ntdll"); return; }

    fn = (BYTE*)GetProcAddress(nt, "NtQuerySystemInformation");
    if (fn == NULL) { logline("no NtQuerySystemInformation"); return; }

    if (fn[0] != 0x4C || fn[1] != 0x8B || fn[3] != 0xB8) { logline("unexpected stub"); return; }
    memcpy(&nr, fn + 4, 4);

    stub = (BYTE*)VirtualAlloc(NULL, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (stub == NULL) { logline("stub alloc failed"); return; }
    g_forward = build_forward(stub, nr);

    patch[0] = 0x48; patch[1] = 0xB8;                  /* mov rax, imm64 */
    *(void**)(patch + 2) = (void*)HookNtQuery;
    patch[10] = 0xFF; patch[11] = 0xE0;                /* jmp rax */

    if (VirtualProtect(fn, 12, PAGE_EXECUTE_READWRITE, &old)) {
        memcpy(fn, patch, 12);
        VirtualProtect(fn, 12, old, &old);
        logline("ntdll hook installed");
    } else {
        logline("ntdll protect failed");
    }
}

/* -------------------------------------------------------- iat fallback */

static UINT WINAPI HookGsft(DWORD sig, DWORD tableId, PVOID buf, DWORD size)
{
    UINT r;

    if (g_origGsft == NULL) return 0;
    r = g_origGsft(sig, tableId, buf, size);
    if (r > 8 && buf != NULL && sig == RSMB_SIG) {
        __try { patch_table((BYTE*)buf, r); logline("gsft patched"); }
        __except (EXCEPTION_EXECUTE_HANDLER) { logline("gsft fault"); }
    }
    return r;
}

static void patch_module(HMODULE mod)
{
    BYTE* base = (BYTE*)mod;
    IMAGE_DOS_HEADER* dos;
    IMAGE_NT_HEADERS* nt;
    IMAGE_IMPORT_DESCRIPTOR* imp;
    DWORD rva;
    char name[MAX_PATH];

    if (base == NULL) return;

    if (GetModuleBaseNameA(GetCurrentProcess(), mod, name, sizeof(name)) > 0) {
        if (_stricmp(name, "kernel32.dll") == 0) return;
        if (_stricmp(name, "kernelbase.dll") == 0) return;
        if (_stricmp(name, "ntdll.dll") == 0) return;
        if (_strnicmp(name, "api-ms-win-", 11) == 0) return;
    }

    dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;

    rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (rva == 0) return;

    imp = (IMAGE_IMPORT_DESCRIPTOR*)(base + rva);
    for (; imp->Name != 0; imp++) {
        IMAGE_THUNK_DATA* first;
        IMAGE_THUNK_DATA* names;

        if (imp->OriginalFirstThunk == 0) continue;
        first = (IMAGE_THUNK_DATA*)(base + imp->FirstThunk);
        names = (IMAGE_THUNK_DATA*)(base + imp->OriginalFirstThunk);

        for (; names->u1.AddressOfData != 0; names++, first++) {
            IMAGE_IMPORT_BY_NAME* nm;
            DWORD old;

            if (names->u1.Ordinal & IMAGE_ORDINAL_FLAG) continue;
            nm = (IMAGE_IMPORT_BY_NAME*)(base + names->u1.AddressOfData);
            if (strcmp((char*)nm->Name, "GetSystemFirmwareTable") != 0) continue;

            if (g_origGsft == NULL) g_origGsft = (PFN_GSFT)(ULONG_PTR)first->u1.Function;
            if ((ULONG_PTR)first->u1.Function == (ULONG_PTR)HookGsft) continue;

            if (VirtualProtect(&first->u1.Function, sizeof(void*), PAGE_READWRITE, &old)) {
                first->u1.Function = (ULONG_PTR)HookGsft;
                VirtualProtect(&first->u1.Function, sizeof(void*), old, &old);
                logline("iat patched");
            }
        }
    }
}

BOOL APIENTRY DllMain(HMODULE self, DWORD reason, LPVOID reserved)
{
    if (reason == DLL_PROCESS_ATTACH) {
        HMODULE mods[256];
        DWORD needed = 0;
        DWORD i;
        char tmp[8];

        UNREFERENCED_PARAMETER(reserved);
        DisableThreadLibraryCalls(self);
        logline("attach");
        load_values();

        if (GetEnvironmentVariableA("HWD_SMBIOS_OFF", tmp, sizeof(tmp)) > 0) {
            logline("disabled by env");
            return TRUE;
        }

        install_ntdll_hook();

        if (EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &needed)) {
            for (i = 0; i < needed / sizeof(HMODULE); i++) patch_module(mods[i]);
            logline("done");
        }
    }
    return TRUE;
}
