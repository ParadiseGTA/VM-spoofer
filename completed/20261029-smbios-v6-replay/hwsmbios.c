/*
 * hwsmbios.sys - rewrites the guest SMBIOS table with our strings.
 *
 * the table windows reads lives in low physical memory on a BIOS guest
 * (0xE0000..0x100000). we map it, copy the structures into a scratch buffer,
 * rebuild the string area so every value fits without truncation, then write
 * the rebuilt table back over the original physical range.
 *
 * values come from the service Parameters key:
 *   SmbiosVendor / SmbiosProduct / SmbiosSerial / SmbiosBoard / SmbiosBoardSerial
 *
 * ioctl \Device\HwSmbios IOCTL_HWS_REPATCH re-reads the values and patches
 * again, no reboot.
 */

#include <ntddk.h>

#define HWS_TAG        'swpS'
#define HWS_SERVICE    L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\hwsmbios\\Parameters"
#define HWS_DEVICE     L"\\Device\\HwSmbios"
#define HWS_LINK       L"\\DosDevices\\HwSmbios"
#define HWS_DEV_TYPE   0x8010
#define IOCTL_HWS_REPATCH CTL_CODE(HWS_DEV_TYPE, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define HWS_LOW_START  0x000E0000u
#define HWS_LOW_SIZE   0x00020000u
#define HWS_MAX_TABLE  0x00010000u

static char g_Vendor[64];
static char g_Product[64];
static char g_Serial[64];
static char g_Board[64];
static char g_BoardSerial[64];
static char g_BoardVer[64];
static char g_BiosVer[64];
static ULONG g_Flags = 0;
static ULONG g_Found = 0;
static ULONG g_Patched = 0;
static ULONG g_AnchorAt = 0;
static ULONG g_TableLen = 0;
static ULONG g_TableVer = 0;
static ULONG g_TablePhys = 0;
static ULONG g_DumpType = 0;
static ULONG g_ScanRanges = 0;
static ULONG g_RangeSrc = 0xDEAD;
static ULONG g_SigHits = 0;
static ULONG g_DmiFound = 0;
static ULONG g_MapFail = 0;
static ULONG g_MapOk = 0;

static VOID HwsWriteDword(PCWSTR ValueName, ULONG Value);
static ULONG g_ScanHit = 0;

static PDEVICE_OBJECT g_Control = NULL;
static UNICODE_STRING g_DevName = RTL_CONSTANT_STRING(HWS_DEVICE);
static UNICODE_STRING g_SymLink = RTL_CONSTANT_STRING(HWS_LINK);

/* ------------------------------------------------------------------ reg */

typedef struct _HWS_REG { PWCHAR Buf; ULONG Chars; BOOLEAN Found; } HWS_REG, *PHWS_REG;

static NTSTATUS NTAPI HwsRegCb(PWSTR Name, ULONG Type, PVOID Data, ULONG Len, PVOID Ctx, PVOID Entry)
{
    PHWS_REG o = (PHWS_REG)Ctx;
    ULONG chars;

    UNREFERENCED_PARAMETER(Name);
    UNREFERENCED_PARAMETER(Entry);

    if (o == NULL || Type != REG_SZ || Data == NULL || Len < sizeof(WCHAR)) return STATUS_SUCCESS;
    chars = Len / sizeof(WCHAR);
    if (chars >= o->Chars) chars = o->Chars - 1;
    RtlCopyMemory(o->Buf, Data, chars * sizeof(WCHAR));
    o->Buf[chars] = L'\0';
    o->Found = TRUE;
    return STATUS_SUCCESS;
}

static BOOLEAN HwsReadString(PCWSTR Name, PWCHAR Out, ULONG Chars)
{
    RTL_QUERY_REGISTRY_TABLE table[2];
    HWS_REG o;

    RtlZeroMemory(table, sizeof(table));
    RtlZeroMemory(&o, sizeof(o));
    o.Buf = Out;
    o.Chars = Chars;
    Out[0] = L'\0';

    table[0].QueryRoutine = HwsRegCb;
    table[0].Name = (PWSTR)Name;

    return NT_SUCCESS(RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, HWS_SERVICE, table, &o, NULL)) && o.Found;
}

static VOID HwsWideToAnsi(PCWSTR W, PCHAR Out, ULONG Chars)
{
    ULONG i;

    if (Chars == 0) return;
    for (i = 0; i + 1 < Chars && W[i] != L'\0'; i++) {
        Out[i] = (W[i] < 0x80) ? (char)W[i] : '?';
    }
    Out[i] = '\0';
}

static VOID HwsLoad(VOID)
{
    WCHAR buf[128];

    RtlZeroMemory(g_Vendor, sizeof(g_Vendor));
    RtlZeroMemory(g_Product, sizeof(g_Product));
    RtlZeroMemory(g_Serial, sizeof(g_Serial));
    RtlZeroMemory(g_Board, sizeof(g_Board));
    RtlZeroMemory(g_BoardSerial, sizeof(g_BoardSerial));
    RtlZeroMemory(g_BoardVer, sizeof(g_BoardVer));
    RtlZeroMemory(g_BiosVer, sizeof(g_BiosVer));
    g_Flags = 0;

    if (HwsReadString(L"SmbiosVendor", buf, RTL_NUMBER_OF(buf)) && buf[0]) { HwsWideToAnsi(buf, g_Vendor, sizeof(g_Vendor)); g_Flags |= 1; }
    if (HwsReadString(L"SmbiosProduct", buf, RTL_NUMBER_OF(buf)) && buf[0]) { HwsWideToAnsi(buf, g_Product, sizeof(g_Product)); g_Flags |= 2; }
    if (HwsReadString(L"SmbiosSerial", buf, RTL_NUMBER_OF(buf)) && buf[0]) { HwsWideToAnsi(buf, g_Serial, sizeof(g_Serial)); g_Flags |= 4; }
    if (HwsReadString(L"SmbiosBoard", buf, RTL_NUMBER_OF(buf)) && buf[0]) { HwsWideToAnsi(buf, g_Board, sizeof(g_Board)); g_Flags |= 8; }
    if (HwsReadString(L"SmbiosBoardSerial", buf, RTL_NUMBER_OF(buf)) && buf[0]) { HwsWideToAnsi(buf, g_BoardSerial, sizeof(g_BoardSerial)); g_Flags |= 16; }
    if (HwsReadString(L"SmbiosBiosVer", buf, RTL_NUMBER_OF(buf)) && buf[0]) { HwsWideToAnsi(buf, g_BiosVer, sizeof(g_BiosVer)); g_Flags |= 32; }
    if (HwsReadString(L"SmbiosBoardVer", buf, RTL_NUMBER_OF(buf)) && buf[0]) { HwsWideToAnsi(buf, g_BoardVer, sizeof(g_BoardVer)); g_Flags |= 64; }

    {
        HANDLE hKey = NULL;
        UNICODE_STRING kn;
        OBJECT_ATTRIBUTES oa2;

        RtlInitUnicodeString(&kn, HWS_SERVICE);
        InitializeObjectAttributes(&oa2, &kn, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        if (NT_SUCCESS(ZwOpenKey(&hKey, KEY_READ, &oa2))) {
            ZwClose(hKey);
            HwsWriteDword(L"KeyOpen", 1);
        } else {
            HwsWriteDword(L"KeyOpen", 0);
        }
        HwsWriteDword(L"Flags", g_Flags);
    HwsWriteDword(L"SigHits", g_SigHits);
    HwsWriteDword(L"MapOk", g_MapOk);
    HwsWriteDword(L"MapFail", g_MapFail);
    HwsWriteDword(L"DmiFound", g_DmiFound);
    }
}

static VOID HwsWriteDword(PCWSTR ValueName, ULONG Value)
{
    UNICODE_STRING keyName;
    UNICODE_STRING valueName;
    OBJECT_ATTRIBUTES oa;
    HANDLE hKey = NULL;

    RtlInitUnicodeString(&keyName, HWS_SERVICE);
    InitializeObjectAttributes(&oa, &keyName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (NT_SUCCESS(ZwOpenKey(&hKey, KEY_SET_VALUE, &oa))) {
        RtlInitUnicodeString(&valueName, (PWSTR)ValueName);
        ZwSetValueKey(hKey, &valueName, 0, REG_DWORD, &Value, sizeof(Value));
        ZwClose(hKey);
    }
}

/* -------------------------------------------------------------- rebuild */

static ULONG HwsLenA(const char* s)
{
    ULONG n = 0;
    while (s[n] != '\0' && n < 128) n++;
    return n;
}

/*
 * scratch layout: [header+formatted area][string area]
 * the formatted area is copied verbatim; only the strings change.
 */
typedef struct _HWS_BUF {
    UCHAR* Data;
    ULONG  Used;
    ULONG  Cap;
} HWS_BUF, *PHWS_BUF;

static BOOLEAN HwsPut(PHWS_BUF b, const void* src, ULONG len)
{
    if (b->Used + len > b->Cap) return FALSE;
    RtlCopyMemory(b->Data + b->Used, src, len);
    b->Used += len;
    return TRUE;
}

static BOOLEAN HwsPutStr(PHWS_BUF b, const char* s)
{
    ULONG n = HwsLenA(s);
    if (n == 0) return TRUE;
    return HwsPut(b, s, n + 1);
}

/* returns pointer to the n-th string, or NULL */
static char* HwsNth(UCHAR* strArea, UCHAR* end, int index)
{
    UCHAR* p = strArea;
    int n = 1;

    while (p < end && *p != 0) {
        if (n == index) return (char*)p;
        p += HwsLenA((const char*)p) + 1;
        n++;
    }
    return NULL;
}

/* number of strings in the block */
static int HwsCount(UCHAR* strArea, UCHAR* end)
{
    UCHAR* p = strArea;
    int n = 0;

    while (p < end && *p != 0) {
        p += HwsLenA((const char*)p) + 1;
        n++;
    }
    return n;
}

/*
 * rewrite one structure: header copied, strings copied, but string 1/2/4
 * replaced with ours when we have a value for them. returns bytes written
 * to out (from outStart) or 0 on overflow.
 */
static ULONG HwsRebuildStruct(UCHAR* s, UCHAR* limit, PHWS_BUF out,
                              const char* v1, const char* v2, const char* v4,
                              const char* v3)
{
    UCHAR* hdrEnd;
    UCHAR* strArea;
    UCHAR* strEnd;
    ULONG hdrLen;
    int count;
    int i;
    ULONG before = out->Used;

    if (s + 4 > limit) return 0;
    hdrLen = s[1];
    if (hdrLen < 4 || s + hdrLen > limit) return 0;

    strArea = s + hdrLen;
    strEnd = strArea;
    while (strEnd + 1 < limit && !(strEnd[0] == 0 && strEnd[1] == 0)) strEnd++;
    if (strEnd + 1 >= limit) return 0;

    count = HwsCount(strArea, strEnd);
    if (count == 0) {
        /* nothing to rewrite, keep as is */
        if (!HwsPut(out, s, hdrLen)) return 0;
        if (!HwsPut(out, "", 2)) return 0;
        return out->Used - before;
    }

    if (!HwsPut(out, s, hdrLen)) return 0;

    for (i = 1; i <= count; i++) {
        const char* rep = NULL;
        char* orig = HwsNth(strArea, strEnd, i);

        /*
         * the header names the string that belongs in each field, and those
         * indices are not the same as the ordinal in the block. type 1 keeps
         * them at 0x05/0x06/0x07, type 2 at 0x04/0x05/0x07. follow the header,
         * otherwise the values slide one slot and SerialNumber lands in
         * Version.
         */
        if (s[0] == 0) {
            /*
             * bios information: 0x04 is the bios vendor index, 0x05 the
             * bios version index. anything else in this block is binary
             * (segment, release date), never a string index - touching it
             * is what left Win32_BIOS reporting Phoenix.
             *
             * this firmware ships both indices as 0 (empty), so matching
             * on them never fires and Phoenix survives. when an index is
             * zero, fall back to the ordinal: string 1 is the vendor,
             * string 2 the bios version.
             */
            UCHAR iv  = (hdrLen > 0x04) ? s[0x04] : 0;
            UCHAR ivv = (hdrLen > 0x05) ? s[0x05] : 0;

            if (iv != 0 ? (iv == (UCHAR)i) : (i == 1)) rep = v1;
            else if (ivv != 0 ? (ivv == (UCHAR)i) : (i == 2)) rep = v2;
        } else if (s[0] == 1) {
            if (hdrLen > 0x07 && s[0x04] == (UCHAR)i) rep = v1;
            else if (hdrLen > 0x07 && s[0x05] == (UCHAR)i) rep = v2;
            else if (hdrLen > 0x07 && s[0x07] == (UCHAR)i) rep = v4;
        } else if (s[0] == 2) {
            if (hdrLen > 0x06 && s[0x04] == (UCHAR)i) rep = v1;
            else if (hdrLen > 0x06 && s[0x05] == (UCHAR)i) rep = v2;
            else if (hdrLen > 0x06 && s[0x06] == (UCHAR)i) rep = v3;
            else if (hdrLen > 0x07 && s[0x07] == (UCHAR)i) rep = v4;
        } else {
            if (i == 1) rep = v1;
            else if (i == 2) rep = v2;
            else if (i == 4) rep = v4;
        }

        if (rep != NULL && rep[0] != '\0') {
            if (!HwsPutStr(out, rep)) return 0;
        } else if (orig != NULL) {
            if (!HwsPut(out, orig, HwsLenA(orig) + 1)) return 0;
        } else {
            if (!HwsPut(out, "x", 2)) return 0;
        }
    }
    /*
     * one extra NUL closes the string area - the last string's own
     * terminator is already written above. a full pair here made three
     * NULs in a row, and mssmbios reads three as end-of-table, hiding
     * every structure after it. that is the Win32_BaseBoard = 0 bug:
     * type 2 was patched and present, just unreachable.
     */
    if (!HwsPut(out, "", 1)) return 0;

    return out->Used - before;
}

/*
 * walk a rebuilt table and rewrite it in place, shortest legal form:
 * every string block becomes its strings back to back plus the double NUL,
 * with no inter-structure padding. returns the new length.
 */
static ULONG HwsSqueeze(UCHAR* buf, ULONG len)
{
    UCHAR* p = buf;
    UCHAR* end = buf + len;
    UCHAR* dst = buf;
    int guard = 0;

    while (p + 4 <= end && guard++ < 2048) {
        UCHAR* q;
        UCHAR* s;
        ULONG hdr;

        if (p[0] == 127 || p[1] < 4) {
            if (p + 4 <= end) {
                RtlMoveMemory(dst, p, 4);
                dst += 4;
            }
            break;
        }

        hdr = p[1];
        q = p + hdr;
        while (q + 1 < end && !(q[0] == 0 && q[1] == 0)) q++;
        q += 2;

        RtlMoveMemory(dst, p, hdr);
        dst += hdr;
        s = p + hdr;
        while (s < q - 1 && *s != 0) {
            ULONG n = HwsLenA((const char*)s) + 1;
            RtlMoveMemory(dst, s, n);
            dst += n;
            s += n;
        }
        /*
         * exactly two NULs close the string area. the old trim walked back
         * over the final string's own terminator, and on an empty string
         * area it ate into the header, so the pair sat one byte short.
         */
        while (dst > buf + hdr && dst[-1] == 0) dst--;
        *dst++ = 0;
        *dst++ = 0;

        p = q;
    }
    return (ULONG)(dst - buf);
}
static ULONG HwsPatchTable(PVOID Base, ULONG Len, ULONG Skip)
{
    HWS_BUF out;
    UCHAR* p = (UCHAR*)Base + (Skip < Len ? Skip : 0);
    UCHAR* end = (UCHAR*)Base + Len;
    ULONG patched = 0;
    int guard = 0;

    out.Data = (UCHAR*)ExAllocatePoolWithTag(NonPagedPool, HWS_MAX_TABLE, HWS_TAG);
    if (out.Data == NULL) return 0;
    out.Used = 0;
    out.Cap = HWS_MAX_TABLE;

    while (p + 4 <= end && guard++ < 512) {
        UCHAR* q;
        UCHAR* s2;
        ULONG hdr;
        UCHAR type;

        if (p[0] == 0x7F) {
            HwsPut(&out, p, 4);
            break;
        }
        hdr = p[1];
        if (hdr < 4 || p + hdr > end) { p++; continue; }

        type = p[0];
        q = p + hdr;
        s2 = q;
        while (s2 + 1 < end && !(s2[0] == 0 && s2[1] == 0)) s2++;
        if (s2 + 1 >= end) break;
        s2 += 2;

        /*
         * s2 is the true end of THIS structure - just past its double NUL.
         * passing end (the end of the whole table) made HwsRebuildStruct
         * scan forward into the following structures, count their strings
         * as ours, overflow out and drop the whole write. that is why
         * FwPatch came back as 2 and nothing changed.
         */
        if (type == 0) {
            if (HwsRebuildStruct(p, s2, &out, g_Vendor, g_BiosVer, g_Serial, g_Product) > 0) patched++;
            else break;
        } else if (type == 1) {
            if (HwsRebuildStruct(p, s2, &out, g_Vendor, g_Product, g_Serial, g_BoardVer) > 0) patched++;
            else break;
        } else if (type == 2) {
            if (HwsRebuildStruct(p, s2, &out, g_Board, g_Board, g_BoardSerial, g_BoardVer) > 0) patched++;
            else break;
        } else {
            if (!HwsPut(&out, p, (ULONG)(s2 - p))) break;
        }
        p = s2;
    }

    if (Skip >= Len) Skip = 0;
    if (patched > 0 && out.Used > 0 && Skip + out.Used <= Len) {
        PUCHAR dst = (PUCHAR)Base + Skip;
        RtlFillMemory(dst, Len - Skip, 0);
        RtlCopyMemory(dst, out.Data, out.Used);
    } else if (patched > 0 && Skip + out.Used > Len) {
        patched |= 0x40000000u;
    }

    ExFreePoolWithTag(out.Data, HWS_TAG);
    return patched;
}

/*
 * windows caches the raw smbios dump under mssmbios\Data\SMBiosData at boot.
 * wmi reads that blob, not the firmware, so patching physical memory alone
 * never shows up in Win32_BaseBoard. rewrite the cached blob too.
 */
static ULONG HwsPatchCache(VOID)
{
    UNICODE_STRING keyName;
    OBJECT_ATTRIBUTES oa;
    HANDLE hKey = NULL;
    UNICODE_STRING valueName;
    UCHAR* data = NULL;
    ULONG need = 0;
    ULONG got = 0;
    ULONG patched = 0;
    NTSTATUS st;

    RtlInitUnicodeString(&keyName, L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\mssmbios\\Data");
    InitializeObjectAttributes(&oa, &keyName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (!NT_SUCCESS(ZwOpenKey(&hKey, KEY_QUERY_VALUE | KEY_SET_VALUE, &oa))) return 0;

    RtlInitUnicodeString(&valueName, L"SMBiosData");
    st = ZwQueryValueKey(hKey, &valueName, KeyValuePartialInformation, NULL, 0, &need);
    if (st != STATUS_BUFFER_TOO_SMALL && st != STATUS_BUFFER_OVERFLOW) { ZwClose(hKey); return 0; }

    data = (UCHAR*)ExAllocatePoolWithTag(NonPagedPool, need, HWS_TAG);
    if (data == NULL) { ZwClose(hKey); return 0; }
    RtlZeroMemory(data, need);
    st = ZwQueryValueKey(hKey, &valueName, KeyValuePartialInformation, data, need, &got);
    ZwClose(hKey);
    if (!NT_SUCCESS(st)) { ExFreePoolWithTag(data, HWS_TAG); return 0; }

    {
        PKEY_VALUE_PARTIAL_INFORMATION kv = (PKEY_VALUE_PARTIAL_INFORMATION)data;
        if (kv->Type == REG_BINARY && kv->DataLength > 0x20 && kv->DataLength < HWS_MAX_TABLE) {
            /*
             * the blob is an 8-byte container header followed by the raw smbios table (00 18 = type 0, len 0x18 at +8).
             * the old call passed Skip=16 into HwsPatchTable, which not only
             * skipped 16 bytes when parsing but also wrote the rebuilt table
             * back at Base+16 - smearing the header into the structures.
             * parse from +16, write from +16, Skip=0: header stays untouched
             * and ZwSetValueKey still receives kv->Data from byte zero.
             */
            patched = HwsPatchTable(kv->Data + 8, kv->DataLength - 8, 0);
            if (patched > 0) {
                NTSTATUS wst = ZwOpenKey(&hKey, KEY_SET_VALUE, &oa);
                if (!NT_SUCCESS(wst)) {
                    ZwOpenKey(&hKey, KEY_ALL_ACCESS, &oa);
                    wst = STATUS_SUCCESS;
                }
                if (hKey != NULL) {
                    wst = ZwSetValueKey(hKey, &valueName, 0, REG_BINARY, kv->Data, kv->DataLength);
                    ZwClose(hKey);
                    hKey = NULL;
                }
                HwsWriteDword(L"CacheWrite", (ULONG)wst);
                if (!NT_SUCCESS(wst)) patched = 0;
            }
        }
    }

    ExFreePoolWithTag(data, HWS_TAG);
    return patched;
}
/*
 * mssmbios copies the table into pool at boot and reads its own copy from
 * then on. patching the firmware copy is invisible to it. walk every
 * physical range, find every instance of the table signature, patch each.
 */
/*
 * Win32_BaseBoard and friends fall back to HKLM\HARDWARE\DESCRIPTION\System\BIOS
 * when the SMBIOS blob is unreadable. ntoskrnl fills that key from the raw table
 * before any driver loads, so a firmware patch never reaches it. write it here,
 * from kernel, after the patch - the hive is volatile and writable.
 */
static VOID HwsWriteBiosKey(VOID)
{
    UNICODE_STRING keyName;
    UNICODE_STRING valName;
    OBJECT_ATTRIBUTES oa;
    HANDLE hKey = NULL;
    WCHAR wide[128];
    ULONG i;
    struct { PCWSTR Name; const char* Src; } vals[] = {
        { L"SystemManufacturer",    g_Vendor      },
        { L"SystemProductName",     g_Product     },
        { L"SystemSerialNumber",    g_Serial      },
        { L"BaseBoardManufacturer", g_Board       },
        { L"BaseBoardProduct",      g_Board       },
        { L"BaseBoardSerialNumber", g_BoardSerial }
    };

    RtlInitUnicodeString(&keyName, L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\BIOS");
    InitializeObjectAttributes(&oa, &keyName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (!NT_SUCCESS(ZwOpenKey(&hKey, KEY_SET_VALUE, &oa))) return;

    for (i = 0; i < RTL_NUMBER_OF(vals); i++) {
        ULONG n = 0;
        if (vals[i].Src[0] == '\0') continue;
        while (n + 1 < RTL_NUMBER_OF(wide) && vals[i].Src[n] != '\0') {
            wide[n] = (WCHAR)(UCHAR)vals[i].Src[n];
            n++;
        }
        wide[n] = L'\0';
        RtlInitUnicodeString(&valName, vals[i].Name);
        ZwSetValueKey(hKey, &valName, 0, REG_SZ, wide, (n + 1) * sizeof(WCHAR));
    }

    ZwClose(hKey);
}

static ULONG HwsPatchFirmware(VOID)
{
    PHYSICAL_ADDRESS low;
    PVOID map;
    PUCHAR p;
    ULONG n;
    ULONG len = 0;
    ULONG tblPhys = 0;
    ULONG patched = 0;
    ULONG i;

    if (g_Flags == 0) return 0;

    /*
     * legacy smbios entry point lives in the low 0xE0000..0x100000 window
     * and is always mapped as cached ram here. the earlier version walked
     * MmGetPhysicalMemoryRanges, but that returns a flat array of base/len
     * pairs with no terminator on this platform, so the count came back 0
     * and nothing was ever mapped. the entry point carries the table address
     * itself, so scan only the window and trust it.
     */
    low.QuadPart = HWS_LOW_START;
    map = MmMapIoSpace(low, HWS_LOW_SIZE, MmCached);
    if (map == NULL) {
        g_Found = 0;
        g_Patched = 0x40000000u;
        return 0;
    }
    g_MapOk++;

    /*
     * smbios 3 entry point (_SM3_) carries a 64-bit table address at 0x10,
     * but on this firmware the only usable anchor is the 32-bit _32_ marker
     * at offset 0x20 from _SM_: 64-bit address at 0x08, checksummed. the
     * legacy _DMI_ offset:segment pair here points into empty memory
     * (0x77BC), so it must never win the scan.
     */
    p = (PUCHAR)map;
    {
        ULONG bestKind = 0;
        ULONG64 bestTbl = 0;
        ULONG bestLen = 0;
        ULONG bestAt = 0;

        for (n = 0; n + 0x28 < HWS_LOW_SIZE; n += 1) {
            PUCHAR a = p + n;
            ULONG kind = 0;
            ULONG64 q = 0;
            ULONG l = 0;

            if (a[0]=='_' && a[1]=='S' && a[2]=='M' && a[3]=='3' && a[4]=='_') {
                kind = 3;
                q = (ULONG64)a[0x10] | ((ULONG64)a[0x11] << 8) |
                    ((ULONG64)a[0x12] << 16) | ((ULONG64)a[0x13] << 24) |
                    ((ULONG64)a[0x14] << 32) | ((ULONG64)a[0x15] << 40) |
                    ((ULONG64)a[0x16] << 48) | ((ULONG64)a[0x17] << 56);
                l = (ULONG)(a[0x0C] | (a[0x0D] << 8));
            } else if (a[0]=='_' && a[1]=='3' && a[2]=='2' && a[3]=='_' && n >= 0x20) {
                PUCHAR e = a - 0x20;

                /*
                 * _32_ is valid only when it sits exactly 0x20 bytes into a
                 * real _SM_ anchor, and the tail _32_ marker follows it. any
                 * stray _32_ elsewhere in the window is noise.
                 */
                if (!(e[0]=='_' && e[1]=='S' && e[2]=='M' && e[3]=='_')) continue;
                if (!(a[0x10]=='_' && a[0x11]=='3' && a[0x12]=='2' && a[0x13]=='_')) continue;

                kind = 2;
                q = (ULONG64)a[0x08] | ((ULONG64)a[0x09] << 8) |
                    ((ULONG64)a[0x0A] << 16) | ((ULONG64)a[0x0B] << 24);
                l = (ULONG)(a[0x04] | (a[0x05] << 8));
            } else if (a[0]=='_' && a[1]=='S' && a[2]=='M' && a[3]=='_') {
                kind = 1;
                q = (ULONG64)(a[0x18] | (a[0x19] << 8) | (a[0x1A] << 16) | ((ULONG)a[0x1B] << 24));
                l = (ULONG)(a[0x16] | (a[0x17] << 8));
            }

            if (kind == 0) continue;
            g_SigHits++;
            if (q == 0 || q > 0xFFFFFFFFull) continue;
            if (l < 0x20 || l > HWS_MAX_TABLE) continue;

            /* _32_ beats _SM_, and the first hit of each kind wins */
            if (kind > bestKind) {
                bestKind = kind;
                bestTbl = q;
                bestLen = l;
                bestAt = HWS_LOW_START + n;
                if (kind == 2) break;
            }
        }

        if (bestKind != 0) {
            tblPhys = (ULONG)bestTbl;
            len = bestLen;
            g_AnchorAt = bestAt;
            g_TableLen = len;
            g_TablePhys = tblPhys;
            g_DmiFound = (bestKind == 3) ? 0x53 : ((bestKind == 2) ? 0x33 : 0x4D);
        }
    }
    MmUnmapIoSpace(map, HWS_LOW_SIZE);

    if (tblPhys == 0 || len == 0) {
        g_Found = 0;
        g_Patched = 0x40000000u;
        return 0;
    }

    {
        PHYSICAL_ADDRESS ta;
        PVOID tbl;
        ULONG want = (len + 0xFFF) & ~0xFFFu;

        ta.QuadPart = tblPhys;
        tbl = MmMapIoSpace(ta, want, MmCached);
        if (tbl == NULL) {
            g_Found = 0;
            g_Patched = 0x40000001u;
            return 0;
        }
        g_MapOk++;

        if (((PUCHAR)tbl)[0] != 0 || ((PUCHAR)tbl)[1] != 0x18) {
            MmUnmapIoSpace(tbl, want);
            g_Found = 0;
            g_Patched = 0x40000002u;
            return 0;
        }

        patched = HwsPatchTable(tbl, want, 0);
        g_DumpType = patched;
        HwsWriteDword(L"FwPatch", patched);
        MmUnmapIoSpace(tbl, want);
    }

    g_Found = 1;
    g_Patched = patched;
    return patched;
}
/* ------------------------------------------------------------- dispatch */

static NTSTATUS HwsDispatch(PDEVICE_OBJECT Fdo, PIRP Irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_SUCCESS;

    UNREFERENCED_PARAMETER(Fdo);

    if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL &&
        sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_HWS_REPATCH) {
        HwsLoad();
        HwsWriteDword(L"ScanEnter", 1);
        g_Patched += HwsPatchFirmware();
        if (HwsPatchCache() > 0) g_Patched |= 0x10000000u;
        HwsWriteBiosKey();
        HwsWriteDword(L"Found", g_Found);
        HwsWriteDword(L"Patched", g_Patched);
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID HwsUnload(PDRIVER_OBJECT Driver)
{
    UNREFERENCED_PARAMETER(Driver);

    if (g_Control != NULL) {
        IoDeleteSymbolicLink(&g_SymLink);
        IoDeleteDevice(g_Control);
        g_Control = NULL;
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT Driver, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    ULONG i;

    UNREFERENCED_PARAMETER(RegistryPath);

    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++) {
        Driver->MajorFunction[i] = HwsDispatch;
    }
    Driver->DriverUnload = HwsUnload;

    status = IoCreateDevice(Driver, 0, &g_DevName, FILE_DEVICE_UNKNOWN,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &g_Control);
    if (NT_SUCCESS(status)) {
        status = IoCreateSymbolicLink(&g_SymLink, &g_DevName);
        if (!NT_SUCCESS(status)) {
            IoDeleteDevice(g_Control);
            g_Control = NULL;
        } else {
            g_Control->Flags |= DO_BUFFERED_IO;
            g_Control->Flags &= ~DO_DEVICE_INITIALIZING;
        }
    }

    HwsLoad();

    /*
     * create the device first, but never depend on it: at BOOT_START the
     * object manager is not ready for the \\DosDevices link and the call
     * fails silently. the patch and the scan must not care.
     */
    HwsWriteDword(L"DevStatus", (ULONG)status);

    HwsWriteDword(L"ScanEnter", 1);
    g_Patched += HwsPatchFirmware();
    if (HwsPatchCache() > 0) g_Patched |= 0x10000000u;
    HwsWriteBiosKey();

    HwsWriteDword(L"Found", g_Found);
    HwsWriteDword(L"Patched", g_Patched);
    HwsWriteDword(L"ScanRanges", g_ScanRanges);
    HwsWriteDword(L"ScanHit", g_ScanHit);
    HwsWriteDword(L"RangeSrc", g_RangeSrc);
    HwsWriteDword(L"Flags", g_Flags);
    HwsWriteDword(L"SigHits", g_SigHits);
    HwsWriteDword(L"MapOk", g_MapOk);
    HwsWriteDword(L"MapFail", g_MapFail);
    HwsWriteDword(L"DmiFound", g_DmiFound);

    return STATUS_SUCCESS;
}
