/*
 * hwdiskflt.sys - upper filter for the disk class.
 *
 * rewrites what a storage descriptor reports: serial number, model string,
 * firmware revision. a check tool reading IOCTL_STORAGE_QUERY_PROPERTY /
 * STORAGE_DEVICE_DESCRIPTOR gets our strings instead of the virtual disk's.
 *
 * values live in the service Parameters key, written by HWSpoof.ps1:
 *   \Registry\Machine\System\CurrentControlSet\Services\hwdiskflt\Parameters
 *     Serial   REG_SZ     ascii
 *     Model    REG_SZ     ascii
 *     Firmware REG_SZ     ascii
 * empty or missing = field left alone.
 *
 * the strings are appended to the descriptor inside the caller's buffer and
 * the offset fields are repointed, so a device that reports no serial at all
 * still ends up with one.
 *
 * build : build.bat   (wdk + msvc, see the readme next to it)
 * load  : test signing on, sign.ps1, install.ps1
 */

#include <ntddk.h>
#include <ntstrsafe.h>
#include <ntddstor.h>
#include <ntddscsi.h>

#define HWD_POOL        'wpdH'
#define HWD_TAG         'TpdH'
#define HWD_MAX_SERIAL  48
#define HWD_MAX_MODEL   48
#define HWD_MAX_FW      20
#define HWD_MAX_VENDOR  20
#define HWD_BAD_OFFSET  ((ULONG)-1)

#define HWD_DEVICE_TYPE 0x8000
#define IOCTL_HWD_RELOAD CTL_CODE(HWD_DEVICE_TYPE, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_HWD_ATTACH CTL_CODE(HWD_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_HWD_DETACH CTL_CODE(HWD_DEVICE_TYPE, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_HWD_STATS  CTL_CODE(HWD_DEVICE_TYPE, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define HWD_SERVICE L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\hwdiskflt\\Parameters"

typedef struct _HWD_CONFIG {
    CHAR  Serial[HWD_MAX_SERIAL];
    CHAR  Model[HWD_MAX_MODEL];
    CHAR  Firmware[HWD_MAX_FW];
    CHAR  Vendor[HWD_MAX_VENDOR];
    ULONG Flags;                        /* 1 serial, 2 model, 4 firmware, 8 vendor */
} HWD_CONFIG, *PHWD_CONFIG;

typedef struct _HWD_FILTER {
    PDEVICE_OBJECT Lower;
} HWD_FILTER, *PHWD_FILTER;

typedef struct _HWD_CALL {
    ULONG OutLen;
    ULONG PropertyId;
} HWD_CALL, *PHWD_CALL;

static volatile LONG  g_Seen = 0;        /* storage queries that reached us */
static volatile LONG  g_Patched = 0;     /* descriptors we rewrote */
static volatile LONG  g_LastLen = 0;     /* last OutputBufferLength */
static volatile LONG  g_LastProp = -1;   /* last PropertyId */
static volatile LONG  g_AllIrps = 0;     /* any irp that reached a filter device */
static volatile LONG  g_DcCount = 0;     /* device control irps */
static volatile LONG  g_LastCode = 0;    /* last ioctl code we saw */
static volatile LONG  g_OffProd = -1;
static volatile LONG  g_OffSerial = -1;

static HWD_CONFIG     g_Config;
static CHAR g_SmMfg[64];
static CHAR g_SmProduct[64];
static CHAR g_SmSerial[64];
static CHAR g_SmBoard[64];
static PDEVICE_OBJECT g_Control;
static UNICODE_STRING g_Link    = RTL_CONSTANT_STRING(L"\\DosDevices\\HwDiskFilter");
static UNICODE_STRING g_DevName = RTL_CONSTANT_STRING(L"\\Device\\HwDiskFilter");

/* ------------------------------------------------------------ small helpers */

static ULONG
HwdStrLenA(
    _In_ PCSTR Text
    )
{
    ULONG n = 0;

    while (Text[n] != '\0' && n < 256) {
        n++;
    }
    return n;
}

static VOID
HwdWideToAnsi(
    _In_ PCWSTR Wide,
    _Out_writes_(OutChars) PCHAR Out,
    _In_ ULONG OutChars
    )
{
    ULONG i;

    if (OutChars == 0) {
        return;
    }
    for (i = 0; i + 1 < OutChars && Wide[i] != L'\0'; i++) {
        WCHAR c = Wide[i];
        Out[i] = (c < 0x80) ? (CHAR)c : '?';
    }
    Out[i] = '\0';
}

/* ------------------------------------------------------------ registry */

typedef struct _HWD_REG_OUT {
    PWCHAR  Buf;
    ULONG   Chars;
    BOOLEAN Found;
} HWD_REG_OUT, *PHWD_REG_OUT;

static NTSTATUS NTAPI
HwdQueryCallback(
    _In_ PWSTR ValueName,
    _In_ ULONG ValueType,
    _In_ PVOID ValueData,
    _In_ ULONG ValueLength,
    _In_ PVOID Context,
    _In_ PVOID EntryContext
    )
{
    PHWD_REG_OUT o = (PHWD_REG_OUT)Context;
    ULONG chars;

    UNREFERENCED_PARAMETER(ValueName);
    UNREFERENCED_PARAMETER(EntryContext);

    if (o == NULL || ValueType != REG_SZ || ValueData == NULL || ValueLength < sizeof(WCHAR)) {
        return STATUS_SUCCESS;
    }

    chars = ValueLength / sizeof(WCHAR);
    if (chars >= o->Chars) {
        chars = o->Chars - 1;
    }

    RtlCopyMemory(o->Buf, ValueData, chars * sizeof(WCHAR));
    o->Buf[chars] = L'\0';
    o->Found = TRUE;
    return STATUS_SUCCESS;
}

static BOOLEAN
HwdReadString(
    _In_ PCWSTR ValueName,
    _Out_writes_(OutChars) PWCHAR OutBuf,
    _In_ ULONG OutChars
    )
{
    RTL_QUERY_REGISTRY_TABLE table[2];
    HWD_REG_OUT out;
    NTSTATUS status;

    RtlZeroMemory(table, sizeof(table));
    RtlZeroMemory(&out, sizeof(out));

    out.Buf = OutBuf;
    out.Chars = OutChars;
    OutBuf[0] = L'\0';

    table[0].QueryRoutine = HwdQueryCallback;
    table[0].Flags = 0;
    table[0].Name = (PWSTR)ValueName;

    status = RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, HWD_SERVICE, table, &out, NULL);
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }
    return out.Found;
}

/*
 * stamp the build number into the service key the moment the image loads.
 * reading it from user mode costs a registry read, not an ioctl.
 */
static VOID
HwdMarkLoaded(VOID)
{
    UNICODE_STRING keyName;
    UNICODE_STRING valueName;
    OBJECT_ATTRIBUTES oa;
    HANDLE hKey = NULL;
    ULONG version = 404;

    RtlInitUnicodeString(&keyName, HWD_SERVICE);
    InitializeObjectAttributes(&oa, &keyName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    if (NT_SUCCESS(ZwOpenKey(&hKey, KEY_SET_VALUE, &oa))) {
        RtlInitUnicodeString(&valueName, L"LoadedVersion");
        ZwSetValueKey(hKey, &valueName, 0, REG_DWORD, &version, sizeof(version));
        ZwClose(hKey);
    }
}

typedef struct _HWD_DW { PULONG Out; BOOLEAN Found; } HWD_DW, *PHWD_DW;

static NTSTATUS NTAPI HwdDwCallback(PWSTR Name, ULONG Type, PVOID Data, ULONG Len, PVOID Ctx, PVOID Entry)
{
    PHWD_DW o = (PHWD_DW)Ctx;
    UNREFERENCED_PARAMETER(Name); UNREFERENCED_PARAMETER(Entry);
    if (o != NULL && Type == REG_DWORD && Data != NULL && Len >= sizeof(ULONG)) {
        *o->Out = *(PULONG)Data;
        o->Found = TRUE;
    }
    return STATUS_SUCCESS;
}

static BOOLEAN HwdReadDword(PCWSTR ValueName, PULONG Out)
{
    RTL_QUERY_REGISTRY_TABLE table[2];
    HWD_DW o;
    RtlZeroMemory(table, sizeof(table));
    RtlZeroMemory(&o, sizeof(o));
    o.Out = Out;
    table[0].QueryRoutine = HwdDwCallback;
    table[0].Name = (PWSTR)ValueName;
    return NT_SUCCESS(RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, HWD_SERVICE, table, &o, NULL)) && o.Found;
}

/*
 * attach at load. start= system makes this happen every boot, so the guest
 * stops needing a user-mode poke. AutoAttach=0 turns it off without
 * touching the service.
 */
static VOID HwdAutoAttach(VOID)
{
    ULONG flag = 1;
    ULONG i;

    HwdReadDword(L"AutoAttach", &flag);
    if (flag == 0) {
        return;
    }

    for (i = 0; i < 4; i++) {
        WCHAR buf[64];
        UNICODE_STRING name;
        static const WCHAR prefix[] = L"\\Device\\Harddisk";
        static const WCHAR suffix[] = L"\\DR0";
        ULONG n = RTL_NUMBER_OF(prefix) - 1;
        RtlCopyMemory(buf, prefix, n * sizeof(WCHAR));
        buf[n++] = (WCHAR)(L'0' + (i % 10));
        RtlCopyMemory(buf + n, suffix, sizeof(suffix));
        n += RTL_NUMBER_OF(suffix) - 1;
        buf[n] = 0;
        RtlInitUnicodeString(&name, buf);
        HwdAttachByName(&name);
    }

    /* volumes too: some providers ask the volume device, not the disk */
    for (i = 1; i <= 16; i++) {
        static const WCHAR vprefix[] = L"\\Device\\HarddiskVolume";
        WCHAR vbuf[64];
        UNICODE_STRING vname;
        ULONG vn = RTL_NUMBER_OF(vprefix) - 1;
        ULONG t = i;
        WCHAR digits[4];
        ULONG d = 0;

        RtlCopyMemory(vbuf, vprefix, vn * sizeof(WCHAR));
        do { digits[d++] = (WCHAR)(L'0' + (t % 10)); t /= 10; } while (t > 0);
        while (d > 0) { vbuf[vn++] = digits[--d]; }
        vbuf[vn] = 0;

        RtlInitUnicodeString(&vname, vbuf);
        HwdAttachByName(&vname);
    }
}


static VOID
HwdLoadConfig(VOID)
{
    WCHAR buf[128];

    RtlZeroMemory(&g_Config, sizeof(g_Config));

    if (HwdReadString(L"Serial", buf, RTL_NUMBER_OF(buf)) && buf[0] != L'\0') {
        HwdWideToAnsi(buf, g_Config.Serial, sizeof(g_Config.Serial));
        if (g_Config.Serial[0] != '\0') {
            g_Config.Flags |= 1;
        }
    }
    if (HwdReadString(L"Model", buf, RTL_NUMBER_OF(buf)) && buf[0] != L'\0') {
        HwdWideToAnsi(buf, g_Config.Model, sizeof(g_Config.Model));
        if (g_Config.Model[0] != '\0') {
            g_Config.Flags |= 2;
        }
    }
    if (HwdReadString(L"Firmware", buf, RTL_NUMBER_OF(buf)) && buf[0] != L'\0') {
        HwdWideToAnsi(buf, g_Config.Firmware, sizeof(g_Config.Firmware));
        if (g_Config.Firmware[0] != '\0') {
            g_Config.Flags |= 4;
        }
    }
    if (HwdReadString(L"Vendor", buf, RTL_NUMBER_OF(buf)) && buf[0] != L'\0') {
        HwdWideToAnsi(buf, g_Config.Vendor, sizeof(g_Config.Vendor));
        if (g_Config.Vendor[0] != '\0') {

    if (HwdReadString(L"SmbiosVendor", buf, RTL_NUMBER_OF(buf)) && buf[0] != L'\0') {
        HwdWideToAnsi(buf, g_SmMfg, sizeof(g_SmMfg));
    }
    if (HwdReadString(L"SmbiosProduct", buf, RTL_NUMBER_OF(buf)) && buf[0] != L'\0') {
        HwdWideToAnsi(buf, g_SmProduct, sizeof(g_SmProduct));
    }
    if (HwdReadString(L"SmbiosSerial", buf, RTL_NUMBER_OF(buf)) && buf[0] != L'\0') {
        HwdWideToAnsi(buf, g_SmSerial, sizeof(g_SmSerial));
    }
    if (HwdReadString(L"SmbiosBoard", buf, RTL_NUMBER_OF(buf)) && buf[0] != L'\0') {
        HwdWideToAnsi(buf, g_SmBoard, sizeof(g_SmBoard));
    }
            g_Config.Flags |= 8;
        }
    }
}

/* ------------------------------------------------------------ descriptor */

/*
 * copy Text into the descriptor buffer after the data already there,
 * aligned to 4 bytes. returns the offset it landed at, or HWD_BAD_OFFSET.
 */
static ULONG
HwdPutString(
    _Inout_ PSTORAGE_DEVICE_DESCRIPTOR Desc,
    _Inout_ PULONG Used,
    _In_ ULONG OutLen,
    _In_reads_(Len) PCSTR Text,
    _In_ ULONG Len
    )
{
    PUCHAR base = (PUCHAR)Desc;
    ULONG start = (*Used + 3u) & ~3u;
    ULONG end = start + Len + 1;

    if (Len == 0 || end > OutLen) {
        return HWD_BAD_OFFSET;
    }

    RtlCopyMemory(base + start, Text, Len);
    base[start + Len] = 0;
    *Used = end;
    return start;
}
/*
 * overwrite a string the descriptor already points at. same length, spaces
 * for padding. this is what WMI needs: it reuses a fixed buffer and there is
 * no room to append, so the old code silently skipped the model.
 */
static BOOLEAN
HwdReplaceInPlace(
    _Inout_ PSTORAGE_DEVICE_DESCRIPTOR Desc,
    _In_ ULONG Used,
    _In_ ULONG Offset,
    _In_reads_(Len) PCSTR Text,
    _In_ ULONG Len
    )
{
    PUCHAR base = (PUCHAR)Desc;
    ULONG cap;
    ULONG n;

    if (Offset == 0 || Offset >= Used || Len == 0) {
        return FALSE;
    }
    cap = HwdStrLenA((PCSTR)(base + Offset));
    if (cap == 0) {
        return FALSE;
    }
    n = (Len < cap) ? Len : cap;
    RtlFillMemory(base + Offset, cap, (UCHAR)0x20);
    RtlCopyMemory(base + Offset, Text, n);
    return TRUE;
}


static NTSTATUS
HwdComplete(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp,
    _In_ PVOID Context
    )
{
    PHWD_CALL call = (PHWD_CALL)Context;
    PSTORAGE_DEVICE_DESCRIPTOR desc;
    ULONG used;
    ULONG off;

    UNREFERENCED_PARAMETER(DeviceObject);

    if (call == NULL) {
        return STATUS_CONTINUE_COMPLETION;
    }

    if (Irp->PendingReturned) {
        IoMarkIrpPending(Irp);
    }

    if (NT_SUCCESS(Irp->IoStatus.Status) &&
        call->PropertyId == StorageDeviceProperty &&
        Irp->IoStatus.Information >= sizeof(STORAGE_DEVICE_DESCRIPTOR) &&
        Irp->AssociatedIrp.SystemBuffer != NULL &&
        (g_Config.Flags & 7u) != 0)
    {
        desc = (PSTORAGE_DEVICE_DESCRIPTOR)Irp->AssociatedIrp.SystemBuffer;

        InterlockedExchange(&g_OffProd, (LONG)desc->ProductIdOffset);
        InterlockedExchange(&g_OffSerial, (LONG)desc->SerialNumberOffset);

        /* the driver below may report a shorter used size than the struct */
        used = (ULONG)Irp->IoStatus.Information;
        if (used < desc->Size) {
            used = desc->Size;
        }
        if (used < sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
            used = sizeof(STORAGE_DEVICE_DESCRIPTOR);
        }
        {
            /*
             * Most callers probe first with a small buffer and allocate
             * exactly what we report. If our strings cannot fit, report the
             * bigger required size instead of writing, otherwise the second
             * call has no room and the model keeps the old string.
             */
            ULONG need = 16;
            if ((g_Config.Flags & 2u) != 0) need += HwdStrLenA(g_Config.Model) + 1;
            if ((g_Config.Flags & 1u) != 0) need += HwdStrLenA(g_Config.Serial) + 1;
            if ((g_Config.Flags & 4u) != 0) need += HwdStrLenA(g_Config.Firmware) + 1;
            if ((g_Config.Flags & 8u) != 0) need += HwdStrLenA(g_Config.Vendor) + 1;
            if (used + need > call->OutLen) {
                Irp->IoStatus.Information = used + need;
                ExFreePoolWithTag(call, HWD_TAG);
                return STATUS_CONTINUE_COMPLETION;
            }
        }

        if (used >= call->OutLen) {
            ExFreePoolWithTag(call, HWD_TAG);
            return STATUS_CONTINUE_COMPLETION;
        }

        if ((g_Config.Flags & 2u) != 0) {
            if (!HwdReplaceInPlace(desc, used, desc->ProductIdOffset, g_Config.Model, HwdStrLenA(g_Config.Model))) {
                off = HwdPutString(desc, &used, call->OutLen, g_Config.Model, HwdStrLenA(g_Config.Model));
            } else {
                off = desc->ProductIdOffset;
            }
            if (off != HWD_BAD_OFFSET) {
                desc->ProductIdOffset = off;
            }
        }

        if ((g_Config.Flags & 1u) != 0) {
            if (!HwdReplaceInPlace(desc, used, desc->SerialNumberOffset, g_Config.Serial, HwdStrLenA(g_Config.Serial))) {
                off = HwdPutString(desc, &used, call->OutLen, g_Config.Serial, HwdStrLenA(g_Config.Serial));
            } else {
                off = desc->SerialNumberOffset;
            }
            if (off != HWD_BAD_OFFSET) {
                desc->SerialNumberOffset = off;
            }
        }

        if ((g_Config.Flags & 4u) != 0) {
            if (!HwdReplaceInPlace(desc, used, desc->ProductRevisionOffset, g_Config.Firmware, HwdStrLenA(g_Config.Firmware))) {
                off = HwdPutString(desc, &used, call->OutLen, g_Config.Firmware, HwdStrLenA(g_Config.Firmware));
            } else {
                off = desc->ProductRevisionOffset;
            }
            if (off != HWD_BAD_OFFSET) {
                desc->ProductRevisionOffset = off;
            }
        }

        if ((g_Config.Flags & 8u) != 0) {
            if (!HwdReplaceInPlace(desc, used, desc->VendorIdOffset, g_Config.Vendor, HwdStrLenA(g_Config.Vendor))) {
                off = HwdPutString(desc, &used, call->OutLen, g_Config.Vendor, HwdStrLenA(g_Config.Vendor));
            } else {
                off = desc->VendorIdOffset;
            }
            if (off != HWD_BAD_OFFSET) {
                desc->VendorIdOffset = off;
            }
        }

        if (used > Irp->IoStatus.Information) {
            Irp->IoStatus.Information = used;
        }
        InterlockedIncrement(&g_Patched);
    }

    ExFreePoolWithTag(call, HWD_TAG);
    return STATUS_CONTINUE_COMPLETION;
}

/* ------------------------------------------------------------ dispatch */

static NTSTATUS
HwdPassThrough(
    _In_ PDEVICE_OBJECT Fdo,
    _In_ PIRP Irp
    )
{
    PHWD_FILTER ctx = (PHWD_FILTER)Fdo->DeviceExtension;

    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ctx->Lower, Irp);
}
typedef struct _HWD_SCSI { ULONG Code; } HWD_SCSI, *PHWD_SCSI;

static VOID
HwdPadCopy(
    _Out_writes_(Cap) PUCHAR Dst,
    _In_ ULONG Cap,
    _In_reads_(Len) PCSTR Src,
    _In_ ULONG Len
    )
{
    ULONG n = (Len < Cap) ? Len : Cap;
    RtlFillMemory(Dst, Cap, (UCHAR)0x20);
    if (n > 0) {
        RtlCopyMemory(Dst, Src, n);
    }
}

/*
 * scsi inquiry is where Win32_DiskDrive.Model comes from: vendor at 8,
 * product at 16, revision at 32, all fixed width and space padded.
 */
static VOID
HwdPatchInquiry(
    _Inout_updates_(Len) PUCHAR Data,
    _In_ ULONG Len
    )
{
    if (Data == NULL || Len < 36) return;
    HwdPadCopy(Data + 8, 8, g_Config.Vendor, HwdStrLenA(g_Config.Vendor));
    HwdPadCopy(Data + 16, 16, g_Config.Model, HwdStrLenA(g_Config.Model));
    HwdPadCopy(Data + 32, 4, g_Config.Firmware, HwdStrLenA(g_Config.Firmware));
}

static NTSTATUS
HwdScsiComplete(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp,
    _In_ PVOID Context
    )
{
    PHWD_SCSI ctx = (PHWD_SCSI)Context;

    UNREFERENCED_PARAMETER(DeviceObject);

    if (Irp->PendingReturned) {
        IoMarkIrpPending(Irp);
    }

    if (ctx != NULL) {
        if (NT_SUCCESS(Irp->IoStatus.Status) && (g_Config.Flags & 7u) != 0) {
            __try {
                if (ctx->Code == IOCTL_SCSI_PASS_THROUGH) {
                    PSCSI_PASS_THROUGH pt = (PSCSI_PASS_THROUGH)Irp->AssociatedIrp.SystemBuffer;
                    if (pt != NULL && pt->CdbLength >= 6 && pt->Cdb[0] == 0x12 && (pt->Cdb[1] & 0x03) == 0) {
                        HwdPatchInquiry((PUCHAR)pt + sizeof(SCSI_PASS_THROUGH), pt->DataTransferLength);
                    }
                } else {
                    PSCSI_PASS_THROUGH_DIRECT pd = (PSCSI_PASS_THROUGH_DIRECT)Irp->AssociatedIrp.SystemBuffer;
                    if (pd != NULL && pd->CdbLength >= 6 && pd->Cdb[0] == 0x12 && (pd->Cdb[1] & 0x03) == 0) {
                        PUCHAR data = (PUCHAR)MmGetSystemAddressForMdlSafe(Irp->MdlAddress, NormalPagePriority);
                        HwdPatchInquiry(data, pd->DataTransferLength);
                    }
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {
            }
        }
        ExFreePoolWithTag(ctx, HWD_TAG);
    }
    return STATUS_CONTINUE_COMPLETION;
}


static NTSTATUS
HwdDeviceControl(
    _In_ PDEVICE_OBJECT Fdo,
    _In_ PIRP Irp
    )
{
    PHWD_FILTER ctx = (PHWD_FILTER)Fdo->DeviceExtension;
    PIO_STACK_LOCATION irpSp;
    PHWD_CALL call;

    irpSp = IoGetCurrentIrpStackLocation(Irp);
    InterlockedIncrement(&g_DcCount);
    InterlockedExchange(&g_LastCode, (LONG)irpSp->Parameters.DeviceIoControl.IoControlCode);

    if ((irpSp->Parameters.DeviceIoControl.IoControlCode == IOCTL_SCSI_PASS_THROUGH ||
         irpSp->Parameters.DeviceIoControl.IoControlCode == IOCTL_SCSI_PASS_THROUGH_DIRECT) &&
        (g_Config.Flags & 7u) != 0)
    {
        PHWD_SCSI sctx = (PHWD_SCSI)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(HWD_SCSI), HWD_TAG);
        if (sctx != NULL) {
            sctx->Code = irpSp->Parameters.DeviceIoControl.IoControlCode;
            InterlockedIncrement(&g_Seen);
            IoCopyCurrentIrpStackLocationToNext(Irp);
            IoSetCompletionRoutine(Irp, HwdScsiComplete, sctx, TRUE, TRUE, TRUE);
            return IoCallDriver(ctx->Lower, Irp);
        }
    }

    if (irpSp->Parameters.DeviceIoControl.IoControlCode != IOCTL_STORAGE_QUERY_PROPERTY ||
        (g_Config.Flags & 7u) == 0)
    {
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(ctx->Lower, Irp);
    }

    call = (PHWD_CALL)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(HWD_CALL), HWD_TAG);
    if (call == NULL) {
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(ctx->Lower, Irp);
    }

    RtlZeroMemory(call, sizeof(*call));
    call->OutLen = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
    InterlockedIncrement(&g_Seen);
    InterlockedExchange(&g_LastLen, (LONG)call->OutLen);

    if (Irp->AssociatedIrp.SystemBuffer != NULL &&
        irpSp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(STORAGE_PROPERTY_QUERY))
    {
        call->PropertyId = ((PSTORAGE_PROPERTY_QUERY)Irp->AssociatedIrp.SystemBuffer)->PropertyId;
    }

    IoCopyCurrentIrpStackLocationToNext(Irp);
    IoSetCompletionRoutine(Irp, HwdComplete, call, TRUE, TRUE, TRUE);
    return IoCallDriver(ctx->Lower, Irp);
}

static NTSTATUS
HwdControlDispatch(
    _In_ PDEVICE_OBJECT Fdo,
    _In_ PIRP Irp
    );

/*
 * power IRPs must go down through PoCallDriver, not IoCallDriver, and the
 * next-power flag has to be cleared first. getting this wrong hangs the stack
 * during boot: the disk never comes up and windows dies with
 * INACCESSIBLE_BOOT_DEVICE. this is the first thing that broke.
 */
static NTSTATUS
HwdPower(
    _In_ PDEVICE_OBJECT Fdo,
    _In_ PIRP Irp
    )
{
    PHWD_FILTER ctx = (PHWD_FILTER)Fdo->DeviceExtension;

    PoStartNextPowerIrp(Irp);
    IoSkipCurrentIrpStackLocation(Irp);
    return PoCallDriver(ctx->Lower, Irp);
}

static NTSTATUS
HwdPnp(
    _In_ PDEVICE_OBJECT Fdo,
    _In_ PIRP Irp
    )
{
    PHWD_FILTER ctx = (PHWD_FILTER)Fdo->DeviceExtension;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status;

    if (sp->MinorFunction == IRP_MN_REMOVE_DEVICE) {
        IoSkipCurrentIrpStackLocation(Irp);
        status = IoCallDriver(ctx->Lower, Irp);
        IoDetachDevice(ctx->Lower);
        IoDeleteDevice(Fdo);
        return status;
    }

    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ctx->Lower, Irp);
}

static NTSTATUS
HwdDispatch(
    _In_ PDEVICE_OBJECT Fdo,
    _In_ PIRP Irp
    )
{
    /*
     * one driver object, two kinds of device: the control device we made
     * ourselves (no extension, nothing to filter) and the filter devices
     * sitting on top of a disk.
     */
    InterlockedIncrement(&g_AllIrps);

    if (Fdo == g_Control) {
        return HwdControlDispatch(Fdo, Irp);
    }

    switch (IoGetCurrentIrpStackLocation(Irp)->MajorFunction) {
    case IRP_MJ_DEVICE_CONTROL:
    case IRP_MJ_INTERNAL_DEVICE_CONTROL:
        return HwdDeviceControl(Fdo, Irp);
    case IRP_MJ_PNP:
        return HwdPnp(Fdo, Irp);
    case IRP_MJ_POWER:
        return HwdPower(Fdo, Irp);
    default:
        return HwdPassThrough(Fdo, Irp);
    }
}

/*
 * runtime attach: no UpperFilters, no boot risk.
 * the app names a device ("\Device\Harddisk0\DR0"), we sit on top of it for
 * this boot only. if the machine misbehaves, reboot and the filter is gone,
 * because nothing in the registry makes it load at boot.
 */
static PDEVICE_OBJECT g_Attached[16];
static LONG g_AttachedCount = 0;

static VOID
HwdForgetAttached(VOID)
{
    LONG i = g_AttachedCount;

    g_AttachedCount = 0;
    while (i-- > 0) {
        PDEVICE_OBJECT fdo = g_Attached[i];
        if (fdo != NULL) {
            PHWD_FILTER c = (PHWD_FILTER)fdo->DeviceExtension;
            IoDetachDevice(c->Lower);
            IoDeleteDevice(fdo);
            g_Attached[i] = NULL;
        }
    }
}

static NTSTATUS
HwdAttachByName(
    _In_ PUNICODE_STRING Name
    )
{
    PFILE_OBJECT file = NULL;
    PDEVICE_OBJECT target = NULL;
    PDEVICE_OBJECT top = NULL;
    PDEVICE_OBJECT fdo = NULL;
    PHWD_FILTER ctx;
    NTSTATUS status;

    if (g_AttachedCount >= (LONG)RTL_NUMBER_OF(g_Attached)) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = IoGetDeviceObjectPointer(Name, FILE_READ_DATA, &file, &target);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (g_Control != NULL && target->DriverObject == g_Control->DriverObject) {
        ObDereferenceObject(file);
        return STATUS_SUCCESS;   /* already ours */
    }

    /*
     * \Device\HarddiskN\DRn is the PDO. attaching straight to it puts us UNDER
     * classpnp, where the ioctl never arrives - that is why the first runtime
     * attach reported success and changed nothing. go to the top of the stack.
     */
    top = IoGetAttachedDeviceReference(target);
    if (top == NULL) {
        ObDereferenceObject(file);
        return STATUS_NO_SUCH_DEVICE;
    }

    status = IoCreateDevice(g_Control->DriverObject, sizeof(HWD_FILTER), NULL,
                            FILE_DEVICE_DISK, FILE_DEVICE_SECURE_OPEN, FALSE, &fdo);
    if (!NT_SUCCESS(status)) {
        ObDereferenceObject(top);
        ObDereferenceObject(file);
        return status;
    }

    ctx = (PHWD_FILTER)fdo->DeviceExtension;
    /*
     * IoAttachDevice takes over the name, so opens of \\.\PhysicalDriveN land
     * on us first. the stack variant attaches above the device and never sees
     * them: measured, 27 irps, zero device control.
     */
    status = IoAttachDevice(fdo, Name, &ctx->Lower);
    if (!NT_SUCCESS(status)) {
        ctx->Lower = IoAttachDeviceToDeviceStack(fdo, top);
    }
    if (ctx->Lower == NULL) {
        IoDeleteDevice(fdo);
        ObDereferenceObject(top);
        ObDereferenceObject(file);
        return STATUS_NO_SUCH_DEVICE;
    }

    fdo->Flags |= (ctx->Lower->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_PAGABLE));
    fdo->Flags &= ~DO_DEVICE_INITIALIZING;

    ObDereferenceObject(top);

    g_Attached[g_AttachedCount] = fdo;
    InterlockedIncrement(&g_AttachedCount);

    ObDereferenceObject(file);
    return STATUS_SUCCESS;
}

static NTSTATUS
HwdControlDispatch(
    _In_ PDEVICE_OBJECT Fdo,
    _In_ PIRP Irp
    )
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_SUCCESS;
    ULONG info = 0;

    UNREFERENCED_PARAMETER(Fdo);

    if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL &&
        sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_HWD_RELOAD)
    {
        HwdLoadConfig();
    }

    if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL &&
        sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_HWD_ATTACH)
    {
        PWCHAR buf = (PWCHAR)Irp->AssociatedIrp.SystemBuffer;
        ULONG chars = sp->Parameters.DeviceIoControl.InputBufferLength / sizeof(WCHAR);

        if (buf != NULL && chars > 2 && buf[0] != 0) {
            UNICODE_STRING name;
            name.Buffer = buf;
            name.Length = (USHORT)((chars - 1) * sizeof(WCHAR));
            name.MaximumLength = name.Length + sizeof(WCHAR);
            status = HwdAttachByName(&name);
        } else {
            status = STATUS_INVALID_PARAMETER;
        }
    }

    if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL &&
        sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_HWD_DETACH)
    {
        HwdForgetAttached();
    }

    if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL &&
        sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_HWD_STATS)
    {
        PULONG out = (PULONG)Irp->AssociatedIrp.SystemBuffer;
        if (out != NULL && sp->Parameters.DeviceIoControl.OutputBufferLength >= 16 * sizeof(ULONG)) {
            out[0] = (ULONG)g_Seen;
            out[1] = (ULONG)g_Patched;
            out[2] = (ULONG)g_LastLen;
            out[3] = (ULONG)g_LastProp;
            out[4] = (ULONG)g_AttachedCount;
            out[5] = (ULONG)g_Config.Flags;
            out[6] = 404;
            out[7] = (ULONG)g_AllIrps;
            out[8] = (ULONG)g_DcCount;
            out[9] = (ULONG)g_LastCode;
            out[10] = (ULONG)g_LastProp;
            out[11] = 0;
            out[12] = (ULONG)g_OffProd;
            out[13] = (ULONG)g_OffSerial;
            out[14] = 0;
            out[15] = 0;
            info = 16 * sizeof(ULONG);
        }
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

/* ------------------------------------------------------------ driver */

static NTSTATUS
HwdAddDevice(
    _In_ PDRIVER_OBJECT Driver,
    _In_ PDEVICE_OBJECT PhysicalDevice
    )
{
    PDEVICE_OBJECT fdo = NULL;
    PHWD_FILTER ctx;
    NTSTATUS status;

    status = IoCreateDevice(Driver, sizeof(HWD_FILTER), NULL, FILE_DEVICE_DISK,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &fdo);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    ctx = (PHWD_FILTER)fdo->DeviceExtension;
    ctx->Lower = IoAttachDeviceToDeviceStack(fdo, PhysicalDevice);
    if (ctx->Lower == NULL) {
        /*
         */
        IoDeleteDevice(fdo);
        return STATUS_SUCCESS;
    }

    fdo->Flags |= (PhysicalDevice->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_PAGABLE));
    fdo->Flags &= ~DO_DEVICE_INITIALIZING;

    return STATUS_SUCCESS;
}

static VOID HwdForgetAttached(VOID);

static VOID
HwdUnload(
    _In_ PDRIVER_OBJECT Driver
    )
{
    UNREFERENCED_PARAMETER(Driver);

    HwdForgetAttached();

    if (g_Control != NULL) {
        IoDeleteSymbolicLink(&g_Link);
        IoDeleteDevice(g_Control);
        g_Control = NULL;
    }
}

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT Driver,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    NTSTATUS status;
    ULONG i;

    UNREFERENCED_PARAMETER(RegistryPath);

    HwdLoadConfig();
    HwdMarkLoaded();

    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++) {
        Driver->MajorFunction[i] = HwdDispatch;
    }

    status = IoCreateDevice(Driver, 0, &g_DevName, FILE_DEVICE_UNKNOWN,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &g_Control);
    if (!NT_SUCCESS(status)) {
        /* control channel is a convenience, not a reason to fail the load */
        g_Control = NULL;
    } else {
        status = IoCreateSymbolicLink(&g_Link, &g_DevName);
        if (!NT_SUCCESS(status)) {
            IoDeleteDevice(g_Control);
            g_Control = NULL;
        }
    }

    if (g_Control != NULL) {
        g_Control->Flags |= DO_BUFFERED_IO;
        g_Control->Flags &= ~DO_DEVICE_INITIALIZING;
    }

    HwdAutoAttach();
    Driver->DriverExtension->AddDevice = HwdAddDevice;
    Driver->DriverUnload = HwdUnload;

    return STATUS_SUCCESS;
}
