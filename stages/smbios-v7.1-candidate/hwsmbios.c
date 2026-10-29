/* Experimental VMware BIOS lab candidate. This retains the v6 physical-memory
 * technique; SMBIOS tables are not a supported writable Windows API. Bounds
 * checks below do not make this a production or arbitrary-platform driver.
 * Boot-only application; the only usable IOCTL returns immutable diagnostics.
 */
#include <ntddk.h>
#include <wdmsec.h>
#include <intrin.h>
#include "core/hws_table.h"
#include "core/hws_mirror.h"
#include "hws_anchor.h"
#include "hws_status.h"

#define HWS_TAG '7swH'
#define HWS_EPS_START 0x000F0000u
#define HWS_EPS_LENGTH 0x00010000u
#define HWS_MAX_TABLE 0x0000FFFFu
#define HWS_CONFIG L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\hwsmbios\\Parameters"
C_ASSERT(sizeof(HWS_STATUS_PACKET) == 80);
C_ASSERT(HWS_STATUS_IOCTL == CTL_CODE(HWS_DEVICE_TYPE,0x801,METHOD_BUFFERED,FILE_READ_ACCESS));

static HWS_STATUS_PACKET g_Status;
static HWS_PROFILE g_Profile;
static CHAR g_Strings[9][64];
static volatile LONG g_Ready;
static PDEVICE_OBJECT g_Device;
static UNICODE_STRING g_Link = RTL_CONSTANT_STRING(L"\\DosDevices\\HwSmbios");
static const GUID g_DeviceClass = {0x734fd575,0xc02e,0x4b24,{0x8a,0x12,0x30,0x28,0xcf,0x71,0x01,0x07}};

static ULONG HwsRead32(const UCHAR* p)
{
    return (ULONG)p[0] | ((ULONG)p[1]<<8) | ((ULONG)p[2]<<16) | ((ULONG)p[3]<<24);
}

static BOOLEAN HwsIsVmware(VOID)
{
    int cpu[4];
    __cpuid(cpu, 0x40000000);
    return cpu[1] == 0x61774D56 && cpu[2] == 0x4D566572 && cpu[3] == 0x65726177;
}

static NTSTATUS HwsOpen(PCWSTR path, ACCESS_MASK access, PHANDLE key)
{
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    *key = NULL;
    RtlInitUnicodeString(&name, path);
    InitializeObjectAttributes(&oa,&name,OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE,NULL,NULL);
    return ZwOpenKey(key,access,&oa);
}

static NTSTATUS HwsReadConfigString(HANDLE key, PCWSTR name, CHAR dest[64])
{
    union { ULONGLONG Align; UCHAR Bytes[160]; } storage;
    PKEY_VALUE_PARTIAL_INFORMATION value = (PKEY_VALUE_PARTIAL_INFORMATION)storage.Bytes;
    UNICODE_STRING valueName;
    ULONG got = 0, chars, i;
    const ULONG offset = (ULONG)FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION,Data);
    NTSTATUS st;
    RtlInitUnicodeString(&valueName,name);
    st = ZwQueryValueKey(key,&valueName,KeyValuePartialInformation,storage.Bytes,sizeof(storage.Bytes),&got);
    if (!NT_SUCCESS(st)) return st;
    if (got < offset || got > sizeof(storage.Bytes) ||
        value->DataLength > got-offset ||
        value->Type != REG_SZ || value->DataLength < 4 || value->DataLength > 128 ||
        (value->DataLength & 1) != 0) return STATUS_INVALID_PARAMETER;
    chars = value->DataLength / sizeof(WCHAR);
    if (((PWCHAR)value->Data)[chars-1] != 0) return STATUS_INVALID_PARAMETER;
    for (i=0; i<chars-1; ++i) {
        WCHAR ch = ((PWCHAR)value->Data)[i];
        if (ch < 0x20 || ch > 0x7E) return STATUS_INVALID_PARAMETER;
        dest[i] = (CHAR)ch;
    }
    dest[chars-1] = 0;
    return STATUS_SUCCESS;
}

static NTSTATUS HwsLoadConfig(VOID)
{
    static PCWSTR names[] = {L"SmbiosVendor",L"SmbiosProduct",L"SmbiosSerial",
        L"SmbiosBoardVendor",L"SmbiosBoardProduct",L"SmbiosBoardSerial",L"SmbiosBoardVer",
        L"SmbiosBiosVendor",L"SmbiosBiosVer"};
    HANDLE key;
    ULONG i;
    NTSTATUS st = HwsOpen(HWS_CONFIG,KEY_QUERY_VALUE,&key);
    if (!NT_SUCCESS(st)) return st;
    for (i=0; i<RTL_NUMBER_OF(names); ++i) {
        st = HwsReadConfigString(key,names[i],g_Strings[i]);
        if (!NT_SUCCESS(st)) break;
        g_Status.ConfigFlags |= 1u<<i;
    }
    ZwClose(key);
    if (!NT_SUCCESS(st)) return st;
    g_Profile.SystemManufacturer=g_Strings[0]; g_Profile.SystemProduct=g_Strings[1];
    g_Profile.SystemSerial=g_Strings[2]; g_Profile.BoardManufacturer=g_Strings[3];
    g_Profile.BoardProduct=g_Strings[4]; g_Profile.BoardSerial=g_Strings[5];
    g_Profile.BoardVersion=g_Strings[6]; g_Profile.BiosVendor=g_Strings[7];
    g_Profile.BiosVersion=g_Strings[8];
    return STATUS_SUCCESS;
}

static NTSTATUS HwsCoreStatus(HWS_STATUS status)
{
    switch (status) {
        case HWS_SUCCESS: return STATUS_SUCCESS;
        case HWS_BUFFER_TOO_SMALL: return STATUS_BUFFER_TOO_SMALL;
        default: return STATUS_DATA_ERROR;
    }
}

static NTSTATUS HwsPatchFirmware(VOID)
{
    PHYSICAL_ADDRESS pa;
    UCHAR* eps = NULL;
    UCHAR* table = NULL;
    UCHAR* before = NULL;
    UCHAR* after = NULL;
    HWS_ANCHOR anchor = {0};
    HWS_RESULT result = {0};
    NTSTATUS st = STATUS_NOT_FOUND;
    int found;
    pa.QuadPart = HWS_EPS_START;
    eps = (UCHAR*)MmMapIoSpace(pa,HWS_EPS_LENGTH,MmCached);
    if (eps == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    __try { found = HwsFindAnchor(eps,HWS_EPS_LENGTH,&anchor); }
    __except (EXCEPTION_EXECUTE_HANDLER) { found=2; }
    MmUnmapIoSpace(eps,HWS_EPS_LENGTH);
    if (found != 0) return found == 1 ? STATUS_NOT_FOUND : STATUS_DATA_ERROR;
    g_Status.AnchorKind = 2;
    g_Status.FirmwareInputLength = anchor.Length;
    before = (UCHAR*)ExAllocatePoolWithTag(NonPagedPoolNx,anchor.Length,HWS_TAG);
    after = (UCHAR*)ExAllocatePoolWithTag(NonPagedPoolNx,anchor.Length,HWS_TAG);
    if (before == NULL || after == NULL) { st=STATUS_INSUFFICIENT_RESOURCES; goto done; }
    pa.QuadPart = anchor.Address;
    /* Exact logical extent. There is no page-rounded writable capacity. */
    table = (UCHAR*)MmMapIoSpace(pa,anchor.Length,MmCached);
    if (table == NULL) { st=STATUS_INSUFFICIENT_RESOURCES; goto done; }
    __try { RtlCopyMemory(before,table,anchor.Length); st=STATUS_SUCCESS; }
    __except (EXCEPTION_EXECUTE_HANDLER) { st=GetExceptionCode(); }
    if (!NT_SUCCESS(st)) goto done;
    st = HwsCoreStatus(HwsTransformTable(before,anchor.Length,after,anchor.Length,&g_Profile,&result));
    if (!NT_SUCCESS(st)) goto done;
    if (!result.HasEndMarker || result.StructuresSeen != anchor.StructureCount ||
        result.MaxStructureSize > anchor.MaximumStructureSize || result.OutputLength > anchor.Length) {
        st=STATUS_DATA_ERROR; goto done;
    }
    /* Deterministic padding only INSIDE the advertised logical table. */
    RtlZeroMemory(after+result.OutputLength,anchor.Length-result.OutputLength);
    __try {
        if (RtlCompareMemory(before,table,anchor.Length) != anchor.Length) st=STATUS_RETRY;
        else {
            RtlCopyMemory(table,after,anchor.Length);
            st=RtlCompareMemory(table,after,anchor.Length) == anchor.Length ? STATUS_SUCCESS : STATUS_DATA_ERROR;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { st=GetExceptionCode(); }
    if (NT_SUCCESS(st)) {
        g_Status.FirmwareStructuresChanged=result.StructuresChanged;
        g_Status.FirmwareFieldsChanged=result.FieldsChanged;
        g_Status.FirmwareOutputLength=(ULONG)result.OutputLength;
    }
done:
    if (table != NULL) MmUnmapIoSpace(table,anchor.Length);
    if (before != NULL) ExFreePoolWithTag(before,HWS_TAG);
    if (after != NULL) ExFreePoolWithTag(after,HWS_TAG);
    return st;
}

static NTSTATUS HwsPatchCache(VOID)
{
    HANDLE key = NULL;
    UNICODE_STRING name;
    UCHAR *data=NULL,*verify=NULL,*rebuilt=NULL;
    PKEY_VALUE_PARTIAL_INFORMATION value;
    HWS_RESULT result = {0};
    ULONG need=0, got=0, offset=FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION,Data), rawLength;
    NTSTATUS st;
    RtlInitUnicodeString(&name,L"SMBiosData");
    st=HwsOpen(L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\mssmbios\\Data",KEY_QUERY_VALUE|KEY_SET_VALUE,&key);
    if (!NT_SUCCESS(st)) { g_Status.CacheWriteStatus=(ULONG)st; return st; }
    st=ZwQueryValueKey(key,&name,KeyValuePartialInformation,NULL,0,&need);
    if (st != STATUS_BUFFER_TOO_SMALL && st != STATUS_BUFFER_OVERFLOW) { if (NT_SUCCESS(st)) st=STATUS_DATA_ERROR; goto done; }
    if (need < offset+8+6 || need > offset+8+HWS_MAX_TABLE) { st=STATUS_DATA_ERROR; goto done; }
    data=(UCHAR*)ExAllocatePoolWithTag(NonPagedPoolNx,need,HWS_TAG);
    verify=(UCHAR*)ExAllocatePoolWithTag(NonPagedPoolNx,need,HWS_TAG);
    rebuilt=(UCHAR*)ExAllocatePoolWithTag(NonPagedPoolNx,need,HWS_TAG);
    if (data == NULL || verify == NULL || rebuilt == NULL) { st=STATUS_INSUFFICIENT_RESOURCES; goto done; }
    st=ZwQueryValueKey(key,&name,KeyValuePartialInformation,data,need,&got);
    if (!NT_SUCCESS(st)) goto done;
    value=(PKEY_VALUE_PARTIAL_INFORMATION)data;
    if (got < offset || got > need || value->DataLength > got-offset ||
        value->Type != REG_BINARY || value->DataLength < 14) { st=STATUS_DATA_ERROR; goto done; }
    rawLength=HwsRead32(value->Data+4);
    /* Accept only the audited RawSMBIOSData-shaped container, no guessed skip. */
    if (rawLength < 6 || rawLength > HWS_MAX_TABLE || rawLength != value->DataLength-8) { st=STATUS_DATA_ERROR; goto done; }
    g_Status.CacheInputLength=rawLength;
    RtlCopyMemory(rebuilt,value->Data,8);
    st=HwsCoreStatus(HwsTransformTable(value->Data+8,rawLength,rebuilt+8,rawLength,&g_Profile,&result));
    if (!NT_SUCCESS(st)) goto done;
    if (!result.HasEndMarker || result.OutputLength > rawLength) { st=STATUS_DATA_ERROR; goto done; }
    rebuilt[4]=(UCHAR)result.OutputLength; rebuilt[5]=(UCHAR)(result.OutputLength>>8);
    rebuilt[6]=(UCHAR)(result.OutputLength>>16); rebuilt[7]=(UCHAR)(result.OutputLength>>24);
    {
        ULONG verifyGot=0;
        PKEY_VALUE_PARTIAL_INFORMATION other=(PKEY_VALUE_PARTIAL_INFORMATION)verify;
        st=ZwQueryValueKey(key,&name,KeyValuePartialInformation,verify,need,&verifyGot);
        if (!NT_SUCCESS(st)) goto done;
        if (verifyGot < offset || verifyGot > need || other->DataLength > verifyGot-offset ||
            other->Type != value->Type || other->DataLength != value->DataLength ||
            RtlCompareMemory(other->Data,value->Data,value->DataLength) != value->DataLength) { st=STATUS_RETRY; goto done; }
    }
    st=ZwSetValueKey(key,&name,0,REG_BINARY,rebuilt,(ULONG)result.OutputLength+8);
    g_Status.CacheWriteStatus=(ULONG)st;
    if (NT_SUCCESS(st)) {
        g_Status.CacheStructuresChanged=result.StructuresChanged;
        g_Status.CacheFieldsChanged=result.FieldsChanged;
        g_Status.CacheOutputLength=(ULONG)result.OutputLength;
    }
done:
    if (key != NULL) ZwClose(key);
    if (data != NULL) ExFreePoolWithTag(data,HWS_TAG);
    if (verify != NULL) ExFreePoolWithTag(verify,HWS_TAG);
    if (rebuilt != NULL) ExFreePoolWithTag(rebuilt,HWS_TAG);
    return st;
}

static NTSTATUS HwsAsciiName(const char* input, WCHAR output[40])
{
    ULONG n;
    if (input == NULL) return STATUS_INVALID_PARAMETER;
    for (n=0; n<39; ++n) {
        if (input[n] == 0) { output[n]=0; return n != 0 ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER; }
        if ((UCHAR)input[n] < 0x20 || (UCHAR)input[n] > 0x7E) return STATUS_INVALID_PARAMETER;
        output[n]=(UCHAR)input[n];
    }
    return STATUS_INVALID_PARAMETER;
}

static uint32_t HwsMirrorOpen(void* context, void** handle, uint32_t* disposition)
{
    HANDLE parent=NULL;
    NTSTATUS st, closed;
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    ULONG created=0;
    UNREFERENCED_PARAMETER(context);
    *handle=NULL; *disposition=0;
    st=HwsOpen(L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\BIOS",KEY_SET_VALUE|KEY_QUERY_VALUE,(PHANDLE)handle);
    if (NT_SUCCESS(st)) { *disposition=REG_OPENED_EXISTING_KEY; return (uint32_t)st; }
    if (st != STATUS_OBJECT_NAME_NOT_FOUND) return (uint32_t)st;
    /* Open a pre-existing parent. Never create intermediate OS-owned keys. */
    st=HwsOpen(L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System",KEY_CREATE_SUB_KEY,&parent);
    if (!NT_SUCCESS(st)) return (uint32_t)st;
    RtlInitUnicodeString(&name,L"BIOS");
    InitializeObjectAttributes(&oa,&name,OBJ_CASE_INSENSITIVE|OBJ_KERNEL_HANDLE,parent,NULL);
    st=ZwCreateKey((PHANDLE)handle,KEY_SET_VALUE|KEY_QUERY_VALUE,&oa,0,NULL,REG_OPTION_VOLATILE,&created);
    closed=ZwClose(parent);
    if (NT_SUCCESS(st) && !NT_SUCCESS(closed)) st=closed;
    if (NT_SUCCESS(st)) *disposition=created;
    return (uint32_t)st;
}

static uint32_t HwsMirrorSet(void* context, void* handle, const char* name, const char* value)
{
    WCHAR wideName[40], wideValue[64];
    UNICODE_STRING valueName;
    ULONG n;
    NTSTATUS st;
    UNREFERENCED_PARAMETER(context);
    st=HwsAsciiName(name,wideName);
    if (!NT_SUCCESS(st)) return (uint32_t)st;
    for (n=0; n<64; ++n) {
        UCHAR ch=(UCHAR)value[n];
        if (ch == 0) break;
        if (ch < 0x20 || ch > 0x7E) return (uint32_t)STATUS_INVALID_PARAMETER;
        wideValue[n]=ch;
    }
    if (n == 0 || n >= 64) return (uint32_t)STATUS_INVALID_PARAMETER;
    wideValue[n]=0;
    RtlInitUnicodeString(&valueName,wideName);
    return (uint32_t)ZwSetValueKey(handle,&valueName,0,REG_SZ,wideValue,(n+1)*sizeof(WCHAR));
}

static uint32_t HwsMirrorQuery(void* context, void* handle, const char* name,
    char* value, size_t capacity, size_t* bytesIncludingNul)
{
    WCHAR wideName[40];
    NTSTATUS st;
    size_t n;
    UNREFERENCED_PARAMETER(context);
    *bytesIncludingNul=0;
    if (capacity < 64) return (uint32_t)STATUS_BUFFER_TOO_SMALL;
    st=HwsAsciiName(name,wideName);
    if (!NT_SUCCESS(st)) return (uint32_t)st;
    st=HwsReadConfigString(handle,wideName,value);
    if (!NT_SUCCESS(st)) return (uint32_t)st;
    for (n=0; n<capacity; ++n) if (value[n] == 0) { *bytesIncludingNul=n+1; return (uint32_t)STATUS_SUCCESS; }
    return (uint32_t)STATUS_DATA_ERROR;
}

static uint32_t HwsMirrorClose(void* context, void* handle)
{
    UNREFERENCED_PARAMETER(context);
    return (uint32_t)ZwClose(handle);
}

static NTSTATUS HwsWriteBiosKey(VOID)
{
    const HWS_MIRROR_OPS ops={HwsMirrorOpen,HwsMirrorSet,HwsMirrorQuery,HwsMirrorClose};
    HWS_MIRROR_RESULT result={0};
    NTSTATUS st=(NTSTATUS)HwsWriteMirror(&g_Profile,&ops,NULL,&result);
    g_Status.BiosValuesWritten=result.ValuesWritten;
    g_Status.BiosKeyDisposition=result.Disposition;
    return st;
}

static VOID HwsSaveDiagnostics(VOID)
{
    /* Every DWORD is rewritten each boot; no stale or sentinel-as-success flags. */
    static PCWSTR names[] = {L"StatusSize",L"ApiVersion",L"BuildId",L"ConfigFlags",L"ConfigStatus",
        L"FirmwareStatus",L"CacheStatus",L"BiosKeyStatus",L"FirmwareStructuresChanged",L"FirmwareFieldsChanged",
        L"CacheStructuresChanged",L"CacheFieldsChanged",L"BiosValuesWritten",L"FirmwareInputLength",
        L"FirmwareOutputLength",L"CacheWriteStatus",L"CacheInputLength",L"CacheOutputLength",L"AnchorKind",L"BiosKeyDisposition"};
    HANDLE key;
    ULONG i;
    if (!NT_SUCCESS(HwsOpen(HWS_CONFIG,KEY_SET_VALUE,&key))) return;
    for (i=0; i<RTL_NUMBER_OF(names); ++i) {
        UNICODE_STRING name;
        ULONG value;
        RtlCopyMemory(&value,((const UCHAR*)&g_Status)+i*sizeof(value),sizeof(value));
        RtlInitUnicodeString(&name,names[i]);
        (VOID)ZwSetValueKey(key,&name,0,REG_DWORD,&value,sizeof(value));
    }
    ZwClose(key);
}

static NTSTATUS HwsDispatch(PDEVICE_OBJECT device, PIRP irp)
{
    PIO_STACK_LOCATION stack=IoGetCurrentIrpStackLocation(irp);
    NTSTATUS st=STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info=0;
    UNREFERENCED_PARAMETER(device);
    switch (stack->MajorFunction) {
        case IRP_MJ_CREATE: case IRP_MJ_CLOSE: case IRP_MJ_CLEANUP: st=STATUS_SUCCESS; break;
        case IRP_MJ_DEVICE_CONTROL:
            if (stack->Parameters.DeviceIoControl.IoControlCode == HWS_LEGACY_REPATCH_IOCTL) st=STATUS_NOT_SUPPORTED;
            else if (stack->Parameters.DeviceIoControl.IoControlCode == HWS_STATUS_IOCTL) {
                if (InterlockedCompareExchange(&g_Ready,0,0) == 0) st=STATUS_DEVICE_NOT_READY;
                else if (stack->Parameters.DeviceIoControl.InputBufferLength != 0) st=STATUS_INVALID_PARAMETER;
                else if (stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(g_Status)) st=STATUS_BUFFER_TOO_SMALL;
                else if (irp->AssociatedIrp.SystemBuffer == NULL) st=STATUS_INVALID_PARAMETER;
                else { RtlCopyMemory(irp->AssociatedIrp.SystemBuffer,&g_Status,sizeof(g_Status)); info=sizeof(g_Status); st=STATUS_SUCCESS; }
            }
            break;
    }
    irp->IoStatus.Status=st;
    irp->IoStatus.Information=info;
    IoCompleteRequest(irp,IO_NO_INCREMENT);
    return st;
}

static VOID HwsUnload(PDRIVER_OBJECT driver)
{
    UNREFERENCED_PARAMETER(driver);
    InterlockedExchange(&g_Ready,0);
    if (g_Device != NULL) { IoDeleteSymbolicLink(&g_Link); IoDeleteDevice(g_Device); g_Device=NULL; }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registryPath)
{
    UNICODE_STRING deviceName=RTL_CONSTANT_STRING(L"\\Device\\HwSmbios");
    UNICODE_STRING security=RTL_CONSTANT_STRING(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    ULONG i;
    NTSTATUS st;
    UNREFERENCED_PARAMETER(registryPath);
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !HwsIsVmware()) return STATUS_NOT_SUPPORTED;
    RtlZeroMemory(&g_Status,sizeof(g_Status));
    g_Status.Size=sizeof(g_Status); g_Status.ApiVersion=HWS_API_VERSION; g_Status.BuildId=HWS_BUILD_ID;
    g_Status.FirmwareStatus=(ULONG)STATUS_NOT_SUPPORTED; g_Status.CacheStatus=(ULONG)STATUS_NOT_SUPPORTED;
    g_Status.BiosKeyStatus=(ULONG)STATUS_NOT_SUPPORTED; g_Status.CacheWriteStatus=(ULONG)STATUS_NOT_SUPPORTED;
    g_Status.ConfigStatus=(ULONG)HwsLoadConfig();
    for (i=0; i<=IRP_MJ_MAXIMUM_FUNCTION; ++i) driver->MajorFunction[i]=HwsDispatch;
    driver->DriverUnload=HwsUnload;
    st=IoCreateDeviceSecure(driver,0,&deviceName,HWS_DEVICE_TYPE,FILE_DEVICE_SECURE_OPEN,FALSE,&security,&g_DeviceClass,&g_Device);
    if (!NT_SUCCESS(st)) return st;
    st=IoCreateSymbolicLink(&g_Link,&deviceName);
    if (!NT_SUCCESS(st)) { IoDeleteDevice(g_Device); g_Device=NULL; return st; }
    if (NT_SUCCESS((NTSTATUS)g_Status.ConfigStatus)) {
        g_Status.FirmwareStatus=(ULONG)HwsPatchFirmware();
        if (NT_SUCCESS((NTSTATUS)g_Status.FirmwareStatus)) {
            g_Status.CacheStatus=(ULONG)HwsPatchCache();
            g_Status.BiosKeyStatus=(ULONG)HwsWriteBiosKey();
        }
    }
    HwsSaveDiagnostics();
    g_Device->Flags |= DO_BUFFERED_IO;
    InterlockedExchange(&g_Ready,1);
    g_Device->Flags &= ~DO_DEVICE_INITIALIZING;
    /* Success means the diagnostic device is ready. Required application
       statuses MUST be checked by the verifier; Running alone is insufficient. */
    return STATUS_SUCCESS;
}
