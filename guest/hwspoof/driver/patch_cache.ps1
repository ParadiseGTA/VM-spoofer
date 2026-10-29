$p = 'G:\VM HWID\guest\hwspoof\driver\hwsmbios.c'
$t = [System.IO.File]::ReadAllText($p)

if ($t.Contains('HwsPatchCache')) { 'already patched'; exit 0 }

$fn = @'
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
    if (!NT_SUCCESS(ZwOpenKey(&hKey, KEY_QUERY_VALUE, &oa))) return 0;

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
            patched = HwsPatchTable(kv->Data, kv->DataLength);
            if (patched > 0) {
                if (NT_SUCCESS(ZwOpenKey(&hKey, KEY_SET_VALUE, &oa))) {
                    ZwSetValueKey(hKey, &valueName, 0, REG_BINARY, kv->Data, kv->DataLength);
                    ZwClose(hKey);
                } else {
                    patched = 0;
                }
            }
        }
    }

    ExFreePoolWithTag(data, HWS_TAG);
    return patched;
}

'@

$anchor = 'static ULONG HwsPatchFirmware(VOID)'
if (-not $t.Contains($anchor)) { 'anchor missing'; exit 1 }
$t = $t.Replace($anchor, $fn + $anchor)

$callEntry = "    HwsLoad();`r`n    HwsPatchFirmware();`r`n"
$callEntryNew = "    HwsLoad();`r`n    HwsPatchFirmware();`r`n    if (HwsPatchCache() > 0) g_Patched |= 0x10000000u;`r`n"
if ($t.Contains($callEntry)) { $t = $t.Replace($callEntry, $callEntryNew) } else { 'entry anchor missing' }

$callIoctl = "        HwsLoad();`r`n        HwsPatchFirmware();`r`n"
$callIoctlNew = "        HwsLoad();`r`n        HwsPatchFirmware();`r`n        if (HwsPatchCache() > 0) g_Patched |= 0x10000000u;`r`n"
if ($t.Contains($callIoctl)) { $t = $t.Replace($callIoctl, $callIoctlNew) } else { 'ioctl anchor missing' }

[System.IO.File]::WriteAllText($p, $t, (New-Object System.Text.UTF8Encoding($false)))
'len: ' + (Get-Item $p).Length
'cache calls: ' + ([regex]::Matches($t, 'HwsPatchCache\(\)')).Count
