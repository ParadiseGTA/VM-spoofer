#include "hws_mirror.h"

static int HwsMirrorNtSuccess(uint32_t status)
{
    return (status & 0x80000000u) == 0;
}

uint32_t HwsWriteMirror(const HWS_PROFILE *profile, const HWS_MIRROR_OPS *ops,
                       void *context, HWS_MIRROR_RESULT *result)
{
    static const char *const names[HWS_MIRROR_VALUE_COUNT] = {
        "SystemManufacturer", "SystemProductName", "SystemSerialNumber",
        "BaseBoardManufacturer", "BaseBoardProduct", "BaseBoardSerialNumber",
        "BaseBoardVersion", "BIOSVendor", "BIOSVersion"
    };
    const char *values[HWS_MIRROR_VALUE_COUNT];
    char snapshot[HWS_MIRROR_VALUE_COUNT][HWS_MIRROR_STRING_CAPACITY];
    size_t lengths[HWS_MIRROR_VALUE_COUNT];
    char actual[HWS_MIRROR_STRING_CAPACITY];
    size_t i, j, got;
    void *handle = NULL;
    uint32_t status = HWS_MIRROR_SUCCESS, close_status;
    if (!result) return HWS_MIRROR_INVALID_PARAMETER;
    result->Status = HWS_MIRROR_INVALID_PARAMETER;
    result->Disposition = 0;
    result->ValuesWritten = 0;
    result->ValuesVerified = 0;
    if (!profile || !ops || !ops->OpenBios || !ops->SetString ||
        !ops->QueryString || !ops->Close) return result->Status;
    values[0] = profile->SystemManufacturer;
    values[1] = profile->SystemProduct;
    values[2] = profile->SystemSerial;
    values[3] = profile->BoardManufacturer;
    values[4] = profile->BoardProduct;
    values[5] = profile->BoardSerial;
    values[6] = profile->BoardVersion;
    values[7] = profile->BiosVendor;
    values[8] = profile->BiosVersion;
    for (i = 0; i < HWS_MIRROR_VALUE_COUNT; ++i) {
        if (!values[i]) return result->Status;
        for (j = 0; j < HWS_MIRROR_STRING_CAPACITY; ++j) {
            unsigned char c = (unsigned char)values[i][j];
            snapshot[i][j] = (char)c;
            if (!c) break;
            if (c < 0x20 || c > 0x7e) return result->Status;
        }
        if (!j || j == HWS_MIRROR_STRING_CAPACITY) return result->Status;
        lengths[i] = j + 1;
    }
    status = ops->OpenBios(context, &handle, &result->Disposition);
    if (HwsMirrorNtSuccess(status)) {
        if (!handle) status = HWS_MIRROR_INVALID_HANDLE;
        else if (result->Disposition != HWS_MIRROR_CREATED && result->Disposition != HWS_MIRROR_OPENED)
            status = HWS_MIRROR_DATA_ERROR;
    }
    if (HwsMirrorNtSuccess(status)) {
        for (i = 0; i < HWS_MIRROR_VALUE_COUNT; ++i) {
            status = ops->SetString(context, handle, names[i], snapshot[i]);
            if (!HwsMirrorNtSuccess(status)) break;
            ++result->ValuesWritten;
            /* Poison unread bytes: claiming a length without actually returning
             * the full terminated value cannot accidentally compare as equal. */
            for (j = 0; j < sizeof(actual); ++j) actual[j] = 0x19;
            got = 0;
            status = ops->QueryString(context, handle, names[i], actual, sizeof(actual), &got);
            if (!HwsMirrorNtSuccess(status)) break;
            if (got != lengths[i] || got > sizeof(actual)) {
                status = HWS_MIRROR_DATA_ERROR;
                break;
            }
            for (j = 0; j < got; ++j) {
                if (actual[j] != snapshot[i][j]) break;
            }
            if (j != got) { status = HWS_MIRROR_DATA_ERROR; break; }
            ++result->ValuesVerified;
        }
    }
    if (handle) {
        close_status = ops->Close(context, handle);
        if (HwsMirrorNtSuccess(status) && !HwsMirrorNtSuccess(close_status)) status = close_status;
    }
    result->Status = status;
    return status;
}
