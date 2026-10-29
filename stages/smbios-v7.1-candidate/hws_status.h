#ifndef HWS_STATUS_H
#define HWS_STATUS_H
#include <stdint.h>
#define HWS_API_VERSION 1u
#define HWS_BUILD_ID 7002u
#define HWS_DEVICE_TYPE 0x8010u
#define HWS_STATUS_IOCTL 0x80106004u
#define HWS_LEGACY_REPATCH_IOCTL 0x80102000u
typedef struct HWS_STATUS_PACKET {
    uint32_t Size;
    uint32_t ApiVersion;
    uint32_t BuildId;
    uint32_t ConfigFlags;
    uint32_t ConfigStatus;
    uint32_t FirmwareStatus;
    uint32_t CacheStatus;
    uint32_t BiosKeyStatus;
    uint32_t FirmwareStructuresChanged;
    uint32_t FirmwareFieldsChanged;
    uint32_t CacheStructuresChanged;
    uint32_t CacheFieldsChanged;
    uint32_t BiosValuesWritten;
    uint32_t FirmwareInputLength;
    uint32_t FirmwareOutputLength;
    uint32_t CacheWriteStatus;
    uint32_t CacheInputLength;
    uint32_t CacheOutputLength;
    uint32_t AnchorKind;
    uint32_t BiosKeyDisposition;
} HWS_STATUS_PACKET;
#endif
