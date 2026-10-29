#ifndef HWS_MIRROR_H
#define HWS_MIRROR_H

#include <stddef.h>
#include <stdint.h>
#include "hws_table.h"

#define HWS_MIRROR_SUCCESS ((uint32_t)0)
#define HWS_MIRROR_INVALID_PARAMETER ((uint32_t)0xc000000du)
#define HWS_MIRROR_INVALID_HANDLE ((uint32_t)0xc0000008u)
#define HWS_MIRROR_DATA_ERROR ((uint32_t)0xc000003eu)
#define HWS_MIRROR_CREATED ((uint32_t)1)
#define HWS_MIRROR_OPENED ((uint32_t)2)
#define HWS_MIRROR_VALUE_COUNT 9u
#define HWS_MIRROR_STRING_CAPACITY 64u

typedef struct HWS_MIRROR_OPS {
    /* OpenBios owns path policy: open the existing BIOS leaf, otherwise open
     * the existing parent and create ONLY the volatile BIOS child. It must not
     * recursively create parents or silently create a persistent child. On
     * success supply one handle and REG_CREATED_NEW_KEY(1)/OPENED_EXISTING(2).
     * Any non-NULL returned handle is closed once, even on an OpenBios error. */
    uint32_t (*OpenBios)(void *context, void **handle, uint32_t *disposition);
    uint32_t (*SetString)(void *context, void *handle, const char *name, const char *value);
    /* QueryString validates the actual REG_SZ kind and UTF-16 byte layout and
     * translates bounded ASCII. On success bytes_including_nul is the exact
     * ASCII byte count including its final NUL, no silent truncation. A wrong
     * registry kind or insufficient capacity must return the real failure. */
    uint32_t (*QueryString)(void *context, void *handle, const char *name,
                            char *value, size_t capacity, size_t *bytes_including_nul);
    uint32_t (*Close)(void *context, void *handle);
} HWS_MIRROR_OPS;

typedef struct HWS_MIRROR_RESULT {
    uint32_t Status;
    uint32_t Disposition;
    uint32_t ValuesWritten;
    uint32_t ValuesVerified;
} HWS_MIRROR_RESULT;

/* Validate/snapshot every profile value before opening the key. Then set and
 * immediately read back each of nine fixed names, stopping at the first
 * failure. Partial successful writes are NOT rolled back. Counts describe
 * successful Set callbacks and exact successful readbacks, not atomicity.
 * Original NTSTATUS failures are preserved; malformed successful callbacks or
 * unequal readbacks return DATA_ERROR. A close failure wins only if no earlier
 * failure exists. The result/profile/ops storage must be distinct and valid.
 * Actual kernel registry lifetime/volatility policy remains the OpenBios
 * adapter's responsibility and requires its own tests and guest validation.
 */
uint32_t HwsWriteMirror(const HWS_PROFILE *profile, const HWS_MIRROR_OPS *ops,
                       void *context, HWS_MIRROR_RESULT *result);

#endif
