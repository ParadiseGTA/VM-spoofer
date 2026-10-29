#ifndef HWS_TABLE_H
#define HWS_TABLE_H

#include <stddef.h>
#include <stdint.h>

typedef enum HWS_STATUS {
    HWS_SUCCESS = 0,
    HWS_INVALID_PARAMETER = 1,
    HWS_INVALID_PROFILE = 2,
    HWS_MALFORMED_TABLE = 3,
    HWS_BUFFER_TOO_SMALL = 4,
    HWS_STRING_INDEX_LIMIT = 5,
    HWS_MISSING_FIELD = 6,
    HWS_MISSING_STRUCTURE = 7,
    HWS_SIZE_OVERFLOW = 8
} HWS_STATUS;

typedef struct HWS_PROFILE {
    const char *SystemManufacturer;
    const char *SystemProduct;
    const char *SystemSerial;
    const char *BoardManufacturer;
    const char *BoardProduct;
    const char *BoardSerial;
    const char *BoardVersion;
    const char *BiosVendor;
    const char *BiosVersion;
} HWS_PROFILE;

typedef struct HWS_RESULT {
    HWS_STATUS Status;
    size_t InputConsumed;
    size_t OutputLength;
    uint32_t StructuresChanged;
    uint32_t FieldsChanged;
    uint32_t StructuresSeen; /* Includes Type127, when present. */
    size_t MaxStructureSize; /* Largest transformed record incl double NUL. */
    int HasEndMarker;
} HWS_RESULT;

/*
 * Pure, allocation-free transformation. No input byte is ever modified.
 * Output is also unchanged on every reported error: a complete validation /
 * sizing pass precedes the write pass. OutputLength and counters are zero on
 * error. The caller may commit only when the returned status is HWS_SUCCESS.
 *
 * Length/capacity are exact logical ranges, never page-rounded mapping sizes.
 * Input and output must be disjoint; result must not alias either range or the
 * profile object or its replacement strings. Profile strings may be NULL (preserve that field), otherwise
 * they must be readable NUL-terminated ASCII strings of 1..63 bytes and may not
 * alias output. Existing input strings have no artificial 128-byte limit.
 *
 * A table ends at Type127 (which must have its complete empty string set),
 * followed only by zero padding, OR exactly after a complete ordinary record.
 * Padding without Type127 is not inferred. A requested field missing from a
 * short formatted header, a missing requested structure, invalid string index,
 * malformed late record or capacity failure rejects the entire transformation.
 *
 * Original string indices are retained whenever possible. Shared indices are
 * split when selected fields require different values. Known non-selected
 * string fields (release date, system version/SKU/family, board asset/location)
 * and all other structure types are preserved.
 * Input/profile storage must remain stable throughout the call. InputConsumed
 * stops just after Type127 when zero padding follows. StructuresSeen includes
 * that Type127; MaxStructureSize measures the transformed formatted+strings
 * record size, and HasEndMarker reports its presence for caller EPS checks.
 */
HWS_STATUS HwsTransformTable(const uint8_t *input, size_t input_length,
                            uint8_t *output, size_t output_capacity,
                            const HWS_PROFILE *profile, HWS_RESULT *result);

#endif
