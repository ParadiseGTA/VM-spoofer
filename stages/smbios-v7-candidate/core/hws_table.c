#include "hws_table.h"

#define HWS_MAX_PROFILE_STRING 63u
#define HWS_MAX_FIELDS 6u
#define HWS_MAX_TARGETS 4u

typedef struct HWS_SPAN { const uint8_t *Data; size_t Length; } HWS_SPAN;
typedef struct HWS_RECORD {
    const uint8_t *Table;
    size_t Start, HeaderLength, StringsStart, StringsEnd, End;
    uint16_t StringCount;
    uint8_t Type;
} HWS_RECORD;
typedef struct HWS_FIELD {
    uint8_t Offset, OriginalIndex, NewIndex;
    const char *Desired;
} HWS_FIELD;
typedef struct HWS_PLAN {
    HWS_FIELD Fields[HWS_MAX_FIELDS];
    size_t FieldCount;
    const char *Appended[HWS_MAX_TARGETS];
    uint16_t AppendCount;
    uint32_t Changed;
    int MutableOriginals;
} HWS_PLAN;
typedef struct HWS_WRITER { uint8_t *Data; size_t Used, Capacity; } HWS_WRITER;

static int HwsRangeValid(const void *p, size_t n)
{
    return n <= UINTPTR_MAX - (uintptr_t)p;
}

static int HwsOverlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t av = (uintptr_t)a, bv = (uintptr_t)b;
    if (!an || !bn) return 0;
    return av <= bv ? bv - av < an : av - bv < bn;
}

static size_t HwsProfileLength(const char *s)
{
    size_t n = 0;
    while (s[n]) ++n; /* Called only after the bounded profile validation. */
    return n;
}

static int HwsSpanEquals(HWS_SPAN a, const char *b)
{
    size_t n = HwsProfileLength(b), i;
    if (a.Length != n) return 0;
    for (i = 0; i < n; ++i) if (a.Data[i] != (uint8_t)b[i]) return 0;
    return 1;
}

static int HwsStringsEqual(const char *a, const char *b)
{
    size_t i = 0;
    while (a[i] && a[i] == b[i]) ++i;
    return a[i] == b[i];
}

static HWS_STATUS HwsValidateProfile(const HWS_PROFILE *p, uint8_t *out, size_t cap, const HWS_RESULT *result)
{
    const char *values[9];
    size_t i, n;
    values[0] = p->SystemManufacturer; values[1] = p->SystemProduct;
    values[2] = p->SystemSerial; values[3] = p->BoardManufacturer;
    values[4] = p->BoardProduct; values[5] = p->BoardSerial;
    values[6] = p->BoardVersion; values[7] = p->BiosVendor;
    values[8] = p->BiosVersion;
    for (i = 0; i < 9; ++i) {
        if (!values[i]) continue;
        for (n = 0; n <= HWS_MAX_PROFILE_STRING; ++n) {
            uint8_t c = (uint8_t)values[i][n];
            if (!c) break;
            if (c < 0x20 || c > 0x7e) return HWS_INVALID_PROFILE;
        }
        if (!n || n > HWS_MAX_PROFILE_STRING) return HWS_INVALID_PROFILE;
        if (!HwsRangeValid(values[i], n + 1) || HwsOverlap(values[i], n + 1, out, cap) ||
            HwsOverlap(values[i], n + 1, result, sizeof(*result)))
            return HWS_INVALID_PARAMETER;
    }
    return HWS_SUCCESS;
}

static HWS_STATUS HwsParseRecord(const uint8_t *in, size_t len, size_t pos, HWS_RECORD *r)
{
    size_t q, cursor, n;
    uint16_t count = 0;
    if (pos > len || len - pos < 4) return HWS_MALFORMED_TABLE;
    r->Table = in; r->Start = pos; r->Type = in[pos];
    r->HeaderLength = in[pos + 1];
    if (r->HeaderLength < 4 || r->HeaderLength > len - pos ||
        len - pos - r->HeaderLength < 2) return HWS_MALFORMED_TABLE;
    r->StringsStart = pos + r->HeaderLength;
    q = r->StringsStart;
    while (q < len - 1 && !(in[q] == 0 && in[q + 1] == 0)) ++q;
    if (q >= len - 1) return HWS_MALFORMED_TABLE;
    r->StringsEnd = q;
    r->End = q + 2;
    cursor = r->StringsStart;
    while (cursor < q) {
        if (!in[cursor]) return HWS_MALFORMED_TABLE;
        n = cursor;
        while (n < q && in[n]) ++n;
        if (++count > 255) return HWS_STRING_INDEX_LIMIT;
        cursor = n + 1;
    }
    r->StringCount = count;
    if (r->Type == 127 && (r->HeaderLength != 4 || count != 0)) return HWS_MALFORMED_TABLE;
    return HWS_SUCCESS;
}

static HWS_SPAN HwsGetString(const HWS_RECORD *r, uint16_t index)
{
    HWS_SPAN value;
    size_t p = r->StringsStart, e;
    uint16_t i;
    value.Data = NULL; value.Length = 0;
    if (!index || index > r->StringCount) return value;
    for (i = 1; i <= index; ++i) {
        e = p;
        while (e < r->StringsEnd && r->Table[e]) ++e;
        if (i == index) { value.Data = r->Table + p; value.Length = e - p; return value; }
        p = e + 1;
    }
    return value;
}

static HWS_STATUS HwsAddField(const HWS_RECORD *r, HWS_PLAN *p, uint8_t offset, const char *desired)
{
    HWS_FIELD *f;
    if (offset >= r->HeaderLength) return desired ? HWS_MISSING_FIELD : HWS_SUCCESS;
    if (p->FieldCount >= HWS_MAX_FIELDS) return HWS_INVALID_PARAMETER;
    f = &p->Fields[p->FieldCount++];
    f->Offset = offset;
    f->OriginalIndex = r->Table[r->Start + offset];
    f->NewIndex = f->OriginalIndex;
    f->Desired = desired;
    if (f->OriginalIndex > r->StringCount) return HWS_MALFORMED_TABLE;
    return HWS_SUCCESS;
}

/* Existing slots are mutable only if EVERY known reference selects the same
 * replacement. This preserves aliases used by unselected version/date fields. */
static const char *HwsMutableValue(const HWS_PLAN *p, uint16_t index)
{
    const char *value = NULL;
    size_t i;
    if (!p->MutableOriginals) return NULL;
    for (i = 0; i < p->FieldCount; ++i) {
        const HWS_FIELD *f = &p->Fields[i];
        if (f->OriginalIndex != index) continue;
        if (!f->Desired) return NULL;
        if (value && !HwsStringsEqual(value, f->Desired)) return NULL;
        value = f->Desired;
    }
    return value;
}

static HWS_STATUS HwsPlanRecord(const HWS_RECORD *r, const HWS_PROFILE *profile, HWS_PLAN *p)
{
    HWS_STATUS st;
    size_t i;
    uint16_t index;
    p->FieldCount = 0; p->AppendCount = 0; p->Changed = 0;
    p->MutableOriginals = 1;
    /* A future formatted extension may contain additional string indices.
     * Preserve every existing slot when its fields are not understood. Type2
     * permits its known trailing array of 16-bit contained-object handles. */
    if ((r->Type == 0 && r->HeaderLength > 0x1a) ||
        (r->Type == 1 && r->HeaderLength > 0x1b) ||
        (r->Type == 2 && r->HeaderLength > 0x0f &&
         r->HeaderLength != 0x0fu + 2u * r->Table[r->Start + 0x0e]))
        p->MutableOriginals = 0;
#define FIELD(offset, value) do { st = HwsAddField(r, p, offset, value); if (st != HWS_SUCCESS) return st; } while (0)
    if (r->Type == 0) {
        FIELD(4, profile->BiosVendor); FIELD(5, profile->BiosVersion); FIELD(8, NULL);
    } else if (r->Type == 1) {
        FIELD(4, profile->SystemManufacturer); FIELD(5, profile->SystemProduct);
        FIELD(6, NULL); FIELD(7, profile->SystemSerial); FIELD(0x19, NULL); FIELD(0x1a, NULL);
    } else if (r->Type == 2) {
        FIELD(4, profile->BoardManufacturer); FIELD(5, profile->BoardProduct);
        FIELD(6, profile->BoardVersion); FIELD(7, profile->BoardSerial);
        FIELD(8, NULL); FIELD(0x0a, NULL);
    }
#undef FIELD
    for (i = 0; i < p->FieldCount; ++i) {
        HWS_FIELD *f = &p->Fields[i];
        HWS_SPAN original;
        uint16_t chosen = 0, j;
        if (!f->Desired) continue;
        original = HwsGetString(r, f->OriginalIndex);
        if (f->OriginalIndex && HwsSpanEquals(original, f->Desired)) continue;
        for (index = 1; index <= r->StringCount; ++index) {
            const char *mutableValue = HwsMutableValue(p, index);
            int equal = mutableValue ? HwsStringsEqual(mutableValue, f->Desired) :
                HwsSpanEquals(HwsGetString(r, index), f->Desired);
            if (equal) { chosen = index; break; }
        }
        if (!chosen) {
            for (j = 0; j < p->AppendCount; ++j) {
                if (HwsStringsEqual(p->Appended[j], f->Desired)) {
                    chosen = (uint16_t)(r->StringCount + j + 1); break;
                }
            }
        }
        if (!chosen) {
            if (p->AppendCount >= HWS_MAX_TARGETS || r->StringCount + p->AppendCount >= 255)
                return HWS_STRING_INDEX_LIMIT;
            p->Appended[p->AppendCount++] = f->Desired;
            chosen = (uint16_t)(r->StringCount + p->AppendCount);
        }
        f->NewIndex = (uint8_t)chosen;
        ++p->Changed;
    }
    return HWS_SUCCESS;
}

static HWS_STATUS HwsEmit(HWS_WRITER *w, const uint8_t *data, size_t n)
{
    size_t i;
    if (n > SIZE_MAX - w->Used) return HWS_SIZE_OVERFLOW;
    if (n > w->Capacity - w->Used) return HWS_BUFFER_TOO_SMALL;
    if (w->Data) for (i = 0; i < n; ++i) w->Data[w->Used + i] = data[i];
    w->Used += n;
    return HWS_SUCCESS;
}

static HWS_STATUS HwsEmitRecord(const HWS_RECORD *r, const HWS_PLAN *p, HWS_WRITER *w)
{
    static const uint8_t zeros[2] = {0, 0};
    HWS_STATUS st;
    size_t start = w->Used, i;
    uint16_t index;
    st = HwsEmit(w, r->Table + r->Start, r->HeaderLength);
    if (st != HWS_SUCCESS) return st;
    if (w->Data) for (i = 0; i < p->FieldCount; ++i)
        w->Data[start + p->Fields[i].Offset] = p->Fields[i].NewIndex;
    for (index = 1; index <= r->StringCount; ++index) {
        const char *replacement = HwsMutableValue(p, index);
        HWS_SPAN span = HwsGetString(r, index);
        if (replacement) { span.Data = (const uint8_t *)replacement; span.Length = HwsProfileLength(replacement); }
        st = HwsEmit(w, span.Data, span.Length);
        if (st != HWS_SUCCESS) return st;
        st = HwsEmit(w, zeros, 1);
        if (st != HWS_SUCCESS) return st;
    }
    for (index = 0; index < p->AppendCount; ++index) {
        st = HwsEmit(w, (const uint8_t *)p->Appended[index], HwsProfileLength(p->Appended[index]));
        if (st != HWS_SUCCESS) return st;
        st = HwsEmit(w, zeros, 1);
        if (st != HWS_SUCCESS) return st;
    }
    return HwsEmit(w, zeros, r->StringCount + p->AppendCount ? 1 : 2);
}

static HWS_STATUS HwsPass(const uint8_t *in, size_t len, HWS_WRITER *writer,
                          const HWS_PROFILE *profile, HWS_RESULT *result)
{
    size_t pos = 0, i;
    uint8_t seen = 0, required = 0;
    HWS_STATUS st;
    HWS_RECORD record;
    HWS_PLAN plan;
    if (profile->BiosVendor || profile->BiosVersion) required |= 1;
    if (profile->SystemManufacturer || profile->SystemProduct || profile->SystemSerial) required |= 2;
    if (profile->BoardManufacturer || profile->BoardProduct || profile->BoardSerial || profile->BoardVersion) required |= 4;
    while (pos < len) {
        size_t recordStart = writer->Used, recordSize;
        st = HwsParseRecord(in, len, pos, &record);
        if (st != HWS_SUCCESS) return st;
        if (record.Type < 3) seen |= (uint8_t)(1u << record.Type);
        st = HwsPlanRecord(&record, profile, &plan);
        if (st != HWS_SUCCESS) return st;
        st = HwsEmitRecord(&record, &plan, writer);
        if (st != HWS_SUCCESS) return st;
        if (result->StructuresSeen == UINT32_MAX) return HWS_SIZE_OVERFLOW;
        ++result->StructuresSeen;
        recordSize = writer->Used - recordStart;
        if (recordSize > result->MaxStructureSize) result->MaxStructureSize = recordSize;
        if (plan.Changed) {
            if (result->StructuresChanged == UINT32_MAX || plan.Changed > UINT32_MAX - result->FieldsChanged)
                return HWS_SIZE_OVERFLOW;
            ++result->StructuresChanged; result->FieldsChanged += plan.Changed;
        }
        pos = record.End;
        if (record.Type == 127) {
            result->HasEndMarker = 1;
            for (i = pos; i < len; ++i) if (in[i]) return HWS_MALFORMED_TABLE;
            break;
        }
    }
    if ((seen & required) != required) return HWS_MISSING_STRUCTURE;
    result->InputConsumed = pos;
    result->OutputLength = writer->Used;
    return HWS_SUCCESS;
}

HWS_STATUS HwsTransformTable(const uint8_t *input, size_t input_length,
                            uint8_t *output, size_t output_capacity,
                            const HWS_PROFILE *profile, HWS_RESULT *result)
{
    HWS_PROFILE local;
    HWS_RESULT measured = {HWS_SUCCESS, 0, 0, 0, 0, 0, 0, 0};
    HWS_RESULT written = {HWS_SUCCESS, 0, 0, 0, 0, 0, 0, 0};
    HWS_WRITER writer;
    HWS_STATUS status;
    if (!result) return HWS_INVALID_PARAMETER;
    /* A result that aliases input cannot receive even a failure status safely. */
    if (!HwsRangeValid(result, sizeof(*result)) ||
        HwsOverlap(result, sizeof(*result), input, input_length) ||
        HwsOverlap(result, sizeof(*result), output, output_capacity) ||
        HwsOverlap(result, sizeof(*result), profile, profile ? sizeof(*profile) : 0)) return HWS_INVALID_PARAMETER;
    if (!input || !input_length || !output || !profile ||
        !HwsRangeValid(input, input_length) || !HwsRangeValid(output, output_capacity) ||
        HwsOverlap(input, input_length, output, output_capacity)) {
        *result = measured; result->Status = HWS_INVALID_PARAMETER;
        return result->Status;
    }
    local = *profile;
    status = HwsValidateProfile(&local, output, output_capacity, result);
    if (status == HWS_INVALID_PARAMETER) return status; /* Invalid alias: leave that storage untouched. */
    *result = measured;
    if (status != HWS_SUCCESS) { result->Status = status; return status; }
    writer.Data = NULL; writer.Used = 0; writer.Capacity = SIZE_MAX;
    status = HwsPass(input, input_length, &writer, &local, &measured);
    if (status == HWS_SUCCESS && measured.OutputLength > output_capacity) status = HWS_BUFFER_TOO_SMALL;
    if (status != HWS_SUCCESS) { result->Status = status; return status; }
    writer.Data = output; writer.Used = 0; writer.Capacity = output_capacity;
    status = HwsPass(input, input_length, &writer, &local, &written);
    if (status != HWS_SUCCESS) { result->Status = status; return status; }
    *result = written;
    result->Status = HWS_SUCCESS;
    return HWS_SUCCESS;
}
