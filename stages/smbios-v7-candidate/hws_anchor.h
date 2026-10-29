#ifndef HWS_ANCHOR_H
#define HWS_ANCHOR_H
#include <stddef.h>
#include <stdint.h>

typedef struct HWS_ANCHOR {
    uint32_t Address;
    uint32_t Length;
    uint32_t StructureCount;
    uint32_t MaximumStructureSize;
    uint32_t EntryOffset;
} HWS_ANCHOR;

/* 0 found, 1 absent, 2 corrupt/unsupported EPS, 3 ambiguous valid EPS. */
static int HwsFindAnchor(const uint8_t* p, size_t length, HWS_ANCHOR* out)
{
    size_t n, i;
    int seen = 0, found = 0;
    HWS_ANCHOR a = {0};
    if (!p || !out || length < 31) return 2;
    *out = a;
    for (n = 0; n <= length - 31; n += 16) {
        uint8_t sum = 0;
        size_t epsLength;
        HWS_ANCHOR candidate;
        if (!(p[n]=='_' && p[n+1]=='S' && p[n+2]=='M' && p[n+3]=='_')) continue;
        seen = 1;
        epsLength = p[n+5];
        if (epsLength < 31 || epsLength > length-n || epsLength > 64) continue;
        for (i=0; i<epsLength; ++i) sum = (uint8_t)(sum + p[n+i]);
        if (sum != 0) continue;
        if (!(p[n+16]=='_' && p[n+17]=='D' && p[n+18]=='M' && p[n+19]=='I' && p[n+20]=='_')) continue;
        for (sum=0,i=16; i<31; ++i) sum = (uint8_t)(sum + p[n+i]);
        if (sum != 0) continue;
        candidate.Address = (uint32_t)p[n+24] | ((uint32_t)p[n+25]<<8) | ((uint32_t)p[n+26]<<16) | ((uint32_t)p[n+27]<<24);
        candidate.Length = (uint32_t)p[n+22] | ((uint32_t)p[n+23]<<8);
        candidate.StructureCount = (uint32_t)p[n+28] | ((uint32_t)p[n+29]<<8);
        candidate.MaximumStructureSize = (uint32_t)p[n+8] | ((uint32_t)p[n+9]<<8);
        candidate.EntryOffset = (uint32_t)n;
        /* This replay supports only the tested below-1MiB BIOS layout. */
        if (candidate.Address < 0x000C0000u || candidate.Address >= 0x00100000u ||
            candidate.Length < 6 || candidate.Length > 0x00100000u-candidate.Address ||
            candidate.StructureCount == 0 || candidate.StructureCount > candidate.Length/6 ||
            candidate.MaximumStructureSize < 6 || candidate.MaximumStructureSize > candidate.Length) continue;
        if (found && (a.Address != candidate.Address || a.Length != candidate.Length ||
            a.StructureCount != candidate.StructureCount || a.MaximumStructureSize != candidate.MaximumStructureSize)) return 3;
        if (!found) a = candidate;
        found = 1;
    }
    if (found) { *out = a; return 0; }
    return seen ? 2 : 1;
}
#endif
