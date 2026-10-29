#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "../hws_anchor.h"
#include "../hws_status.h"

static unsigned checks;
_Static_assert(sizeof(HWS_STATUS_PACKET)==80,"status ABI must contain twenty DWORDs");
_Static_assert((HWS_STATUS_IOCTL>>16)==HWS_DEVICE_TYPE,"IOCTL device type must match");
_Static_assert(((HWS_STATUS_IOCTL>>14)&3)==1,"status IOCTL requires read access");
#define CHECK(v) do { ++checks; if (!(v)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#v); return 1; } } while(0)
static const uint8_t eps[31] = {0x5F,0x53,0x4D,0x5F,0x07,0x1F,0x02,0x07,0x73,0,0,0,0,0,0,0,0x5F,0x44,0x4D,0x49,0x5F,0xBC,0x76,0x26,0x10,0,0x0E,0,0xF2,0,0};
static void checksum(uint8_t* p) {
    unsigned i;uint8_t sum=0;p[21]=0;for(i=16;i<31;++i)sum=(uint8_t)(sum+p[i]);p[21]=(uint8_t)(0-sum);
    sum=0;p[4]=0;for(i=0;i<p[5];++i)sum=(uint8_t)(sum+p[i]);p[4]=(uint8_t)(0-sum);
}
static void reset(uint8_t* p) { memset(p,0,0x10000);memcpy(p+0x3000,eps,31); }
int main(void) {
    uint8_t* allocation=(uint8_t*)VirtualAlloc(NULL,0x12000,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    uint8_t* p;
    DWORD old;
    HWS_ANCHOR a;
    unsigned i;
    CHECK(allocation != NULL);
    CHECK(VirtualProtect(allocation,0x1000,PAGE_NOACCESS,&old));
    CHECK(VirtualProtect(allocation+0x11000,0x1000,PAGE_NOACCESS,&old));
    p=allocation+0x1000;
    reset(p);CHECK(HwsFindAnchor(p,0x10000,&a)==0);
    CHECK(a.Address==0xE0010 && a.Length==9846 && a.StructureCount==242 && a.MaximumStructureSize==115 && a.EntryOffset==0x3000);
    memset(p,0,0x10000);memcpy(p+0x3000,"_32_",4);CHECK(HwsFindAnchor(p,0x10000,&a)==1);
    CHECK(a.Address==0 && a.Length==0);
    reset(p);p[0x3004]^=1;CHECK(HwsFindAnchor(p,0x10000,&a)==2);
    reset(p);p[0x3015]^=1;p[0x3004]^=1;CHECK(HwsFindAnchor(p,0x10000,&a)==2);
    reset(p);p[0x3005]=30;CHECK(HwsFindAnchor(p,0x10000,&a)==2);
    memset(p,0,0x10000);memcpy(p+0x3001,eps,31);CHECK(HwsFindAnchor(p,0x10000,&a)==1);
    reset(p);p[0x3018]=0;p[0x3019]=0;p[0x301A]=0x20;checksum(p+0x3000);CHECK(HwsFindAnchor(p,0x10000,&a)==2);
    reset(p);p[0x3018]=0xF0;p[0x3019]=0xFF;p[0x301A]=0x0F;checksum(p+0x3000);CHECK(HwsFindAnchor(p,0x10000,&a)==2);
    reset(p);p[0x301C]=0;checksum(p+0x3000);CHECK(HwsFindAnchor(p,0x10000,&a)==2);
    reset(p);p[0x301C]=0xFF;p[0x301D]=0xFF;checksum(p+0x3000);CHECK(HwsFindAnchor(p,0x10000,&a)==2);
    reset(p);p[0x3008]=0;checksum(p+0x3000);CHECK(HwsFindAnchor(p,0x10000,&a)==2);
    reset(p);memcpy(p+0x4000,eps,31);CHECK(HwsFindAnchor(p,0x10000,&a)==0 && a.EntryOffset==0x3000);
    reset(p);memcpy(p+0x4000,eps,31);p[0x4019]=0x10;checksum(p+0x4000);CHECK(HwsFindAnchor(p,0x10000,&a)==3);
    memset(p,0,0x10000);memcpy(p+0xFFE0,eps,31);CHECK(HwsFindAnchor(p,0x10000,&a)==0 && a.EntryOffset==0xFFE0);
    p[0xFFE5]=64;CHECK(HwsFindAnchor(p,0x10000,&a)==2);
    memset(p,0,0x10000);memcpy(p+0x3000,"_SM3_",5);CHECK(HwsFindAnchor(p,0x10000,&a)==1);
    for(i=0;i<31;++i)CHECK(HwsFindAnchor(allocation+0x11000-i,i,&a)==2);
    CHECK(HwsFindAnchor(NULL,0x10000,&a)==2);
    CHECK(HwsFindAnchor(p,0x10000,NULL)==2);
    for(i=0;i<31;++i) {
        unsigned bit;
        for(bit=0;bit<8;++bit) {
            int status;reset(p);p[0x3000+i]^=(uint8_t)(1u<<bit);memset(&a,0xAA,sizeof(a));
            status=HwsFindAnchor(p,0x10000,&a);
            CHECK(status==1 || status==2);
            CHECK(a.Address==0 && a.Length==0 && a.StructureCount==0);
        }
    }
    CHECK(VirtualFree(allocation,0,MEM_RELEASE));
    printf("ANCHOR RESULT: %u checks, zero failures; historical EPS and 248 checksum/signature mutations, guard pages.\n",checks);
    return 0;
}
