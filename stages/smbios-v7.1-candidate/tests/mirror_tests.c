#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include "../core/hws_mirror.h"

#define ACCESS_DENIED ((uint32_t)0xc0000022u)
#define NAME_NOT_FOUND ((uint32_t)0xc0000034u)
#define PATH_NOT_FOUND ((uint32_t)0xc000003au)
#define TYPE_MISMATCH ((uint32_t)0xc0000024u)
#define BUFFER_TOO_SMALL ((uint32_t)0xc0000023u)
#define BUFFER_OVERFLOW ((uint32_t)0x80000005u)
#define INSUFFICIENT_RESOURCES ((uint32_t)0xc000009au)

static unsigned Checks, Failures;
#define CHECK(x) do { ++Checks; if (!(x)) { ++Failures; printf("FAIL %d: %s\n",__LINE__,#x); } } while (0)
static const char *const Names[9] = {
    "SystemManufacturer","SystemProductName","SystemSerialNumber","BaseBoardManufacturer",
    "BaseBoardProduct","BaseBoardSerialNumber","BaseBoardVersion","BIOSVendor","BIOSVersion"
};
static const char *const Values[9] = {
    "MSI","MS-7C91","SYS7TEST0001","Micro-Star International Co., Ltd.",
    "MAG B550 TOMAHAWK (MS-7C91)","BOARD7TEST01","1.0","American Megatrends International, LLC.","A.90"
};
static const HWS_PROFILE Profile = {
    "MSI","MS-7C91","SYS7TEST0001","Micro-Star International Co., Ltd.",
    "MAG B550 TOMAHAWK (MS-7C91)","BOARD7TEST01","1.0","American Megatrends International, LLC.","A.90"
};

typedef struct MOCK {
    uint32_t OpenStatus, CloseStatus, SetStatus, QueryStatus, Disposition;
    int SetFailAt, QueryFailAt, MismatchAt, LengthMode, ReturnNull, ErrorHandle;
    unsigned Opens, Sets, Queries, Closes;
    char Stored[9][64];
    const char *Expected[9];
    char Calls[64]; unsigned CallLength;
    char *MutateAtOpen;
} MOCK;

static void call(MOCK *m,char c)
{
    CHECK(m->CallLength<sizeof(m->Calls));
    if(m->CallLength<sizeof(m->Calls))m->Calls[m->CallLength++]=c;
}
static uint32_t mock_open(void *context,void **handle,uint32_t *disposition)
{
    MOCK *m=(MOCK*)context;++m->Opens;call(m,'O');
    *disposition=m->Disposition;
    *handle=(!m->ReturnNull && (!(m->OpenStatus&0x80000000u)||m->ErrorHandle))?m:NULL;
    if(m->MutateAtOpen)memcpy(m->MutateAtOpen,"CHANGED",8);
    return m->OpenStatus;
}
static uint32_t mock_set(void *context,void *handle,const char *name,const char *value)
{
    MOCK *m=(MOCK*)context;unsigned index=m->Sets++;
    call(m,'S');CHECK(handle==m);CHECK(index<9);
    if(index>=9)return ACCESS_DENIED;
    CHECK(!strcmp(name,Names[index]));CHECK(!strcmp(value,m->Expected[index]));
    if((int)index==m->SetFailAt)return m->SetStatus;
    CHECK(strlen(value)<64);memcpy(m->Stored[index],value,strlen(value)+1);return 0;
}
static uint32_t mock_query(void *context,void *handle,const char *name,char *value,size_t capacity,size_t *bytes)
{
    MOCK *m=(MOCK*)context;unsigned index=m->Queries++;size_t n;
    call(m,'Q');CHECK(handle==m);CHECK(index<9);CHECK(capacity==64);
    if(index>=9)return TYPE_MISMATCH;
    CHECK(!strcmp(name,Names[index]));
    if((int)index==m->QueryFailAt)return m->QueryStatus;
    n=strlen(m->Stored[index])+1;CHECK(n<=capacity);
    if((int)index==m->MismatchAt&&m->LengthMode==6){*bytes=n;return 0;}
    memcpy(value,m->Stored[index],n);*bytes=n;
    if((int)index==m->MismatchAt){
        switch(m->LengthMode){
        case 0:value[0]='!';break;
        case 1:*bytes=n-1;break;
        case 2:*bytes=capacity+1;break;
        case 3:*bytes=0;break;
        case 4:value[n-1]='!';break;
        case 5:value[0]=0;break;
        case 7:((unsigned char*)value)[0]=0xff;break;
        case 8:*bytes=SIZE_MAX;break;
        default:break;
        }
    }
    return 0;
}
static uint32_t mock_close(void *context,void *handle)
{
    MOCK *m=(MOCK*)context;++m->Closes;call(m,'C');CHECK(handle==m);return m->CloseStatus;
}
static const HWS_MIRROR_OPS Ops={mock_open,mock_set,mock_query,mock_close};
static MOCK fresh(void)
{
    MOCK m;size_t i;memset(&m,0,sizeof(m));m.SetFailAt=-1;m.QueryFailAt=-1;m.MismatchAt=-1;
    for(i=0;i<9;++i)m.Expected[i]=Values[i];
    m.Disposition=HWS_MIRROR_OPENED;m.SetStatus=ACCESS_DENIED;m.QueryStatus=TYPE_MISMATCH;return m;
}
static HWS_MIRROR_RESULT run(MOCK *m,const HWS_PROFILE *p,uint32_t status,uint32_t written,uint32_t verified)
{
    HWS_MIRROR_RESULT r;uint32_t got;memset(&r,0xcd,sizeof(r));
    got=HwsWriteMirror(p,&Ops,m,&r);CHECK(got==status);CHECK(r.Status==status);
    CHECK(r.ValuesWritten==written);CHECK(r.ValuesVerified==verified);return r;
}
static void open_tests(void)
{
    const uint32_t errors[]={NAME_NOT_FOUND,PATH_NOT_FOUND,ACCESS_DENIED,INSUFFICIENT_RESOURCES};size_t i;
    puts("mirror: open/create failures cannot reach any value writes");
    for(i=0;i<sizeof(errors)/sizeof(errors[0]);++i){MOCK m=fresh();m.OpenStatus=errors[i];run(&m,&Profile,errors[i],0,0);CHECK(m.Opens==1);CHECK(!m.Sets&&!m.Queries&&!m.Closes);CHECK(m.CallLength==1&&m.Calls[0]=='O');}
    {MOCK m=fresh();m.OpenStatus=NAME_NOT_FOUND;m.ErrorHandle=1;m.CloseStatus=ACCESS_DENIED;run(&m,&Profile,NAME_NOT_FOUND,0,0);CHECK(m.Closes==1);CHECK(!m.Sets&&!m.Queries);}
    {MOCK m=fresh();m.ReturnNull=1;run(&m,&Profile,HWS_MIRROR_INVALID_HANDLE,0,0);CHECK(!m.Closes&&!m.Sets);}
    {MOCK m=fresh();m.Disposition=0;run(&m,&Profile,HWS_MIRROR_DATA_ERROR,0,0);CHECK(m.Closes==1);CHECK(!m.Sets&&!m.Queries);}
    {MOCK m=fresh();m.Disposition=99;run(&m,&Profile,HWS_MIRROR_DATA_ERROR,0,0);CHECK(m.Closes==1);}
}
static void success_tests(void)
{
    unsigned kind,i;
    puts("mirror: exact nine-name mapping, created/opened dispositions and readback order");
    for(kind=1;kind<=2;++kind){MOCK m=fresh();HWS_MIRROR_RESULT r;m.Disposition=kind;r=run(&m,&Profile,0,9,9);CHECK(r.Disposition==kind);CHECK(m.Opens==1&&m.Closes==1&&m.Sets==9&&m.Queries==9);CHECK(m.CallLength==20);CHECK(m.Calls[0]=='O'&&m.Calls[19]=='C');for(i=0;i<9;++i){CHECK(m.Calls[1+2*i]=='S');CHECK(m.Calls[2+2*i]=='Q');}}
    {MOCK m=fresh();m.OpenStatus=0x40000000u;run(&m,&Profile,0,9,9);CHECK(m.Closes==1);}
    {MOCK m=fresh();HWS_PROFILE p=Profile;char mutable[64];memcpy(mutable,"MSI",4);p.SystemManufacturer=mutable;m.MutateAtOpen=mutable;run(&m,&p,0,9,9);CHECK(!strcmp(mutable,"CHANGED"));CHECK(!strcmp(m.Stored[0],"MSI"));}
    {MOCK m=fresh();HWS_PROFILE p=Profile;char boundary[64];memset(boundary,'A',63);boundary[63]=0;p.BiosVersion=boundary;m.Expected[8]=boundary;run(&m,&p,0,9,9);CHECK(strlen(m.Stored[8])==63);}
}
static void mid_failure_tests(void)
{
    unsigned i,j;
    puts("mirror: every mid-set/read failure preserves counts, first failure and exactly one close");
    for(i=0;i<9;++i){MOCK m=fresh();m.SetFailAt=(int)i;run(&m,&Profile,ACCESS_DENIED,i,i);CHECK(m.Sets==i+1&&m.Queries==i&&m.Closes==1);}
    for(i=0;i<9;++i){MOCK m=fresh();m.QueryFailAt=(int)i;run(&m,&Profile,TYPE_MISMATCH,i+1,i);CHECK(m.Sets==i+1&&m.Queries==i+1&&m.Closes==1);}
    for(i=0;i<9;++i)for(j=0;j<9;++j){MOCK m=fresh();m.MismatchAt=(int)i;m.LengthMode=(int)j;run(&m,&Profile,HWS_MIRROR_DATA_ERROR,i+1,i);CHECK(m.Sets==i+1&&m.Queries==i+1&&m.Closes==1);}
    {MOCK m=fresh();m.QueryFailAt=3;m.QueryStatus=BUFFER_TOO_SMALL;run(&m,&Profile,BUFFER_TOO_SMALL,4,3);CHECK(m.Closes==1);}
    {MOCK m=fresh();m.QueryFailAt=3;m.QueryStatus=BUFFER_OVERFLOW;run(&m,&Profile,BUFFER_OVERFLOW,4,3);CHECK(m.Closes==1);}
    {MOCK m=fresh();m.CloseStatus=ACCESS_DENIED;run(&m,&Profile,ACCESS_DENIED,9,9);CHECK(m.Closes==1);}
    {MOCK m=fresh();m.SetFailAt=4;m.SetStatus=INSUFFICIENT_RESOURCES;m.CloseStatus=ACCESS_DENIED;run(&m,&Profile,INSUFFICIENT_RESOURCES,4,4);CHECK(m.Closes==1);}
    {MOCK m=fresh();m.QueryFailAt=7;m.QueryStatus=TYPE_MISMATCH;m.CloseStatus=ACCESS_DENIED;run(&m,&Profile,TYPE_MISMATCH,8,7);CHECK(m.Closes==1);}
}
static void invalid_profile_tests(void)
{
    HWS_PROFILE p;MOCK m;HWS_MIRROR_OPS ops;HWS_MIRROR_RESULT result;char over[65];
    puts("mirror: entire profile validated before any open/write");
    p=Profile;p.BiosVersion=NULL;m=fresh();run(&m,&p,HWS_MIRROR_INVALID_PARAMETER,0,0);CHECK(!m.Opens&&!m.Closes);
    p=Profile;p.BoardProduct="";m=fresh();run(&m,&p,HWS_MIRROR_INVALID_PARAMETER,0,0);CHECK(!m.Opens);
    memset(over,'A',64);over[64]=0;p=Profile;p.SystemSerial=over;m=fresh();run(&m,&p,HWS_MIRROR_INVALID_PARAMETER,0,0);CHECK(!m.Opens);
    p=Profile;p.BiosVersion="BAD\nVALUE";m=fresh();run(&m,&p,HWS_MIRROR_INVALID_PARAMETER,0,0);CHECK(!m.Opens);
    p=Profile;p.BiosVersion="BAD\xff";m=fresh();run(&m,&p,HWS_MIRROR_INVALID_PARAMETER,0,0);CHECK(!m.Opens);
    m=fresh();run(&m,NULL,HWS_MIRROR_INVALID_PARAMETER,0,0);CHECK(!m.Opens);
    ops=Ops;ops.QueryString=NULL;m=fresh();CHECK(HwsWriteMirror(&Profile,&ops,&m,&result)==HWS_MIRROR_INVALID_PARAMETER);CHECK(!m.Opens);
    m=fresh();CHECK(HwsWriteMirror(&Profile,&Ops,&m,NULL)==HWS_MIRROR_INVALID_PARAMETER);CHECK(!m.Opens);
    m=fresh();CHECK(HwsWriteMirror(&Profile,NULL,&m,&result)==HWS_MIRROR_INVALID_PARAMETER);CHECK(!m.Opens);
    {char *unterminated=(char*)malloc(64);CHECK(unterminated!=NULL);if(unterminated){memset(unterminated,'A',64);p=Profile;p.BiosVersion=unterminated;m=fresh();run(&m,&p,HWS_MIRROR_INVALID_PARAMETER,0,0);CHECK(!m.Opens);free(unterminated);}}
}
int main(void)
{
    open_tests();success_tests();mid_failure_tests();invalid_profile_tests();
    printf("MIRROR RESULT: %u assertions, %u failures\n",Checks,Failures);return Failures?1:0;
}
