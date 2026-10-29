#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include "../core/hws_table.h"

typedef struct TABLE { uint8_t Data[3072]; size_t Length; } TABLE;
typedef struct GUARD { uint8_t *Allocation, *Data; size_t Size, Page; } GUARD;
static unsigned Checks, Failures;
static uint8_t Output[4096];
static HWS_RESULT Last;
static const HWS_PROFILE Full = {
    "MSI", "MS-7C91", "SYS7TEST0001", "MSI", "MS-7C91",
    "BOARD7TEST01", "1.0", "AMI", "A.90"
};
static const HWS_PROFILE None = {0};

#define REQUIRE(test) do { ++Checks; if (!(test)) { ++Failures; printf("FAIL line %d: %s\n", __LINE__, #test); } } while (0)

static GUARD guarded(size_t length)
{
    GUARD g; SYSTEM_INFO sys; DWORD prior;
    GetSystemInfo(&sys); g.Page=sys.dwPageSize; g.Size=length;
    if (length > g.Page - 16) { puts("test too large"); exit(2); }
    g.Allocation=(uint8_t*)VirtualAlloc(NULL,g.Page*3,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    if (!g.Allocation) exit(2);
    if (!VirtualProtect(g.Allocation,g.Page,PAGE_NOACCESS,&prior) ||
        !VirtualProtect(g.Allocation+2*g.Page,g.Page,PAGE_NOACCESS,&prior)) exit(2);
    g.Data=g.Allocation+2*g.Page-length;
    memset(g.Data-16,0x79,16); if(length) memset(g.Data,0xcc,length);
    return g;
}
static void release(GUARD *g) { VirtualFree(g->Allocation,0,MEM_RELEASE); }

static void record(TABLE *t, uint8_t type, uint8_t headerLength, const uint8_t *header,
                    const char **strings, size_t count)
{
    size_t start=t->Length,i,n;
    REQUIRE(t->Length+headerLength+2<sizeof(t->Data));
    memset(t->Data+start,0,headerLength);
    if(header) memcpy(t->Data+start,header,headerLength);
    t->Data[start]=type; t->Data[start+1]=headerLength;
    t->Length+=headerLength;
    for(i=0;i<count;++i){n=strlen(strings[i])+1; REQUIRE(t->Length+n+1<sizeof(t->Data));memcpy(t->Data+t->Length,strings[i],n);t->Length+=n;}
    t->Data[t->Length++]=0;if(!count)t->Data[t->Length++]=0;
}
static void eos(TABLE *t) { record(t,127,4,NULL,NULL,0); }
static TABLE fixture(void)
{
    TABLE t={{0},0}; uint8_t h[0x20]={0};size_t i;
    const char *bios[]={"Phoenix Technologies LTD","6.00","02/17/2026"};
    const char *system[]={"VMware, Inc.","VMware Virtual Platform","SYSTEM-VERSION-KEEP","VMware-LONG-SYSTEM-SERIAL-123456789","SKU-KEEP","FAMILY-KEEP"};
    const char *board[]={"Intel Corporation","440BX Desktop Reference Platform","BOARD-VERSION","BOARD-SERIAL","ASSET-KEEP","LOCATION-KEEP"};
    const char *other[]={"MEMORY-BRAND-KEEP","MEMORY-SERIAL-KEEP"};
    h[4]=1;h[5]=2;h[8]=3;record(&t,0,0x18,h,bios,3);
    memset(h,0,sizeof(h));h[4]=1;h[5]=2;h[6]=3;h[7]=4;h[0x19]=5;h[0x1a]=6;
    for(i=8;i<24;++i)h[i]=(uint8_t)(0xa0+i);record(&t,1,0x1b,h,system,6);
    memset(h,0,sizeof(h));h[4]=1;h[5]=2;h[6]=3;h[7]=4;h[8]=5;h[0x0a]=6;h[0x0b]=0x34;h[0x0c]=0x12;
    record(&t,2,0x0f,h,board,6);
    memset(h,0x81,sizeof(h));record(&t,17,0x20,h,other,2);eos(&t);return t;
}
static HWS_STATUS invoke(const TABLE *t,size_t capacity,const HWS_PROFILE *profile,HWS_STATUS expected)
{
    GUARD in=guarded(t->Length),out=guarded(capacity);HWS_STATUS st;size_t i;
    if(t->Length)memcpy(in.Data,t->Data,t->Length);
    memset(&Last,0x7d,sizeof(Last));
    st=HwsTransformTable(in.Data,t->Length,out.Data,capacity,profile,&Last);
    REQUIRE(st==expected);REQUIRE(Last.Status==st);REQUIRE(!t->Length || memcmp(in.Data,t->Data,t->Length)==0);
    for(i=0;i<16;++i){REQUIRE(in.Data[-16+(ptrdiff_t)i]==0x79);REQUIRE(out.Data[-16+(ptrdiff_t)i]==0x79);}
    if(st==HWS_SUCCESS){
        REQUIRE(Last.OutputLength<=capacity);REQUIRE(Last.OutputLength<=sizeof(Output));
        memcpy(Output,out.Data,Last.OutputLength);
        for(i=Last.OutputLength;i<capacity;++i)REQUIRE(out.Data[i]==0xcc);
    }else{
        REQUIRE(Last.OutputLength==0);REQUIRE(Last.InputConsumed==0);REQUIRE(Last.StructuresChanged==0);
        REQUIRE(Last.FieldsChanged==0);REQUIRE(Last.StructuresSeen==0);REQUIRE(Last.MaxStructureSize==0);REQUIRE(Last.HasEndMarker==0);
        for(i=0;i<capacity;++i)REQUIRE(out.Data[i]==0xcc);
    }
    release(&in);release(&out);return st;
}
static size_t find_type(const uint8_t *b,size_t n,uint8_t type)
{
    size_t p=0,q;
    while(p+4<=n){if(b[p]==type)return p;q=p+b[p+1];while(q+1<n&&(b[q]||b[q+1]))++q;if(q+1>=n)return SIZE_MAX;p=q+2;}
    return SIZE_MAX;
}
static const char *field(const uint8_t *b,size_t n,uint8_t type,size_t offset)
{
    size_t p=find_type(b,n,type),q;unsigned index,i;
    if(p==SIZE_MAX || offset>=b[p+1])return NULL;index=b[p+offset];if(!index)return NULL;
    q=p+b[p+1];for(i=1;i<index;++i){while(q<n&&b[q])++q;++q;}
    return q<n?(const char*)(b+q):NULL;
}
static void basic_tests(void)
{
    TABLE t=fixture(),again;size_t p,q;uint8_t saved[16];HWS_PROFILE one={0};
    puts("core: complete valid table, preservation, counts and idempotence");
    invoke(&t,sizeof(Output)-32,&None,HWS_SUCCESS);
    REQUIRE(Last.OutputLength==t.Length);REQUIRE(!memcmp(Output,t.Data,t.Length));
    REQUIRE(Last.StructuresSeen==5);REQUIRE(Last.StructuresChanged==0);REQUIRE(Last.FieldsChanged==0);REQUIRE(Last.HasEndMarker==1);
    p=find_type(t.Data,t.Length,1);memcpy(saved,t.Data+p+8,16);
    invoke(&t,t.Length,&Full,HWS_SUCCESS);
    REQUIRE(Last.StructuresChanged==3);REQUIRE(Last.FieldsChanged==9);REQUIRE(Last.StructuresSeen==5);
    REQUIRE(Last.MaxStructureSize==0x1b+strlen("MSI")+strlen("MS-7C91")+strlen("SYSTEM-VERSION-KEEP")+
        strlen("SYS7TEST0001")+strlen("SKU-KEEP")+strlen("FAMILY-KEEP")+7);
    REQUIRE(!strcmp(field(Output,Last.OutputLength,0,4),"AMI"));REQUIRE(!strcmp(field(Output,Last.OutputLength,0,5),"A.90"));
    REQUIRE(!strcmp(field(Output,Last.OutputLength,0,8),"02/17/2026"));
    REQUIRE(!strcmp(field(Output,Last.OutputLength,1,6),"SYSTEM-VERSION-KEEP"));
    REQUIRE(!strcmp(field(Output,Last.OutputLength,1,0x19),"SKU-KEEP"));REQUIRE(!strcmp(field(Output,Last.OutputLength,1,0x1a),"FAMILY-KEEP"));
    REQUIRE(!strcmp(field(Output,Last.OutputLength,2,4),"MSI"));REQUIRE(!strcmp(field(Output,Last.OutputLength,2,5),"MS-7C91"));
    REQUIRE(!strcmp(field(Output,Last.OutputLength,2,8),"ASSET-KEEP"));REQUIRE(!strcmp(field(Output,Last.OutputLength,2,0x0a),"LOCATION-KEEP"));
    p=find_type(Output,Last.OutputLength,1);REQUIRE(!memcmp(Output+p+8,saved,16));
    p=find_type(Output,Last.OutputLength,17);q=find_type(t.Data,t.Length,17);
    REQUIRE(!memcmp(Output+p,t.Data+q,t.Length-q-6));
    again.Length=Last.OutputLength;memcpy(again.Data,Output,again.Length);
    invoke(&again,again.Length,&Full,HWS_SUCCESS);REQUIRE(Last.StructuresChanged==0);REQUIRE(Last.FieldsChanged==0);REQUIRE(!memcmp(Output,again.Data,again.Length));
    invoke(&t,0,&Full,HWS_BUFFER_TOO_SMALL);
    invoke(&t,1,&Full,HWS_BUFFER_TOO_SMALL);
    one.SystemManufacturer="MSI";
    t.Length=find_type(t.Data,t.Length,2); /* Exact boundary, no Type127. */
    invoke(&t,t.Length,&one,HWS_SUCCESS);REQUIRE(Last.HasEndMarker==0);REQUIRE(Last.InputConsumed==t.Length);REQUIRE(Last.StructuresSeen==2);
}
static void alias_tests(void)
{
    TABLE t={{0},0};uint8_t h[0x30]={0};const char *strings[]={"SHARED","UNREFERENCED-KEEP"};HWS_PROFILE p={0};size_t n;
    puts("core: zero/shared indices, protected aliases and future headers");
    h[4]=1;h[6]=1;record(&t,1,0x1b,h,strings,2);eos(&t);p.SystemManufacturer="NEW";
    invoke(&t,512,&p,HWS_SUCCESS);REQUIRE(!strcmp(field(Output,Last.OutputLength,1,4),"NEW"));REQUIRE(!strcmp(field(Output,Last.OutputLength,1,6),"SHARED"));
    REQUIRE(Output[4]!=Output[6]);REQUIRE(Last.FieldsChanged==1);
    t.Length=0;memset(h,0,sizeof(h));h[4]=1;h[5]=1;record(&t,2,0x0f,h,strings,1);eos(&t);
    memset(&p,0,sizeof(p));p.BoardManufacturer="MFR";p.BoardProduct="PRODUCT";
    invoke(&t,512,&p,HWS_SUCCESS);REQUIRE(!strcmp(field(Output,Last.OutputLength,2,4),"MFR"));REQUIRE(!strcmp(field(Output,Last.OutputLength,2,5),"PRODUCT"));REQUIRE(Output[4]!=Output[5]);REQUIRE(Last.FieldsChanged==2);
    p.BoardProduct="MFR";invoke(&t,512,&p,HWS_SUCCESS);REQUIRE(Output[4]==1&&Output[5]==1);REQUIRE(Last.OutputLength==0x0f+4+1+6);
    t.Length=0;memset(h,0,sizeof(h));record(&t,1,8,h,NULL,0);eos(&t);memset(&p,0,sizeof(p));p.SystemManufacturer="ZERO-NEW";
    invoke(&t,512,&p,HWS_SUCCESS);REQUIRE(Output[4]==1);REQUIRE(!strcmp(field(Output,Last.OutputLength,1,4),"ZERO-NEW"));
    t.Length=0;memset(h,0,sizeof(h));h[4]=1;h[8]=1;record(&t,0,0x18,h,strings,1);eos(&t);memset(&p,0,sizeof(p));p.BiosVendor="AMI";
    invoke(&t,512,&p,HWS_SUCCESS);REQUIRE(!strcmp(field(Output,Last.OutputLength,0,8),"SHARED"));REQUIRE(!strcmp(field(Output,Last.OutputLength,0,4),"AMI"));
    t.Length=0;memset(h,0,sizeof(h));h[4]=1;h[0x1b]=1;record(&t,1,0x1c,h,strings,1);eos(&t);memset(&p,0,sizeof(p));p.SystemManufacturer="FUTURE";
    invoke(&t,512,&p,HWS_SUCCESS);REQUIRE(Output[0x1b]==1);REQUIRE(!strcmp((const char*)Output+0x1c,"SHARED"));REQUIRE(Output[4]!=1);
    n=Last.OutputLength;REQUIRE(n>t.Length);
    invoke(&t,t.Length,&p,HWS_BUFFER_TOO_SMALL);
    t.Length=0;memset(h,0,sizeof(h));h[4]=1;h[0x0e]=1;h[0x0f]=0x55;h[0x10]=0x66;record(&t,2,0x11,h,strings,1);eos(&t);memset(&p,0,sizeof(p));p.BoardManufacturer="MSI";
    invoke(&t,t.Length,&p,HWS_SUCCESS);REQUIRE(Output[0x0f]==0x55&&Output[0x10]==0x66);REQUIRE(Output[4]==1);
}
static void malformed_tests(void)
{
    TABLE t;HWS_PROFILE p={0};uint8_t h[0x1b]={0};const char *one[]={"OLD"};size_t i;
    puts("core: malformed late records, truncation and exact logical capacity");
    t=fixture();--t.Length;invoke(&t,1024,&Full,HWS_MALFORMED_TABLE);
    t=fixture();t.Data[1]=3;invoke(&t,1024,&Full,HWS_MALFORMED_TABLE);
    t=fixture();i=find_type(t.Data,t.Length,2);t.Data[i+1]=255;invoke(&t,1024,&Full,HWS_MALFORMED_TABLE);
    t=fixture();i=find_type(t.Data,t.Length,2);t.Data[i+7]=250;invoke(&t,1024,&Full,HWS_MALFORMED_TABLE);
    t=fixture();i=find_type(t.Data,t.Length,1);t.Data[i+0x19]=250;invoke(&t,1024,&None,HWS_MALFORMED_TABLE);
    t=fixture();t.Data[t.Length++]=0x55;invoke(&t,1024,&Full,HWS_MALFORMED_TABLE);
    t=fixture();t.Data[t.Length-6+1]=5;invoke(&t,1024,&Full,HWS_MALFORMED_TABLE);
    t=fixture();for(i=0;i<12;++i)t.Data[t.Length++]=0;invoke(&t,t.Length,&Full,HWS_SUCCESS);REQUIRE(Last.InputConsumed==t.Length-12);REQUIRE(Last.HasEndMarker);
    t.Length=0;record(&t,17,4,NULL,NULL,0);eos(&t);invoke(&t,1024,&Full,HWS_MISSING_STRUCTURE);
    t.Length=0;record(&t,1,7,h,NULL,0);eos(&t);p.SystemSerial="X";invoke(&t,1024,&p,HWS_MISSING_FIELD);
    t.Length=0;h[4]=1;record(&t,1,8,h,one,1);p.SystemSerial=NULL;p.SystemManufacturer="X";
    t.Data[t.Length++]=0;invoke(&t,1024,&p,HWS_MALFORMED_TABLE);
    for(i=0;i<6;++i){t.Length=i;memset(t.Data,0,i);invoke(&t,128,&None,i==0?HWS_INVALID_PARAMETER:HWS_MALFORMED_TABLE);}
    t=fixture();p=Full;p.SystemManufacturer="";invoke(&t,1024,&p,HWS_INVALID_PROFILE);
    p=Full;p.BoardSerial="BAD\nVALUE";invoke(&t,1024,&p,HWS_INVALID_PROFILE);
    {char tooLong[65];memset(tooLong,'A',64);tooLong[64]=0;p=Full;p.SystemManufacturer=tooLong;invoke(&t,1024,&p,HWS_INVALID_PROFILE);}
}
static void long_and_index_tests(void)
{
    TABLE t={{0},0};uint8_t h[8]={0};char longString[601];const char *strings[256];HWS_PROFILE p={0};size_t i;
    puts("core: long bounded source strings and 8-bit index exhaustion");
    memset(longString,'L',600);longString[600]=0;strings[0]=longString;h[4]=1;record(&t,1,8,h,strings,1);eos(&t);p.SystemManufacturer="SHORT";
    invoke(&t,t.Length,&p,HWS_SUCCESS);REQUIRE(!strcmp(field(Output,Last.OutputLength,1,4),"SHORT"));REQUIRE(Last.OutputLength==8+6+1+6);
    for(i=0;i<256;++i)strings[i]="x";
    t.Length=0;memset(h,0,sizeof(h));record(&t,1,8,h,strings,255);eos(&t);p.SystemManufacturer="NEEDS-NEW";
    invoke(&t,1024,&p,HWS_STRING_INDEX_LIMIT);
    t.Length=0;record(&t,1,8,h,strings,256);eos(&t);invoke(&t,1024,&None,HWS_STRING_INDEX_LIMIT);
}
static void parameter_alias_tests(void)
{
    TABLE t=fixture();uint8_t out[2048],before[2048];HWS_RESULT r;HWS_PROFILE p=None;HWS_STATUS st;
    puts("core: invalid buffer/result/profile overlap is rejected without writes");
    memcpy(before,t.Data,t.Length);st=HwsTransformTable(t.Data,t.Length,t.Data,t.Length,&Full,&r);
    REQUIRE(st==HWS_INVALID_PARAMETER);REQUIRE(!memcmp(before,t.Data,t.Length));REQUIRE(r.OutputLength==0);
    memset(out,0x44,sizeof(out));memcpy(before,out,sizeof(out));
    st=HwsTransformTable(t.Data,t.Length,out,sizeof(out),&Full,(HWS_RESULT*)out);
    REQUIRE(st==HWS_INVALID_PARAMETER);REQUIRE(!memcmp(before,out,sizeof(out)));
    memcpy(out,"PROFILE-OVERLAP",sizeof("PROFILE-OVERLAP"));memcpy(before,out,sizeof(out));p.SystemManufacturer=(const char*)out;
    st=HwsTransformTable(t.Data,t.Length,out,sizeof(out),&p,&r);
    REQUIRE(st==HWS_INVALID_PARAMETER);REQUIRE(!memcmp(before,out,sizeof(out)));
    st=HwsTransformTable(t.Data,t.Length,out,sizeof(out),&Full,NULL);REQUIRE(st==HWS_INVALID_PARAMETER);
    st=HwsTransformTable(t.Data,SIZE_MAX,out,sizeof(out),&Full,&r);REQUIRE(st==HWS_INVALID_PARAMETER);
    st=HwsTransformTable(t.Data,t.Length,out,sizeof(out),NULL,&r);REQUIRE(st==HWS_INVALID_PARAMETER);REQUIRE(r.OutputLength==0);
    memcpy(before,t.Data,t.Length);st=HwsTransformTable(t.Data,t.Length,out,sizeof(out),&Full,(HWS_RESULT*)t.Data);
    REQUIRE(st==HWS_INVALID_PARAMETER);REQUIRE(!memcmp(before,t.Data,t.Length));
    {union {HWS_RESULT Align;char Text[64];} alias;memset(&alias,0x55,sizeof(alias));memcpy(alias.Text,"TEXT",5);p=None;p.SystemManufacturer=alias.Text;
     st=HwsTransformTable(t.Data,t.Length,out,sizeof(out),&p,(HWS_RESULT*)alias.Text);
     REQUIRE(st==HWS_INVALID_PARAMETER);REQUIRE(!memcmp(alias.Text,"TEXT",5));}
}
static uint32_t random_state=0x407d2a91u;
static uint32_t random32(void){random_state^=random_state<<13;random_state^=random_state>>17;random_state^=random_state<<5;return random_state;}
static void mutation_tests(void)
{
    TABLE base=fixture(),mutated;size_t iteration,j,cap;HWS_STATUS st;GUARD in,out;
    puts("core: 6000 deterministic mutated/truncated inputs against inaccessible guard pages");
    for(iteration=0;iteration<6000;++iteration){
        mutated=base;
        if(iteration%3==0)mutated.Length=random32()%(base.Length+1);
        for(j=0;j<1+iteration%5;++j)mutated.Data[random32()%base.Length]=(uint8_t)random32();
        cap=random32()%1025;in=guarded(mutated.Length);out=guarded(cap);
        if(mutated.Length)memcpy(in.Data,mutated.Data,mutated.Length);
        st=HwsTransformTable(in.Data,mutated.Length,out.Data,cap,iteration%2?&Full:&None,&Last);
        REQUIRE(!mutated.Length||!memcmp(in.Data,mutated.Data,mutated.Length));
        if(st==HWS_SUCCESS){
            REQUIRE(Last.OutputLength<=cap);REQUIRE(Last.InputConsumed<=mutated.Length);
            for(j=Last.OutputLength;j<cap;++j)REQUIRE(out.Data[j]==0xcc);
            /* Valid output must be structurally valid on an independent pass. */
            {uint8_t check[4096];HWS_RESULT second;HWS_STATUS again=HwsTransformTable(out.Data,Last.OutputLength,check,sizeof(check),&None,&second);REQUIRE(again==HWS_SUCCESS);REQUIRE(second.StructuresSeen==Last.StructuresSeen);REQUIRE(second.MaxStructureSize==Last.MaxStructureSize);}
        }else{
            REQUIRE(Last.OutputLength==0);REQUIRE(Last.StructuresChanged==0);REQUIRE(Last.FieldsChanged==0);
            for(j=0;j<cap;++j)REQUIRE(out.Data[j]==0xcc);
        }
        release(&in);release(&out);
    }
}
int main(void)
{
    basic_tests();alias_tests();malformed_tests();long_and_index_tests();parameter_alias_tests();mutation_tests();
    printf("CORE RESULT: %u assertions, %u failures; 6000 mutation cases, seed 0x407d2a91\n",Checks,Failures);
    return Failures?1:0;
}
