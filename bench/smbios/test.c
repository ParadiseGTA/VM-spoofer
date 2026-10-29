#include <windows.h>
#include <stdio.h>
#include <string.h>
#define SIG 0x52534D42u

int main(int argc, char** argv)
{
    BYTE buf[8192];
    UINT n;
    BYTE* p;

    if (argc > 1 && strcmp(argv[1], "-nohook") == 0) { }
    else if (!LoadLibraryA("smbioshook.dll")) { printf("load failed\n"); return 2; }

    n = GetSystemFirmwareTable(SIG, 0, buf, sizeof(buf));
    printf("len=%u first=%02X %02X %02X %02X\n", n, buf[0], buf[1], buf[2], buf[3]);
    if (n < 8) return 1;

    p = buf;
    while (p + 4 < buf + n) {
        BYTE* q;
        printf("T%u L%u: ", p[0], p[1]);
        q = p + p[1];
        while ((q + 1 < buf + n) && !(q[0] == 0 && q[1] == 0)) {
            printf("[%s]", (char*)q);
            q += strlen((char*)q) + 1;
        }
        printf("\n");
        q = p + p[1];
        while ((q + 1 < buf + n) && !(q[0] == 0 && q[1] == 0)) q++;
        p = q + 2;
    }
    return 0;
}
