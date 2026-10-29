# Registry mirror callback tests

The production pure-C `core/hws_mirror.c` orchestrates exactly nine fixed BIOS mirror values. It snapshots and validates the complete ASCII profile before opening a key, then performs Set followed by exact Query readback for each field. It stops at the first failure. Its counts report successful calls, not an atomic registry transaction: earlier values may remain written after a later failure.

Callback failures retain their original NTSTATUS. Successful callbacks returning a NULL handle, invalid creation disposition, wrong readback length, missing terminator or unequal content cannot become a successful result. Every non-NULL returned handle is closed once. A Close failure replaces success but never hides an earlier failure.

`OpenBios` is the kernel adapter's policy boundary. The callback must first open an existing BIOS leaf; if absent it may open an existing parent and create only the volatile BIOS child. It must not recursively manufacture the parent path or silently create a persistent child. These injected-operation unit tests verify that an open/create failure cannot reach Set/Query; they do not independently prove the real kernel adapter's path or volatility policy. That adapter needs separate review/tests and a guest run.

`QueryString` must reject the actual wrong registry kind, malformed UTF-16 and overlong values, and return bounded ASCII with the exact byte count including the final NUL. The pure core then independently compares that count and every byte, including the terminator. The real guest must additionally confirm that Windows has not overwritten these values later in boot.

Run `mirror_run.py`. It compiles/runs only user-mode callback tests with MSVC `/W4 /WX`, once with `/RTC1` and once with AddressSanitizer. No system registry key, driver, service or VM is modified. Compiled programs/logs are under `build/mirror-tests`; the checked results are recorded in `mirror-results.json`.
