/*
 * Windows RT 8.1 (ARMv7 NT 6.3) A32 User-Mode Kernel Behavior Probe
 * Native ARMNT console executable (no PELauncher/WCECL required).
 *
 * Tests 4 critical properties of the Windows RT 8.1 kernel regarding A32 (T=0):
 *   P1: Short A32 call on a pre-touched RWX page
 *   P2: A32 busy loop (~80ms) across multiple timer interrupts (IRQ T=0 survival)
 *   P3: A32 call on a fresh/untouched RX page (demand-paging / Prefetch Abort T=0)
 *   P4: VEH EXCEPTION_CONTINUE_EXECUTION returning to A32 (NtContinue T=0 survival)
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "../driver/rt81_a32_enabler.h"

static volatile int g_phase = 0;
static volatile DWORD g_lastExcCode = 0;
static volatile DWORD g_lastExcPc = 0;
static volatile DWORD g_lastExcCpsr = 0;
static volatile int g_vehHits = 0;
static volatile int g_p4Retried = 0;
static volatile int g_p5Retried = 0;
static volatile DWORD g_p5ExpectedPc = 0;
static volatile uintptr_t g_abortTargetThumb = 0;

/* Thumb-2 recovery landing pad: returns 0xDEAD0001u to the caller of the probe. */
static __attribute__((noinline)) uint32_t ProbeAbortReturn(void)
{
    return 0xDEAD0001u;
}

static LONG CALLBACK ProbeVeh(PEXCEPTION_POINTERS ep)
{
    if (!ep || !ep->ExceptionRecord || !ep->ContextRecord)
        return EXCEPTION_CONTINUE_SEARCH;

    EXCEPTION_RECORD* er = ep->ExceptionRecord;
    CONTEXT* ctx = ep->ContextRecord;

    if (g_phase == 0)
        return EXCEPTION_CONTINUE_SEARCH;

    ++g_vehHits;
    g_lastExcCode = er->ExceptionCode;
    g_lastExcPc = ctx->Pc;
    g_lastExcCpsr = ctx->Cpsr;

    /* In P4, try returning once to A32 (PC+4, T=0) to test NtContinue T=0 support */
    if (g_phase == 4 && g_p4Retried == 0 && er->ExceptionCode == 0xC0000005u) {
        g_p4Retried = 1;
        ctx->R0 = 0x12345678u;
        ctx->Pc = (ctx->Pc & ~1u) + 4u;
        ctx->Cpsr &= ~0x20u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    /* In P5, verify A32 UNDEF (0xC000001D) reports exact 4-byte-aligned PC and resumes A32 */
    if (g_phase == 5 && g_p5Retried == 0 && er->ExceptionCode == 0xC000001Du) {
        g_p5Retried = 1;
        if (ctx->Pc == g_p5ExpectedPc && (ctx->Cpsr & 0x20u) == 0u) {
            ctx->R0 = 0x55AA1233u;
            ctx->Pc = ctx->Pc + 4u;
            ctx->Cpsr &= ~0x20u;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    /* Otherwise abort the current A32 test safely back to Thumb caller via LR */
    if (g_abortTargetThumb != 0) {
        ctx->R0 = 0xDEAD0000u | (er->ExceptionCode & 0xFFFFu);
        ctx->Pc = (DWORD)(g_abortTargetThumb | 1u);
        ctx->Cpsr |= 0x20u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* Thumb wrapper that calls an A32 function pointer (bit0=0) with clean LR */
typedef uint32_t (*a32_fn_t)(uint32_t);

static __attribute__((noinline)) uint32_t CallA32Safely(void* a32Code, uint32_t arg)
{
    /* Save our own Thumb return point in g_abortTargetThumb via inline asm */
    uint32_t ret = 0;
    __asm__ volatile(
        "adr r3, 1f\n"
        "orr r3, r3, #1\n"
        "str r3, [%[abortSlot]]\n"
        "mov r0, %[arg]\n"
        "blx %[fn]\n"
        "1:\n"
        "mov %[ret], r0\n"
        : [ret] "=&r"(ret)
        : [fn] "r"((uintptr_t)a32Code & ~(uintptr_t)1u),
          [arg] "r"(arg),
          [abortSlot] "r"(&g_abortTargetThumb)
        : "r0", "r1", "r2", "r3", "r12", "lr", "cc", "memory"
    );
    g_abortTargetThumb = 0;
    return ret;
}

int main(void)
{
    (void)ProbeAbortReturn;
    printf("=== Windows RT 8.1 A32 Kernel Behavior Probe ===\n");
    {
        typedef LONG (WINAPI *RtlGetVersion_t)(RTL_OSVERSIONINFOW*);
        HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
        RtlGetVersion_t pVer = hNt ? (RtlGetVersion_t)GetProcAddress(hNt, "RtlGetVersion") : NULL;
        RTL_OSVERSIONINFOW vi;
        memset(&vi, 0, sizeof(vi));
        vi.dwOSVersionInfoSize = sizeof(vi);
        if (pVer && pVer(&vi) == 0) {
            printf("OS: %lu.%lu.%lu (platform=%lu)\n",
                   (unsigned long)vi.dwMajorVersion, (unsigned long)vi.dwMinorVersion,
                   (unsigned long)vi.dwBuildNumber, (unsigned long)vi.dwPlatformId);
        }
        BOOL wow64 = FALSE;
        IsWow64Process(GetCurrentProcess(), &wow64);
        printf("IsWow64Process=%d\n", (int)wow64);
    }

    /* Query Rt81A32Enabler kernel driver if loaded */
    {
        HANDLE hDev = CreateFileW(RT81_A32_USER_PATH, GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                  OPEN_EXISTING, 0, NULL);
        if (hDev != INVALID_HANDLE_VALUE) {
            RT81_A32_STATUS st;
            DWORD bytes = 0;
            memset(&st, 0, sizeof(st));
            if (DeviceIoControl(hDev, IOCTL_RT81_A32_GET_STATUS, NULL, 0,
                                &st, sizeof(st), &bytes, NULL) && bytes == sizeof(st)) {
                printf("[Driver Rt81A32Enabler] LOADED: ntBase=0x%08lX cpus=%lu kd=%lu patchMask=0x%lX\n",
                       (unsigned long)st.KernelBase, (unsigned long)st.ActiveCpus,
                       (unsigned long)st.KdDebuggerEnabled, (unsigned long)st.AppliedPatchMask);
                printf("  RVAs: restoreTrap=0x%lX/0x%lX ctxToKframes=0x%lX->0x%lX undef=0x%lX->0x%lX vfp=0x%lX->0x%lX ctxFrom=0x%lX->0x%lX\n",
                       (unsigned long)st.RvaRestoreTrapBeq, (unsigned long)st.RvaRestoreTrapOrr,
                       (unsigned long)st.RvaCtxToKframesOrr, (unsigned long)st.RvaCtxToKframesCave,
                       (unsigned long)st.RvaUndefPcSite, (unsigned long)st.RvaUndefPcCave,
                       (unsigned long)st.RvaEnableVfpSite, (unsigned long)st.RvaEnableVfpCave,
                       (unsigned long)st.RvaCtxFromKframesSite, (unsigned long)st.RvaCtxFromKframesCave);
            } else {
                printf("[Driver Rt81A32Enabler] Device open OK, IOCTL failed (gle=%lu)\n",
                       (unsigned long)GetLastError());
            }
            CloseHandle(hDev);
        } else {
            printf("[Driver Rt81A32Enabler] Not loaded (gle=%lu)\n", (unsigned long)GetLastError());
        }
    }

    PVOID veh = AddVectoredExceptionHandler(1, ProbeVeh);
    if (!veh) {
        printf("AddVectoredExceptionHandler failed!\n");
        return 1;
    }

    /* Allocate RWX page for A32 snippets */
    uint32_t* page = (uint32_t*)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!page) {
        printf("VirtualAlloc failed!\n");
        return 1;
    }

    /* P1: Short A32 call: add r0, r0, #1; bx lr */
    {
        uint32_t* fn = page + 0;
        fn[0] = 0xE2800001u; /* add r0, r0, #1 */
        fn[1] = 0xE12FFF1Eu; /* bx lr */
        FlushInstructionCache(GetCurrentProcess(), fn, 16);

        g_phase = 1; g_vehHits = 0; g_lastExcCode = 0;
        uint32_t res = CallA32Safely(fn, 41u);
        g_phase = 0;
        printf("[P1 Short A32 pre-touched] res=0x%08X (want 0x2A) vehHits=%d exc=0x%08X pc=0x%08X cpsr=0x%08X -> %s\n",
               (unsigned)res, g_vehHits, (unsigned)g_lastExcCode, (unsigned)g_lastExcPc, (unsigned)g_lastExcCpsr,
               (res == 42u && g_vehHits == 0) ? "PASS" : "FAIL");
    }

    /* P2: A32 busy loop (~100ms, spans multiple timer interrupts) */
    {
        /* Loop: subs r0, r0, #1; bne -4; mov r0, #0x77; bx lr */
        uint32_t* fn = page + 16;
        fn[0] = 0xE2500001u; /* subs r0, r0, #1 */
        fn[1] = 0x1AFFFFFDu; /* bne fn[0] (offset = -12 -> (-3)<<2 + 8 = -4) */
        fn[2] = 0xE3A00077u; /* mov r0, #0x77 */
        fn[3] = 0xE12FFF1Eu; /* bx lr */
        FlushInstructionCache(GetCurrentProcess(), fn, 32);

        DWORD t0 = GetTickCount();
        g_phase = 2; g_vehHits = 0; g_lastExcCode = 0;
        /* 40,000,000 iterations ~ 80-300ms on ARMv7 */
        uint32_t res = CallA32Safely(fn, 40000000u);
        g_phase = 0;
        DWORD elapsed = GetTickCount() - t0;
        printf("[P2 A32 IRQ survival (%lums)] res=0x%08X (want 0x77) vehHits=%d exc=0x%08X pc=0x%08X cpsr=0x%08X -> %s\n",
               (unsigned long)elapsed, (unsigned)res, g_vehHits, (unsigned)g_lastExcCode,
               (unsigned)g_lastExcPc, (unsigned)g_lastExcCpsr,
               (res == 0x77u && g_vehHits == 0) ? "PASS (A32 survives IRQ!)" : "FAIL (IRQ kills A32!)");
    }

    /* P3: A32 call on a page forced out of working set or PAGE_GUARD (page fault while T=0) */
    {
        uint32_t* p3 = (uint32_t*)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        p3[0] = 0xE2800002u; /* add r0, r0, #2 */
        p3[1] = 0xE12FFF1Eu; /* bx lr */
        FlushInstructionCache(GetCurrentProcess(), p3, 16);
        /* Trigger a kernel fault on entry by calling a VirtualUnlock/file-mapped fresh page:
         * Use CreateFileMappingW(INVALID_HANDLE_VALUE) + MapViewOfFile(FILE_MAP_EXECUTE)
         * which starts as demand-zero/unmapped PTE until first touch! */
        HANDLE hMap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, 4096, NULL);
        void* view1 = hMap ? MapViewOfFile(hMap, FILE_MAP_WRITE | FILE_MAP_READ, 0, 0, 4096) : NULL;
        void* view2 = hMap ? MapViewOfFile(hMap, FILE_MAP_EXECUTE | FILE_MAP_READ, 0, 0, 4096) : NULL;
        if (view1 && view2) {
            uint32_t* w = (uint32_t*)view1;
            w[0] = 0xE2800002u; /* add r0, r0, #2 */
            w[1] = 0xE12FFF1Eu; /* bx lr */
            FlushInstructionCache(GetCurrentProcess(), view2, 16);
            /* view2 has never been touched -> first execute causes soft page fault (Prefetch Abort) in A32! */
            g_phase = 3; g_vehHits = 0; g_lastExcCode = 0;
            uint32_t res = CallA32Safely(view2, 40u);
            g_phase = 0;
            printf("[P3 A32 soft page-fault (Prefetch Abort)] res=0x%08X (want 0x2A) vehHits=%d exc=0x%08X pc=0x%08X cpsr=0x%08X -> %s\n",
                   (unsigned)res, g_vehHits, (unsigned)g_lastExcCode, (unsigned)g_lastExcPc, (unsigned)g_lastExcCpsr,
                   (res == 42u && g_vehHits == 0) ? "PASS (A32 survives Prefetch Abort!)" : "FAIL (Prefetch Abort kills A32!)");
        } else {
            printf("[P3] MapViewOfFile setup failed (gle=%lu)\n", (unsigned long)GetLastError());
        }
        if (view2) UnmapViewOfFile(view2);
        if (view1) UnmapViewOfFile(view1);
        if (hMap) CloseHandle(hMap);
        VirtualFree(p3, 0, MEM_RELEASE);
    }

    /* P4: VEH returning to A32 (NtContinue with T=0):
     *   ldr r0, [r1]   (r1 = 0xFFFFC800 -> 0xC0000005 AV)
     *   add r0, r0, #1 (A32 instruction after VEH skips ldr & sets r0=0x12345678)
     *   bx lr
     */
    {
        uint32_t* fn = page + 32;
        fn[0] = 0xE59F1008u; /* ldr r1, [pc, #8] -> fn[4] = 0xFFFFC800 */
        fn[1] = 0xE5910000u; /* ldr r0, [r1]     -> faults with 0xC0000005 */
        fn[2] = 0xE2800001u; /* add r0, r0, #1   -> executes if NtContinue keeps T=0! */
        fn[3] = 0xE12FFF1Eu; /* bx lr */
        fn[4] = 0xFFFFC800u;
        FlushInstructionCache(GetCurrentProcess(), fn, 32);

        g_phase = 4; g_vehHits = 0; g_p4Retried = 0; g_lastExcCode = 0;
        uint32_t res = CallA32Safely(fn, 0u);
        g_phase = 0;
        printf("[P4 VEH NtContinue back to A32] res=0x%08X (want 0x12345679) vehHits=%d exc=0x%08X pc=0x%08X cpsr=0x%08X -> %s\n",
               (unsigned)res, g_vehHits, (unsigned)g_lastExcCode, (unsigned)g_lastExcPc, (unsigned)g_lastExcCpsr,
               (res == 0x12345679u && g_vehHits == 1) ? "PASS (NtContinue preserves A32!)" : "FAIL (NtContinue forces Thumb or faults!)");
    }

    /* P5: A32 UNDEF (0xE7F000F0) exact PC & VEH resume:
     *   udf #0         (0xE7F000F0 -> KiUndefinedInstructionException -> 0xC000001D)
     *   add r0, r0, #1 (executes if exact PC was reported and NtContinue keeps T=0!)
     *   bx lr
     */
    {
        uint32_t* fn = page + 48;
        fn[0] = 0xE7F000F0u; /* udf #0 */
        fn[1] = 0xE2800001u; /* add r0, r0, #1 */
        fn[2] = 0xE12FFF1Eu; /* bx lr */
        FlushInstructionCache(GetCurrentProcess(), fn, 16);

        g_phase = 5; g_vehHits = 0; g_p5Retried = 0; g_lastExcCode = 0;
        g_p5ExpectedPc = (DWORD)(uintptr_t)fn;
        uint32_t res = CallA32Safely(fn, 0u);
        g_phase = 0;
        printf("[P5 A32 UNDEF exact PC & resume] res=0x%08X (want 0x55AA1234) vehHits=%d exc=0x%08X pc=0x%08X (want 0x%08X) cpsr=0x%08X -> %s\n",
               (unsigned)res, g_vehHits, (unsigned)g_lastExcCode, (unsigned)g_lastExcPc,
               (unsigned)g_p5ExpectedPc, (unsigned)g_lastExcCpsr,
               (res == 0x55AA1234u && g_vehHits == 1 && g_lastExcPc == g_p5ExpectedPc)
                   ? "PASS (A32 UNDEF PC exact!)"
                   : "FAIL (A32 UNDEF PC mismatch or fault!)");
    }

    RemoveVectoredExceptionHandler(veh);
    VirtualFree(page, 0, MEM_RELEASE);
    printf("=== Done ===\n");
    return 0;
}
