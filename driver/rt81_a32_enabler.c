/*
 * rt81_a32_enabler.c — Windows RT 8.1 (ARMNT 6.3.9600) User-Mode A32 (T=0) Enabler Driver
 *
 * Enables ARMv7 A32 (CPSR.T = 0) user-mode execution on Windows RT 8.1 for WinCE ARMv4
 * compatibility (Issue #58) by patching the Thumb-only ISA mode enforcement in ntoskrnl.exe:
 *
 *   Patch 1: KiRestoreFromTrapFrame (user-mode return)
 *            - NOPs `beq.w` on `tst.w r1, #0x20` (stops 0xC000001D on IRQ / Prefetch Abort)
 *            - NOPs `orr r1, r1, #0x20` (preserves CPSR.T=0 across `rfeia sp`)
 *   Patch 2: KeContextToKframes (user-mode CPSR sanitize)
 *            - Changes `orr r3, r3, #0x30` -> `orr r3, r3, #0x10`
 *              (still strictly enforces User mode M[4:0]=0x10; preserves T bit from Context->Cpsr)
 *   Patch 3: KiUndefinedInstructionException (A32 faulting PC adjustment)
 *            - Branches to a 16-byte stub in nearby `.text` zero-padding after `trap` (0xDEFE):
 *              if SPSR.T=1 -> `orr r0, #1` (original Thumb behavior);
 *              if SPSR.T=0 -> `sub r0, #2` (LR_und-4 = exact 4-byte-aligned A32 PC, bit0=0)
 *   Patch 4: KiEnableVfp (lazy VFP enablement return)
 *            - Branches to a 22-byte stub in nearby `.text` zero-padding:
 *              if SPSR_und.T=0 -> `sub lr, #2` before `subs pc, lr, #2` (returns to LR_und-4)
 *
 * IMPORTANT:
 *   Windows RT 8.1 ARM32 includes Kernel Patch Protection (PatchGuard / BugCheck 0x109).
 *   Boot with `bcdedit /debug on` (standard Microsoft kernel-debugging mode) so PatchGuard
 *   is officially inactive during testing. This driver does NOT bypass DSE or PatchGuard.
 *   All patches are cleanly restored on DriverUnload (`sc stop Rt81A32`).
 */

#define _KERNEL_MODE 1
#include <stddef.h>
#include "rt81_a32_enabler.h"

/* ---- Exact PDB-verified ARMNT (6.3.9600) WDM definitions ---- */
#define TRUE  ((BOOLEAN)1)
#define FALSE ((BOOLEAN)0)
#ifndef NULL
#define NULL  ((PVOID)0)
#endif

#define NT_SUCCESS(st) (((NTSTATUS)(st)) >= 0)
#define STATUS_SUCCESS                ((NTSTATUS)0x00000000L)
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xC000009AL)
#define STATUS_INVALID_DEVICE_REQUEST ((NTSTATUS)0xC0000010L)
#define STATUS_BUFFER_TOO_SMALL       ((NTSTATUS)0xC0000023L)
#define STATUS_NOT_FOUND              ((NTSTATUS)0xC0000225L)

#define FILE_DEVICE_SECURE_OPEN 0x00000100u
#define PAGE_READWRITE          0x04u
#define ALL_PROCESSOR_GROUPS    ((USHORT)0xFFFFu)
#define IO_NO_INCREMENT         ((CCHAR)0)

#define IRP_MJ_CREATE           0x00
#define IRP_MJ_CLOSE            0x02
#define IRP_MJ_DEVICE_CONTROL   0x0E
#define IRP_MJ_MAXIMUM_FUNCTION 0x1B

#define DPFLTR_IHVDRIVER_ID     77u
#define DPFLTR_ERROR_LEVEL      0u
#define DPFLTR_WARNING_LEVEL    1u
#define DPFLTR_INFO_LEVEL       3u

#define KernelMode              ((CCHAR)0)
#define MmCached                1
#define NormalPagePriority      16u

#define UNREFERENCED_PARAMETER(p) ((void)(p))

#define IMAGE_DOS_SIGNATURE 0x5A4Du
#define IMAGE_NT_SIGNATURE  0x00004550u

typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING, *PUNICODE_STRING;
_Static_assert(sizeof(UNICODE_STRING) == 8, "UNICODE_STRING size mismatch");

typedef struct _RTL_OSVERSIONINFOW {
    ULONG dwOSVersionInfoSize;
    ULONG dwMajorVersion;
    ULONG dwMinorVersion;
    ULONG dwBuildNumber;
    ULONG dwPlatformId;
    WCHAR szCSDVersion[128];
} RTL_OSVERSIONINFOW, *PRTL_OSVERSIONINFOW;

typedef struct _MDL {
    struct _MDL *Next;
    SHORT        Size;
    SHORT        MdlFlags;
    PVOID        Process;
    PVOID        MappedSystemVa;
    PVOID        StartVa;
    ULONG        ByteCount;
    ULONG        ByteOffset;
} MDL, *PMDL;
_Static_assert(sizeof(MDL) == 28, "MDL size mismatch");

typedef struct _IO_STATUS_BLOCK {
    NTSTATUS  Status;
    ULONG_PTR Information;
} IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;

typedef struct _IO_STACK_LOCATION {
    UCHAR MajorFunction;
    UCHAR MinorFunction;
    UCHAR Flags;
    UCHAR Control;
    ULONG _Pad4; /* ARM32 8-byte alignment of Parameters union (verified in ntkrnlmp.pdb) */
    union {
        struct {
            ULONG OutputBufferLength;
            ULONG InputBufferLength;
            ULONG IoControlCode;
            PVOID Type3InputBuffer;
        } DeviceIoControl;
        ULONG Raw[4];
    } Parameters;
    PVOID DeviceObject;
    PVOID FileObject;
    PVOID CompletionRoutine;
    PVOID Context;
} IO_STACK_LOCATION, *PIO_STACK_LOCATION;
_Static_assert(sizeof(IO_STACK_LOCATION) == 40, "IO_STACK_LOCATION size mismatch");
_Static_assert(offsetof(IO_STACK_LOCATION, Parameters) == 8, "Parameters offset mismatch");
_Static_assert(offsetof(IO_STACK_LOCATION, Parameters.DeviceIoControl.IoControlCode) == 16, "IoControlCode offset mismatch");

typedef struct _IRP {
    SHORT           Type;
    USHORT          Size;
    PMDL            MdlAddress;
    ULONG           Flags;
    union {
        PVOID SystemBuffer;
    } AssociatedIrp;
    PVOID           ThreadListEntry[2];
    IO_STATUS_BLOCK IoStatus;
    CCHAR           RequestorMode;
    BOOLEAN         PendingReturned;
    CCHAR           StackCount;
    CCHAR           CurrentLocation;
    BOOLEAN         Cancel;
    UCHAR           CancelIrql;
    CCHAR           ApcEnvironment;
    UCHAR           AllocationFlags;
    PVOID           UserIosb;
    PVOID           UserEvent;
    ULONG           Overlay[2];
    PVOID           CancelRoutine;
    PVOID           UserBuffer;
    struct {
        struct {
            ULONG              DriverContext[4];
            PVOID              Thread;
            PVOID              AuxiliaryBuffer;
            PVOID              ListEntry[2];
            PIO_STACK_LOCATION CurrentStackLocation;
            PVOID              OriginalFileObject;
            PVOID              IrpExtension;
        } Overlay;
        ULONG _TailPad;
    } Tail;
} IRP, *PIRP;
_Static_assert(sizeof(IRP) == 112, "IRP size mismatch");
_Static_assert(offsetof(IRP, AssociatedIrp.SystemBuffer) == 12, "SystemBuffer offset mismatch");
_Static_assert(offsetof(IRP, IoStatus) == 24, "IoStatus offset mismatch");
_Static_assert(offsetof(IRP, Tail.Overlay.CurrentStackLocation) == 96, "CurrentStackLocation offset mismatch");

typedef struct _DEVICE_OBJECT DEVICE_OBJECT, *PDEVICE_OBJECT;
typedef struct _DRIVER_OBJECT DRIVER_OBJECT, *PDRIVER_OBJECT;

typedef NTSTATUS (*PDRIVER_DISPATCH)(PDEVICE_OBJECT DeviceObject, PIRP Irp);
typedef VOID     (*PDRIVER_UNLOAD)(PDRIVER_OBJECT DriverObject);
typedef ULONG_PTR (*PKIPI_BROADCAST_WORKER)(ULONG_PTR Argument);

struct _DRIVER_OBJECT {
    SHORT            Type;
    SHORT            Size;
    PDEVICE_OBJECT   DeviceObject;
    ULONG            Flags;
    PVOID            DriverStart;
    ULONG            DriverSize;
    PVOID            DriverSection;
    PVOID            DriverExtension;
    UNICODE_STRING   DriverName;
    PUNICODE_STRING  HardwareDatabase;
    PVOID            FastIoDispatch;
    PVOID            DriverInit;
    PVOID            DriverStartIo;
    PDRIVER_UNLOAD   DriverUnload;
    PDRIVER_DISPATCH MajorFunction[IRP_MJ_MAXIMUM_FUNCTION + 1];
};
_Static_assert(sizeof(DRIVER_OBJECT) == 168, "DRIVER_OBJECT size mismatch");
_Static_assert(offsetof(DRIVER_OBJECT, DriverUnload) == 52, "DriverUnload offset mismatch");
_Static_assert(offsetof(DRIVER_OBJECT, MajorFunction) == 56, "MajorFunction offset mismatch");

/* ---- PE structures ---- */
typedef struct _PE_DOS_HDR {
    USHORT e_magic;
    USHORT e_cblp;
    USHORT e_cp;
    USHORT e_crlc;
    USHORT e_cparhdr;
    USHORT e_minalloc;
    USHORT e_maxalloc;
    USHORT e_ss;
    USHORT e_sp;
    USHORT e_csum;
    USHORT e_ip;
    USHORT e_cs;
    USHORT e_lfarlc;
    USHORT e_ovno;
    USHORT e_res[4];
    USHORT e_oemid;
    USHORT e_oeminfo;
    USHORT e_res2[10];
    LONG   e_lfanew;
} PE_DOS_HDR;

typedef struct _PE_FILE_HDR {
    USHORT Machine;
    USHORT NumberOfSections;
    ULONG  TimeDateStamp;
    ULONG  PointerToSymbolTable;
    ULONG  NumberOfSymbols;
    USHORT SizeOfOptionalHeader;
    USHORT Characteristics;
} PE_FILE_HDR;

typedef struct _PE_SEC_HDR {
    UCHAR  Name[8];
    ULONG  VirtualSize;
    ULONG  VirtualAddress;
    ULONG  SizeOfRawData;
    ULONG  PointerToRawData;
    ULONG  PointerToRelocations;
    ULONG  PointerToLinenumbers;
    USHORT NumberOfRelocations;
    USHORT NumberOfLinenumbers;
    ULONG  Characteristics;
} PE_SEC_HDR;

/* ---- ntoskrnl.exe imports ---- */
#define KIMP __declspec(dllimport)
KIMP ULONG    DbgPrintEx(ULONG ComponentId, ULONG Level, const char *Format, ...);
KIMP VOID     RtlInitUnicodeString(PUNICODE_STRING DestinationString, const WCHAR *SourceString);
KIMP NTSTATUS RtlGetVersion(PRTL_OSVERSIONINFOW lpVersionInformation);
KIMP PVOID    RtlPcToFileHeader(PVOID PcValue, PVOID *BaseOfImage);
KIMP PVOID    MmGetSystemRoutineAddress(PUNICODE_STRING SystemRoutineName);
KIMP BOOLEAN  MmIsAddressValid(PVOID VirtualAddress);
KIMP PMDL     IoAllocateMdl(PVOID VirtualAddress, ULONG Length, BOOLEAN SecondaryBuffer, BOOLEAN ChargeQuota, PIRP Irp);
KIMP VOID     IoFreeMdl(PMDL Mdl);
KIMP VOID     MmBuildMdlForNonPagedPool(PMDL MemoryDescriptorList);
KIMP PVOID    MmMapLockedPagesSpecifyCache(PMDL MemoryDescriptorList, CCHAR AccessMode, ULONG CacheType, PVOID RequestedAddress, ULONG BugCheckOnFailure, ULONG Priority);
KIMP NTSTATUS MmProtectMdlSystemAddress(PMDL MemoryDescriptorList, ULONG NewProtect);
KIMP VOID     MmUnmapLockedPages(PVOID BaseAddress, PMDL MemoryDescriptorList);
KIMP ULONG    KeQueryActiveProcessorCountEx(USHORT GroupNumber);
KIMP ULONG_PTR KeIpiGenericCall(PKIPI_BROADCAST_WORKER BroadcastFunction, ULONG_PTR Context);
KIMP VOID     KeSweepIcacheRange(BOOLEAN AllCaches, PVOID BaseAddress, SIZE_T Length);
KIMP NTSTATUS IoCreateDevice(PDRIVER_OBJECT DriverObject, ULONG DeviceExtensionSize, PUNICODE_STRING DeviceName, ULONG DeviceType, ULONG DeviceCharacteristics, BOOLEAN Exclusive, PDEVICE_OBJECT *DeviceObject);
KIMP VOID     IoDeleteDevice(PDEVICE_OBJECT DeviceObject);
KIMP NTSTATUS IoCreateSymbolicLink(PUNICODE_STRING SymbolicLinkName, PUNICODE_STRING DeviceName);
KIMP NTSTATUS IoDeleteSymbolicLink(PUNICODE_STRING SymbolicLinkName);
KIMP VOID     IofCompleteRequest(PIRP Irp, CCHAR PriorityBoost);

static inline PIO_STACK_LOCATION IoGetCurrentIrpStackLocation(PIRP Irp)
{
    return Irp->Tail.Overlay.CurrentStackLocation;
}

static inline LONG ArmInterlockedIncrement(volatile LONG *p)
{
    return __atomic_add_fetch(p, 1, __ATOMIC_SEQ_CST);
}

static inline void ArmInterlockedStore(volatile LONG *p, LONG val)
{
    __atomic_store_n(p, val, __ATOMIC_SEQ_CST);
}

/* Avoid any compiler-emitted libc calls */
static void KCopyBytes(void *dst, const void *src, SIZE_T n)
{
    volatile UCHAR *d = (volatile UCHAR *)dst;
    const UCHAR *s = (const UCHAR *)src;
    SIZE_T i;
    for (i = 0; i < n; ++i)
        d[i] = s[i];
}

static void KZeroBytes(void *dst, SIZE_T n)
{
    volatile UCHAR *d = (volatile UCHAR *)dst;
    SIZE_T i;
    for (i = 0; i < n; ++i)
        d[i] = 0;
}

/* Encode Thumb-2 T4 unconditional branch `b.w dst` placed at `src`. */
static BOOLEAN EncodeThumb2BranchW(ULONG_PTR src, ULONG_PTR dst, UCHAR out4[4])
{
    LONG disp = (LONG)((LONG_PTR)dst - (LONG_PTR)(src + 4));
    ULONG udisp, s, i1, i2, j1, j2, imm10, imm11;
    USHORT hw0, hw1;

    if ((disp & 1) != 0)
        return FALSE;
    if (disp < -(1 << 24) || disp >= (1 << 24))
        return FALSE;

    udisp = (ULONG)disp;
    s     = (udisp >> 24) & 1u;
    i1    = (udisp >> 23) & 1u;
    i2    = (udisp >> 22) & 1u;
    j1    = (~(i1 ^ s)) & 1u;
    j2    = (~(i2 ^ s)) & 1u;
    imm10 = (udisp >> 12) & 0x3FFu;
    imm11 = (udisp >> 1)  & 0x7FFu;

    hw0 = (USHORT)(0xF000u | (s << 10) | imm10);
    hw1 = (USHORT)(0x9000u | (j1 << 13) | (j2 << 11) | imm11);

    out4[0] = (UCHAR)(hw0 & 0xFFu);
    out4[1] = (UCHAR)(hw0 >> 8);
    out4[2] = (UCHAR)(hw1 & 0xFFu);
    out4[3] = (UCHAR)(hw1 >> 8);
    return TRUE;
}

/* Scan `.text` for a unique masked byte pattern (2-byte aligned). Returns match count. */
static ULONG FindMaskedPatternUnique(
    const UCHAR *base,
    ULONG        size,
    const UCHAR *pattern,
    const UCHAR *mask,
    ULONG        patLen,
    ULONG       *outOffset)
{
    ULONG off, j;
    ULONG hits = 0;
    ULONG found = 0;

    if (size < patLen)
        return 0;

    for (off = 0; off <= size - patLen; off += 2) {
        BOOLEAN ok = TRUE;
        for (j = 0; j < patLen; ++j) {
            if ((base[off + j] & mask[j]) != (pattern[j] & mask[j])) {
                ok = FALSE;
                break;
            }
        }
        if (ok) {
            found = off;
            ++hits;
            if (hits > 1)
                break;
        }
    }
    if (hits == 1 && outOffset)
        *outOffset = found;
    return hits;
}

/*
 * Find an unused zero-padding cave immediately after a Thumb `trap` (`0xDEFE` -> `fe de`)
 * inside `.text` (within Thumb-2 `b.w` +/-16MB range of `siteOff`) with at least `needBytes`
 * of 0x00, using best-fit (smallest zero-run >= needBytes) so smaller stubs do not consume
 * larger caves needed by 22-byte stubs.
 */
static BOOLEAN FindTrapZeroCave(
    const UCHAR *textBase,
    ULONG        textSize,
    ULONG        siteOff,
    ULONG        needBytes,
    const ULONG *usedStart,
    const ULONG *usedEnd,
    ULONG        usedCount,
    ULONG       *outCaveOff)
{
    ULONG off, k, u;
    BOOLEAN found = FALSE;
    ULONG bestCave = 0;
    ULONG bestLen  = 0xFFFFFFFFu;

    if (textSize < needBytes + 2u)
        return FALSE;

    for (off = 0; off + 2u + needBytes <= textSize; off += 2u) {
        if (textBase[off] == 0xFEu && textBase[off + 1u] == 0xDEu) {
            ULONG cave = off + 2u;
            LONG disp = (LONG)((LONG_PTR)cave - (LONG_PTR)(siteOff + 4u));
            BOOLEAN ok = TRUE;
            ULONG zlen = 0;
            if (disp < -(1 << 24) + 64 || disp >= (1 << 24) - 64)
                continue;
            for (u = 0; u < usedCount; ++u) {
                if (!(cave + needBytes <= usedStart[u] || cave >= usedEnd[u])) {
                    ok = FALSE;
                    break;
                }
            }
            if (!ok)
                continue;
            for (k = 0; cave + k < textSize && textBase[cave + k] == 0x00u && k < 64u; ++k) {
                ++zlen;
            }
            if (zlen >= needBytes && zlen < bestLen) {
                bestLen  = zlen;
                bestCave = cave;
                found    = TRUE;
                if (zlen == needBytes)
                    break;
            }
        }
    }
    if (found)
        *outCaveOff = bestCave;
    return found;
}

#define MAX_PATCH_BYTES 24

typedef struct _PATCH_ENTRY {
    BOOLEAN Active;
    PVOID   TargetVa;
    ULONG   Length;
    UCHAR   Original[MAX_PATCH_BYTES];
    UCHAR   Patched[MAX_PATCH_BYTES];
    PMDL    Mdl;
    PVOID   MappedVa;
} PATCH_ENTRY;

typedef struct _IPI_PATCH_CTX {
    PATCH_ENTRY  *Entries;
    ULONG         Count;
    BOOLEAN       Restore;
    ULONG         TotalCpus;
    volatile LONG EnteredCpus;
    volatile LONG WriteDone;
} IPI_PATCH_CTX;

static void ArmCleanDcacheToPoU(ULONG_PTR va, ULONG len)
{
    ULONG_PTR p = va & ~(ULONG_PTR)15u;
    ULONG_PTR end = va + len;
    while (p < end) {
        __asm__ volatile("mcr p15, 0, %0, c7, c11, 1" :: "r"(p) : "memory"); /* DCCMVAU */
        p += 16u;
    }
}

static ULONG_PTR IpiApplyPatchesCallback(ULONG_PTR Argument)
{
    IPI_PATCH_CTX *ctx = (IPI_PATCH_CTX *)Argument;
    LONG myOrder = ArmInterlockedIncrement(&ctx->EnteredCpus);
    ULONG i;

    /* Phase 1: Wait for all active CPUs to enter IPI_LEVEL */
    while ((ULONG)__atomic_load_n(&ctx->EnteredCpus, __ATOMIC_ACQUIRE) < ctx->TotalCpus) {
        __asm__ volatile("yield" ::: "memory");
    }
    __asm__ volatile("dmb ish" ::: "memory");

    /* Phase 2: Designated writer applies patches + cleans D-cache + broadcasts ICIALLUIS */
    if (myOrder == 1) {
        for (i = 0; i < ctx->Count; ++i) {
            PATCH_ENTRY *e = &ctx->Entries[i];
            if (!e->Active || !e->MappedVa)
                continue;
            if (ctx->Restore) {
                KCopyBytes(e->MappedVa, e->Original, e->Length);
            } else {
                KCopyBytes(e->MappedVa, e->Patched, e->Length);
            }
            ArmCleanDcacheToPoU((ULONG_PTR)e->MappedVa, e->Length);
            ArmCleanDcacheToPoU((ULONG_PTR)e->TargetVa, e->Length);
        }
        __asm__ volatile(
            "dsb sy\n"
            "mov r0, #0\n"
            "mcr p15, 0, r0, c7, c1, 0\n"  /* ICIALLUIS */
            "mcr p15, 0, r0, c7, c1, 6\n"  /* BPIALLIS */
            "dsb sy\n"
            ::: "r0", "memory"
        );
        ArmInterlockedStore(&ctx->WriteDone, 1);
    } else {
        /* Phase 3: Other CPUs wait for writes + cache maintenance */
        while (__atomic_load_n(&ctx->WriteDone, __ATOMIC_ACQUIRE) == 0) {
            __asm__ volatile("yield" ::: "memory");
        }
    }

    /* Phase 4: Every CPU invalidates local branch predictor and flushes pipeline */
    __asm__ volatile(
        "mov r0, #0\n"
        "mcr p15, 0, r0, c7, c5, 6\n"      /* BPIALL */
        "dsb sy\n"
        "isb sy\n"
        ::: "r0", "memory"
    );
    return 0;
}

static NTSTATUS MapPatchEntryWritable(PATCH_ENTRY *e)
{
    NTSTATUS st;

    e->Mdl = IoAllocateMdl(e->TargetVa, e->Length, FALSE, FALSE, NULL);
    if (!e->Mdl)
        return STATUS_INSUFFICIENT_RESOURCES;

    MmBuildMdlForNonPagedPool(e->Mdl);

    e->MappedVa = MmMapLockedPagesSpecifyCache(
        e->Mdl, KernelMode, MmCached, NULL, FALSE, NormalPagePriority);
    if (!e->MappedVa) {
        IoFreeMdl(e->Mdl);
        e->Mdl = NULL;
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    st = MmProtectMdlSystemAddress(e->Mdl, PAGE_READWRITE);
    if (!NT_SUCCESS(st)) {
        MmUnmapLockedPages(e->MappedVa, e->Mdl);
        IoFreeMdl(e->Mdl);
        e->MappedVa = NULL;
        e->Mdl = NULL;
        return st;
    }

    return STATUS_SUCCESS;
}

static void UnmapPatchEntry(PATCH_ENTRY *e)
{
    if (e->MappedVa && e->Mdl) {
        MmUnmapLockedPages(e->MappedVa, e->Mdl);
        e->MappedVa = NULL;
    }
    if (e->Mdl) {
        IoFreeMdl(e->Mdl);
        e->Mdl = NULL;
    }
}

/* Global driver state */
static RT81_A32_STATUS g_Status;
static PATCH_ENTRY     g_CaveEntries[6];
static ULONG           g_CaveCount = 0;
static PATCH_ENTRY     g_SiteEntries[8];
static ULONG           g_SiteCount = 0;
static BOOLEAN         g_PatchesApplied = FALSE;
static PDEVICE_OBJECT  g_DeviceObject = NULL;

static NTSTATUS ExecuteBatch(PATCH_ENTRY *entries, ULONG count, BOOLEAN restore)
{
    ULONG i;
    NTSTATUS st = STATUS_SUCCESS;
    IPI_PATCH_CTX ctx;

    if (count == 0)
        return STATUS_SUCCESS;

    for (i = 0; i < count; ++i) {
        if (!entries[i].Active)
            continue;
        st = MapPatchEntryWritable(&entries[i]);
        if (!NT_SUCCESS(st)) {
            while (i > 0) {
                --i;
                UnmapPatchEntry(&entries[i]);
            }
            return st;
        }
    }

    KZeroBytes(&ctx, sizeof(ctx));
    ctx.Entries   = entries;
    ctx.Count     = count;
    ctx.Restore   = restore;
    ctx.TotalCpus = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
    if (ctx.TotalCpus == 0)
        ctx.TotalCpus = 1;

    KeIpiGenericCall(IpiApplyPatchesCallback, (ULONG_PTR)&ctx);

    for (i = 0; i < count; ++i) {
        if (entries[i].Active) {
            KeSweepIcacheRange(TRUE, entries[i].TargetVa, entries[i].Length);
        }
        UnmapPatchEntry(&entries[i]);
    }

    return STATUS_SUCCESS;
}

static BOOLEAN LocateKernelTextSection(PVOID ntBase, PUCHAR *outTextVa, ULONG *outTextSize)
{
    const UCHAR *base = (const UCHAR *)ntBase;
    const PE_DOS_HDR *dos = (const PE_DOS_HDR *)base;
    const ULONG *ntSig;
    const PE_FILE_HDR *fh;
    const PE_SEC_HDR *sec;
    USHORT i;

    if (!MmIsAddressValid(ntBase))
        return FALSE;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return FALSE;
    if (dos->e_lfanew <= 0 || dos->e_lfanew > 0x1000)
        return FALSE;

    ntSig = (const ULONG *)(base + dos->e_lfanew);
    if (*ntSig != IMAGE_NT_SIGNATURE)
        return FALSE;

    fh  = (const PE_FILE_HDR *)(ntSig + 1);
    sec = (const PE_SEC_HDR *)((const UCHAR *)(fh + 1) + fh->SizeOfOptionalHeader);

    for (i = 0; i < fh->NumberOfSections; ++i) {
        if (sec[i].Name[0] == '.' && sec[i].Name[1] == 't' &&
            sec[i].Name[2] == 'e' && sec[i].Name[3] == 'x' &&
            sec[i].Name[4] == 't' && sec[i].Name[5] == '\0') {
            *outTextVa   = (PUCHAR)(base + sec[i].VirtualAddress);
            *outTextSize = sec[i].VirtualSize;
            return TRUE;
        }
    }
    return FALSE;
}

static NTSTATUS PrepareAndApplyPatches(void)
{
    PVOID ntBase = NULL;
    PUCHAR textVa = NULL;
    ULONG textSize = 0;
    ULONG textRva = 0;
    ULONG off1 = 0, off2 = 0, off3 = 0, off4 = 0, off5 = 0;
    ULONG usedCaveStart[6], usedCaveEnd[6];
    ULONG usedCaveCount = 0;
    ULONG hits;
    NTSTATUS st;
    static const UCHAR kNop4[4] = { 0x00, 0xBF, 0x00, 0xBF };

    /* 1. Resolve ntoskrnl.exe runtime base via exported RtlPcToFileHeader */
    RtlPcToFileHeader((PVOID)&KeIpiGenericCall, &ntBase);
    if (!ntBase) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                   "[Rt81A32] RtlPcToFileHeader failed!\n");
        return STATUS_NOT_FOUND;
    }
    g_Status.KernelBase = (ULONG)(ULONG_PTR)ntBase;

    if (!LocateKernelTextSection(ntBase, &textVa, &textSize) || textSize < 0x10000u) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                   "[Rt81A32] Failed to locate ntoskrnl .text section (base=0x%08X)\n",
                   (unsigned)g_Status.KernelBase);
        return STATUS_NOT_FOUND;
    }
    textRva = (ULONG)((ULONG_PTR)textVa - (ULONG_PTR)ntBase);

    /* Patch 1 (Mandatory): KiRestoreFromTrapFrame user-mode return */
    {
        static const UCHAR pat1[34] = {
            0x4F,0xF0,0x00,0x03, 0xDD,0xE9,0x1C,0xC2, 0x03,0x93,
            0x11,0xF0,0x20,0x0F, 0x00,0xF0,0x00,0x80, 0x20,0xF0,0x01,0x00,
            0x41,0xF0,0x20,0x01, 0x6B,0x46, 0x68,0xB0, 0xAF,0xF3,0x1F,0x81
        };
        static const UCHAR msk1[34] = {
            0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF, 0x00,0xFC,0x00,0xD0, 0xFF,0xFF,0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF
        };
        hits = FindMaskedPatternUnique(textVa, textSize, pat1, msk1, sizeof(pat1), &off1);
        if (hits != 1) {
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                       "[Rt81A32] KiRestoreFromTrapFrame pattern hits=%lu (need 1)\n",
                       (unsigned long)hits);
            return STATUS_NOT_FOUND;
        }
    }

    /* Patch 2 (Mandatory): KeContextToKframes user-mode CPSR sanitize */
    {
        static const UCHAR pat2[24] = {
            0x33,0x6C, 0xC5,0xF8,0x80,0x30, 0x72,0x6C,
            0x00,0xF0,0x00,0x80, 0x00,0x4B, 0x13,0x40,
            0x43,0xF0,0x30,0x03, 0xC5,0xF8,0x84,0x30
        };
        static const UCHAR msk2[24] = {
            0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,
            0x00,0xFC,0x00,0xD0, 0x00,0xFF, 0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF
        };
        hits = FindMaskedPatternUnique(textVa, textSize, pat2, msk2, sizeof(pat2), &off2);
        if (hits != 1) {
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                       "[Rt81A32] KeContextToKframes pattern hits=%lu (need 1)\n",
                       (unsigned long)hits);
            return STATUS_NOT_FOUND;
        }
    }

    /* Queue Patch 1A & 1B */
    {
        PATCH_ENTRY *p1a = &g_SiteEntries[g_SiteCount++];
        p1a->Active   = TRUE;
        p1a->TargetVa = textVa + off1 + 0x0Eu;
        p1a->Length   = 4;
        KCopyBytes(p1a->Original, p1a->TargetVa, 4);
        KCopyBytes(p1a->Patched,  kNop4, 4);
        g_Status.RvaRestoreTrapBeq = textRva + off1 + 0x0Eu;

        PATCH_ENTRY *p1b = &g_SiteEntries[g_SiteCount++];
        p1b->Active   = TRUE;
        p1b->TargetVa = textVa + off1 + 0x16u;
        p1b->Length   = 4;
        KCopyBytes(p1b->Original, p1b->TargetVa, 4);
        KCopyBytes(p1b->Patched,  kNop4, 4);
        g_Status.RvaRestoreTrapOrr = textRva + off1 + 0x16u;

        g_Status.AppliedPatchMask |= RT81_PATCH_BIT_RESTORE_TRAP;
    }

    /*
     * Queue Patch 2: KeContextToKframes user-mode CPSR sanitize
     *
     * CRITICAL (proven from ARMv7 Cortex-A9 MEMORY.DMP):
     *   ntdll!RtlCaptureContext executes `mrs r1, apsr` (= `mrs r1, cpsr`), which on
     *   ARMv7 Cortex-A9 architecturally reads M[4:0]=0x10, A=1 (0x40), and T=0 (`0x20000050`),
     *   while storing Context->Pc with bit 0 = 1 (Thumb-2)!
     *   Every native Windows RT Thumb-2 CONTEXT (RtlCaptureContext, RtlUnwindEx, CreateThread)
     *   has Context->Pc bit 0 == 1. Only A32 contexts have Context->Pc bit 0 == 0 AND T == 0.
     *
     * Stub 2 (20 bytes):
     *   ldr   r2, [r6, #0x40]  ; r2 = Context->Pc
     *   orr   r3, r3, #0x10    ; ALWAYS enforce User mode M[4:0] = 0x10
     *   tst.w r2, #1           ; is Context->Pc bit 0 == 1 (Thumb-2)?
     *   it    ne               ; if bit 0 == 1 (ALL native WinRT code):
     *   orrne r3, r3, #0x20    ;   ALWAYS force CPSR.T = 1 (Thumb-2)!
     *   b.w   retVa            ; else (bit 0 == 0): preserve T bit from Context->Cpsr!
     */
    {
        ULONG caveOff = 0;
        ULONG_PTR siteVa = (ULONG_PTR)(textVa + off2 + 0x10u);
        ULONG_PTR retVa  = (ULONG_PTR)(textVa + off2 + 0x14u);
        UCHAR brToCave[4], brBack[4];

        if (!FindTrapZeroCave(textVa, textSize, off2 + 0x10u, 20u,
                              usedCaveStart, usedCaveEnd, usedCaveCount, &caveOff)) {
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                       "[Rt81A32] No cave found for KeContextToKframes Stub 2!\n");
            return STATUS_NOT_FOUND;
        }
        {
            ULONG_PTR caveVa = (ULONG_PTR)(textVa + caveOff);
            if (!EncodeThumb2BranchW(siteVa, caveVa, brToCave) ||
                !EncodeThumb2BranchW(caveVa + 16u, retVa, brBack)) {
                return STATUS_NOT_FOUND;
            }
            {
                static const UCHAR stub2Prefix[16] = {
                    0x32,0x6C,           /* ldr   r2, [r6, #0x40] */
                    0x43,0xF0,0x10,0x03, /* orr   r3, r3, #0x10   */
                    0x12,0xF0,0x01,0x0F, /* tst.w r2, #1          */
                    0x18,0xBF,           /* it    ne              */
                    0x43,0xF0,0x20,0x03  /* orrne r3, r3, #0x20   */
                };
                PATCH_ENTRY *c2 = &g_CaveEntries[g_CaveCount++];
                c2->Active   = TRUE;
                c2->TargetVa = (PVOID)caveVa;
                c2->Length   = 20;
                KZeroBytes(c2->Original, 20);
                KCopyBytes(c2->Patched, stub2Prefix, 16);
                KCopyBytes(c2->Patched + 16, brBack, 4);

                PATCH_ENTRY *p2 = &g_SiteEntries[g_SiteCount++];
                p2->Active   = TRUE;
                p2->TargetVa = (PVOID)siteVa;
                p2->Length   = 4;
                KCopyBytes(p2->Original, p2->TargetVa, 4);
                KCopyBytes(p2->Patched, brToCave, 4);

                usedCaveStart[usedCaveCount] = caveOff;
                usedCaveEnd[usedCaveCount]   = caveOff + 20u;
                ++usedCaveCount;
                g_Status.RvaCtxToKframesOrr  = textRva + off2 + 0x10u;
                g_Status.RvaCtxToKframesCave = textRva + caveOff;
                g_Status.AppliedPatchMask |= RT81_PATCH_BIT_CTX_TO_KFRAMES;
            }
        }
    }

    /* Patch 3 (Recommended): KiUndefinedInstructionException A32 PC adjustment */
    {
        static const UCHAR pat3[32] = {
            0xCD,0xE9,0x1E,0xEB, 0xD4,0xE9,0x02,0x45, 0x80,0x1E,
            0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
            0x40,0xF0,0x01,0x00, 0x01,0x23, 0x11,0xF0,0x0F,0x0F,
            0xCD,0xE9,0x20,0x01
        };
        static const UCHAR msk3[32] = {
            0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,
            0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
            0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF
        };
        hits = FindMaskedPatternUnique(textVa, textSize, pat3, msk3, sizeof(pat3), &off3);
        if (hits == 1) {
            ULONG caveOff = 0;
            if (FindTrapZeroCave(textVa, textSize, off3 + 0x12u, 16u,
                                 usedCaveStart, usedCaveEnd, usedCaveCount, &caveOff)) {
                ULONG_PTR siteVa = (ULONG_PTR)(textVa + off3 + 0x12u);
                ULONG_PTR retVa  = (ULONG_PTR)(textVa + off3 + 0x16u);
                ULONG_PTR caveVa = (ULONG_PTR)(textVa + caveOff);
                UCHAR brToCave[4], brBack[4];
                if (EncodeThumb2BranchW(siteVa, caveVa, brToCave) &&
                    EncodeThumb2BranchW(caveVa + 12u, retVa, brBack)) {
                    static const UCHAR stub3Prefix[12] = {
                        0x11,0xF0,0x20,0x0F, /* tst.w r1, #0x20  */
                        0x14,0xBF,           /* ite   ne         */
                        0x40,0xF0,0x01,0x00, /* orrne r0, r0, #1 */
                        0x80,0x1E            /* subeq r0, r0, #2 */
                    };
                    PATCH_ENTRY *c3 = &g_CaveEntries[g_CaveCount++];
                    c3->Active   = TRUE;
                    c3->TargetVa = (PVOID)caveVa;
                    c3->Length   = 16;
                    KZeroBytes(c3->Original, 16);
                    KCopyBytes(c3->Patched, stub3Prefix, 12);
                    KCopyBytes(c3->Patched + 12, brBack, 4);

                    PATCH_ENTRY *p3 = &g_SiteEntries[g_SiteCount++];
                    p3->Active   = TRUE;
                    p3->TargetVa = (PVOID)siteVa;
                    p3->Length   = 4;
                    KCopyBytes(p3->Original, p3->TargetVa, 4);
                    KCopyBytes(p3->Patched, brToCave, 4);

                    usedCaveStart[usedCaveCount] = caveOff;
                    usedCaveEnd[usedCaveCount]   = caveOff + 16u;
                    ++usedCaveCount;
                    g_Status.RvaUndefPcSite = textRva + off3 + 0x12u;
                    g_Status.RvaUndefPcCave = textRva + caveOff;
                    g_Status.AppliedPatchMask |= RT81_PATCH_BIT_UNDEF_PC;
                }
            }
        }
    }

    /* Patch 4 (Recommended): KiEnableVfp A32 return adjustment */
    {
        static const UCHAR pat4[18] = {
            0x10,0x36,
            0xB6,0xEC,0x20,0x0B,
            0xD6,0xEC,0x20,0x0B,
            0xDD,0xE9,0x04,0x67,
            0xDE,0xF3,0x02,0x8F
        };
        static const UCHAR msk4[18] = {
            0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF
        };
        hits = FindMaskedPatternUnique(textVa, textSize, pat4, msk4, sizeof(pat4), &off4);
        if (hits == 1) {
            ULONG caveOff = 0;
            if (FindTrapZeroCave(textVa, textSize, off4 + 0x0Au, 22u,
                                 usedCaveStart, usedCaveEnd, usedCaveCount, &caveOff)) {
                ULONG_PTR siteVa = (ULONG_PTR)(textVa + off4 + 0x0Au);
                ULONG_PTR caveVa = (ULONG_PTR)(textVa + caveOff);
                UCHAR brToCave[4];
                if (EncodeThumb2BranchW(siteVa, caveVa, brToCave)) {
                    static const UCHAR stub4[22] = {
                        0xFF,0xF3,0x00,0x86, /* mrs     r6, spsr           */
                        0x16,0xF0,0x20,0x0F, /* tst.w   r6, #0x20          */
                        0x08,0xBF,           /* it      eq                 */
                        0xAE,0xF1,0x02,0x0E, /* subeq.w lr, lr, #2         */
                        0xDD,0xE9,0x04,0x67, /* ldrd    r6, r7, [sp, #0x10]*/
                        0xDE,0xF3,0x02,0x8F  /* subs    pc, lr, #2         */
                    };
                    PATCH_ENTRY *c4 = &g_CaveEntries[g_CaveCount++];
                    c4->Active   = TRUE;
                    c4->TargetVa = (PVOID)caveVa;
                    c4->Length   = 22;
                    KZeroBytes(c4->Original, 22);
                    KCopyBytes(c4->Patched, stub4, 22);

                    PATCH_ENTRY *p4 = &g_SiteEntries[g_SiteCount++];
                    p4->Active   = TRUE;
                    p4->TargetVa = (PVOID)siteVa;
                    p4->Length   = 4;
                    KCopyBytes(p4->Original, p4->TargetVa, 4);
                    KCopyBytes(p4->Patched, brToCave, 4);

                    usedCaveStart[usedCaveCount] = caveOff;
                    usedCaveEnd[usedCaveCount]   = caveOff + 22u;
                    ++usedCaveCount;
                    g_Status.RvaEnableVfpSite = textRva + off4 + 0x0Au;
                    g_Status.RvaEnableVfpCave = textRva + caveOff;
                    g_Status.AppliedPatchMask |= RT81_PATCH_BIT_ENABLE_VFP;
                }
            }
        }
    }

    /*
     * Patch 5 (Recommended): KeContextFromKframes — clear Context->Pc bit 0 when T==0 (A32)
     * Ensures A32 Data Abort / IRQ / APC saved CONTEXT has even Context->Pc (bit 0 == 0),
     * matching Win10/11 SysArm32 and letting Stub 2 return to A32 cleanly after User APCs!
     *   +0x00: 6b6f      ldr   r3, [r5, #0x74]
     *   +0x02: a363      str   r3, [r4, #0x38]
     *   +0x04: ab6f      ldr   r3, [r5, #0x78]
     *   +0x06: e363      str   r3, [r4, #0x3c]
     *   +0x08: d5f88030  ldr.w r3, [r5, #0x80]
     *   +0x0C: 2364      str   r3, [r4, #0x40]
     *   +0x0E: d5f88430  ldr.w r3, [r5, #0x84]  <-- PATCH 5 -> b.w cave5
     *   +0x12: 6364      str   r3, [r4, #0x44]  <-- return target
     *   +0x14: 0123      movs  r3, #1
     *   +0x16: 5a05      lsls  r2, r3, #0x15
     */
    {
        static const UCHAR pat5[24] = {
            0x6B,0x6F, 0xA3,0x63, 0xAB,0x6F, 0xE3,0x63,
            0xD5,0xF8,0x80,0x30, 0x23,0x64,
            0xD5,0xF8,0x84,0x30, 0x63,0x64,
            0x01,0x23, 0x5A,0x05
        };
        static const UCHAR msk5[24] = {
            0xFF,0xFF, 0xFF,0xFF, 0xFF,0xFF, 0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,
            0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,
            0xFF,0xFF, 0xFF,0xFF
        };
        hits = FindMaskedPatternUnique(textVa, textSize, pat5, msk5, sizeof(pat5), &off5);
        if (hits == 1) {
            ULONG caveOff = 0;
            if (FindTrapZeroCave(textVa, textSize, off5 + 0x0Eu, 22u,
                                 usedCaveStart, usedCaveEnd, usedCaveCount, &caveOff)) {
                ULONG_PTR siteVa = (ULONG_PTR)(textVa + off5 + 0x0Eu);
                ULONG_PTR retVa  = (ULONG_PTR)(textVa + off5 + 0x12u);
                ULONG_PTR caveVa = (ULONG_PTR)(textVa + caveOff);
                UCHAR brToCave[4], brBack[4];
                if (EncodeThumb2BranchW(siteVa, caveVa, brToCave) &&
                    EncodeThumb2BranchW(caveVa + 18u, retVa, brBack)) {
                    static const UCHAR stub5Prefix[18] = {
                        0xD5,0xF8,0x84,0x30, /* ldr.w r3, [r5, #0x84] */
                        0x13,0xF0,0x20,0x0F, /* tst.w r3, #0x20       */
                        0x02,0xBF,           /* ittt  eq              */
                        0x22,0x6C,           /* ldreq r2, [r4, #0x40] */
                        0x22,0xF0,0x01,0x02, /* biceq r2, r2, #1      */
                        0x22,0x64            /* streq r2, [r4, #0x40] */
                    };
                    PATCH_ENTRY *c5 = &g_CaveEntries[g_CaveCount++];
                    c5->Active   = TRUE;
                    c5->TargetVa = (PVOID)caveVa;
                    c5->Length   = 22;
                    KZeroBytes(c5->Original, 22);
                    KCopyBytes(c5->Patched, stub5Prefix, 18);
                    KCopyBytes(c5->Patched + 18, brBack, 4);

                    PATCH_ENTRY *p5 = &g_SiteEntries[g_SiteCount++];
                    p5->Active   = TRUE;
                    p5->TargetVa = (PVOID)siteVa;
                    p5->Length   = 4;
                    KCopyBytes(p5->Original, p5->TargetVa, 4);
                    KCopyBytes(p5->Patched, brToCave, 4);

                    usedCaveStart[usedCaveCount] = caveOff;
                    usedCaveEnd[usedCaveCount]   = caveOff + 22u;
                    ++usedCaveCount;
                    g_Status.RvaCtxFromKframesSite = textRva + off5 + 0x0Eu;
                    g_Status.RvaCtxFromKframesCave = textRva + caveOff;
                    g_Status.AppliedPatchMask |= RT81_PATCH_BIT_CTX_FROM_KFRAMES;
                }
            }
        }
    }

    /* Step A: Write stub caves FIRST (nothing branches to them yet) */
    st = ExecuteBatch(g_CaveEntries, g_CaveCount, FALSE);
    if (!NT_SUCCESS(st)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                   "[Rt81A32] Failed to write stub caves: 0x%08X\n", (unsigned)st);
        return st;
    }

    /* Step B: Atomically apply all instruction/branch patches across all cores */
    st = ExecuteBatch(g_SiteEntries, g_SiteCount, FALSE);
    if (!NT_SUCCESS(st)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                   "[Rt81A32] Failed to apply patch sites: 0x%08X\n", (unsigned)st);
        (void)ExecuteBatch(g_CaveEntries, g_CaveCount, TRUE);
        return st;
    }

    g_PatchesApplied = TRUE;
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IofCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0;

    UNREFERENCED_PARAMETER(DeviceObject);

    if (irpSp->Parameters.DeviceIoControl.IoControlCode == IOCTL_RT81_A32_GET_STATUS) {
        if (irpSp->Parameters.DeviceIoControl.OutputBufferLength < sizeof(RT81_A32_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            KCopyBytes(Irp->AssociatedIrp.SystemBuffer, &g_Status, sizeof(RT81_A32_STATUS));
            info = sizeof(RT81_A32_STATUS);
            status = STATUS_SUCCESS;
        }
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IofCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID DriverUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING dosName;

    UNREFERENCED_PARAMETER(DriverObject);

    if (g_PatchesApplied) {
        (void)ExecuteBatch(g_SiteEntries, g_SiteCount, TRUE);
        (void)ExecuteBatch(g_CaveEntries, g_CaveCount, TRUE);
        g_PatchesApplied = FALSE;
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
                   "[Rt81A32] All patches cleanly restored.\n");
    }

    RtlInitUnicodeString(&dosName, RT81_A32_DOS_DEVICE_NAME);
    IoDeleteSymbolicLink(&dosName);
    if (g_DeviceObject) {
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    RTL_OSVERSIONINFOW ver;
    UNICODE_STRING devName, dosName, kdName;
    PVOID pKdEnabled;
    NTSTATUS st;

    UNREFERENCED_PARAMETER(RegistryPath);

    KZeroBytes(&g_Status, sizeof(g_Status));
    g_Status.StructSize = sizeof(RT81_A32_STATUS);
    g_Status.ActiveCpus = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);

    KZeroBytes(&ver, sizeof(ver));
    ver.dwOSVersionInfoSize = sizeof(ver);
    if (NT_SUCCESS(RtlGetVersion(&ver))) {
        g_Status.MajorVersion = ver.dwMajorVersion;
        g_Status.MinorVersion = ver.dwMinorVersion;
        g_Status.BuildNumber  = ver.dwBuildNumber;
    }

    RtlInitUnicodeString(&kdName, L"KdDebuggerEnabled");
    pKdEnabled = MmGetSystemRoutineAddress(&kdName);
    if (pKdEnabled && MmIsAddressValid(pKdEnabled)) {
        g_Status.KdDebuggerEnabled = (*(volatile BOOLEAN *)pKdEnabled) ? 1u : 0u;
    }

    if (!g_Status.KdDebuggerEnabled) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                   "[Rt81A32] WARNING: KdDebuggerEnabled=0! PatchGuard (0x109) may fire unless booted with bcdedit /debug on.\n");
    }

    RtlInitUnicodeString(&devName, RT81_A32_DEVICE_NAME);
    RtlInitUnicodeString(&dosName, RT81_A32_DOS_DEVICE_NAME);

    st = IoCreateDevice(DriverObject, 0, &devName, FILE_DEVICE_UNKNOWN,
                        FILE_DEVICE_SECURE_OPEN, FALSE, &g_DeviceObject);
    if (!NT_SUCCESS(st)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                   "[Rt81A32] IoCreateDevice failed: 0x%08X\n", (unsigned)st);
        return st;
    }

    st = IoCreateSymbolicLink(&dosName, &devName);
    if (!NT_SUCCESS(st)) {
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
        return st;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE]         = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;
    DriverObject->DriverUnload                         = DriverUnload;

    st = PrepareAndApplyPatches();
    if (!NT_SUCCESS(st)) {
        IoDeleteSymbolicLink(&dosName);
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
        return st;
    }

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
               "[Rt81A32] Loaded OK: OS=%lu.%lu.%lu ntBase=0x%08X cpus=%lu kd=%lu mask=0x%X "
               "restore=0x%X/0x%X ctx=0x%X undef=0x%X->0x%X vfp=0x%X->0x%X\n",
               (unsigned long)g_Status.MajorVersion,
               (unsigned long)g_Status.MinorVersion,
               (unsigned long)g_Status.BuildNumber,
               (unsigned)g_Status.KernelBase,
               (unsigned long)g_Status.ActiveCpus,
               (unsigned long)g_Status.KdDebuggerEnabled,
               (unsigned)g_Status.AppliedPatchMask,
               (unsigned)g_Status.RvaRestoreTrapBeq,
               (unsigned)g_Status.RvaRestoreTrapOrr,
               (unsigned)g_Status.RvaCtxToKframesOrr,
               (unsigned)g_Status.RvaUndefPcSite,
               (unsigned)g_Status.RvaUndefPcCave,
               (unsigned)g_Status.RvaEnableVfpSite,
               (unsigned)g_Status.RvaEnableVfpCave);

    return STATUS_SUCCESS;
}
