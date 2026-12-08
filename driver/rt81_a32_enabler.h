#ifndef RT81_A32_ENABLER_H
#define RT81_A32_ENABLER_H

#ifdef _KERNEL_MODE
#include <stdint.h>
typedef uint8_t   UCHAR, BOOLEAN, *PUCHAR;
typedef int8_t    CCHAR, CHAR;
typedef uint16_t  USHORT, WCHAR, *PWSTR;
typedef int16_t   SHORT;
typedef uint32_t  ULONG, *PULONG;
typedef int32_t   LONG, NTSTATUS, *PLONG;
typedef uint32_t  ULONG_PTR, SIZE_T;
typedef int32_t   LONG_PTR;
typedef void      VOID, *PVOID;
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#define FILE_DEVICE_UNKNOWN 0x00000022u
#define METHOD_BUFFERED     0u
#define FILE_READ_ACCESS    0x0001u
#else
#include <windows.h>
#include <winioctl.h>
#include <stdint.h>
#endif

#define RT81_A32_DEVICE_NAME     L"\\Device\\Rt81A32Enabler"
#define RT81_A32_DOS_DEVICE_NAME L"\\DosDevices\\Rt81A32Enabler"
#define RT81_A32_USER_PATH       L"\\\\.\\Rt81A32Enabler"

#define IOCTL_RT81_A32_GET_STATUS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS)

#define RT81_PATCH_BIT_RESTORE_TRAP     (1u << 0) /* KiRestoreFromTrapFrame (P2/P3) */
#define RT81_PATCH_BIT_CTX_TO_KFRAMES   (1u << 1) /* KeContextToKframes (P4 NtContinue) */
#define RT81_PATCH_BIT_UNDEF_PC         (1u << 2) /* KiUndefinedInstructionException (A32 UNDEF PC) */
#define RT81_PATCH_BIT_ENABLE_VFP       (1u << 3) /* KiEnableVfp (A32 lazy VFP return) */
#define RT81_PATCH_BIT_CTX_FROM_KFRAMES (1u << 4) /* KeContextFromKframes (clear Pc bit0 when T=0) */

typedef struct _RT81_A32_STATUS {
    ULONG StructSize;
    ULONG MajorVersion;
    ULONG MinorVersion;
    ULONG BuildNumber;
    ULONG KernelBase;
    ULONG ActiveCpus;
    ULONG KdDebuggerEnabled;
    ULONG AppliedPatchMask;
    ULONG RvaRestoreTrapBeq;
    ULONG RvaRestoreTrapOrr;
    ULONG RvaCtxToKframesOrr;
    ULONG RvaCtxToKframesCave;
    ULONG RvaUndefPcSite;
    ULONG RvaUndefPcCave;
    ULONG RvaEnableVfpSite;
    ULONG RvaEnableVfpCave;
    ULONG RvaCtxFromKframesSite;
    ULONG RvaCtxFromKframesCave;
} RT81_A32_STATUS, *PRT81_A32_STATUS;

#endif /* RT81_A32_ENABLER_H */
