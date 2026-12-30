#ifndef TERMINUS_KPF_H
#define TERMINUS_KPF_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Kernel patchfinder for Terminus.
//
// Derives every build-specific value of a KRWTargetProfile from the exact
// fileset kernelcache of the running build, instead of a hand-maintained
// static table:
//
//   * kernel layout: static base, image size, __TEXT_EXEC
//   * host_statistics64 cache table: HOST_VM_INFO64 relay plus the two bulk
//     slots, with their chained-fixup data pointers
//   * IOMobileGraphicsFamily trace ring and counter
//   * a 0x3000-byte writable scratch window
//   * ANE plane geometry, from the stack frames and call sites of
//     populateBindIO -> populateAllIOBinds ->
//     traverseAllProcedureAndOperationGraphs -> programLoadFromMachoFile
//
// Nothing here touches the device; the input is the kernelcache image only.

typedef enum {
    KPFScratchNone = 0,
    KPFScratchPrelinkTail = 1,  // anonymous padding before __LINKINFO
    KPFScratchKernelDataTail = 2,  // kernel __DATA linker padding
    KPFScratchTraceRingTail = 3,  // last 0x3000 bytes of the graphics ring
} KPFScratchKind;

typedef struct {
    // Kernel layout.
    uint64_t staticKernelBase;
    uint64_t imageSize;
    uint64_t textExecBase;
    uint64_t textExecProbeSize;
    uint64_t filesetBase;  // chained-fixup base

    // host_statistics64 cache.
    uint64_t hostStatsSignature;
    uint64_t hostStatsTable;
    uint64_t hostVMInfo64ControlBase;
    uint64_t hostVMInfo64DataBase;
    uint64_t bulkReadControlBase;
    uint64_t bulkReadDataBase;
    uint32_t bulkReadFlavor;
    uint32_t bulkReadCount;
    uint64_t bulkReadAckControlBase;
    uint64_t bulkReadAckDataBase;
    uint32_t bulkReadAckFlavor;
    uint32_t bulkReadAckCount;
    char hostStatsVariant[8];

    // Graphics trace ring.
    uint64_t traceRingBase;
    uint64_t traceRingCounter;
    int traceRingCodeVerified;

    // Scratch.
    uint64_t scratchBase;
    uint64_t scratchSize;
    KPFScratchKind scratchKind;

    // ANE geometry.
    char aneInterface[96];
    uint64_t fnPopulateBindIO;
    uint64_t fnPopulateAllIOBinds;
    uint64_t fnTraverse;
    uint64_t fnProgramLoad;
    uint32_t helperFrameSize;  // populateAllIOBinds
    uint32_t mainFrameSize;  // traverseAll...
    uint32_t bindRecordStackOffset;  // record passed to populateBindIO
    uint32_t planeTableStackOffset;  // record + 0x2c
    // Low planes; the high half is always low + 1.
    uint32_t helperSavedPlane[31];  // x19..x30 valid, else 0
    uint32_t mainSavedPlane[31];
    uint32_t writeRegister;  // traverse register passed on as x3
    uint32_t writeLowPlane;
    uint32_t thisRegister;
    uint32_t thisLowPlane;
    uint32_t procedureRegister;
    uint32_t procedureLowPlane;
    uint32_t callerProcedureStackOffset;
    uint32_t callerProcedureLowPlane;
    uint32_t framePointerLowPlane;
    uint32_t readSinkRegister;
    uint32_t readSinkLowPlane;
    uint32_t readContextRegister;
    uint32_t readContextLowPlane;
    uint32_t rawPostObjectLinkOffset;  // as loaded by programLoad
    uint32_t readPostObjectLinkOffset;  // 0 when it is the legacy pair

    // Process and sandbox layout, used after kernel read/write is up.
    // Zero when the pattern was not found; the kernel primitive itself does
    // not depend on these.
    uint64_t allproc;  // LIST_HEAD of struct proc
    uint32_t procPidOffset;  // proc->p_pid
    uint32_t procROOffset;  // proc->p_proc_ro
    uint32_t procROCredOffset;  // proc_ro->p_ucred
    uint32_t credLabelOffset;  // ucred->cr_label
    uint32_t labelSandboxOffset;  // label->l_perpolicy[sandbox slot]

    char kernelUUID[40];
} KPFResult;

// Returns 0 on success. On failure `error` holds a short reason.
int kpf_derive(const uint8_t *kernelcache, size_t size, KPFResult *result,
               char *error, size_t errorSize);

// Loads a raw or IM4P/LZFSE kernelcache from disk and derives it.
int kpf_derive_file(const char *path, KPFResult *result, char *error,
                    size_t errorSize);

const char *kpf_scratch_kind_name(KPFScratchKind kind);

#ifdef __cplusplus
}
#endif

#endif
