/*
 * WkDefender - PostWrite 模块（原 PostWriteContext.c，2026-10 更名）
 *
 * 迁移说明（重功能实现非复制）：
 *   - 主回调 FsPostWriteNotifyCallback：post-write 勒索行为检测（熵/双扩展/勒索扩展/
 *     蜜罐/写模式）+ 进程级评分聚合 + 告警（B3：AeReportIndicatorPair）
 *   - 进程活动表 64 槽静态（A2 决策）；C1 决策：单写算分 → 进程聚合 →
 *     超阈值（150）单次告警（IsFlagged），可疑写（≥30）限速日志
 *   - 熵：D1 决策独立计算（MDL 采样 + Shannon 查表，FSC-4 安全语义）
 *   - Dirty 置位：E1 决策保持 PreWrite 的 FspMarkFileModified 承担，
 *     主回调不重复置位（写尝试即失效，多扫无害；SS 为 post 成功才置位，
 *     语义偏差见主回调注释）
 *   - 蜜罐复用 FileScan FspIsHoneypotFile（同源 g_HoneypotFileNames 12 条）
 *   - 裁剪：ETW 双通道 / KTM 事务 / ScanCache 失效 / CommPort 载荷 /
 *     TeLogFileEvent / SHADOWSTRIKE_IS_READY 全局门控
 *
 * IRQL 纪律（PWR-1）：post-op 回调可运行至 DISPATCH（非缓存 I/O），
 * 入口先 DRAINING/IRQL 守卫，PAGED_CODE() 置后。
 */

#include "FileSystemInternal.h"   /* 内部私有头（2026-10 头重构更名）：include 公共头 + 内部接口 */
#include "../Common/Utils.h"   /* WkdAcquirePushLock* 推锁封装 */
#include "../AnalysisEngine/AnalysisEngine.h"
#include "../ThreatScoring/ThreatScoring.h"
#include "../Include/Exempts.h"
#include "../Include/Exempts.h"   /* 扩展名注册表（双扩展诱饵运行时判定，2026-10+） */
#include "../Include/FileUtils.h"   /* CoQueryFileIdentity 文件身份查询（2026-10 收敛自 WkdPwcpQueryFileIdentity） */
#include "../Process/ProcessMonitor.h"   /* WKD_PROCESS/WKD_FILE_CONTEXT + PsLookupWkdProcessByProcessId 引用契约（文件行为画像迁入，2026-10） */


/* 全局状态（2026-10 FS_ENGINE 聚合）：直接引用引擎聚合对象
 * WkdFileSystemEngine.PostWrite（类型 WKD_FS_POSTWRITEL_CONTEXT 定义于内部
 * 私有头 FileSystem\FileSystemInternal.h 三区，2026-10+ 去宏别名收口）。 */

/* 扩展名表（g_WkdPwcRansomwareExtensions）与双扩展诱饵检测已于 2026-10 收敛至 Exempts 注册表 */
/*（Exempts\ExemptExtension.c g_WkdExtRegistry：WkdExtAttrRansomware 位 / FspDetectDoubleExtension） */
/* ========================================================================== */
/* 前向声明                                                                    */
/* ========================================================================== */

static BOOLEAN
WkdPwcpShouldRateLimit(
    VOID
    );

static VOID
WkdPwcpUpdateProcessActivity(
    _Inout_ PWKD_FILE_CONTEXT FileContext,
    _In_ PWKD_FS_POSTWRITE_CONTEXT WriteContext
    );

static VOID
WkdPwcpApplyScoreDecay(
    _Inout_ PWKD_FILE_CONTEXT FileContext,
    _In_ PLARGE_INTEGER CurrentTime
    );

static VOID
FspAnalyzeWritePattern(
    _In_opt_ PWKD_STREAM_CONTEXT StreamContext,
    _Inout_ PWKD_FS_POSTWRITE_CONTEXT WriteContext
    );

static VOID
FspCalculateSuspicionScore(
    _Inout_ PWKD_FS_POSTWRITE_CONTEXT WriteContext
    );

static BOOLEAN
WkdPwcpLogAllowed(
    VOID
    );

/* ========================================================================== */
/* 初始化 / 关闭                                                               */
/* ========================================================================== */

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
FspInitializePostWriteCallback(
    VOID
    )
{
    LARGE_INTEGER currentTime;

    PAGED_CODE();

    RtlZeroMemory(&WkdFileSystemEngine.PostWrite.Statistics, sizeof(WkdFileSystemEngine.PostWrite.Statistics));

    /* 文件行为聚合（2026-10）随 WKD_PROCESS.FileContext 惰性挂载，无子系统级
     * 初始化/回收需求；进程通知注册同步撤销——PID 复用防护移交进程对象
     * 生命周期（PspDestroyProcess → WkdDestroyFileContext 统一回收）。 */
    ExInitializePushLock(&WkdFileSystemEngine.PostWrite.RateLimitLock);

    WkdFileSystemEngine.PostWrite.CurrentSecondLogs = 0;
    KeQuerySystemTime(&WkdFileSystemEngine.PostWrite.StartTime);
    KeQuerySystemTime(&currentTime);
    WkdFileSystemEngine.PostWrite.CurrentSecondStart = currentTime;

    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
WkdPwcShutdown(
    VOID
    )
{
    PAGED_CODE();

    /* 文件行为聚合随进程对象生命周期回收（PspDestroyProcess →
     * WkdDestroyFileContext，2026-10 迁移），子系统级关停无遗留资源；
     * 限速锁由引擎整体析构覆盖。 */
}

/* ========================================================================== */
/* 主回调：FsPostWriteNotifyCallback                                                    */
/* ========================================================================== */
/* 卸载竞态防护（2026-10）：入口 Acquire（就绪守卫之后）、所有出口经 Cleanup
 * 统一 ExReleaseRundownProtection；Acquire 失败（卸载清理期）→ fail-open 放行。
 * 注意：Acquire 之前的守卫出口（draining/IRQL/就绪门控/排除）直接 return
 * （未获取不可 Release）；Acquire 之后新增出口必须 goto Cleanup——严禁直接
 * return，漏 Release 将导致 FsCleanup 的 ExWaitForRundownProtectionRelease
 * 永久挂起。 */

_Use_decl_annotations_
FLT_POSTOP_CALLBACK_STATUS
FsPostWriteNotifyCallback(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    )
/*++
 * 主回调（ShadowStrikePostWrite）：
 *   1. DRAINING/IRQL 守卫（PWR-1：post-write 可运行至 DISPATCH）
 *   2. 成功写（IoStatus.Information>0）且非分页 I/O 才处理
 *   3. 读 stream context（E1：不置位——PreWrite 的 FspMarkFileModified
 *      已在写尝试时置 Dirty；SS 在 post 置 Dirty+Scanned=FALSE，wkd 的
 *      NeedsRescan = !Scanned || Dirty，Dirty 已触发重扫，语义等价）
 *   4. 熵（MDL 采样）+ 双扩展/勒索扩展/蜜罐 + 写模式 → 分数
 *   5. 进程聚合（C1）→ ≥150 单次告警（IsFlagged）+ ≥30 限速日志
 *--*/
{
    NTSTATUS status;
    HANDLE pid;
    PWKD_STREAM_CONTEXT streamContext = NULL;
    WKD_FS_POSTWRITE_CONTEXT writeContext;
    PWKD_PROCESS wkdProcess = NULL;
    PWKD_FILE_CONTEXT fileContext = NULL;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    BOOLEAN shouldAlert = FALSE;
    ULONG alertScore = 0;
    FLT_POSTOP_CALLBACK_STATUS result = FLT_POSTOP_FINISHED_PROCESSING;

    PAGED_CODE();

    if (!Data || !FltObjects) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    UNREFERENCED_PARAMETER(CompletionContext);

    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING) ||
        !NT_SUCCESS(Data->IoStatus.Status) ||
        Data->IoStatus.Information == 0 ||
        FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) ||
        KeGetCurrentIrql() > APC_LEVEL ||
        !ExAcquireRundownProtection(&WkdFileSystemEngine.RundownRef)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    /* boot 期跳过（ShadowFsIsBootPhase） */
    //if (WkdFspIsBootPhase()) {
    //    return FLT_POSTOP_FINISHED_PROCESSING;
    //}


    pid = PsGetCurrentProcessId();
    if (ExtShouldTrutProcess(pid)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    InterlockedIncrement(&WkdFileSystemEngine.PostWrite.Statistics.TotalPostWrites);

    /* 构造写上下文 */
    RtlZeroMemory(&writeContext, sizeof(writeContext));
    writeContext.ProcessId = pid;
    writeContext.ThreadId = PsGetCurrentThreadId();
    writeContext.BytesWritten = Data->IoStatus.Information;
    KeQuerySystemTime(&writeContext.Timestamp);

    if (Data->Iopb->Parameters.Write.ByteOffset.QuadPart != -1) {
        writeContext.WriteOffset = Data->Iopb->Parameters.Write.ByteOffset.QuadPart;
    }

    /* 取 stream context（E1：只读用于文件身份/覆写/追加检测） */
    status = FltGetStreamContext(
        FltObjects->Instance,
        FltObjects->FileObject,
        (PFLT_CONTEXT*)&streamContext
    );

    if (NT_SUCCESS(status)) {
        if (FsCheckStreamContextValidity(streamContext)) {
            writeContext.VolumeSerialNumber = streamContext->VolumeSerialNumber;
            writeContext.FileId = streamContext->FileId;
            writeContext.FileSize = streamContext->ScanFileSize;

            /* 整文件覆写 / 追加模式 */
            if (writeContext.WriteOffset == 0 &&
                (LONGLONG)writeContext.BytesWritten >= streamContext->ScanFileSize) {
                writeContext.IsFullOverwrite = TRUE;
            }
            if (writeContext.WriteOffset >=
                (LONGLONG)streamContext->ScanFileSize) {
                writeContext.IsAppend = TRUE;
            }
        } else {
            InterlockedIncrement(&WkdFileSystemEngine.PostWrite.Statistics.InvalidContexts);
        }
    } else {
        /* 无 stream context：尽力从文件对象取 FileId/大小（SS 用
         * CacheBuildKey 兜底，wkd 无 ScanCache → 直接查询等价字段；
         * 2026-10 结构体打包——失败项 0 哨兵 + FileId!=0 守卫承载兜底） */
        WKD_FILE_IDENTITY fileInfo;

        InterlockedIncrement(&WkdFileSystemEngine.PostWrite.Statistics.MissingStreamContexts);
        status = CoQueryFileIdentity(FltObjects->Instance, FltObjects->FileObject, &fileInfo);
        writeContext.VolumeSerialNumber = fileInfo.VolumeSerialNumber;
        writeContext.FileId = fileInfo.FileId;
        writeContext.FileSize = fileInfo.FileSize;
    }

    /* ================================================================== */
    /* 熵计算（D1）：MDL 采样 + Shannon 查表                                 */
    /* FSC-4：post-op 回调中用户态 WriteBuffer 不可信（已释放/换出/未映射）， */
    /* 仅 MDL 备份缓冲安全可访问——非 MDL 直接跳过而非 __try 兜底。          */
    /* ================================================================== */

    if (Data->Iopb->Parameters.Write.WriteBuffer &&
        !FlagOn(Data->Iopb->IrpFlags, IRP_NOCACHE) &&
        writeContext.BytesWritten > 0) {
        PVOID writeBuffer;
        ULONG bytesToAnalyze =
            min(writeContext.BytesWritten, WKD_PWC_ENTROPY_SAMPLE_SIZE);

        if (Data->Iopb->Parameters.Write.MdlAddress != NULL) {
            writeBuffer = MmGetSystemAddressForMdlSafe(
                Data->Iopb->Parameters.Write.MdlAddress,
                NormalPagePriority | MdlMappingNoExecute);
        } else {
            writeBuffer = NULL;
        }

        if (writeBuffer != NULL) {
            __try {
                writeContext.EntropyX100 = 
                    CoEntropyX1000ToX100(CoCalculateEntropy(writeBuffer, bytesToAnalyze, 256));

                InterlockedIncrement(&WkdFileSystemEngine.PostWrite.Statistics.EntropyCalculations);

                if (writeContext.EntropyX100 >= WKD_PWC_ENTROPY_HIGH_X100) {
                    writeContext.IsHighEntropy = TRUE;
                    InterlockedIncrement(&WkdFileSystemEngine.PostWrite.Statistics.HighEntropyWrites);
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                /* MDL 映射页异常——跳过熵检查 */
            }
        }
    }

    /* ================================================================== */
    /* 文件名 + 勒索扩展三查                                                 */
    /* ================================================================== */

    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo
    );
    if (!NT_SUCCESS(status)) goto Cleanup;

    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status)) goto Cleanup;

    writeContext.IsDoubleExtension = FspDetectDoubleExtension(
        &nameInfo->Name, &nameInfo->Extension);
    writeContext.IsKnownRansomwareExt = ExtIsRansomware(&nameInfo->Extension);
    writeContext.IsHoneypotFile = FspIsHoneypotFile(&nameInfo->Name);

    if (writeContext.IsDoubleExtension) {
        InterlockedIncrement(&WkdFileSystemEngine.PostWrite.Statistics.DoubleExtensionWrites);
    }
    if (writeContext.IsHoneypotFile) {
        InterlockedIncrement(&WkdFileSystemEngine.PostWrite.Statistics.HoneypotAccesses);
    }
    

    /* ================================================================== */
    /* 写模式分析 + 分数累积（C1：单写算分 → 进程聚合）                     */
    /* ================================================================== */

    FspAnalyzeWritePattern(streamContext, &writeContext);
    FspCalculateSuspicionScore(&writeContext);

    /* ================================================================== */
    /* 进程文件行为聚合（2026-10 迁 WKD_PROCESS.FileContext）：Lookup 进程   */
    /* 对象 → 惰性挂载 FileContext → PushLock 排他域内更新；引用计数保障   */
    /* 生命周期（Trusted 进程预分类跳过），原静态槽 revalidate 需求消失。  */
    /* ================================================================== */

    wkdProcess = PsLookupWkdProcessByProcessId(writeContext.ProcessId);
    if (wkdProcess && !wkdProcess->SecurityFlags.Trusted) {
        /* 文件行为上下文：纯惰性指针挂载（首次文件事件分配；Ensure 快路径
         * 返回已挂载指针/慢路径 CAS 发布——Ensure 失败仅内存不足，fail-open） */
        status = FsCreateWkdFileContextLazy(wkdProcess, &fileContext);
        if (!NT_SUCCESS(status)) goto Cleanup;

        fileContext->PrimaryFileClass = CoClassifyExtension(&nameInfo->Extension);
        

        if (writeContext.FileId != 0) {
            status = FspTrackFile(
                fileContext,
                writeContext.VolumeSerialNumber,
                writeContext.FileId);
            if (writeContext.IsNewUniqueFile) {
                InterlockedIncrement(
                    &WkdFileSystemEngine.PostWrite.Statistics.UniqueFileModifications);
            }
        }

        // WkdPwcpUpdateProcessActivity(fileContext, &writeContext);
        

        /* 告警判据（≥150 且未标记）——锁内置位，锁外上报 */
        //if (fileContext->SuspicionScore >= WKD_PWC_ALERT_THRESHOLD &&
        //    !fileContext->IsFlagged) {

        //    fileContext->IsFlagged = TRUE;
        //    alertScore = (ULONG)fileContext->SuspicionScore;
        //    shouldAlert = TRUE;
        //    InterlockedIncrement(&WkdFileSystemEngine.PostWrite.Statistics.RansomwareAlerts);
        //}

        
    }
    

    /* 引用契约：PsLookupWkdProcessByProcessId「查找即 +1」须配对释放（锁外） */
    if (wkdProcess != NULL) {
        PsDereferenceWkdProcess(wkdProcess);
        wkdProcess = NULL;
        fileContext = NULL;
    }

    /* 告警（锁外，B3：AeReportIndicatorPair 聚合——ThreatScoring 流水线，
     * 不在落锁期间调用） */
    //if (shouldAlert) {
    //    AeReportIndicatorPair(
    //        writeContext.ProcessId,
    //        writeContext.ProcessId,
    //        TsSourceIOC,
    //        TsIndicator_File_MassModify,
    //        AeThreatSeverityCritical);

    //    if (WkdPwcpLogAllowed()) {
    //        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
    //            "[WkDefender/PWC] RANSOMWARE ALERT: PID=%lu Score=%u "
    //            "File=%wZ\n",
    //            HandleToULong(writeContext.ProcessId),
    //            alertScore,
    //            &nameInfo->Name);
    //    }
    //}

    /* ================================================================== */
    /* 可疑写日志（≥30，限速）——SuspiciousOperations               */
    /* ================================================================== */

    //if (writeContext.SuspicionScore >= WKD_PWC_SCORE_SEQUENTIAL_OVERWRITE &&
    //    !WkdPwcpShouldRateLimit()) {

    //    InterlockedIncrement(&WkdFileSystemEngine.PostWrite.Statistics.SuspiciousOperations);
    //}

Cleanup:
    if (streamContext) FltReleaseContext((PFLT_CONTEXT)streamContext);
    if (nameInfo) FltReleaseFileNameInformation(nameInfo);
    ExReleaseRundownProtection(&WkdFileSystemEngine.RundownRef);
    return result;
}

/* ========================================================================== */
/* 私有工具 - 限速                                                             */
/* ========================================================================== */

static BOOLEAN
WkdPwcpShouldRateLimit(
    VOID
    )
{
    LARGE_INTEGER currentTime;
    LONGLONG secondsDiff;
    LONG currentCount;

    KeQuerySystemTime(&currentTime);

    secondsDiff = (currentTime.QuadPart -
                   WkdFileSystemEngine.PostWrite.CurrentSecondStart.QuadPart) / 10000000LL;

    if (secondsDiff >= 1) {
        WkdAcquirePushLockExclusive(&WkdFileSystemEngine.PostWrite.RateLimitLock);

        if ((currentTime.QuadPart -
             WkdFileSystemEngine.PostWrite.CurrentSecondStart.QuadPart) / 10000000LL >= 1) {
            WkdFileSystemEngine.PostWrite.CurrentSecondStart = currentTime;
            WkdFileSystemEngine.PostWrite.CurrentSecondLogs = 0;
        }

        WkdReleasePushLockExclusive(&WkdFileSystemEngine.PostWrite.RateLimitLock);
    }

    currentCount = InterlockedIncrement(&WkdFileSystemEngine.PostWrite.CurrentSecondLogs);
    return (currentCount > WKD_PWC_MAX_LOGS_PER_SECOND);
}

/* 告警日志专用限速（独立于可疑写日志，防告警洪泛刷屏） */
static BOOLEAN
WkdPwcpLogAllowed(
    VOID
    )
{
    return !WkdPwcpShouldRateLimit();
}

static VOID
WkdPwcpApplyScoreDecay(
    _Inout_ PWKD_FILE_CONTEXT FileContext,
    _In_ PLARGE_INTEGER CurrentTime
    )
{
    LONGLONG elapsedSeconds;
    LONG decay;
    LONG currentScore;
    LONG newScore;

    elapsedSeconds = (CurrentTime->QuadPart -
                      FileContext->LastScoreUpdate.QuadPart) / 10000000LL;

    if (elapsedSeconds > 0) {
        decay = (LONG)(elapsedSeconds * WKD_PWC_SCORE_DECAY_PER_SECOND);

        do {
            currentScore = FileContext->SuspicionScore;
            newScore = currentScore - decay;
            if (newScore < 0) {
                newScore = 0;
            }
        } while (InterlockedCompareExchange(&FileContext->SuspicionScore,
                                            newScore,
                                            currentScore) != currentScore);

        /* 调用方（UpdateProcessActivity）在 PushLock 排他锁内：
         * LastScoreUpdate 写入无撕裂风险 */
        FileContext->LastScoreUpdate = *CurrentTime;
    }
}

static VOID
WkdPwcpUpdateProcessActivity(
    _Inout_ PWKD_FILE_CONTEXT FileContext,
    _In_ PWKD_FS_POSTWRITE_CONTEXT WriteContext
    )
{
    PWKD_FILE_TRACKER node;
    LARGE_INTEGER windowAge;
    LONG oldScore;
    LONG desired;

    if (!FileContext || !WriteContext) return;

    /* 先衰减再加分 */
    WkdPwcpApplyScoreDecay(FileContext, &WriteContext->Timestamp);

    FileContext->LastWriteTime = WriteContext->Timestamp;

    /* 1s 窗口滚动重置（逐节点回收唯一文件链——排他锁内，ExFreePool
     * <= DISPATCH 合法；PushLock 排他域 <= APC 更无碍） */
    windowAge.QuadPart = WriteContext->Timestamp.QuadPart -
                         FileContext->WindowStart.QuadPart;
    if (windowAge.QuadPart > WKD_PWC_RAPID_WRITE_WINDOW_100NS) {
        FileContext->WindowStart = WriteContext->Timestamp;
        InterlockedExchange(&FileContext->WriteCount, 0);
        InterlockedExchange(&FileContext->HighEntropyWrites, 0);
        /* 原子计数域全量重置（FileScanner PreSetInfo 事件流五计数并入共享
         * 窗口 2026-09-22——本方持锁重置全量，防跨窗口残留虚高） */
        InterlockedExchange(&FileContext->RecentRenames, 0);
        InterlockedExchange(&FileContext->RecentDeletes, 0);
        InterlockedExchange(&FileContext->RecentTruncates, 0);
        InterlockedExchange(&FileContext->RecentHardLinks, 0);
        InterlockedExchange(&FileContext->RecentAttributes, 0);
        InterlockedExchange(&FileContext->UniqueFiles, 0);
        while (!IsListEmpty(&FileContext->TrackedFileList)) {
            node = (PWKD_FILE_TRACKER)RemoveHeadList(&FileContext->TrackedFileList);
            ExFreePoolWithTag(node, 'filT');
        }
        InterlockedExchange(&FileContext->TrackedFiles, 0);
    }

    InterlockedIncrement(&FileContext->WriteCount);

    if (WriteContext->IsHighEntropy) {
        InterlockedIncrement(&FileContext->HighEntropyWrites);
    }

    /* RawScore 累积（上限 500） */
    if (InterlockedAdd(&FileContext->RawScore,
                       WriteContext->SuspicionScore) > WKD_PWC_SCORE_MAX_ACCUMULATION) {
        InterlockedExchange(&FileContext->RawScore, WKD_PWC_SCORE_MAX_ACCUMULATION);
    }

    /* SuspicionScore 衰减后分数 CAS 累积（上限 500） */
    do {
        oldScore = FileContext->SuspicionScore;
        desired = oldScore + (LONG)WriteContext->SuspicionScore;
        if (desired > WKD_PWC_SCORE_MAX_ACCUMULATION) {
            desired = WKD_PWC_SCORE_MAX_ACCUMULATION;
        }
    } while (InterlockedCompareExchange(&FileContext->SuspicionScore,
                                        desired,
                                        oldScore) != oldScore);

    /* 快速写模式（勒索指标；原 IsRateLimited 死字段赋值随迁移删除——
     * 全项目无读取方，2026-10 死代码收敛） */
    if (FileContext->WriteCount > WKD_PWC_RANSOMWARE_WRITE_THRESHOLD) {
        InterlockedIncrement(&WkdFileSystemEngine.PostWrite.Statistics.RapidWriteDetections);
    }

    /* 快速大量文件修改（勒索指标，+70 CAS） */
    if (FileContext->UniqueFiles > WKD_PWC_RANSOMWARE_FILE_THRESHOLD) {
        do {
            oldScore = FileContext->SuspicionScore;
            desired = oldScore + WKD_PWC_SCORE_RAPID_FILE_MODIFICATIONS;
            if (desired > WKD_PWC_SCORE_MAX_ACCUMULATION) {
                desired = WKD_PWC_SCORE_MAX_ACCUMULATION;
            }
        } while (InterlockedCompareExchange(&FileContext->SuspicionScore,
                                            desired,
                                            oldScore) != oldScore);
    }
}


/* ========================================================================== */
/* 私有工具 - 写模式与评分                                                     */
/* ========================================================================== */

static VOID
FspAnalyzeWritePattern(
    _In_opt_ PWKD_STREAM_CONTEXT StreamContext,
    _Inout_ PWKD_FS_POSTWRITE_CONTEXT WriteContext
    )
{
    if (WriteContext == NULL) {
        return;
    }

    /* 整文件覆写（勒索常见） */
    if (WriteContext->IsFullOverwrite) {
        WriteContext->SuspicionScore += WKD_PWC_SCORE_FULL_FILE_OVERWRITE;
    }

    /* 从头顺序覆写（加密模式） */
    if (WriteContext->WriteOffset == 0 &&
        !WriteContext->IsAppend &&
        WriteContext->BytesWritten > WKD_PWC_SMALL_WRITE_THRESHOLD) {

        WriteContext->IsSequential = TRUE;
        WriteContext->SuspicionScore += WKD_PWC_SCORE_SEQUENTIAL_OVERWRITE;
    }

    /* 大写入覆写已有文件（批量加密） */
    if (WriteContext->BytesWritten >= WKD_PWC_LARGE_WRITE_THRESHOLD &&
        !WriteContext->IsAppend &&
        StreamContext != NULL) {

        WriteContext->SuspicionScore += WKD_PWC_SCORE_LARGE_WRITE_OVERWRITE;
    }
}

static VOID
FspCalculateSuspicionScore(
    _Inout_ PWKD_FS_POSTWRITE_CONTEXT WriteContext
    )
{
    if (WriteContext == NULL) {
        return;
    }

    if (WriteContext->IsDoubleExtension) {
        WriteContext->SuspicionScore += WKD_PWC_SCORE_DOUBLE_EXTENSION;
    }
    if (WriteContext->IsKnownRansomwareExt) {
        WriteContext->SuspicionScore += WKD_PWC_SCORE_KNOWN_RANSOM_EXT;
    }
    if (WriteContext->IsHoneypotFile) {
        WriteContext->SuspicionScore += WKD_PWC_SCORE_HONEYPOT_ACCESS;
    }
    if (WriteContext->IsHighEntropy) {
        WriteContext->SuspicionScore += WKD_PWC_SCORE_HIGH_ENTROPY;
    }
}

/* 无 stream context 时的文件身份兜底查询已收敛至 Common\FileUtils 的
 * CoQueryFileIdentity（2026-10：原 WkdPwcpQueryFileIdentity 删除；
 * FileId/FileSize 逐项独立尽力语义保持——Standard 失败不再短路 FileId，
 * 由 0 哨兵 + FileId!=0 守卫（FspTrackFile 入口）承载等价行为）。 */

/* ========================================================================== */
/* 统计                                                                        */
/* ========================================================================== */

FORCEINLINE
LONG
WkdPwcAtomicRead32(
    _In_ volatile LONG* Target
    )
{
    return InterlockedCompareExchange(Target, 0, 0);
}

_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
WkdPwcGetStatistics(
    _Out_opt_ PULONG TotalPostWrites,
    _Out_opt_ PULONG HighEntropyWrites,
    _Out_opt_ PULONG RansomwareAlerts
    )
{
    if (TotalPostWrites != NULL) {
        *TotalPostWrites = (ULONG)WkdPwcAtomicRead32(
            &WkdFileSystemEngine.PostWrite.Statistics.TotalPostWrites);
    }
    if (HighEntropyWrites != NULL) {
        *HighEntropyWrites = (ULONG)WkdPwcAtomicRead32(
            &WkdFileSystemEngine.PostWrite.Statistics.HighEntropyWrites);
    }
    if (RansomwareAlerts != NULL) {
        *RansomwareAlerts = (ULONG)WkdPwcAtomicRead32(
            &WkdFileSystemEngine.PostWrite.Statistics.RansomwareAlerts);
    }
    return STATUS_SUCCESS;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
WkdPwcGetErrorStatistics(
    _Out_opt_ PULONG InvalidContexts,
    _Out_opt_ PULONG MissingStreamContexts,
    _Out_opt_ PULONG AllocationFailures
    )
{
    if (InvalidContexts != NULL) {
        *InvalidContexts = (ULONG)WkdPwcAtomicRead32(
            &WkdFileSystemEngine.PostWrite.Statistics.InvalidContexts);
    }
    if (MissingStreamContexts != NULL) {
        *MissingStreamContexts = (ULONG)WkdPwcAtomicRead32(
            &WkdFileSystemEngine.PostWrite.Statistics.MissingStreamContexts);
    }
    if (AllocationFailures != NULL) {
        *AllocationFailures = (ULONG)WkdPwcAtomicRead32(
            &WkdFileSystemEngine.PostWrite.Statistics.AllocationFailures);
    }
    return STATUS_SUCCESS;
}

_IRQL_requires_max_(APC_LEVEL)
VOID
WkdPwcResetStatistics(
    VOID
    )
{
    PAGED_CODE();

    InterlockedExchange(&WkdFileSystemEngine.PostWrite.Statistics.TotalPostWrites, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostWrite.Statistics.HighEntropyWrites, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostWrite.Statistics.DoubleExtensionWrites, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostWrite.Statistics.RapidWriteDetections, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostWrite.Statistics.HoneypotAccesses, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostWrite.Statistics.RansomwareAlerts, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostWrite.Statistics.SuspiciousOperations, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostWrite.Statistics.UniqueFileModifications, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostWrite.Statistics.EntropyCalculations, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostWrite.Statistics.InvalidContexts, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostWrite.Statistics.MissingStreamContexts, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostWrite.Statistics.AllocationFailures, 0);
    KeQuerySystemTime(&WkdFileSystemEngine.PostWrite.StartTime);
}
