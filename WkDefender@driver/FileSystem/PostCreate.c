/*
 * WkDefender - PostCreate 上下文模块（迁移 ShadowStrike PostCreate.c）
 *
 * 迁移说明（重功能实现非复制）：
 *   - 主回调 FsPostCreateNotifyCallback：create 成功后挂 FLT_STREAM_CONTEXT（文件标识/属性
 *     分类/verdict 关联/变更基线）+ FLT_STREAMHANDLE_CONTEXT（per-open）
 *   - CompletionContext：能力模块 FsPreCreateNotifyCallback（FileSystem\PreCreate.c）同步扫描后
 *     分配（verdict/评分），经 FLT_PREOP_SUCCESS_WITH_CALLBACK 传递，本模块消费并释放（lookaside+防双释）
 *   - 修改闭环：薄层 FspPreWrite/FsPreSetInformationNotifyCallback 经 FspMarkFileModified /
 *     WkdPocInvalidateFileVerdict 置 Dirty → verdict 失效 → 后续 create/cleanup
 *     经 WkdPocHasFreshVerdict 判定重扫
 *   - 卷实例 context / BeEngineSubmitEvent / RansomwareMonitored 等在 wkd 无对应，
 *     裁剪（勒索评分归 ProcessFileContext；ThreatScore 仅记录）
 *
 * IRQL 纪律（FSC-1）：Post-op 回调可运行至 DISPATCH（draining），
 * 主回调入口必须非分页；DRAINING/IRQL 守卫先于 PAGED_CODE()。
 */

#include "FileSystemInternal.h"   /* 内部私有头（2026-10 头重构更名）：include 公共头 + 内部接口 */
#include "../Common/Utils.h"
#include "../Include/Exempts.h"   /* 扩展名注册表（CoClassifyExtension 主分类查询，2026-10 聚合） */
#include "../Include/FileUtils.h"   /* CoQueryFileIdentity 文件身份/卷信息查询（2026-10 收敛自 FspQueryFileInformation/FspQueryVolumeSerialNumber） */


/* ========================================================================== */
/* 私有常量/结构                                                               */
/* ========================================================================== */
/* 2026-10：扩展名分类表 g_WkdPocExtensionTable 已聚合迁往
 * Exempts\ExemptExtension.c 扩展名注册表（CoClassifyExtension 二分查询）。
 * 分类统一复用 Exempts 域主分类 WKD_EXTENSION_TYPE：0-12 对齐原 POC 分类，
 * 13-15 资产类（SourceCode/Design/DiskImage）直接保留不再折叠；
 * 旧 WKD_POC_FILE_CLASS 枚举与 WkdPocpClassifyFileExtension 已删除。 */

/* ========================================================================== */
/* 全局状态（2026-10 FS_ENGINE 聚合）                                          */
/* ========================================================================== */

/* 状态直挂：PostCreate 上下文直接经 WkdFileSystemEngine.PostCreate 字段访问（类型
 * WKD_FS_POSTCREATE_CONTEXT 定义于内部私有头 FileSystem\FileSystemInternal.h 十四区；
 * 2026-10 已删除 WkdFileSystemEngine.PostCreate 宏收口，本文件全部引用直写字段） */

/* ========================================================================== */
/* 扩展名分类（2026-10 聚合）                                                  */
/* ========================================================================== */
/* 分类数据（主分类 + 正交属性）已统一迁往 Exempts\ExemptExtension.c 扩展名
 * 注册表：CoClassifyExtension 二分查询。旧 g_WkdPocExtensionTable 已删除。         */

/* ========================================================================== */
/* 前向声明                                                                    */
/* ========================================================================== */

static BOOLEAN
WkdPocpShouldLogOperation(
    VOID
    );

/* 文件身份/卷序号查询已收敛至 Common\FileUtils 的 CoQueryFileIdentity
 * （2026-10：原 FspQueryFileInformation/FspQueryVolumeSerialNumber 删除，
 * FileId/LastWriteTime/CreationTime/FileSize/VolumeSerial 按需统一查询）。 */

static VOID
WkdPocpSetTrackingFlags(
    _Inout_ PWKD_STREAM_CONTEXT Stream,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PFLT_FILE_NAME_INFORMATION NameInfo
    );

static NTSTATUS
WkdPocpCreateHandleContext(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PFLT_CALLBACK_DATA Data,
    _Out_ PWKD_POC_HANDLE_CONTEXT* OutContext
    );

static NTSTATUS
FspQueryFileAttributes(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PWKD_STREAM_CONTEXT Stream
    );

static VOID
WkdPocpCacheFileName(
    _In_ PFLT_FILE_NAME_INFORMATION NameInfo,
    _Inout_ PWKD_STREAM_CONTEXT Stream
    );

FORCEINLINE
LONG64
WkdPocAtomicRead64(
    _In_ volatile LONG64* Target
    )
{
    return InterlockedCompareExchange64(Target, 0, 0);
}

/* ========================================================================== */
/* 初始化 / 关闭                                                               */
/* ========================================================================== */

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
FspInitializePostCreateCallback(
    VOID
    )
{
    LONG previousValue;
    LARGE_INTEGER currentTime;

    PAGED_CODE();

    RtlZeroMemory(&WkdFileSystemEngine.PostCreate.Statistics, sizeof(WkdFileSystemEngine.PostCreate.Statistics));
    RtlZeroMemory(&WkdFileSystemEngine.PostCreate.Config, sizeof(WkdFileSystemEngine.PostCreate.Config));


    /* 2026-10：CompletionLookaside 仓库随快递单生命周期迁 FspInitializePreCreateCallback
     * （PreCreate.c）——开单方自备仓库，PostCreate 不再管池。 */

    /* 默认配置（PocpInitializeDefaultConfig） */
    WkdFileSystemEngine.PostCreate.Config.EnableContextCaching = TRUE;
    WkdFileSystemEngine.PostCreate.Config.EnableChangeTracking = TRUE;
    WkdFileSystemEngine.PostCreate.Config.EnableHandleContexts = TRUE;
    WkdFileSystemEngine.PostCreate.Config.LogContextCreation = FALSE;

    KeQuerySystemTime(&WkdFileSystemEngine.PostCreate.Statistics.StartTime);

    KeQuerySystemTime(&currentTime);
    InterlockedExchange64(&WkdFileSystemEngine.PostCreate.CurrentSecondStart, currentTime.QuadPart);
    InterlockedExchange(&WkdFileSystemEngine.PostCreate.CurrentSecondLogs, 0);

    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
WkdPocShutdown(
    VOID
    )
{
    PAGED_CODE();

    /* CompletionLookaside 删除已随 2026-10 迁移归 FspShutdownPreCreateContext
     * （PreCreate.c）——本文件无快递单资源可释，保留入口维持编排器逆序对称。 */
}

/* CompletionContext 快递单生命周期（分配/撕单/防双释）2026-10 整体迁
 * PreCreate.c（FspAllocateCompletionContext / WkdPocFreeCompletionContext）
 * ——开单与撕单同属快递单生命周期，随仓库 CompletionLookaside 一并归
 * PreCreate 模块；本文件仅消费（主回调 Cleanup 处撕单，经公共头声明）。 */

/*++
 * WkdPocpApplyVerdict
 *   completion verdict 落库到 stream context（Phase 3/7/9 三路共用）：
 *   Scanned/ScanResult/ThreatScore/ScanTime + Scanned 跟踪位。
 *   Locked = TRUE 时在 stream->Lock 独占锁内更新（context 已对外发布、
 *   并发可见——Phase 3 复用 / Phase 9 并发竞争回填）；FALSE 时 context
 *   尚未挂载、无并发读者，免锁直接写（Phase 7 新建路径）。
 *   注：Phase 9 原实现漏置 WkdPocTrackingScanned，统一后补齐（与
 *   Phase 3 对称）。IRQL：≤ APC_LEVEL（主回调 draining 守卫保证）。
 *--*/
_IRQL_requires_max_(APC_LEVEL)
static FORCEINLINE VOID
WkdPocpApplyVerdict(
    _Inout_ PWKD_STREAM_CONTEXT Stream,
    _In_ PWKD_COMPLETION_CONTEXT Ctx,
    _In_ BOOLEAN Locked
    )
{
    if (Locked) {
        WkdAcquirePushLockExclusive(&Stream->Lock);
    }
    Stream->Scanned = TRUE;
    Stream->ScanResult = Ctx->ScanResult;
    Stream->ThreatScore = Ctx->ThreatScore;
    KeQuerySystemTime(&Stream->ScanTime);
    Stream->TrackingFlags |= WkdPocTrackingScanned;
    if (Locked) {
        WkdReleasePushLockExclusive(&Stream->Lock);
    }
}

/* ========================================================================== */
/* 主回调：FsPostCreateNotifyCallback                                                   */
/* 壳（2026-10 子系统级卸载竞态防护）：Acquire 失败（卸载中）→ fail-open 放行；  */
/* 卸载竞态防护（2026-10）：入口 ExAcquireRundownProtection、所有出口经 Exit
 * 统一 ExReleaseRundownProtection；Acquire 失败（卸载清理期）→ fail-open 放行。
 * 注意：Acquire 之前的守卫出口直接 return（未获取不可 Release）；Acquire 之后
 * 新增出口必须 goto Exit——严禁直接 return，漏 Release 将导致 FsCleanup 的
 * ExWaitForRundownProtectionRelease 永久挂起。 */
_Use_decl_annotations_
FLT_POSTOP_CALLBACK_STATUS
FsPostCreateNotifyCallback(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    )
/*++
 * 主回调（ShadowStrikePostCreate Phase 1-11）：
 *   1. create 成功后挂 stream context（文件标识/属性/分类/verdict 关联/变更基线）
 *   2. 可选挂 handle context（per-open）
 *   3. 成功路径不阻断（恒 FLT_POSTOP_FINISHED_PROCESSING）
 *--*/
{
    NTSTATUS status;
    PWKD_STREAM_CONTEXT stream = NULL;
    PWKD_STREAM_CONTEXT existingStream = NULL;
    PWKD_COMPLETION_CONTEXT completionCtx = NULL;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    WKD_FILE_IDENTITY fileInfo;
    WKD_EXTENSION_TYPE fileClass = WkdExtTypeUnknown;
    FLT_POSTOP_CALLBACK_STATUS result = FLT_POSTOP_FINISHED_PROCESSING;

    if (!Data || !FltObjects ||
        FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING) || 
        KeGetCurrentIrql() > APC_LEVEL ||
        !ExAcquireRundownProtection(&WkdFileSystemEngine.RundownRef)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }  

    InterlockedIncrement(&WkdFileSystemEngine.PostCreate.Statistics.TotalPostCreates);

    /* boot 期防御：PreCreate 在 boot 窗口内已跳过扫描（无 completion 分配），
     * 此处兜底跳过上下文挂载（防御性，保 boot 速度）。completion 若泄漏至此
     * 将在 Cleanup 释放。 */
    //if (WkdFspIsBootPhase()) {
    //    goto Cleanup;
    //}

    /* 仅处理 create 成功路径 */
    if (!NT_SUCCESS(Data->IoStatus.Status)) {
        goto Cleanup;
    }

    /* 目录跳过（仅跟踪文件） */
    if (FlagOn(Data->Iopb->Parameters.Create.Options, FILE_DIRECTORY_FILE)) {
        InterlockedIncrement(&WkdFileSystemEngine.PostCreate.Statistics.DirectoriesSkipped);
        goto Cleanup;
    }

    /* 卷打开跳过 */
    if (FlagOn(FltObjects->FileObject->Flags, FO_VOLUME_OPEN)) {
        InterlockedIncrement(&WkdFileSystemEngine.PostCreate.Statistics.VolumeOpensSkipped);
        goto Cleanup;
    }

    /* ===================================================================== */
    /* PHASE 2：校验 completion context（verdict 传递）                      */
    /* ===================================================================== */

    if (CompletionContext != NULL) {
        completionCtx = (PWKD_COMPLETION_CONTEXT)CompletionContext;
        if (!WkdPocIsValidCompletionContext(completionCtx)) {
            InterlockedIncrement(&WkdFileSystemEngine.PostCreate.Statistics.InvalidContexts);
            completionCtx = NULL;
        }
    }

    /* ===================================================================== */
    /* PHASE 3：复用已有 stream context                                      */
    /* ===================================================================== */

    status = FltGetStreamContext(
        FltObjects->Instance,
        FltObjects->FileObject,
        (PFLT_CONTEXT*)&existingStream);

    if (NT_SUCCESS(status)) {
        /* 已有上下文：应用 verdict（若本次已扫描）+ 更新访问计数 */
        InterlockedIncrement(&WkdFileSystemEngine.PostCreate.Statistics.ContextsReused);

        if (completionCtx != NULL && completionCtx->WasScanned) {
            WkdPocpApplyVerdict(existingStream, completionCtx, TRUE);
            InterlockedIncrement(&WkdFileSystemEngine.PostCreate.Statistics.ScannedFiles);
        }

        KeQuerySystemTime(&existingStream->LastAccessTime);
        InterlockedIncrement(&existingStream->OpenCount);

        FltReleaseContext((PFLT_CONTEXT)existingStream);
        existingStream = NULL;

        goto CreateHandleContext;
    }

    /* ===================================================================== */
    /* PHASE 4：分配新 stream context                                       */
    /* ===================================================================== */

    status = FltAllocateContext(
        FltObjects->Filter,
        FLT_STREAM_CONTEXT,
        sizeof(WKD_STREAM_CONTEXT),
        NonPagedPoolNx,
        (PFLT_CONTEXT*)&stream);

    if (!NT_SUCCESS(status)) {
        /* 非致命：分配失败只是不跟踪此文件 */
        InterlockedIncrement(&WkdFileSystemEngine.PostCreate.Statistics.ContextsFailed);
        goto Cleanup;
    }

    RtlZeroMemory(stream, sizeof(WKD_STREAM_CONTEXT));
    stream->Signature = FLT_STREAM_CONTEXT_SIGNATURE;
    stream->SecurityCookie = FspComputeSecurityCookie(stream);
    ExInitializePushLock(&stream->Lock);
    stream->OpenCount = 1;

    /* ===================================================================== */
    /* PHASE 5：采集文件信息（FileId/大小/时间戳/卷序列号）                   */
    /* ===================================================================== */

    /* 单次查询全项打包（2026-10 结构体重构：原「四项文件信息 + 卷序号」
     * 两次调用合一；首败即弃——任一项失败全零包，字段直入 stream 与
     * stream 预零等价，不产生部分结果污染） */
    status = CoQueryFileIdentity(
        FltObjects->Instance, FltObjects->FileObject, &fileInfo);
    stream->FileId = fileInfo.FileId;
    stream->ScanFileSize = fileInfo.FileSize;   /* 2026-09-23 修复：WKD_FS_FILE_IDENTITY.FileSize 为 ULONG64，无 QuadPart */
    stream->LastWriteTime = fileInfo.LastWriteTime;
    stream->CreationTime = fileInfo.CreationTime;
    stream->VolumeSerialNumber = fileInfo.VolumeSerialNumber;

    /* ===================================================================== */
    /* PHASE 6：名称获取/分类/tracking 标志                                  */
    /* ===================================================================== */

    status = FltGetFileNameInformation(Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo);
    if (!NT_SUCCESS(status)) goto Cleanup;

    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status)) goto Cleanup;
    
    if (WkdFileSystemEngine.PostCreate.Config.EnableContextCaching) {
        WkdPocpCacheFileName(nameInfo, stream);
    }

    fileClass = CoClassifyExtension(&nameInfo->Extension);
    stream->FileClass = fileClass;

    WkdPocpSetTrackingFlags(stream, FltObjects, nameInfo);
   
    /* ===================================================================== */
    /* PHASE 7：应用 verdict（completion context）                           */
    /* ===================================================================== */

    if (completionCtx != NULL && completionCtx->WasScanned) {
        WkdPocpApplyVerdict(stream, completionCtx, FALSE);
        InterlockedIncrement(&WkdFileSystemEngine.PostCreate.Statistics.ScannedFiles);

        /* 注：SS 此处上送 BeEngineSubmitEvent（ThreatScore>0）。wkd 无对应
         * 事件（SS 该分支属预留相位，completion 实际为 NULL），评分仅记录。 */

        if (WkdFileSystemEngine.PostCreate.Config.LogContextCreation &&
            WkdPocpShouldLogOperation()) {
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
                "[WkDefender/POC] Context created with verdict: "
                "FileId=0x%llX, Score=%u, Class=%d\n",
                fileInfo.FileId, completionCtx->ThreatScore, fileClass);
        }
    }

    /* ===================================================================== */
    /* PHASE 8：属性缓存（非致命）                                            */
    /* ===================================================================== */

    status = FspQueryFileAttributes(FltObjects, stream);

    /* ===================================================================== */
    /* PHASE 9：挂载 stream context（KEEP_IF_EXISTS 处理并发竞争）            */
    /* ===================================================================== */

    status = FltSetStreamContext(
        FltObjects->Instance,
        FltObjects->FileObject,
        FLT_SET_CONTEXT_KEEP_IF_EXISTS,
        (PFLT_CONTEXT)stream,
        (PFLT_CONTEXT*)&existingStream);

    if (status == STATUS_FLT_CONTEXT_ALREADY_DEFINED) {
        /* 并发：其他线程已挂载，复用其上下文并回填 verdict */
        InterlockedIncrement(&WkdFileSystemEngine.PostCreate.Statistics.ContextsReused);

        if (existingStream != NULL) {
            if (completionCtx != NULL && completionCtx->WasScanned) {
                WkdPocpApplyVerdict(existingStream, completionCtx, TRUE);
            }
            FltReleaseContext((PFLT_CONTEXT)existingStream);
            existingStream = NULL;
        }
    } else if (NT_SUCCESS(status)) {
        InterlockedIncrement(&WkdFileSystemEngine.PostCreate.Statistics.ContextsCreated);
    } else {
        /* 挂载失败：非致命 */
        InterlockedIncrement(&WkdFileSystemEngine.PostCreate.Statistics.ContextsFailed);
        if (WkdPocpShouldLogOperation()) {
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                "[WkDefender/POC] FltSetStreamContext failed: 0x%08X\n", status);
        }
    }

    /* ===================================================================== */
    /* PHASE 10：handle context（per-open，可选）                             */
    /* ===================================================================== */

CreateHandleContext:
    if (WkdFileSystemEngine.PostCreate.Config.EnableHandleContexts) {
        PWKD_POC_HANDLE_CONTEXT handleContext = NULL;

        status = WkdPocpCreateHandleContext(FltObjects, Data, &handleContext);
        if (NT_SUCCESS(status) && handleContext != NULL) {
            /* set 成功后 fltmgr 持有引用，释放我们的 */
            FltReleaseContext((PFLT_CONTEXT)handleContext);
            handleContext = NULL;
        }
    }

    /* ===================================================================== */
    /* CLEANUP                                                                 */
    /* ===================================================================== */

Cleanup:
    if (nameInfo != NULL) {
        FltReleaseFileNameInformation(nameInfo);
    }

    if (stream != NULL) {
        /* FltSetStreamContext 成功后 fltmgr 持有引用；此处释放本次引用 */
        FltReleaseContext((PFLT_CONTEXT)stream);
    }

    if (completionCtx != NULL) {
        WkdPocFreeCompletionContext(&completionCtx);
    }

/* 统一出口（2026-10 重构后错误路径已全部 goto Cleanup，经 fall-through 到达）：
     * Release rundown 后返回 result。漏 Release 将导致 FsCleanup 的
     * ExWaitForRundownProtectionRelease 永久挂起。 */
    ExReleaseRundownProtection(&WkdFileSystemEngine.RundownRef);
    return result;
}

/* ========================================================================== */
/* handle context（per-open；PocGetOrCreateHandleContext）            */
/* ========================================================================== */

static NTSTATUS
WkdPocpCreateHandleContext(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PFLT_CALLBACK_DATA Data,
    _Out_ PWKD_POC_HANDLE_CONTEXT* OutContext
    )
{
    NTSTATUS status;
    PWKD_POC_HANDLE_CONTEXT context = NULL;
    PWKD_POC_HANDLE_CONTEXT existingStream = NULL;

    PAGED_CODE();

    if (FltObjects == NULL || Data == NULL || OutContext == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *OutContext = NULL;

    if (FltObjects->Instance == NULL || FltObjects->FileObject == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    if (FltObjects->Filter == NULL) {
        return STATUS_DEVICE_NOT_READY;
    }

    /* 已有则直接复用 */
    status = FltGetStreamHandleContext(
        FltObjects->Instance,
        FltObjects->FileObject,
        (PFLT_CONTEXT*)&context);
    if (NT_SUCCESS(status)) {
        if (WkdPocIsValidHandleContext(context)) {
            *OutContext = context;
            return STATUS_SUCCESS;
        }
        InterlockedIncrement(&WkdFileSystemEngine.PostCreate.Statistics.InvalidContexts);
        FltReleaseContext((PFLT_CONTEXT)context);
        context = NULL;
    }

    /* 分配（必须 FltAllocateContext：FltSetStreamHandleContext 要求
     * filter-managed context，不能用 lookaside 裸池） */
    status = FltAllocateContext(
        FltObjects->Filter,
        FLT_STREAMHANDLE_CONTEXT,
        sizeof(WKD_POC_HANDLE_CONTEXT),
        NonPagedPoolNx,
        (PFLT_CONTEXT*)&context);
    if (!NT_SUCCESS(status)) {
        InterlockedIncrement(&WkdFileSystemEngine.PostCreate.Statistics.HandleContextsFailed);
        return status;
    }

    RtlZeroMemory(context, sizeof(WKD_POC_HANDLE_CONTEXT));
    context->Signature = WKD_POC_HANDLE_CONTEXT_SIGNATURE;
    context->SecurityCookie = FspComputeSecurityCookie(context);
    ExInitializePushLock(&context->Lock);
    context->ProcessId = PsGetCurrentProcessId();
    context->ThreadId = PsGetCurrentThreadId();

    /* 安全：内核发起打开（IoCreateFileEx/NtCreateSection 图像映射路径）时
     * SecurityContext 可为 NULL——无 NULL 守卫会 BSOD。缺省补零。 */
    if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
        context->DesiredAccess =
            Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    } else {
        context->DesiredAccess = 0;
    }
    context->CreateOptions =
        Data->Iopb->Parameters.Create.Options & FILE_VALID_OPTION_FLAGS;
    context->ShareAccess = Data->Iopb->Parameters.Create.ShareAccess;
    KeQuerySystemTime(&context->OpenTime);

    status = FltSetStreamHandleContext(
        FltObjects->Instance,
        FltObjects->FileObject,
        FLT_SET_CONTEXT_KEEP_IF_EXISTS,
        (PFLT_CONTEXT)context,
        (PFLT_CONTEXT*)&existingStream);

    if (status == STATUS_FLT_CONTEXT_ALREADY_DEFINED) {
        FltReleaseContext((PFLT_CONTEXT)context);
        context = NULL;
        if (existingStream != NULL && WkdPocIsValidHandleContext(existingStream)) {
            *OutContext = existingStream;
            return STATUS_SUCCESS;
        }
        if (existingStream != NULL) {
            InterlockedIncrement(&WkdFileSystemEngine.PostCreate.Statistics.InvalidContexts);
            FltReleaseContext((PFLT_CONTEXT)existingStream);
        }
        return STATUS_UNSUCCESSFUL;
    }

    if (!NT_SUCCESS(status)) {
        FltReleaseContext((PFLT_CONTEXT)context);
        context = NULL;
        InterlockedIncrement(&WkdFileSystemEngine.PostCreate.Statistics.HandleContextsFailed);
        return status;
    }

    InterlockedIncrement(&WkdFileSystemEngine.PostCreate.Statistics.HandleContextsCreated);
    *OutContext = context;
    return STATUS_SUCCESS;
}

/* ========================================================================== */
/* 修改跟踪（薄层 PreWrite/PreSetInformation/Cleanup 消费）                   */
/* 2026-10 迁移：FspMarkFileModified 实现迁往 ProcessFileContext.c（勒索评分  */
/*   模块收编"修改计数"入口，与 WkdPfcpNotifyFileOperation 写路径统计同域）；  */
/*   本节保留 verdict 失效/新鲜度判定。声明仍在 FileSystemInternal.h 共享。   */
/* ========================================================================== */

_IRQL_requires_max_(APC_LEVEL)
VOID
WkdPocInvalidateFileVerdict(
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
{
    PWKD_STREAM_CONTEXT ctx = NULL;
    NTSTATUS status;

    PAGED_CODE();

    if (FltObjects == NULL || FltObjects->Instance == NULL ||
        FltObjects->FileObject == NULL) {
        return;
    }

    status = FltGetStreamContext(
        FltObjects->Instance,
        FltObjects->FileObject,
        (PFLT_CONTEXT*)&ctx);
    if (!NT_SUCCESS(status) || ctx == NULL) {
        return;
    }

    if (!FsCheckStreamContextValidity(ctx)) {
        InterlockedIncrement(&WkdFileSystemEngine.PostCreate.Statistics.InvalidContexts);
        FltReleaseContext((PFLT_CONTEXT)ctx);
        return;
    }

    WkdAcquirePushLockExclusive(&ctx->Lock);

    ctx->Scanned = FALSE;
    ctx->Dirty = TRUE;
    ctx->TrackingFlags &= ~WkdPocTrackingScanned;
    ctx->TrackingFlags &= ~WkdPocTrackingCached;
    ctx->TrackingFlags |= WkdPocTrackingModified;

    WkdReleasePushLockExclusive(&ctx->Lock);

    FltReleaseContext((PFLT_CONTEXT)ctx);
}

_IRQL_requires_max_(APC_LEVEL)
BOOLEAN
WkdPocHasFreshVerdict(
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
{
    PWKD_STREAM_CONTEXT ctx = NULL;
    NTSTATUS status;
    BOOLEAN fresh = FALSE;

    PAGED_CODE();

    if (FltObjects == NULL || FltObjects->Instance == NULL ||
        FltObjects->FileObject == NULL) {
        return FALSE;
    }

    status = FltGetStreamContext(
        FltObjects->Instance,
        FltObjects->FileObject,
        (PFLT_CONTEXT*)&ctx);
    if (!NT_SUCCESS(status)) return FALSE;

    if (FsCheckStreamContextValidity(ctx) && !WkdPocNeedsRescan(ctx)) {
        fresh = TRUE;
    }

    FltReleaseContext((PFLT_CONTEXT)ctx);
    return fresh;
}

/* ========================================================================== */
/* 统计                                                                        */
/* ========================================================================== */

_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
WkdPocGetStatistics(
    _Out_opt_ PULONG TotalPostCreates,
    _Out_opt_ PULONG ContextsCreated,
    _Out_opt_ PULONG ContextsReused,
    _Out_opt_ PULONG ContextsFailed
    )
{
    if (TotalPostCreates != NULL) {
        *TotalPostCreates = (ULONG)InterlockedCompareExchange(
            &WkdFileSystemEngine.PostCreate.Statistics.TotalPostCreates, 0, 0);
    }
    if (ContextsCreated != NULL) {
        *ContextsCreated = (ULONG)InterlockedCompareExchange(
            &WkdFileSystemEngine.PostCreate.Statistics.ContextsCreated, 0, 0);
    }
    if (ContextsReused != NULL) {
        *ContextsReused = (ULONG)InterlockedCompareExchange(
            &WkdFileSystemEngine.PostCreate.Statistics.ContextsReused, 0, 0);
    }
    if (ContextsFailed != NULL) {
        *ContextsFailed = (ULONG)InterlockedCompareExchange(
            &WkdFileSystemEngine.PostCreate.Statistics.ContextsFailed, 0, 0);
    }
    return STATUS_SUCCESS;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
WkdPocGetErrorStatistics(
    _Out_opt_ PULONG SignatureMismatches,
    _Out_opt_ PULONG InvalidContexts,
    _Out_opt_ PULONG DoubleFreeAttempts
    )
{
    if (SignatureMismatches != NULL) {
        *SignatureMismatches = (ULONG)InterlockedCompareExchange(
            &WkdFileSystemEngine.PostCreate.Statistics.SignatureMismatches, 0, 0);
    }
    if (InvalidContexts != NULL) {
        *InvalidContexts = (ULONG)InterlockedCompareExchange(
            &WkdFileSystemEngine.PostCreate.Statistics.InvalidContexts, 0, 0);
    }
    if (DoubleFreeAttempts != NULL) {
        *DoubleFreeAttempts = (ULONG)InterlockedCompareExchange(
            &WkdFileSystemEngine.PostCreate.Statistics.DoubleFreeAttempts, 0, 0);
    }
    return STATUS_SUCCESS;
}

_IRQL_requires_max_(APC_LEVEL)
VOID
WkdPocResetStatistics(
    VOID
    )
{
    PAGED_CODE();

    InterlockedExchange(&WkdFileSystemEngine.PostCreate.Statistics.TotalPostCreates, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostCreate.Statistics.ContextsCreated, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostCreate.Statistics.ContextsReused, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostCreate.Statistics.ContextsFailed, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostCreate.Statistics.ContextsSkipped, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostCreate.Statistics.DirectoriesSkipped, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostCreate.Statistics.VolumeOpensSkipped, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostCreate.Statistics.HandleContextsCreated, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostCreate.Statistics.HandleContextsFailed, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostCreate.Statistics.ScannedFiles, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostCreate.Statistics.SignatureMismatches, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostCreate.Statistics.InvalidContexts, 0);
    InterlockedExchange(&WkdFileSystemEngine.PostCreate.Statistics.DoubleFreeAttempts, 0);
    KeQuerySystemTime(&WkdFileSystemEngine.PostCreate.Statistics.StartTime);
}

/* ========================================================================== */
/* 私有工具                                                                    */
/* ========================================================================== */

/* 限速：每秒最多 WKD_POC_LOG_RATE_LIMIT_PER_SEC 条日志（对齐 SS） */
static BOOLEAN
WkdPocpShouldLogOperation(
    VOID
    )
{
    LARGE_INTEGER currentTime;
    LONGLONG secondStart;
    LONGLONG elapsed;

    KeQuerySystemTime(&currentTime);
    secondStart = WkdPocAtomicRead64(&WkdFileSystemEngine.PostCreate.CurrentSecondStart);
    elapsed = currentTime.QuadPart - secondStart;

    if (elapsed >= WKD_POC_ONE_SECOND_100NS) {
        if (InterlockedCompareExchange64(
                &WkdFileSystemEngine.PostCreate.CurrentSecondStart,
                currentTime.QuadPart,
                secondStart) == secondStart) {
            InterlockedExchange(&WkdFileSystemEngine.PostCreate.CurrentSecondLogs, 0);
        }
    }

    if (WkdFileSystemEngine.PostCreate.CurrentSecondLogs >= WKD_POC_LOG_RATE_LIMIT_PER_SEC) {
        return FALSE;
    }
    InterlockedIncrement(&WkdFileSystemEngine.PostCreate.CurrentSecondLogs);
    return TRUE;
}

/* 文件身份/卷序号查询已收敛至 Common\FileUtils 的 CoQueryFileIdentity
 * （2026-10：原 FspQueryFileInformation（四项逐项尽力）/FspQueryVolumeSerialNumber
 * 删除迁入统一助手；卷查询缓冲同步修复——原 sizeof(FILE_FS_VOLUME_INFORMATION)
 * 仅容纳空标签，带卷标卷会 STATUS_BUFFER_OVERFLOW 截断，现预留 64B 标签空间）。 */

/* 卷类型（网络/可移除）+ ADS 冒号检测（PocpSetTrackingFlags） */
static VOID
WkdPocpSetTrackingFlags(
    _Inout_ PWKD_STREAM_CONTEXT Stream,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PFLT_FILE_NAME_INFORMATION NameInfo
    )
{
    FLT_VOLUME_PROPERTIES volumeProps;
    ULONG bytesReturned;
    NTSTATUS status;

    PAGED_CODE();

    if (Stream == NULL) {
        return;
    }

    if (FltObjects->Volume != NULL) {
        status = FltGetVolumeProperties(
            FltObjects->Volume,
            &volumeProps,
            sizeof(volumeProps),
            &bytesReturned);
        if (NT_SUCCESS(status)) {
            if (volumeProps.DeviceCharacteristics & FILE_REMOTE_DEVICE) {
                Stream->TrackingFlags |= WkdPocTrackingNetwork;
            }
            if (volumeProps.DeviceCharacteristics & FILE_REMOVABLE_MEDIA) {
                Stream->TrackingFlags |= WkdPocTrackingRemovable;
            }
        }
    }

    /* ADS 检测：排除盘符冒号后，路径中再出现 ':' 视为 ADS */
    if (NameInfo != NULL && NameInfo->Name.Buffer != NULL) {
        USHORT nameLen = NameInfo->Name.Length / sizeof(WCHAR);

        if (nameLen >= 5) {
            USHORT i;
            for (i = 3; i < nameLen; i++) {
                if (NameInfo->Name.Buffer[i] == L':') {
                    Stream->TrackingFlags |= WkdPocTrackingAds;
                    break;
                }
            }
        }
    }
}

/* 属性缓存 + 属性类 tracking flags（PocQueryFileAttributes） */
static NTSTATUS
FspQueryFileAttributes(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PWKD_STREAM_CONTEXT Stream
    )
{
    NTSTATUS status;
    FILE_BASIC_INFORMATION basicInfo;

    PAGED_CODE();

    if (FltObjects == NULL || Stream == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    if (FltObjects->Instance == NULL || FltObjects->FileObject == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    status = FltQueryInformationFile(
        FltObjects->Instance,
        FltObjects->FileObject,
        &basicInfo,
        sizeof(basicInfo),
        FileBasicInformation,
        NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WkdAcquirePushLockExclusive(&Stream->Lock);

    Stream->FileAttributes = basicInfo.FileAttributes;

    // https://learn.microsoft.com/zh-cn/windows/win32/fileio/file-attribute-constants
    if (basicInfo.FileAttributes & FILE_ATTRIBUTE_HIDDEN) {
        Stream->TrackingFlags |= WkdPocTrackingHidden;
    }
    if (basicInfo.FileAttributes & FILE_ATTRIBUTE_SYSTEM) {
        Stream->TrackingFlags |= WkdPocTrackingSystem;
    }
    if (basicInfo.FileAttributes & FILE_ATTRIBUTE_READONLY) {
        Stream->TrackingFlags |= WkdPocTrackingReadOnly;
    }
    if (basicInfo.FileAttributes & FILE_ATTRIBUTE_TEMPORARY) {
        Stream->TrackingFlags |= WkdPocTrackingTemporary;
    }
    if (basicInfo.FileAttributes & FILE_ATTRIBUTE_ENCRYPTED) {
        Stream->TrackingFlags |= WkdPocTrackingEncrypted;
    }
    if (basicInfo.FileAttributes & FILE_ATTRIBUTE_COMPRESSED) {
        Stream->TrackingFlags |= WkdPocTrackingCompressed;
    }
    if (basicInfo.FileAttributes & FILE_ATTRIBUTE_SPARSE_FILE) {
        Stream->TrackingFlags |= WkdPocTrackingSparse;
    }

    WkdReleasePushLockExclusive(&Stream->Lock);

    return STATUS_SUCCESS;
}

/* 名称缓存（FinalComponent + 扩展名，去前导点） */
static VOID
WkdPocpCacheFileName(
    _In_ PFLT_FILE_NAME_INFORMATION NameInfo,
    _Inout_ PWKD_STREAM_CONTEXT Stream
    )
{
    USHORT copyLength;

    PAGED_CODE();

    if (NameInfo == NULL || Stream == NULL) {
        return;
    }

    WkdAcquirePushLockExclusive(&Stream->Lock);

    if (NameInfo->FinalComponent.Buffer != NULL &&
        NameInfo->FinalComponent.Length > 0) {
        copyLength = min(
            NameInfo->FinalComponent.Length,
            (WKD_POC_MAX_CACHED_NAME - 1) * sizeof(WCHAR));
        RtlCopyMemory(
            Stream->CachedFileName,
            NameInfo->FinalComponent.Buffer,
            copyLength);
        Stream->CachedFileName[copyLength / sizeof(WCHAR)] = L'\0';
        Stream->CachedFileNameLength = copyLength / sizeof(WCHAR);
    }

    if (NameInfo->Extension.Buffer != NULL && NameInfo->Extension.Length > 0) {
        PCWSTR extStart = NameInfo->Extension.Buffer;
        USHORT extLen = NameInfo->Extension.Length;

        if (extLen >= sizeof(WCHAR) && *extStart == L'.') {
            extStart++;
            extLen -= sizeof(WCHAR);
        }

        copyLength = min(extLen, (WKD_POC_MAX_CACHED_EXTENSION - 1) * sizeof(WCHAR));
        RtlCopyMemory(Stream->CachedExtension, extStart, copyLength);
        Stream->CachedExtension[copyLength / sizeof(WCHAR)] = L'\0';
        Stream->CachedExtensionLength = copyLength / sizeof(WCHAR);
    }

    WkdReleasePushLockExclusive(&Stream->Lock);
}