/**************************************************/
/*  PreSetInformation 前置回调（强信号阻断 + 上送）  */
/*  迁移自薄层 Callbacks\FileSystemNotification.c   */
/*  FsPreSetInformationNotifyCallback 段（2026-10 提取）          */
/*                                                  */
/*  活代码：FsPreSetInformationNotifyCallback 检测流水线（分派/    */
/*    自保护/敏感文件/硬链接/卷影/速率/评分），由     */
/*    薄层回调表 IRP_MJ_SET_INFORMATION 直接引用      */
/*    （回调名保留，注册不变）。                     */
/*  依赖：FileScan/ProcessFileContext/USBDeviceControl */
/*    /FileBackupEngine/PostCreate/Exempts/    */
/*    ThreatScoring（均经公共头 Include\FileSystem.h）*/
/*                                                  */
/*  事件上送原语 FspSendFileEvent 保留在薄层（去      */
/*    static，公共头声明）：PreWrite/PreCreate 共用   */
/*    事件上送层语义（WKD_FS_FILE_FLAG_* 已上移公共   */
/*    头）。备份目录豁免 FspIsBackupDirectory 已迁     */
/*    FileBackupEngine.c（2026-09-22，owner 收口）。  */
/**************************************************/

#include "FileSystemInternal.h"        /* 内部私有头（2026-10 头重构更名）：include 公共头 + 内部接口 */
#include "../Notification/NotificationManager.h"   /* WKD_FLT_OP_* 操作类型 */
#include "../AnalysisEngine/AnalysisEngine.h"      /* AeReportIndicatorPair 评分上报（声明位于 AnalysisEngine.h） */
#include "../Include/Exempts.h"             /* ExtShouldTrutProcess 可信进程豁免 */
#include "../ThreatScoring/ThreatScoring.h"        /* TsIndicator_* / TsSourceIOC 指示枚举 */

/* FspIsBackupDirectory 已迁 FileBackupEngine.c（2026-09-22：备份目录判定与
 * FbepConstructBackupPath 路径构造同族收口，声明归 FileSystemInternal.h FBE 区） */

/**************************************************/
/*       SetInformation 前置回调（强信号阻断 + 上送）*/
/**************************************************/

/* 提取 Rename/Link 目标路径的最大缓冲（PSI_MAX_RENAME_BUFFER_SIZE） */
#define WKD_FS_MAX_RENAME_BUFFER_SIZE  65535

/*++
 * FsPreSetInformationNotifyCallback
 *   删除/重命名/硬链接/截断/属性 的 CoW 备份 + 强信号阻断 + 事件上送
 *   （勒索回滚能力 + T1003.003 凭据硬链接 + T1485 截断 + T1070.006 属性）。
 *   强信号（自保护/敏感文件/凭据硬链接）内核无条件阻断；勒索弱信号评分
 *   归 ProcessFileContext（2026-09 接线，Rename/Delete/Truncate 入槽）。
 *   【迁移】2026-10 自薄层 Callbacks\FileSystemNotification.c 提取，
 *   static 去除（声明入公共头），回调表 IRP_MJ_SET_INFORMATION 引用不变。
 *--*/
/* 卸载竞态防护（2026-10）：入口 Acquire（守卫之后）、所有出口经 Cleanup
 * 统一 ExReleaseRundownProtection；Acquire 失败（卸载清理期）→ fail-open 放行。
 * 注意：Acquire 之前的守卫出口（KernelMode/分页IO/排除/非监控类）直接 return
 * （未获取不可 Release）；Acquire 之后新增出口必须 goto Cleanup 或经既有
 * CleanupOperation/BlockOperation 标签收敛——严禁直接 return，漏 Release
 * 将导致 FsCleanup 的 ExWaitForRundownProtectionRelease 永久挂起。 */
_IRQL_requires_max_(PASSIVE_LEVEL)
FLT_PREOP_CALLBACK_STATUS
FsPreSetInformationNotifyCallback(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
    )
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    WKD_FS_OPERATION_TYPE opType;
    HANDLE pid;
    UNICODE_STRING newFilePath = { 0 };
    BOOLEAN newFilePathAllocated = FALSE;
    BOOLEAN blockDelete = FALSE;
    BOOLEAN blockRename = FALSE;
    BOOLEAN blockHardLink = FALSE;
    FLT_PREOP_CALLBACK_STATUS result = FLT_PREOP_SUCCESS_NO_CALLBACK;

    PAGED_CODE();

    if (!Data || !FltObjects || !CompletionContext) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    *CompletionContext = NULL;

    // InterlockedIncrement(&WkdFileSystemEngine.PreSetInfo.Statistics.TotalPreCreateCalls);

    if (Data->RequestorMode == KernelMode ||
        (Data->Iopb && (
            FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) ||
            FlagOn(Data->Iopb->IrpFlags, IRP_SYNCHRONOUS_PAGING_IO))) ||
        !ExAcquireRundownProtection(&WkdFileSystemEngine.RundownRef)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* USB 设备控制（迁移 2026-08 接线）：只读卷 rename/delete 阻断（T1052.001）。
     * fail-safe：UDC 未初始化/禁用 → WkdUdcIsSetInfoBlocked 返回 FALSE（放行）。 */
    //if (WkdUdcIsSetInfoBlocked(FltObjects)) {
    //    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
    //        "[WkDefender/FS] BLOCKED set-info on read-only volume (PID=%lu)\n",
    //        HandleToULong(PsGetCurrentProcessId()));
    //    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    //    Data->IoStatus.Information = 0;
    //    return FLT_PREOP_COMPLETE;
    //}

    switch (Data->Iopb->Parameters.SetFileInformation.FileInformationClass) {
    /* ---- 文件删除 ---- */
    case FileDispositionInformation:
    case FileDispositionInformationEx:
        /* FSC-3：DeleteFile=FALSE 是清除删除标记（undelete），非真实删除——
         * 不计删除数/不备份/不阻断，防把 undelete 当删除导致勒索误报。 */
        if (!FspCheckConfirmedDeletion(Data)) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        opType = WKD_FLT_OP_DELETE;
        InterlockedIncrement(&WkdFileSystemEngine.PreSetInfo.Statistics.DeleteOperations);
        break;
    case FileRenameInformation:
    case FileRenameInformationEx:
        opType = WKD_FLT_OP_RENAME;
        InterlockedIncrement(&WkdFileSystemEngine.PreSetInfo.Statistics.RenameOperations);
        break;
    case FileLinkInformation:
    case FileLinkInformationEx:
        opType = WKD_FLT_OP_HARDLINK;
        InterlockedIncrement(&WkdFileSystemEngine.PreSetInfo.Statistics.HardLinkOperations);
        break;
    /* ---- 设置文件的逻辑结尾（EOF），即改变文件的实际大小 ---- */
    case FileEndOfFileInformation:
    /* ---- 设置文件的分配大小（Allocation Size），即文件在磁盘上预占用的空间 ---- */
    case FileAllocationInformation:
    /* ---- 设置文件的有效数据长度（Valid Data Length, VDL）---- */
    case FileValidDataLengthInformation:
        /* 截断：仅监控不备份，上送 OperationType=3（T1485） */
        opType = WKD_FLT_OP_TRUNCATE;
        break;

    /* ---- 属性/时间戳变更（T1070.006）：监控上送，不阻断 ---- */
    case FileBasicInformation:
    /* ---- 短名操作（T1564.001）：归属性类监控上送 ---- */
    case FileShortNameInformation:
        opType = WKD_FLT_OP_ATTRIBUTE;
        break;
    default:
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* boot 期跳过（ShadowFsIsBootPhase，PreWrite 同款判断） */
    //if (WkdFspIsBootPhase()) {
    //    return FLT_PREOP_SUCCESS_NO_CALLBACK;
    //}

    pid = PsGetCurrentProcessId();

    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo
    );
    if (!NT_SUCCESS(status)) goto Cleanup;

    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status)) goto Cleanup;

    /* Rename/Link 提取目标路径（FileScan），供自保护目标检查/敏感 rename 目标
     * 检查/ProcessFileContext 扩展名变更评分复用。 */
    if (opType == WKD_FLT_OP_RENAME || opType == WKD_FLT_OP_HARDLINK) {
        status = FspGetRenameDestination(
            Data, &newFilePath);
        if (NT_SUCCESS(status)) {
            newFilePathAllocated = TRUE;
        }
    }

    /* ========================================================================
     * 自保护（强信号，无条件阻断）：EDR 自身文件被删除/重命名/建硬链接
     * （T1562.001）。源 + rename 目标双查（防"无害文件改名到受保护路径"
     * 绕过）。豁免可信进程 + 备份目录（防 FBE 递归）。
     * ==================================================================== */
    if (opType == WKD_FLT_OP_DELETE ||
        opType == WKD_FLT_OP_RENAME ||
        opType == WKD_FLT_OP_HARDLINK) {
        if (!FspIsBackupDirectory(&nameInfo->Name) &&
            AcShouldBlockFileAccess(pid, &nameInfo->Name, 0, TRUE)) {
            goto BlockOperation;
        }
    }

    /* ========================================================================
     * 敏感系统文件保护（强信号，无条件阻断，FileScan）：SAM/注册表 hive/关键
     * exe/drivers/Boot/EFI/bootmgr/NTFS 元数据的删除/重命名。
     * 补漏：rename 目标路径二次检查（防"改名到受保护路径"）。
     * 豁免可信进程防系统正常维护（磁盘清理/更新）误阻断。
     * ==================================================================== */
    if (AcIsSensitiveSystemFile(&nameInfo->Name,
                                &blockDelete, &blockRename, &blockHardLink)) {
        BOOLEAN shouldBlock = FALSE;

        switch (opType) {
        case WKD_FLT_OP_DELETE:
            shouldBlock = blockDelete;
            break;
        case WKD_FLT_OP_RENAME:
            shouldBlock = blockRename;
            break;
        default:
            break;
        }

        if (shouldBlock && !ExtShouldTrutProcess(pid)) {
            goto BlockOperation;
        }
    }
    if (opType == WKD_FLT_OP_RENAME && newFilePathAllocated) {
        BOOLEAN d2 = FALSE, r2 = FALSE, h2 = FALSE;

        if (AcIsSensitiveSystemFile(&newFilePath, &d2, &r2, &h2) &&
            r2 && !ExtShouldTrutProcess(pid)) {
            goto BlockOperation;
        }
    }

    /* ========================================================================
     * 凭据硬链接阻断（强信号，无条件阻断）：对 SAM/SECURITY/SYSTEM/SOFTWARE/
     * DEFAULT 建硬链接（T1003.003）。命中 → 计数 + 评分上报 + 阻断；豁免可信进程。
     * ==================================================================== */
    if (opType == WKD_FLT_OP_HARDLINK) {
        if (FspIsHardlinkSensitivePath(&nameInfo->Name) &&
            !ExtShouldTrutProcess(pid)) {
            FspTrackFileOperation(pid, WKD_FLT_OP_HARDLINK);
            //AeReportIndicatorPair(pid, pid, TsSourceIOC,
            //                      TsIndicator_File_HardLink, AeThreatSeverityCritical);
            goto BlockOperation;
        }
    }

    /* ========================================================================
     * 卷影副本删除检测（T1490）：\System Volume Information\ 或 @GMT- 路径
     * 删除 → 上送 shadow 事件 + 评分上报，agent IoaRansomware_UpdateScore +40。
     * ==================================================================== */
    if (opType == WKD_FLT_OP_DELETE && FspIsVolumeShadowCopyPath(&nameInfo->Name)) {
        if (!FspIsBackupDirectory(&nameInfo->Name)) {
            /*FspSendFileEvent(WKD_FLT_OP_DELETE, &nameInfo->Name, 0, 0,
                             WKD_FS_FILE_FLAG_SHADOW_DELETE, -1, 0, 0);*/
            //AeReportIndicatorPair(pid, pid, TsSourceIOC,
            //                      TsIndicator_File_ShadowDelete, AeThreatSeverityCritical);
        }
        goto CleanupOperation;
    }

    /* ========================================================================
     * 勒索窗口计数（FileScan）：1s 窗口 Rename/Delete 速率超阈值 → RAPID_RATE
     * 提升上送优先级；Truncate/HardLink/Attribute 仅计数（不参与速率阻断）。
     * ==================================================================== */
    {
        BOOLEAN rateSuspicious = FspTrackFileOperation(pid, opType);
        ULONG setInfoFlags = rateSuspicious ? WKD_FS_FILE_FLAG_RAPID_RATE : 0;

        if (!FspIsBackupDirectory(&nameInfo->Name)) {
            if (opType == WKD_FLT_OP_DELETE || opType == WKD_FLT_OP_RENAME) {
                /* Delete/Rename：FBE CoW 备份（勒索回滚）+ 事件上送 */
                status = FspPreSetInformationBackup(
                    FltObjects, &nameInfo->Name, opType);
                if (status != STATUS_FBE_SKIP) {
                    //FspSendFileEvent(opType, &nameInfo->Name, 0, 0,
                    //                 setInfoFlags, -1, 0, 0);
                }
            } else {
                /* Truncate/HardLink/Attribute：仅监控上送不备份（语义） */
                //FspSendFileEvent(opType, &nameInfo->Name, 0, 0,
                //                 setInfoFlags, -1, 0, 0);
            }
        }
    }

    /* 勒索行为评分（ProcessFileContext，2026-09 接线）：Rename/Delete/Truncate
     * 入槽（boot 期已跳过；KernelMode 已在函数头放行；FBE 备份 I/O 为
     * KernelMode 天然豁免）。扩展名变更比较在 ProcessFileContext 内部完成。 */
    //if (opType == WKD_FLT_OP_RENAME) {
    //    WkdPfcpNotifyFileOperation(pid, WkdPfcpOp_Rename, &nameInfo->Name,
    //                               newFilePathAllocated ? &newFilePath : NULL);
    //} else if (opType == WKD_FLT_OP_DELETE) {
    //    WkdPfcpNotifyFileOperation(pid, WkdPfcpOp_Delete, &nameInfo->Name, NULL);
    //} else if (opType == WKD_FLT_OP_TRUNCATE) {
    //    WkdPfcpNotifyFileOperation(pid, WkdPfcpOp_Truncate, &nameInfo->Name, NULL);
    //}

    /* verdict 失效（PostCreate 迁移 2026-09）：内容变更操作（Delete/Rename/
     * Truncate）→ 失效缓存（HardLink/Attribute 不改内容，verdict 仍有效）。
     * 置于评分之后、CleanupOperation 之前——BlockOperation 已 goto 跳过。
     * PreSetInfo.c 中 PocInvalidateFileVerdict 调用点。 */
    //if (opType == WKD_FLT_OP_DELETE ||
    //    opType == WKD_FLT_OP_RENAME ||
    //    opType == WKD_FLT_OP_TRUNCATE) {
    //    WkdPocInvalidateFileVerdict(FltObjects);
    //}

CleanupOperation:
    if (newFilePathAllocated && newFilePath.Buffer != NULL) {
        ExFreePoolWithTag(newFilePath.Buffer, WKD_FSF_POOL_TAG);
        newFilePath.Buffer = NULL;
    }

    goto Cleanup;

BlockOperation:
    InterlockedIncrement(&WkdFileSystemEngine.PreSetInfo.Statistics.OperationsBlocked);
    if (newFilePathAllocated && newFilePath.Buffer != NULL) {
        ExFreePoolWithTag(newFilePath.Buffer, WKD_FSF_POOL_TAG);
        newFilePath.Buffer = NULL;
    }
    
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    result = FLT_PREOP_COMPLETE;
    goto Cleanup;


Cleanup:
    if (nameInfo) FltReleaseFileNameInformation(nameInfo);
    ExReleaseRundownProtection(&WkdFileSystemEngine.RundownRef);
    return result;
}

/* 卷影副本路径判定（T1490，迁移 SS PreSetInfo/PostWrite 敏感表 SHADOW_COPY 类）
 *   包含 \System Volume Information\ 或 @GMT-（VSS 快照视图/DFS 历史）命中。
 *   命中且为删除操作 → 上送 shadow 事件（WkdMessage_FileShadowCopyDelete），
 *   agent IoaRansomware_UpdateScore WKD_EVT_SHADOW_COPY_DELETE 分支 +40。
 *   实现：FsRtlIsNameInExpression 全串通配匹配（"*substr*" 等价任意位置包含，
 *   前缀/后缀 '*' 覆盖通配段）。区分大小写匹配：VSS 卷影路径在卷上即保存为
 *   \System Volume Information\ / @GMT- 原始大小写，环境路径以小写为主，
 *   模式保持原样、无任何大小写预转换。
 *   仅 PASSIVE_LEVEL（FsRtlIsNameInExpression 文档 IRQL 要求；低资源下可能
 *   raise STATUS_NO_MEMORY，实现内 __try 兜底，异常 fail-open 返回 FALSE）。
 *   替代原手写 FspContainsStrInsensitive（ASCII 滑动窗口，2026-10 移除——
 *   公共件零维护，边界语义由双 '*' 显式表达）。 */
_Use_decl_annotations_
BOOLEAN
FspIsVolumeShadowCopyPath(
    PCUNICODE_STRING Path
    )
{
    BOOLEAN isShadow;
    const UNICODE_STRING shadowPattern = RTL_CONSTANT_STRING(L"*\\System Volume Information\\*");
    const UNICODE_STRING gmtPattern = RTL_CONSTANT_STRING(L"*@GMT-*");

    if (!CoCheckUnicodeStringValidity(Path)) {
        return FALSE;
    }

    /* 低资源下 FsRtlIsNameInExpression 可能 raise STATUS_NO_MEMORY
     * （PASSIVE_LEVEL 结构化异常）——__try 兜底，异常 fail-open。 */
    __try {
        isShadow = FsRtlIsNameInExpression(&shadowPattern, Path, FALSE, NULL) ||
                   FsRtlIsNameInExpression(&gmtPattern, Path, FALSE, NULL);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        //ULONG exceptionCode = (ULONG)GetExceptionCode();

        //DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
        //           "[WkDefender/PSI] FsRtlIsNameInExpression 异常 0x%08lx\n",
        //           exceptionCode);
        isShadow = FALSE;   /* fail-open：异常时不判定卷影路径 */
    }

    return isShadow;
}

/* 硬链接目标是否为敏感路径（T1003.003）：SAM/SECURITY/SYSTEM/SOFTWARE/DEFAULT
 * 建硬链接 → 阻断。依赖 AcIsSensitiveSystemFile 的 BlockHardLink 输出位
 * （敏感表已并入 FileProtection 一张表，判定经 Exempts 公共门面）。 */
_Use_decl_annotations_
BOOLEAN
FspIsHardlinkSensitivePath(
    PCUNICODE_STRING FilePath
    )
{
    BOOLEAN blockDelete = FALSE;
    BOOLEAN blockRename = FALSE;
    BOOLEAN blockHardLink = FALSE;

    if (AcIsSensitiveSystemFile(FilePath, &blockDelete, &blockRename, &blockHardLink)) {
        return blockHardLink;
    }
    return FALSE;
}

/*++
 * FspInitializePreSetInformationCallback
 *   无状态组件三件套初始化（2026-10 统一例程式生命周期，编排器 ⑧ 段接线）。
 *   置门控；PreSetInfo 无运行时可变阈值（判定仍走编译期宏/敏感表），Config 空壳
 *   为未来策略下发预留。恒成功（无资源装配）。
 *--*/
_Use_decl_annotations_
NTSTATUS
FspInitializePreSetInformationCallback(
    VOID
    )
{
    return STATUS_SUCCESS;
}

/*++
 * FspShutdownPreSetInfoContext
 *   三件套门控清除（无资源可释；幂等，编排器 FsCleanup 逆序调用）。
 *--*/
_Use_decl_annotations_
VOID
FspShutdownPreSetInfoContext(
    VOID
    )
{
}