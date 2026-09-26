/**************************************************/
/*  WkDefender 文件系统分析能力模块（FileScan）       */
/**************************************************/

#include "FileSystemInternal.h"   /* 内部私有头（2026-10 头重构更名）：include 公共头 + 内部接口 */
#include "../Notification/NotificationManager.h"   /* WKD_FLT_OP_* 操作类型（FspTrackFileOperation 使用） */
#include "../Process/ProcessMonitor.h"   /* WKD_PROCESS/WKD_FILE_CONTEXT 完整定义 + PsLookupWkdProcessByProcessId 契约（FsCreateWkdFileContextLazy 声明在公共头，2026-10） */
#include "../Common/Utils.h"
#include "../Include/FileUtils.h"
#include "../Common/HashMap.h"   /* 蜜罐文件名表（引擎聚合 WkdFileSystemEngine.HoneypotMap；原敏感表 2026-09-22 已迁 FileProtection） */
#include "../Include/Exempts.h"  /* 扩展名注册表（ExtIsScannableExtension 等，2026-10 聚合） */
#include <ntstrsafe.h>           /* RtlStringCchLengthW（敏感表播种期路径长度校验） */

/*++
 * 实现说明：
 *   本模块迁移自 FileSystem\Filter.c 的活跃分析能力（拆分架构落地）：
 *     - canary/蜜罐/自保护/排除/rename 提取/删除确认/write 熵/勒索窗口计数/
 *       综合路径分析（B2）；
 *     - 死代码区（B1 写阻断分析、B3 扩展名分类、B4 敏感写模式、B6 访问模式、
 *       B7 stream context、B8.1 扫描缓存、B8.2 勒索关联、B8.3 EFI、B8.4 TxF、
 *       B8.6 蜜罐通配、B9 覆盖分析、B10 作用域访问分类、限速日志、勒索评分分区 C）
 *       已随 Filter.c 一并删除；勒索评分由 ProcessFileContext 模块（WkdPfcp*）承接。
 *     - 2026-10 迁移：FspIsHardlinkSensitivePath /
 *       FspIsVolumeShadowCopyPath 迁往 FileSystem\PreSetInformation.c；
 *       EDR 自保护（g_FsProtectPaths + AcpShouldBlockFileAccessInternal）迁往
 *       AccessControl\FileProtection.c（HashMap + 绝对路径/目录路径）。
 *       —— 2026-10 追加迁入：可扫描扩展名集合（g_FsScannableExtensions +
 *       ExtIsScannableExtension）自 Callbacks\FileSystemNotification.c 迁入，
 *       扫描范围判定归本模块（对齐"静态/统计分析能力"定位）。
 *       —— 2026-10 敏感系统文件判定回迁：FspIsSensitiveSystemFile + 判定表
 *       （g_FsSensitiveMap，HashMap）自 FileSystem\FileSystem.c 回迁本模块；
 *       2026-09-22 再迁 FileProtection.c（一张表两裁决域，经 Exempts 门面
 *       AcIsSensitiveSystemFile 消费，本模块敏感专节删除）。
 *       （评分/审计输入归属静态分析能力的定位未变；生命周期随之并入
 *       AcInitializeProctectedPathAccessControl，编排器不再单独调用）。
 *       —— 2026-09-22 载体收敛：勒索窗口计数（FspTrackFileOperation）自
 *       g_FsFileActivity[256] 静态槽 + 独立进程退出回调，经 FsRateProfile
 *       内嵌画像两段收敛，终态并入 WKD_PROCESS.FileContext（写计数与
 *       PostWrite PWC 评分域合并为单计数器，函数契约不变，第二套
 *       PsSetCreateProcessNotifyRoutineEx 注册删除）。
 *   本模块仅承载纯分析，不发送任何事件（事件上送归薄层 Callbacks\FileSystemNotification.c）。
 *--*/

/* 26100 SDK 已移除 STATUS_NOT_READY（旧值 0x00000110L）；本地补回兼容宏，
 * 值对齐旧 SDK 语义（设备/功能未就绪）。 */
#ifndef STATUS_NOT_READY
#define STATUS_NOT_READY ((NTSTATUS)0x00000110L)
#endif

/* ============================================================================
 * 写缓冲区熵已收敛至 Common\Utils.c（CoCalculateEntropy 统一核心）：
 *   原 g_FsEntropyTable（×100 查表）删除；FileEntropy（Q16 定点）由
 *   FspSampleWriteEntropy 经 WkdEntropyX1000ToQ16 适配，阈值对齐 agent
 *   WKD_RANSOM_ENTROPY_Q16 = 7.5<<16 = 491520。2026-09。
 * ========================================================================== */

#define WKD_FS_ENTROPY_SAMPLE        256     /* 采样字节数（PostWrite） */
#define WKD_FS_ENTROPY_MIN_WRITE     256     /* 小于此长度不采样（性能） */

/* ============================================================================
 * 蜜罐 canary（PreWrite.c PW_CANARY_CONFIG + PwpIsCanaryFile，
 *   PostWrite.c g_HoneypotFilePaths）
 *   Canary：精确路径列表（64 上限，WkdFsAddCanaryPath 配置），命中无条件阻断。
 *   Honeypot：蜜罐文件名表（HashMap 精确命中，模块尾专节），命中上送
 *   Flags.Canary 供 agent 勒索评分（IoaRansomware_UpdateScore Canary 分支
 *   +50，WKD_RANSOM_CANARY_SCORE）。
 * ========================================================================== */
/* WKD_FS_CANARY 类型与 WKD_FS_MAX_CANARY_PATHS 已迁私有头 FileSystem.h；
 * 实例嵌入 WkdFileSystemEngine.Canary（2026-10 引擎聚合）。 */

/* 内置蜜罐文件名表已迁移为独立 HashMap 并随引擎聚合
 * （WkdFileSystemEngine.HoneypotMap，不再单独设置全局变量），完整实现见
 * 本文件尾"蜜罐文件名表"模块专节（2026-10：静态数组 → HashMap → 引擎聚合）。 */

/* ============================================================================
 * 勒索窗口计数（载体收敛二段 2026-09-22：FsRateProfile → WKD_FILE_CONTEXT）
 *   每进程 1 秒窗口内 Write/Rename/Delete 计数，超阈值置 RAPID_RATE 标志，
 *   随下一次文件事件上送（提升优先级），供 agent 及时处置。
 *   一段（早前）：g_FsFileActivity[256] 静态槽 + 全局独占 PushLock + 第二套
 *   进程退出回调整条拆除，速率画像入 WKD_PROCESS.FsRateProfile（内嵌值类型）。
 *   二段：FsRateProfile 撤销，字段并入 WKD_FILE_CONTEXT（与 PostWrite PWC
 *   评分域同住——写次数双轨合并为单计数器，窗口起点共享 WindowStart）。
 *   字段职责分界（1s 窗口，起点共享）：
 *     - WriteCount/HighEntropyWrites/UniqueFiles/链表：PostWrite 写聚合域；
 *     - RecentRenames/Deletes/Truncates/HardLinks/Attributes：本函数
 *       （PreSetInfo/PreCreate 事件流）独家计数；
 *     - 窗口重置：双方各自过期时全量清「原子计数域」（本方清 WriteCount/
 *       HighEntropyWrites + 五 Recent*，不碰锁域 UniqueFiles/TrackedFiles/
 *       链表）；PostWrite 持锁方全量清（含五 Recent*）——竞态幂等。
 *   WRITE 双计防护：写事件必然同时经过 PreWrite 与 PostWrite，WriteCount
 *   由 PostWrite 独家递增，本函数 WRITE 分支只读判定（阈值 100 → RAPID_RATE；
 *   PostWrite 自身另判阈值 50 记 RapidWriteDetections 统计，互不干扰）。
 * ========================================================================== */
#define WKD_FS_RENAME_THRESHOLD     50
#define WKD_FS_DELETE_THRESHOLD     100
#define WKD_FS_WRITE_THRESHOLD      100

/* ============================================================================
 * 综合路径分析（B2，PreCreate.c PcAnalyzeFilePath 全套）
 *   Flags 供 FsPreAcquireSectionNotifyCallback 评分（PreAcquireSection.c）；分值上限 100。
 * ========================================================================== */
#define WKD_FS_PATH_ADS            0x00000001
#define WKD_FS_PATH_DOUBLE_EXT     0x00000002
#define WKD_FS_PATH_TEMP           0x00000004
#define WKD_FS_PATH_RECYCLE        0x00000008
#define WKD_FS_PATH_PUBLIC         0x00000010
#define WKD_FS_PATH_APPDATA        0x00000020
#define WKD_FS_PATH_DOWNLOADS      0x00000040
#define WKD_FS_PATH_REMOVABLE      0x00000080
#define WKD_FS_PATH_NETWORK        0x00000100
#define WKD_FS_PATH_HONEYPOT       0x00000200
#define WKD_FS_PATH_ZONE_ID        0x00000400
#define WKD_FS_PATH_HIDDEN         0x00000800
#define WKD_FS_PATH_SYSTEM_USER    0x00001000
#define WKD_FS_PATH_EXEC_NO_READ   0x00002000
#define WKD_FS_PATH_WRITE_EXEC     0x00004000
#define WKD_FS_PATH_DELETE_ON_CLOSE 0x00008000
#define WKD_FS_PATH_OVERWRITE      0x00010000
#define WKD_FS_PATH_LONG           0x00020000
#define WKD_FS_PATH_RLO            0x00040000
#define WKD_FS_PATH_TRAILING       0x00080000
#define WKD_FS_PATH_RESERVED       0x00100000

typedef struct _WKD_FS_SUSPICIOUS_PATH {
    PCWSTR Pattern;
    ULONG  Flag;
} WKD_FS_SUSPICIOUS_PATH;

/* 可疑路径模式最大字符数（含 NUL）：表内最长 L"*\\appdata\\roaming\\*"（20 字符），
 * 取 64 富余——FspAnalyzeFilePath 匹配前重建 Expression 的栈缓冲上限 */
#define WKD_FS_SUSPICIOUS_PATH_PATTERN_MAX  64

/* 可疑路径表（PreCreate.c g_SuspiciousPaths 11 条 + PreAcquireSection.c
 * g_SuspiciousPaths 特有 \staging\、\cache\，共 13 条）。
 * Pattern 为 FsRtlIsNameInExpression 通配表达式：首尾 '*' 表达"任意位置
 * 包含"语义（等价原 WkdFsContainsStrInsensitive 滑动窗口，2026-10 改走
 * 公共件匹配）。匹配区分大小写：环境路径以小写为主，模式保持小写原样，
 * 不做任何大小写预转换；匹配前每迭代重建 Expression 栈副本（上限
 * WKD_FS_SUSPICIOUS_PATH_PATTERN_MAX），低资源异常由调用侧 __try 兜底。 */
static const WKD_FS_SUSPICIOUS_PATH g_FsSuspiciousPaths[] = {
    { L"*\\temp\\*",            WKD_FS_PATH_TEMP },
    { L"*\\tmp\\*",             WKD_FS_PATH_TEMP },
    { L"*\\$recycle.bin\\*",    WKD_FS_PATH_RECYCLE },
    { L"*\\recycler\\*",        WKD_FS_PATH_RECYCLE },
    { L"*\\users\\public\\*",   WKD_FS_PATH_PUBLIC },
    { L"*\\public\\*",          WKD_FS_PATH_PUBLIC },
    { L"*\\appdata\\local\\*",  WKD_FS_PATH_APPDATA },
    { L"*\\appdata\\roaming\\*",WKD_FS_PATH_APPDATA },
    { L"*\\downloads\\*",       WKD_FS_PATH_DOWNLOADS },
    { L"*\\perflogs\\*",        WKD_FS_PATH_TEMP },
    { L"*\\programdata\\*",     WKD_FS_PATH_APPDATA },
    { L"*\\staging\\*",         WKD_FS_PATH_TEMP },  /* SS PreAcquireSection 特有 */
    { L"*\\cache\\*",           WKD_FS_PATH_TEMP },  /* SS PreAcquireSection 特有 */
};

/* 保留设备名（PreCreate.c g_ReservedNames 24 个） */
static const PCWSTR g_FsReservedNames[] = {
    L"CON", L"PRN", L"AUX", L"NUL",
    L"COM1", L"COM2", L"COM3", L"COM4", L"COM5", L"COM6", L"COM7", L"COM8", L"COM9",
    L"LPT1", L"LPT2", L"LPT3", L"LPT4", L"LPT5", L"LPT6", L"LPT7", L"LPT8", L"LPT9"
};

/* ============================================================================
 * EDR 自保护（PreCreate ShadowStrikeShouldBlockFileAccess）
 *   【迁移】2026-10：受保护路径表 g_FsProtectPaths（静态后缀匹配）与裁决函数
 *   AcpShouldBlockFileAccessInternal 已迁往 AccessControl\FileProtection.c —— 改用
 *   HashMap 维护绝对路径/目录路径（key = 路径字符串），消除后缀匹配的绕过面。
 *   本模块不再持有保护表，调用方经 Include\AccessControl.h 公共头使用（2026-10 头收口）。
 * ========================================================================== */

/* ============================================================================
 * 排除检查：进程/路径排除统一由 Exempts 承担（ExtShouldTrutProcess
 *   热路径进程信任 + Exempts 规则引擎，2026 去冗余——原 g_FsExclusions 静态
 *   表从未接线、裸前缀匹配有路径边界缺陷，已废弃）。
 * ========================================================================== */

/* FspIsHoneypotFile 已迁移至文件尾"蜜罐文件名表"模块专节（2026-10
 * HashMap 化：FinalComponent 小写精确命中；IRQL DISPATCH_LEVEL → PASSIVE_LEVEL）。 */

_Use_decl_annotations_
NTSTATUS
WkdFsAddCanaryPath(
    PCUNICODE_STRING Path
    )
{
    LONG index;
    PWCHAR buffer;

    if (Path == NULL || Path->Buffer == NULL || Path->Length == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    WkdAcquirePushLockExclusive(&WkdFileSystemEngine.Canary.Lock);

    index = WkdFileSystemEngine.Canary.Count;
    if (index >= WKD_FS_MAX_CANARY_PATHS) {
        WkdReleasePushLockExclusive(&WkdFileSystemEngine.Canary.Lock);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    buffer = (PWCHAR)ExAllocatePool2(POOL_FLAG_PAGED, Path->Length + sizeof(WCHAR), WKD_FSF_POOL_TAG);
    if (buffer == NULL) {
        WkdReleasePushLockExclusive(&WkdFileSystemEngine.Canary.Lock);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(buffer, Path->Buffer, Path->Length);
    buffer[Path->Length / sizeof(WCHAR)] = L'\0';

    WkdFileSystemEngine.Canary.Paths[index].Buffer = buffer;
    WkdFileSystemEngine.Canary.Paths[index].Length = Path->Length;
    WkdFileSystemEngine.Canary.Paths[index].MaximumLength = Path->Length + sizeof(WCHAR);
    InterlockedIncrement(&WkdFileSystemEngine.Canary.Count);

    WkdReleasePushLockExclusive(&WkdFileSystemEngine.Canary.Lock);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
BOOLEAN
FspIsCanaryFile(
    PCUNICODE_STRING FilePath
    )
{
    BOOLEAN result = FALSE;

    if (!CoCheckUnicodeStringValidity(FilePath)) {
        return FALSE;
    }

    WkdAcquirePushLockShared(&WkdFileSystemEngine.Canary.Lock);
    for (ULONG i = 0; i < (ULONG)WkdFileSystemEngine.Canary.Count; i++) {
        if (RtlEqualUnicodeString(FilePath, &WkdFileSystemEngine.Canary.Paths[i], TRUE)) {
            result = TRUE;
            break;
        }
    }
    WkdReleasePushLockShared(&WkdFileSystemEngine.Canary.Lock);

    return result;
}

/* 整数查表熵（WkdFsCalculateEntropyX100 / WkdFsEntropyToQ16）已删除：
 * 统一收敛至 Common\Utils.c（CoCalculateEntropy + CoEntropyX1000ToX100/ToQ16），
 * 见下方 FspSampleWriteEntropy。2026-09。 */

/* 写操作熵采样：仅长度≥256 且 MDL/用户缓冲可读时计算，异常/不可读返回 0；
 * 统一核心 CoCalculateEntropy（×1000）→ WkdEntropyX1000ToQ16 适配 Q16（2026-09） */
_Use_decl_annotations_
NTSTATUS
FspSampleWriteEntropy(
    _In_ const PFLT_CALLBACK_DATA Data,
    _Out_ PULONG Entropy
    )
{
    ULONG writeLen;
    PVOID writeBuffer = NULL;
    ULONG sampleLen;

    if (!Data) return STATUS_INVALID_PARAMETER;
    *Entropy = 0;

    writeLen = Data->Iopb->Parameters.Write.Length;
    if (writeLen < WKD_FS_ENTROPY_MIN_WRITE) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    if (Data->Iopb->Parameters.Write.MdlAddress) {
        writeBuffer = MmGetSystemAddressForMdlSafe(
            Data->Iopb->Parameters.Write.MdlAddress,
            NormalPagePriority | MdlMappingNoExecute);
    }
    if (!writeBuffer) {
        writeBuffer = Data->Iopb->Parameters.Write.WriteBuffer;
    }
    if (!writeBuffer) return STATUS_UNSUCCESSFUL;

    sampleLen = (writeLen > WKD_FS_ENTROPY_SAMPLE) ? WKD_FS_ENTROPY_SAMPLE : writeLen;
    *Entropy = WkdEntropyX1000ToQ16(CoCalculateEntropy(writeBuffer, sampleLen, 256));
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS
FspGetRenameDestination(
    _In_ const PFLT_CALLBACK_DATA Data,
    _Out_ PUNICODE_STRING NewFilePath
    )
{
    PFILE_RENAME_INFORMATION renameInformation;
    ULONG renameInformationLength;   
    PWCHAR buffer = NULL;

    if (!Data || !NewFilePath) return STATUS_INVALID_PARAMETER;
    RtlZeroMemory(NewFilePath, sizeof(UNICODE_STRING));

    renameInformation = (PFILE_RENAME_INFORMATION)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    renameInformationLength = Data->Iopb->Parameters.SetFileInformation.Length;
    if (!renameInformation) {
        return STATUS_INVALID_PARAMETER;
    }
    if (renameInformationLength < sizeof(FILE_RENAME_INFORMATION) ||
        renameInformation->FileNameLength == 0) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (renameInformationLength <
        FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName) +
            renameInformation->FileNameLength) {
        return STATUS_BUFFER_OVERFLOW;
    }
    
    buffer = (PWCHAR)ExAllocatePoolZero(NonPagedPoolNx,
        renameInformation->FileNameLength + sizeof(WCHAR), WKD_FSF_POOL_TAG);
    if (!buffer) return STATUS_NO_MEMORY;
    RtlCopyMemory(buffer, (PUCHAR)renameInformation->FileName, renameInformation->FileNameLength);
    buffer[renameInformation->FileNameLength] = L'\0';

    NewFilePath->Buffer = buffer;
    NewFilePath->Length = (USHORT)renameInformation->FileNameLength;
    NewFilePath->MaximumLength = (USHORT)(renameInformation->FileNameLength + sizeof(WCHAR));

    return STATUS_SUCCESS;
}

/* ============================================================================
 * 真实删除判定（FSC-3，PreSetInfo.c L976-1021）
 *   FileDispositionInformation：DeleteFile=FALSE 是"清除删除标记"（undelete），
 *   非真实删除；FileDispositionInformationEx：FILE_DISPOSITION_DELETE 位（bit0）。
 *   把 undelete 当删除计数会污染勒索统计（RecentDeletes）导致误报，SS 视为
 *   CRITICAL 修复（FSC-3）。命中返回 TRUE 才走删除计数/备份/阻断。
 * ========================================================================== */
_Use_decl_annotations_
BOOLEAN
FspCheckConfirmedDeletion(
    _In_ const PFLT_CALLBACK_DATA Data
    )
{
    FILE_INFORMATION_CLASS infoClass;
    ULONG length;
    PVOID buffer;

    if (!Data) return FALSE;

    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    length = Data->Iopb->Parameters.SetFileInformation.Length;
    buffer = Data->Iopb->Parameters.SetFileInformation.InfoBuffer;

    /* ---- 标记文件为待删除状态的信息类（“关闭时删除” (Delete-on-Close)） ---- 
     * 当调用者设置该信息类并成功返回后，文件并不会立即从磁盘上消失，而是被标记为 DeletePending 状态。
     * 只有当最后一个打开该文件的句柄被关闭时，文件系统才会真正执行删除操作。*/
    if (infoClass == FileDispositionInformation) {
        if (length >= sizeof(FILE_DISPOSITION_INFORMATION) && buffer != NULL) {
            return ((PFILE_DISPOSITION_INFORMATION)buffer)->DeleteFile;
        }
        return FALSE;
    }

    /* ---- FileDispositionInformationEx ---- 
     * FILE_DISPOSITION_DELETE - 标记文件为待删除。必须设置此位才会执行删除。*/
    if (length >= sizeof(FILE_DISPOSITION_INFORMATION_EX) && buffer != NULL) {
        return (((PFILE_DISPOSITION_INFORMATION_EX)buffer)->Flags & FILE_DISPOSITION_DELETE) != 0;
    }
    return FALSE;
}

/* 逐进程勒索窗口计数（载体：WKD_PROCESS.FileContext 内嵌画像 2026-09-22）：
 * Lookup 进程（+1）→ Ensure FileContext（惰性挂载，进程表未收录/内存失败
 * fail-open 返回 FALSE）→ 无锁原子窗口计数 → 配对释放。WriteCount 为
 * PostWrite 独家计数器（防双计），本函数 WRITE 分支只读判定；RENAME 等
 * 五计数为本函数独家递增。IRQL：PASSIVE_LEVEL（调用点均为回调上下文）。 */
_Use_decl_annotations_
NTSTATUS
FspTrackFileOperation(
    _In_ HANDLE ProcessId,
    _In_ ULONG OpType                /* WKD_FLT_OP_*（NotificationManager.h） */
    )
{
    NTSTATUS status;
    PWKD_PROCESS wkdProcess;
    PWKD_FILE_CONTEXT fileContext;
    LARGE_INTEGER now;
    BOOLEAN rateSuspicious;

    if (!ProcessId) return STATUS_INVALID_PARAMETER;

    wkdProcess = PsLookupWkdProcessByProcessId(ProcessId);
    if (!wkdProcess) return STATUS_OBJECTID_NOT_FOUND;

    status = FsCreateWkdFileContextLazy(wkdProcess, &fileContext);
    if (!NT_SUCCESS(status)) goto Cleanup;

    KeQuerySystemTime(&now);
    /* 1s 滚动窗口重置（窗口起点共享：双方过期时各自全量清「原子计数域」，
     * 竞态幂等；锁域 UniqueFiles/TrackedFiles/链表归 PostWrite 持锁域不碰） */
    if (now.QuadPart - fileContext->WindowStart.QuadPart >
        WKD_PWC_RAPID_WRITE_WINDOW_100NS) {
        fileContext->WindowStart = now;
        InterlockedExchange(&fileContext->WriteCount, 0);
        InterlockedExchange(&fileContext->HighEntropyWrites, 0);
        InterlockedExchange(&fileContext->RecentRenames, 0);
        InterlockedExchange(&fileContext->RecentDeletes, 0);
        InterlockedExchange(&fileContext->RecentTruncates, 0);
        InterlockedExchange(&fileContext->RecentHardLinks, 0);
        InterlockedExchange(&fileContext->RecentAttributes, 0);
    }

    switch (OpType) {
    case WKD_FLT_OP_RENAME:
        rateSuspicious = (InterlockedIncrement(&fileContext->RecentRenames) >
                          WKD_FS_RENAME_THRESHOLD);
        break;
    case WKD_FLT_OP_DELETE:
        rateSuspicious = (InterlockedIncrement(&fileContext->RecentDeletes) >
                          WKD_FS_DELETE_THRESHOLD);
        break;
    case WKD_FLT_OP_TRUNCATE:
        /* 截断仅监控计数（RecentTruncates 为 PFCP Metrics 收敛合并点），
         * 不置 RAPID_RATE 速率阻断。 */
        InterlockedIncrement(&fileContext->RecentTruncates);
        rateSuspicious = FALSE;
        break;
    case WKD_FLT_OP_HARDLINK:
        /* 硬链接仅监控计数（阻断走敏感表 BlockHardLink 强信号直断，
         * FsPreSetInformationNotifyCallback），非速率阻断。 */
        InterlockedIncrement(&fileContext->RecentHardLinks);
        rateSuspicious = FALSE;
        break;
    case WKD_FLT_OP_ATTRIBUTE:
        /* 属性/时间戳/短名仅监控计数，不参与速率阻断。 */
        InterlockedIncrement(&fileContext->RecentAttributes);
        rateSuspicious = FALSE;
        break;
    case WKD_FLT_OP_WRITE:
    default:
        /* WRITE 只读判定（PostWrite 独家计数防双计）：本写尚未发生，
         * 读到的是截至上次写窗口内计数——阈值触发滞后一次，语义等价。 */
        rateSuspicious = (fileContext->WriteCount > WKD_FS_WRITE_THRESHOLD);
        break;
    }

Cleanup:
    PsDereferenceWkdProcess(wkdProcess);
    return status;
}

/* ============================================================================
 * 综合路径分析（B2）子检测器（PreCreate.c Pc* 系列）
 * ========================================================================== */

/* 标志→分值（PcCalculateFlagScore，上限 100） */
_IRQL_requires_max_(DISPATCH_LEVEL)
static ULONG
WkdFsCalcPathFlagScore(
    _In_ ULONG Flags
    )
{
    ULONG score = 0;
    if (Flags & WKD_FS_PATH_ADS)             score += 15;
    if (Flags & WKD_FS_PATH_DOUBLE_EXT)      score += 25;
    if (Flags & WKD_FS_PATH_TEMP)            score += 10;
    if (Flags & WKD_FS_PATH_RECYCLE)         score += 10;
    if (Flags & WKD_FS_PATH_PUBLIC)          score += 15;
    if (Flags & WKD_FS_PATH_APPDATA)         score += 10;
    if (Flags & WKD_FS_PATH_DOWNLOADS)       score += 5;
    if (Flags & WKD_FS_PATH_REMOVABLE)       score += 10;
    if (Flags & WKD_FS_PATH_NETWORK)         score += 5;
    if (Flags & WKD_FS_PATH_HONEYPOT)        score += 40;
    if (Flags & WKD_FS_PATH_ZONE_ID)         score += 5;
    if (Flags & WKD_FS_PATH_HIDDEN)          score += 10;
    if (Flags & WKD_FS_PATH_SYSTEM_USER)     score += 15;
    if (Flags & WKD_FS_PATH_EXEC_NO_READ)    score += 20;
    if (Flags & WKD_FS_PATH_WRITE_EXEC)      score += 20;
    if (Flags & WKD_FS_PATH_DELETE_ON_CLOSE) score += 10;
    if (Flags & WKD_FS_PATH_OVERWRITE)       score += 5;
    if (Flags & WKD_FS_PATH_LONG)            score += 10;
    if (Flags & WKD_FS_PATH_RLO)             score += 30;
    if (Flags & WKD_FS_PATH_TRAILING)        score += 15;
    if (Flags & WKD_FS_PATH_RESERVED)        score += 20;
    return (score > 100) ? 100 : score;
}

/* 双扩展名检测（PcDetectDoubleExtension）：最终扩展可执行/脚本 + 隐藏扩展为
 * 文档/媒体/归档等诱饵伪装类型（invoice.pdf.exe 经典模式）。
 * 纯逆序单遍扫描：域尾逆序定位文件名域（最后 '\' 后一位，即反向截取最后
 * 一级，等价 FinalComponent）；再逆序取最后两个 '.'，倒数第二点～最后点之间
 * 为隐藏扩展名——修复原正向 firstDot 方案在多段点文件名（a.b.c.pdf.exe）
 * 下误取 "b" 的缺陷。
 * 2026-10+：可执行判定改走 Exempts 注册表 ExtIsExecutableExtension（Class ∈
 * {Executable, Script}，对齐原 g_FsExecutableExtensions 12 条语义并扩展）；
 * 隐藏扩展判定走 WkdExtIsDisguiseHidden（原 documentExts 13 条，注册表
 * WkdExtAttrDisguiseHidden 位，零拷贝段比较）。 */
/* 2026-09/10：双扩展检测统一收敛点（原 PostWrite.c WkdPwcpCheckDoubleExtension
 * 独立实现与之语义逐行重叠，已删除并收敛到此）。Extension 约定为系统解析
 * 扩展名（FltParseFileNameInformation 产出的 nameInfo->Extension，含点）：
 * PreCreate/PreAcquireSection/PostWrite 三消费方形态一致（PostWrite 原手工
 * 最终扩展提取已于 2026-10 删除，直用系统解析产物）。跨模块共享，声明见
 * FileSystemInternal.h。 */
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
BOOLEAN
FspDetectDoubleExtension(
    _In_ PCUNICODE_STRING FileName,
    _In_ PCUNICODE_STRING Extension
    )
{
    PWCHAR base;
    PWCHAR end;
    PWCHAR lastDot = NULL;
    PWCHAR prevDot = NULL;

    if (!CoCheckUnicodeStringValidity(FileName) ||
        !CoCheckUnicodeStringValidity(Extension) ||
        !ExtIsExecutableExtension(Extension)) {   /* 内部剥前导点 */
        return FALSE;
    }

    base = FileName->Buffer;
    end = base + FileName->Length / sizeof(WCHAR);

    /* 逆序取最后两个 '.'（均须落在文件名域内，'.' 亦逆序判别） */
    for (PWCHAR p = end; p > base; p--) {
        if (*(p - 1) == L'.') {
            if (!lastDot) lastDot = p - 1;
            else if (!prevDot) {
                prevDot = p - 1;
                break;
            }
        }
    }
    /* 无扩展 / 单扩展 */
    if (!lastDot || !prevDot) return FALSE;
    /* 相邻点（file..exe）→ 隐藏扩展为空 */
    if (prevDot + 1 >= lastDot) return FALSE;

    /* 隐藏扩展 ∈ 诱饵伪装集合（注册表 WkdExtAttrDisguiseHidden，零拷贝段比较） */
    {
        UNICODE_STRING hidden;

        hidden.Buffer = prevDot + 1;
        hidden.Length = (USHORT)((lastDot - prevDot - 1) * sizeof(WCHAR));
        hidden.MaximumLength = hidden.Length + 1;

        if (WkdExtIsDisguiseHidden(&hidden)) {
            return TRUE;
        }
    }

    return FALSE;
}

/* Unicode 混淆检测（PcpDetectUnicodeObfuscation）：RLO/LRO/PDF/LRM/RLM + 零宽 */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
static BOOLEAN
FspDetectUnicodeObfuscation(
    _In_ PCUNICODE_STRING FilePath
    )
{
    
    if (!CoCheckUnicodeStringValidity(FilePath)) return FALSE;

    for (ULONG i = 0; i < FilePath->Length / sizeof(WCHAR); i++) {
        WCHAR ch = FilePath->Buffer[i];
        if (ch == 0x202E || ch == 0x202D || ch == 0x202C ||
            ch == 0x200E || ch == 0x200F ||
            ch == 0x200B || ch == 0x200C || ch == 0x200D || ch == 0xFEFF) {
            return TRUE;
        }
    }

    return FALSE;
}

/* 保留设备名检测（PcpDetectReservedName）：基名命中 CON/PRN/AUX/NUL/COM1-9/
 * LPT1-9（Windows 内核禁止以保留设备名创建/访问文件，检测对抗 T1036 混淆）。
 * 风格对齐 FspDetectDoubleExtension（2026-10）：域尾逆序定位文件名域（反向
 * 截取最后一级）→ 域起点正向截取基名段（第一个 '.' 或域尾——保留名恒为基名
 * 首个分量，与扩展名无关：CON.txt / CON.exe 均属设备名）→ 零拷贝段比较
 * （RtlEqualUnicodeString 系统 UpcaseTable 折叠，替代原栈拷贝 + _wcsicmp）。 */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
static BOOLEAN
FspDetectReservedDeviceName(
    _In_ PCUNICODE_STRING FileName
    )
{
    PWCHAR base;
    PWCHAR end;
    PWCHAR dotPos = NULL;
    USHORT nameLen;
    UNICODE_STRING baseName;
    UNICODE_STRING reserved;

    if (!CoCheckUnicodeStringValidity(FileName)) {
        return FALSE;
    }

    base = FileName->Buffer;
    end = base + FileName->Length / sizeof(WCHAR);

    /* 基名段 = 域起点到第一个 '.'（或域尾） */
    for (PWCHAR p = base; p < end; p++) {
        if (*p == L'.') {
            dotPos = p;
            break;
        }
    }
    nameLen = dotPos ? (USHORT)(dotPos - base) : (USHORT)(end - base);
    if (nameLen == 0 || nameLen >= 16) {
        return FALSE;    /* 空基名（.hidden）与超长段不匹配任何保留名 */
    }

    /* 零拷贝段比较（系统 UpcaseTable 大小写折叠） */
    baseName.Buffer = base;
    baseName.Length = nameLen * sizeof(WCHAR);
    baseName.MaximumLength = baseName.Length + sizeof(WCHAR);

    for (ULONG i = 0; i < ARRAYSIZE(g_FsReservedNames); i++) {
        RtlInitUnicodeString(&reserved, g_FsReservedNames[i]);
        if (RtlEqualUnicodeString(&baseName, &reserved, TRUE)) {
            return TRUE;
        }
    }
    return FALSE;
}

/* 尾部空格/点检测（PcpDetectTrailingChars）：排除当前目录 "." */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
static BOOLEAN
FspDetectTrailing(
    _In_ PCUNICODE_STRING FilePath
    )
{
    USHORT len;
    WCHAR lastChar;
    
    if (!CoCheckUnicodeStringValidity(FilePath)) {
        return FALSE;
    }

    len = FilePath->Length / sizeof(WCHAR);
    lastChar = FilePath->Buffer[len - 1];
    if (lastChar == L' ' || lastChar == L'.') {
        if (len == 1 && lastChar == L'.') {
            return FALSE;   /* 当前目录 "." */
        }
        return TRUE;
    }
    return FALSE;
}

/* 综合路径分析（PcAnalyzeFilePath）：返回威胁分（0-100），Flags 输出 */
_Use_decl_annotations_
ULONG
FspAnalyzeFilePath(
    _In_ PFLT_FILE_NAME_INFORMATION NameInformation,
    _Out_ PULONG Flags
    )
{
    ULONG flags = 0;

    if (!NameInformation || !Flags) return 0;
    *Flags = 0;

    /* 可疑路径模式匹配（FsRtlIsNameInExpression，区分大小写）：
     *  - 环境路径以小写为主，模式保持小写原样、IgnoreCase=FALSE：
     *    无需任何大小写预转换，语义直白；
     *  - Expression 每迭代重建到栈缓冲：旧版内核实现可能改写 Expression
     *    内容，禁止直接指向 const 表字面量（只读页/跨迭代污染）；
     *  - 低资源下 FsRtlIsNameInExpression 可能 raise STATUS_NO_MEMORY
     *    （结构化异常，仅 PASSIVE_LEVEL 可处理；本函数调用链均为
     *    minifilter 前置回调），__try 兜底：异常 → 中断循环，
     *    保留已累计 flags（fail-open 方向，不计为可疑）。 */
    __try {
        for (ULONG i = 0; i < ARRAYSIZE(g_FsSuspiciousPaths); i++) {
            UNICODE_STRING pattern;;

            RtlInitUnicodeString(&pattern, g_FsSuspiciousPaths[i].Pattern);
            if (FsRtlIsNameInExpression(&pattern, &NameInformation->Name, FALSE, NULL)) {
                flags |= g_FsSuspiciousPaths[i].Flag;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        //ULONG exceptionCode = (ULONG)GetExceptionCode();

        //DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
        //           "[WkDefender/FileScan] FsRtlIsNameInExpression 异常 0x%08lx\n",
        //           exceptionCode);
    }

    if (NameInformation->Name.Length > 500 * sizeof(WCHAR)) {
        flags |= WKD_FS_PATH_LONG;
    }
    if (FspDetectAlternateDataStream(&NameInformation->Stream)) {
        flags |= WKD_FS_PATH_ADS;
    }
    if (FspDetectDoubleExtension(&NameInformation->FinalComponent, &NameInformation->Extension)) {
        flags |= WKD_FS_PATH_DOUBLE_EXT;
    }
    if (FspDetectUnicodeObfuscation(&NameInformation->Name)) {
        flags |= WKD_FS_PATH_RLO;
    }
    if (FspDetectReservedDeviceName(&NameInformation->FinalComponent)) {
        flags |= WKD_FS_PATH_RESERVED;
    }
    if (FspDetectTrailing(&NameInformation->Name)) {
        flags |= WKD_FS_PATH_TRAILING;
    }
   
    *Flags = flags;
    return WkdFsCalcPathFlagScore(flags);
}

/* ============================================================================
 * 生命周期（CbInitializeFileSystemNotification/FsCleanup 内调）
 * ========================================================================== */
_Use_decl_annotations_
NTSTATUS
FspInitializeScanner(
    VOID
    )
{
    /* 勒索窗口计数槽初始化已删（2026-09-22 载体收敛，终态：计数并入
     * WKD_PROCESS.FileContext——随进程对象创建/回收自动管理），独立进程
     * 退出回调注册随之删除——PID 复用防护由进程对象生命周期天然保证。 */

    /* canary 配置区（引擎 RtlZeroMemory 后锁零页，此处 ExInitializePushLock 一次） */
    ExInitializePushLock(&WkdFileSystemEngine.Canary.Lock);
    InterlockedExchange(&WkdFileSystemEngine.Canary.Count, 0);

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
VOID
FspShutdownScanner(
    VOID
    )
{
    ULONG i;

    /* 独立进程退出回调注销已删（2026-09-22 载体收敛：WkdFsProcessNotify
     * 随静态槽表拆除，进程退出清理由 ProcessMonitor 统一生命周期承接）。 */

    /* 释放 canary 路径（FsCleanup 单次逆序调用，无重入；子系统级 rundown 已兜底） */
    WkdAcquirePushLockExclusive(&WkdFileSystemEngine.Canary.Lock);

    for (i = 0; i < (ULONG)WkdFileSystemEngine.Canary.Count; i++) {
        if (WkdFileSystemEngine.Canary.Paths[i].Buffer != NULL) {
            ExFreePoolWithTag(WkdFileSystemEngine.Canary.Paths[i].Buffer, WKD_FSF_POOL_TAG);
            WkdFileSystemEngine.Canary.Paths[i].Buffer = NULL;
            WkdFileSystemEngine.Canary.Paths[i].Length = 0;
            WkdFileSystemEngine.Canary.Paths[i].MaximumLength = 0;
        }
    }
    InterlockedExchange(&WkdFileSystemEngine.Canary.Count, 0);

    WkdReleasePushLockExclusive(&WkdFileSystemEngine.Canary.Lock);
}

/* ============================================================================
 * 敏感系统文件表已迁（2026-09-22 方案定稿：一张表 · 两裁决域）
 *   原 g_FsSensitiveMap 表实例 + FspSeedSensitiveEntry/FspSensitiveSeedSystemRoot/
 *   FspSensitiveSeedVolumeMetadata 播种 + FspSensitiveTableInitialize/Shutdown
 *   生命周期 + FspIsSensitiveSystemFile 判定 + WkdFsAdd|RemoveSensitiveSystemPath
 *   动态管理，整块迁入 AccessControl\FileProtection.c——与 EDR 自保护表共用
 *   WkdProtectedFileMap 一张 HashMap（WKD_FP_FLAG_SENSITIVE 域标记区分裁决域，
 *   双向过滤：自保护裁决对敏感条目放行、敏感判定只认敏感条目）。
 *   消费链分层（用户要求）：调用方 → Exempts\ExemptExtension.c 门面
 *   （AcIsSensitiveSystemFile / CoAdd|AcUnregisterSensitiveSystemPath，公共头
 *   Exempts.h）→ FileProtection.c 私有实现（AcIsSensitiveSystemFile /
 *   AcRegisterSensitiveSystemPath / AcpQueryProtectedPathFlags——同步修复原
 *   AcpQueryProtectedPathFlags `if (!value)` 反转 bug）。
 *   行为契约保真：写/打开=允许并记录（SENSITIVE_WRITE 上送）、删/改名=拒绝
 *   信号（PreSetInfo 敏感分支，可信豁免在调用方）、硬链接=无条件拒绝（T1003.003）。
 *   蜜罐文件名表（下节）架构独立，不受影响。
 * ========================================================================== */

/* ============================================================================
 * 蜜罐文件名表（2026-10 HashMap 化 —— 静态数组 → HashMap）
 *   1) 初版（FileScanner.c）：g_FsHoneypotFilePaths 静态 const 数组 + 全路径
 *      任意位置包含滑窗（ASCII 大小写折叠），PreCreate/PreWrite/PostWrite
 *      三路蜜罐上送（WKD_FS_PATH_HONEYPOT / Flags.Canary）。
 *   2) 2026-10 改造：表结构迁移为独立 HashMap 并随引擎聚合
 *      （WkdFileSystemEngine.HoneypotMap —— 不再单独设置 g_FsHoneypotMap
 *      全局变量，对齐敏感系统文件表/Canary 引擎聚合），架构参照
 *      敏感系统文件表（已并入 FileProtection 一张表，判定经 Exempts 门面
 *      AcIsSensitiveSystemFile，本文件敏感专节已迁）：
 *      - 匹配语义：FinalComponent（逆序截取的最后一节文件名）小写精确命中
 *        （key = CoDowncaseUnicodeString 小写文件名，Value = 0 存在性），
 *        替代原"路径任意位置包含"——真实蜜罐诱饵文件恒以精确名被访问，
 *        消除 passwords.txt.copy 类普通文件误上送；改名变体信号由 Canary
 *        精确表（WkdFsAddCanaryPath）与动态注册承接。
 *      - 预加载：12 条内置蜜罐名播种（FspRegisterHoneypotDefaults）。
 *      - 动态增删：WkdFsAddHoneypotPath / WkdFsRemoveHoneypotPath（agent
 *        下发自定义蜜罐名，弥补收窄面）。
 *      - IRQL：判定函数 PASSIVE_LEVEL（查询经 CoDowncaseUnicodeString 归一化
 *        + HashMap 精确查找，对齐敏感表契约；原 DISPATCH_LEVEL 声明降级——
 *        三调用点均为 PASSIVE minifilter 回调，无实际影响）。
 *   3) 输出契约不变：FspIsHoneypotFile 仅命中时返回 TRUE（PreCreate L322 /
 *      PreWrite L217 / PostWrite L519 消费者零改动）。
 * ========================================================================== */

/* 表实例随 2026-10 引擎聚合：WkdFileSystemEngine.HoneypotMap（内嵌值，
 * 不再单独设置全局变量，对齐 Canary 嵌入 WkdFileSystemEngine.Canary 模式）。
 * key = 小写蜜罐文件名（不含 '\'），Value = 0（纯存在性语义，
 * 无引用计数 → no-op 模板满足 CoInitializeHashMap 对称契约）。 */

/*++
 * FspRegisterHoneypot
 *   小写化 + 入库单条蜜罐文件名（仅播种期/动态注册 PASSIVE 调用）。
 *   失败静默（fail-open：丢该条目不致命，表内其余条目照常生效）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
static
NTSTATUS
FspRegisterHoneypot(
    _In_ PCUNICODE_STRING Honeypot
    )
{
    NTSTATUS status;
    PUNICODE_STRING key = NULL;

    if (!CoCheckUnicodeStringValidity(Honeypot)) {
        return STATUS_INVALID_PARAMETER;
    }

    status = CoDowncaseUnicodeString(&key, Honeypot);
    if (!NT_SUCCESS(status)) return status;

    status = CoInsertHashMap(&WkdFileSystemEngine.HoneypotMap, key->Buffer, key->Length, 0, NULL);
    if (!NT_SUCCESS(status)) return status;

    CoFreeUnicodeStringSafe(key);
    return STATUS_SUCCESS;
}

/*++
 * FspInitializeHoneypotMonitor
 *   建表并播种 12 条内置蜜罐文件名。失败非致命（表空 → 判定恒 FALSE，
 *   仅失去 canary 勒索评分信号）。幂等（已初始化直接成功）。
 *   供 FS 编排器 Init ⓪'' 调用（声明见内部私有头 FileSystem.h 十一区）。
 *--*/
_Use_decl_annotations_
NTSTATUS
FspInitializeHoneypotMonitor(
    VOID
    )
{
    NTSTATUS status;

    status = CoInitializeHashMap(
        &WkdFileSystemEngine.HoneypotMap,
        32,
        TRUE,                       /* 桶级锁 */
        CoHashMapNoopReference,     /* 纯值语义 Value */
        NULL,
        CoHashMapNoopDereference);
    if (!NT_SUCCESS(status)) return status;

    {
        UNICODE_STRING string;
        static const PCWSTR Honeypots[] = {
            L"important_documents.txt", L"passwords.txt", L"bank_accounts.xlsx",
            L"private_keys.txt", L"credit_cards.xlsx", L"financial_report.docx",
            L"secret.txt", L"confidential.doc", L"personal.xlsx",
            L"accounts.txt", L"recovery_key.txt", L"crypto_wallet.dat",
        };

        for (ULONG i = 0; i < ARRAYSIZE(Honeypots); i++) {
            RtlInitUnicodeString(&string, Honeypots[i]);
            FspRegisterHoneypot(&string);
        }
    }

    return STATUS_SUCCESS;
}

/*++
 * FspShutdownHoneypotMonitor
 *   释放蜜罐文件名表。幂等（未初始化直接返回）。
 *   FS 编排器 Cleanup/FailRollback 在外部跑完 rundown 后调用，无在途查询。
 *--*/
_Use_decl_annotations_
VOID
FspShutdownHoneypotMonitor(
    VOID
    )
{


    CoFreeHashMap(&WkdFileSystemEngine.HoneypotMap);
}

/*++
 * FspIsHoneypotFile
 *   蜜罐文件名判定（HashMap 版，代替原 g_FsHoneypotFilePaths 全路径包含滑窗）：
 *   key = 小写蜜罐文件名；查询取 Path 的 FinalComponent（逆序截取最后一节，
 *   FspDetectDoubleExtension 风格）小写化后精确查表。
 *   入参可为完整路径（\Device\...、DOS 路径、裸文件名均可——仅尾部文件名
 *   分量参与匹配，与路径前缀无关）。
 *--*/
_Use_decl_annotations_
BOOLEAN
FspIsHoneypotFile(
    _In_ PCUNICODE_STRING FileName
    )
{
    PUNICODE_STRING normalizedPath = NULL;
    BOOLEAN hit = FALSE;

    if (!CoCheckUnicodeStringValidity(FileName)) {
        return FALSE;
    }
    
    if (!NT_SUCCESS(CoNormalizeDosPath(&normalizedPath, FileName))) {
        return FALSE;
    }

    hit = CoLookupHashMapEntry(&WkdFileSystemEngine.HoneypotMap,
        normalizedPath->Buffer, normalizedPath->Length) != NULL;

    CoFreeUnicodeStringSafe(normalizedPath);
    return hit;
}

/*++
 * WkdFsAddHoneypotPath
 *   动态注册蜜罐文件名（agent 下发自定义诱饵名，弥补精确匹配收窄面）。
 *   已存在同名 key 时先摘除再插入（覆盖语义，对齐 AcRegisterSensitiveSystemPath）。
 *
 * Arguments:
 *    FilePath - 蜜罐文件名（纯文件名分量，不允许含路径分隔符 '\'）。
 *
 * Return Value:
 *    STATUS_SUCCESS / STATUS_INVALID_PARAMETER / STATUS_NO_MEMORY。
 *--*/
_Use_decl_annotations_
NTSTATUS
WkdFsAddHoneypotPath(
    PCUNICODE_STRING FilePath
    )
{
    PUNICODE_STRING key = NULL;
    ULONG chars;
    ULONG i;
    NTSTATUS status;

    if (!CoCheckUnicodeStringValidity(FilePath)) {
        return STATUS_INVALID_PARAMETER;
    }

    chars = FilePath->Length / sizeof(WCHAR);

    /* 纯文件名约束：非空、长度上限、不含 '\'（拒绝把路径当文件名误注册） */
    if (chars == 0 || chars > 64) {
        return STATUS_INVALID_PARAMETER;
    }
    for (i = 0; i < chars; i++) {
        if (FilePath->Buffer[i] == L'\\') {
            return STATUS_INVALID_PARAMETER;
        }
    }

    status = CoDowncaseUnicodeString(&key, FilePath);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* 覆盖语义：先摘除既有条目（noop Dereference，安全） */
    (VOID)CoRemoveHashMapEntry(&WkdFileSystemEngine.HoneypotMap, key->Buffer, key->Length);

    status = CoInsertHashMap(&WkdFileSystemEngine.HoneypotMap, key->Buffer, key->Length, 0, NULL);

    CoFreeUnicodeStringSafe(key);
    return status;
}

/*++
 * WkdFsRemoveHoneypotPath
 *   注销动态注册的蜜罐文件名。
 *
 * Return Value:
 *    TRUE = 原条目存在且已移除。
 *--*/
_Use_decl_annotations_
BOOLEAN
WkdFsRemoveHoneypotPath(
    PCUNICODE_STRING FilePath
    )
{
    PUNICODE_STRING key = NULL;
    ULONG chars;
    ULONG i;
    BOOLEAN removed;

    if (!CoCheckUnicodeStringValidity(FilePath)) {
        return FALSE;
    }

    chars = FilePath->Length / sizeof(WCHAR);
    for (i = 0; i < chars; i++) {
        if (FilePath->Buffer[i] == L'\\') {
            return FALSE;
        }
    }

    if (!NT_SUCCESS(CoDowncaseUnicodeString(&key, FilePath))) {
        return FALSE;
    }

    removed = CoRemoveHashMapEntry(&WkdFileSystemEngine.HoneypotMap, key->Buffer, key->Length);

    CoFreeUnicodeStringSafe(key);
    return removed;
}
