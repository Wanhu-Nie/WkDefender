/**************************************************/
/*  WkDefender 文件备份/回滚引擎（勒索 CoW）         */
/**************************************************/

#include "FileSystemInternal.h"   /* 内部私有头（2026-10 头重构更名）：include 公共头 + 内部接口 */
#include "../Notification/NotificationManager.h"   /* 回滚结果上送（NtfCreateMessage/NtfSendMessageAsync） */
#include "../Include/Exempts.h"   /* 扩展名注册表（ExtShouldBackupFile 备份白名单，2026-10 聚合） */
#include "../Process/ProcessMonitor.h"   /* WKD_FILE_TRACKER 完整定义（BackedUp 档案位）/ FsCreateWkdFileContextLazy 声明已在公共头（2026-10） /
                                          * PsLookupWkdProcessByProcessId（回滚持引用）2026-09-22 收敛 */
#include "../Common/Utils.h"     /* WkdAcquirePushLock*（FileContext 锁包装，CriticalRegion 防 APC 死锁） */
#include "../Include/FileUtils.h"   /* CoQueryFileIdentity 通用完整性指纹五元组查询 +
                                     * CopCheckFileIntegrality 身份仲裁（2026-09-22 收敛，
                                     * 替代 FbepQueryFileIdentity/FbepGetFileSize 散装查询） */
#include <ntstrsafe.h>

/*++
 * 实现说明：
 *   勒索软件 Copy-on-First-Write 备份/回滚引擎，迁移自 ShadowStrike
 *   FileBackupEngine.c（重功能实现非源码复制）。各公共 API 行号标注。
 *
 * 存储设计（2026-09-22 双轴收敛 + 路径键升级，原三轴链表桶撤销）：
 *   - 查重轴：WKD_HASH_MAP HashMap（Common\HashMap 统一基建）——
 *     key = 原文件绝对路径（OriginalPath，任意长度 key 由 HashMap
 *     逐条目 pool 副本承载）；Value = PWKD_BACKUP_FILE；
 *     真引用回调（Reference/Dereference = RefCount ±1，上键/查找
 *     pin/摘键自动记账，摘键时链引用必在——桶锁内永不归零）。
 *     命中仲裁走通用文件完整性检测（CopCheckFileIntegrality，
 *     Volume|FileId 掩码——删除重建哨兵 FileId 不等 → 表替换语义，
 *     对齐 ProcessModuleTracker PsFindOrCreateModule 两阶段范式：
 *     旧条目保留全局快照（仍可回滚），新实体接管查重索引）；
 *     LastWriteTime 进快照留档但不参与命中仲裁（同文件每次写入必变，
 *     参与会触发替换风暴、CoW 备份点后移失效；原 OriginalFileSize
 *     字段撤销，FileSize 本就掩码外，留档域由 BackupFileSize 承担）。
 *     CoInsertHashMap 的 AlreadyExists 原子完成「查重+插入」单步合议，
 *     COLLISION 由重查赢家+身份仲裁+摘旧键重试收敛。
 *   - 进程聚合轴（2026-10 备份全局化撤销）：原 WKD_FILE_CONTEXT.FbeBackupList
 *     （Process 子系统）已废——条目生命周期与进程解绑（权威源 = 全局
 *     HashMap + LRU，容量上限前瞻驱逐），进程销毁不再触达条目；进程 ×
 *     文件备份记忆收敛为 WKD_FILE_TRACKER.StatusFlags.WkdTrackerBackedUp
 *     档案位（Attach 成功路径置位）。
 *   - 容量轴：全局 LRU 链（保留）；Lookaside 保留。
 *   - 引用计数（v2 真引用账目）：RefCount 创建=1（调用方持有，挂链后
 *     即链持有）→ 上键成功 Reference +1（表持有）→ Lookup pin +1
 *     （调用方显式 FspDereferenceBackupFile 归还）→ 摘键 Dereference -1（桶锁内
 *     纯原子）→ 驱逐临时借用 +1 → 归零者执行物理释放（删文件+自持路径
 *     内存 + lookaside 归还，全部 PASSIVE 路径），状态 CAS + 引用计数
 *     双保险仲裁双删。
 *
 * 路径自持内存（2026-09-22 动态化）：OriginalPath（CoCopyUnicodeString）
 * / BackupPath（FspGenerateBackupPath，头+缓冲两块池，同 CoCopyUnicodeString
 * 布局）自持内存，CoFreeUnicodeStringSafe 由归零者统一释放——原内嵌
 * 缓冲 OriginalPathBuffer/BackupPathBuffer 与 OriginalFileSize 字段撤销
 * （恢复域以 BackupFileSize 为准：完整拷贝语义 = 原始内容大小）。
 *
 * 锁序契约（2026-09-22）：全部锁均「分立获取」，唯一嵌套 = fileContext->Lock
 * 内插拔 LruLink（FileContext → LruLock 单向）；LruLock/hashmap 桶锁自身
 * 永不嵌套他锁（驱逐两阶段：LruLock 内夺取 → 放锁 → FileContext 锁内摘链）。
 *
 * 三层包装（2026-09-22 查重/聚合/清理三轴代码收敛；2026-10 备份
 * 全局化重写中间层）：
 *   - FspFindOrCreateBackupFile：查重+身份仲裁+容量+驱逐+创建+上键
 *     （Existing=TRUE 即命中复用，调用方跳过备份 IO）；
 *   - FspBackupFileAttachProcess：全局 LRU 挂载 + BackedUp 档案位置位
 *     （条目生命周期与进程解绑，2026-10 重写——原进程链/配额已废）；
 *   - FspBackupFileDetachProcess：上键后失败的清理（摘键+条目数归还+释放）。
 *   调用方骨架（FsPreWriteBackupFile/FspPreSetInformationBackup，Cleanup 单出口）：
 *     过滤 → FindOrCreate → 备份 IO → Attach → Cleanup。
 *
 * 迁移裁剪（行号）：
 *   - FbeGetStatistics：死代码，无查询流水线/UI 消费方（接口保留）。
 *   - FbeHasBackups：死代码（原 ProcessBuckets 查询，随桶撤销改造为
 *     FileContext 直查）。
 *   - FbeOp_Truncate/FbeOp_SetAllocation 备份分支：SS PreSetInfo 亦未接线
 *     （仅 Delete/Rename 调 FspPreSetInformationBackup），保留接口语义。
 *   - 网络路径备份（\Device\Mup\、\Device\LanmanRedirector）：拒绝，对齐 SS。
 *--*/

/* 重入哨兵：恢复 I/O 期间设置 IoSetTopLevelIrp，
 * 防止 PreWrite 备份自身恢复写入。 */
#define FBE_ROLLBACK_SENTINEL   ((PIRP)(ULONG_PTR)0xF8E80118)

/* Shutdown 快照枚举上下文（CoEnumerateHashMap 回调载荷） */
typedef struct _FBEP_SNAPSHOT_CONTEXT {
    PWKD_BACKUP_FILE *Entries;     /* 快照数组（预分配） */
    SIZE_T Count;                   /* 实际收集数 */
    SIZE_T Capacity;                /* 数组容量 */
} FBEP_SNAPSHOT_CONTEXT, *PFBEP_SNAPSHOT_CONTEXT;

/* Shutdown 枚举回调（FbeShutdown 之后定义，前向声明供其调用） */
static BOOLEAN
FbepSnapshotCallback(
    _In_ PVOID Key,
    _In_ ULONG KeySize,
    _In_ ULONG64 Value,
    _Inout_ PVOID Context
    );

/**************************************************/
/*                      扩展名白名单               */
/**************************************************/

/*
 * 值得备份的扩展名（勒索目标 = 用户数据）。
 * 2026-10+：数据已聚合迁往 Exempts\ExemptExtension.c 扩展名注册表
 * （WkdExtAttrBackupTarget 位），本模块经 ExtShouldBackupFile 判定；
 * 注册表内部保持字母序二分，原 g_FbeBackupExtensions 已删除。
 */

/**************************************************/
/*                      哈希与工具                 */
/**************************************************/

/**************************************************/
/*              文件身份与 HashMap 引用回调         */
/**************************************************/

/*++
 *  FbepMapReference / FbepMapDereference
 *    HashMap 表引用回调（2026-09-22 路径键升级配套：no-op → 真引用）。
 *    上键（CoInsertHashMap 成功）/ 查找 pin（CoLookupHashMapEntry 桶共享
 *    锁内）/ 摘键（CoRemoveHashMapEntry 桶独占锁内）自动增减 RefCount。
 *
 *    账目契约：摘键时链引用必在（失败清理 FspBackupFileDetachProcess /
 *    驱逐 FbepEvictLruEntries 顺序 = 先摘键后还链引用），桶锁内永不归零 → 回调内无 IO 无 Free——对齐基建
 *    「锁内回调仅允许无锁/原子操作」契约。归零为账目破洞（理论不达），
 *    断言拦截，防御性不做物理释放（物理释放由显式 FspDereferenceBackupFile
 *    在 PASSIVE 执行）。
 *--*/
static LONG
FbepMapReference(
    _Inout_ PVOID Object
    )
{
    return InterlockedIncrement(&((PWKD_BACKUP_FILE)Object)->RefCount);
}

static LONG
FbepMapDereference(
    _Inout_ PVOID Object
    )
{
    LONG Refs = InterlockedDecrement(&((PWKD_BACKUP_FILE)Object)->RefCount);

    NT_ASSERT(Refs != 0);   /* 账目契约：桶锁内摘键永不归零（链引用必在） */

    return Refs;
}

/*++
 *  FspCheckBackedupFileIntegrality
 *    备份条目建卡身份快照 vs 现场指纹的命中仲裁——「复用 vs 表替换」
 *    裁决。现场查询下沉通用仲裁（CopCheckFileIntegrality 内部经
 *    FltObjects 调 CoQueryFileIdentity 现查，2026-09-22 收敛：查询时点
 *    后移至仲裁时——入口查询与查重之间的删除重建窗口不再失真）。
 *    Volume|FileId 掩码（删除重建哨兵语义；LastWriteTime 只留档不参与，
 *    见文件头查重轴注释；原 OriginalFileSize 字段撤销——FileSize 本就
 *    掩码外，快照 FileSize 留零即「写文件是查重触发信号非换文件信号」）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
static BOOLEAN
FspCheckBackedupFileIntegrality(
    _In_ const PCFLT_RELATED_OBJECTS FltObjects,
    _In_ const PWKD_BACKUP_FILE Backup
    )
{
    WKD_FILE_IDENTITY backupFileIdentity;

    if (!FltObjects || !Backup) return FALSE;

    /* 建卡身份快照打包（WKD_BACKUP_FILE 身份域 → 通用载体；FileSize
     * 不打包——Volume|FileId 掩码外字段，留档域由 BackupFileSize 承担） */
    RtlZeroMemory(&backupFileIdentity, sizeof(backupFileIdentity));
    backupFileIdentity.VolumeSerialNumber = Backup->VolumeSerialNumber;
    backupFileIdentity.FileId = Backup->FileId;
    backupFileIdentity.LastWriteTime = Backup->LastWriteTime;

    return CopCheckFileIntegrality(FltObjects, &backupFileIdentity,
        WkdFileIdentityVolumeSerial | WkdFileIdentityFileId);
}

/*++
 *  FspShouldBackupFile
 *    扩展名命中备份白名单返回 TRUE（Exempts 扩展名注册表
 *    ExtShouldBackupFile，内部二分）。
 *    无扩展名默认不备份（减少临时文件/流噪声）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
static BOOLEAN
FspShouldBackupFile(
    _In_ PCUNICODE_STRING FilePath
    )
{
    NTSTATUS status;
    UNICODE_STRING ext;
    
    status = CoGetExtensionFromPath(FilePath, &ext);
    if (!NT_SUCCESS(status)) return status;

    return ExtShouldBackupFile(&ext);
}

/**************************************************/
/*                      目录与路径                 */
/**************************************************/

/*++
 *  FspGenerateBackupPath
 *    构造备份路径：<VolumePrefix>\WkdBackup\<BackupId>.bak（动态申请——
 *    头+缓冲两块池，布局与 CoCopyUnicodeString 一致（'usp'/'uspb' 标签），
 *    调用方经 CoFreeUnicodeStringSafe 统一释放；WKD_BACKUP_FILE.BackupPath
 *    直接持有返回指针，随条目 RefCount 归零释放）。
 *    拒绝网络重定向路径（Mup/LanmanRedirector）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
static NTSTATUS
FspGenerateBackupPath(
    _Out_ PUNICODE_STRING* BackupPath,
    _In_ PCUNICODE_STRING OriginalPath
    )
{
    NTSTATUS status;
    LONG64 BackupId;
    PUNICODE_STRING string;
    USHORT volumeEnd = 0;

    if (!BackupPath || !CoCheckUnicodeStringValidity(OriginalPath)) {
        return STATUS_INVALID_PARAMETER;
    }
    *BackupPath = NULL;

    /* 提取卷前缀（第 3 个反斜杠），最小长度 10 字符 */
    for (USHORT i = 0, slashCount = 0; i < OriginalPath->Length / sizeof(WCHAR); i++) {
        if (OriginalPath->Buffer[i] == L'\\' &&
            ++slashCount == 3) {
            volumeEnd = i;
            break;
        }
    }
    if (volumeEnd == 0) return STATUS_INVALID_PARAMETER;

    /* 拒绝网络重定向路径 */
    {
        UNICODE_STRING volumePrefix = {
            .Buffer = OriginalPath->Buffer,
            .Length = volumeEnd * sizeof(WCHAR),
            .MaximumLength = volumePrefix.Length,
        };
        UNICODE_STRING MupPrefix = RTL_CONSTANT_STRING(L"\\Device\\Mup");
        UNICODE_STRING LanmanPrefix = RTL_CONSTANT_STRING(L"\\Device\\LanmanRedirector");

        if (RtlEqualUnicodeString(&volumePrefix, &MupPrefix, TRUE) ||
            RtlEqualUnicodeString(&volumePrefix, &LanmanPrefix, TRUE)) {
            return STATUS_NOT_SUPPORTED;
        }
    }
    
    string = (PUNICODE_STRING)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(UNICODE_STRING), 'usp');
    if (!string) return STATUS_NO_MEMORY;

    /* 精确上界：<Vol 前缀>\wkdbackup\<%I64u>.bak + NUL
     * （%I64u 上限 20 位；volumeEnd，RtlUnicodeStringPrintf 失败即程序性 bug） */
    string->Length = (USHORT)(volumeEnd
                              + (ARRAYSIZE(WKD_BACKUP_DIRECTORY) - 1) /* "\wkdbackup" */
                              + 1                                     /* "\" */
                              + 20                                    /* %I64u 上限 */
                              + 4);                                   /* ".bak" */
    string->MaximumLength = string->Length + sizeof(WCHAR);
    string->Buffer = (PWCH)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, string->MaximumLength * sizeof(WCHAR), 'uspb');
    if (!string->Buffer) {
        status = STATUS_NO_MEMORY;
        goto Cleanup;
    }

    BackupId = InterlockedIncrement64(&WkdFileSystemEngine.FileBackup.NextBackupId);

    status = RtlUnicodeStringPrintf(
        string,
        L"%.*s" WKD_BACKUP_DIRECTORY L"\\%I64u.bak",
        volumeEnd,
        OriginalPath->Buffer,
        (ULONGLONG)BackupId
        );
    if (!NT_SUCCESS(status)) goto Cleanup;

    *BackupPath = string;
    return STATUS_SUCCESS;

Cleanup:
    CoFreeUnicodeStringSafe(string);
    return status;
}

/*++
 * FspIsBackupDirectory
 *   检查路径是否位于 WkdBackup 备份目录内（大小写不敏感子串匹配）。
 *   用于防 FBE 备份 I/O 递归：备份文件自身写入（FspExecuteBakcupFile 写
 *   .bak）会重入 PreWrite/PreSetInfo，若无此豁免将无限递归。
 *   【实现】路径转小写 + FsRtlIsNameInExpression 通配匹配：模式全小写
 *   "*\wkdbackup*"（与 WKD_BACKUP_DIRECTORY 宏联动），IgnoreCase=FALSE，
 *   转小写后与全小写模式比较——对任意大小写输入的路径等价于原"大小写
 *   不敏感子串包含"语义，且 Unicode 折叠比原 ASCII-only 手写滑动窗口更全。
 *   转小写优先栈缓冲（零分配），超长路径回退分配型。
 *   【IRQL】PASSIVE_LEVEL：FsRtlIsNameInExpression 文档 IRQL 要求；低资源下
 *   可能 raise STATUS_NO_MEMORY，__try 兜底，异常 fail-open 放行（豁免判定
 *   倾向放行，避免误伤备份 I/O 导致 FBE 递归回路）。
 *   【迁移】原薄层 static 辅助 → PreSetInformation.c（PreWrite 共用，声明
 *   曾入公共头后收回 FileSystemInternal.h）→ 2026-09-22 迁入本文件：备份
 *   目录判定与 FbepConstructBackupPath 路径构造同族收口。Fsp* 原名保留
 *   （PreWrite/PreSetInformation 六调用点零改动），声明归 FileSystemInternal.h FBE 区。
 *--*/
_Use_decl_annotations_
BOOLEAN
FspIsBackupDirectory(
    _In_ PCUNICODE_STRING Directory
    )
{
    NTSTATUS status;
    BOOLEAN match;
    PUNICODE_STRING lower;
    const UNICODE_STRING pattern = RTL_CONSTANT_STRING(L"*" WKD_BACKUP_DIRECTORY L"*");

    if (!CoCheckUnicodeStringValidity(Directory)) return FALSE;

    status = CoDowncaseUnicodeString(&lower, Directory);
    if (!NT_SUCCESS(status)) return FALSE;

    /* 低资源下 FsRtlIsNameInExpression 可能 raise STATUS_NO_MEMORY
     * （PASSIVE_LEVEL 结构化异常）——__try 兜底，异常 fail-open 放行。 */
    __try {
        match = FsRtlIsNameInExpression(&pattern, lower, FALSE, NULL);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        match = FALSE;
    }

    CoFreeUnicodeStringSafe(lower);
    return match;
}

/*++
 *  FbepEnsureBackupDirectory
 *    创建备份目录（仅 LOCAL_SYSTEM 访问，SE_DACL_PROTECTED 防继承，
 *    防勒索先删备份文件）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
static NTSTATUS
FbepEnsureBackupDirectory(
    _In_ PCUNICODE_STRING BackupPath
    )
{
    NTSTATUS status;
    HANDLE DirHandle;
    IO_STATUS_BLOCK ioStatusBlock;
    OBJECT_ATTRIBUTES objAttrs;
    UNICODE_STRING DirPath;
    USHORT LastSlash = 0;
    PACL Dacl = NULL;

    if (BackupPath->Length == 0 || BackupPath->Buffer == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    /* 提取目录部分：...\WkdBackup\<id>.bak -> ...\WkdBackup */
    for (USHORT i = BackupPath->Length / sizeof(WCHAR); i > 0; i--) {
        if (BackupPath->Buffer[i - 1] == L'\\') {
            LastSlash = i - 1;
            break;
        }
    }

    if (LastSlash == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    DirPath.Buffer = BackupPath->Buffer;
    DirPath.Length = LastSlash * sizeof(WCHAR);
    DirPath.MaximumLength = DirPath.Length;

    /* 构造受限安全描述符：仅 LOCAL_SYSTEM 全权，SE_DACL_PROTECTED 防父继承 */
    SECURITY_DESCRIPTOR Sd;
    BOOLEAN SdValid = FALSE;

    {
        SID_IDENTIFIER_AUTHORITY NtAuthority = SECURITY_NT_AUTHORITY;
        UCHAR SystemSidBuf[SECURITY_MAX_SID_SIZE];
        PSID SystemSid = (PSID)SystemSidBuf;

        RtlInitializeSid(SystemSid, &NtAuthority, 1);
        *RtlSubAuthoritySid(SystemSid, 0) = SECURITY_LOCAL_SYSTEM_RID;

        ULONG SidLength = RtlLengthSid(SystemSid);
        ULONG AceSize = FIELD_OFFSET(ACCESS_ALLOWED_ACE, SidStart) + SidLength;
        ULONG AclSize = sizeof(ACL) + AceSize;

        AclSize = (AclSize + sizeof(ULONG) - 1) & ~(sizeof(ULONG) - 1);

        Dacl = (PACL)ExAllocatePool2(POOL_FLAG_PAGED, AclSize, WKD_FBE_POOL_TAG);
        if (Dacl != NULL) {
            status = RtlCreateAcl(Dacl, AclSize, ACL_REVISION);
            if (NT_SUCCESS(status)) {
                status = RtlAddAccessAllowedAceEx(
                    Dacl,
                    ACL_REVISION,
                    OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
                    FILE_ALL_ACCESS,
                    SystemSid
                    );
            }

            if (NT_SUCCESS(status)) {
                status = RtlCreateSecurityDescriptor(
                    &Sd, SECURITY_DESCRIPTOR_REVISION);
            }

            if (NT_SUCCESS(status)) {
                status = RtlSetDaclSecurityDescriptor(
                    &Sd, TRUE, Dacl, FALSE);
            }

            if (NT_SUCCESS(status)) {
                Sd.Control |= SE_DACL_PROTECTED;
                SdValid = TRUE;
            } else {
                DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                           "[WkDefender/FBE] Failed to build backup dir SD: 0x%08X\n",
                           status);
            }
        }
    }

    InitializeObjectAttributes(
        &objAttrs,
        &DirPath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL,
        SdValid ? &Sd : NULL
        );

    /* FILE_OPEN_IF：不存在则创建，存在则打开；SD 仅创建时应用 */
    status = FltCreateFile(
        WkdFileSystemFilter,
        NULL,
        &DirHandle,
        FILE_LIST_DIRECTORY | SYNCHRONIZE,
        &objAttrs,
        &ioStatusBlock,
        NULL,
        FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_OPEN_IF,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        NULL,
        0,
        0
        );

    if (NT_SUCCESS(status)) {
        FltClose(DirHandle);
    }

    if (Dacl != NULL) {
        ExFreePoolWithTag(Dacl, WKD_FBE_POOL_TAG);
    }

    return status;
}

/**************************************************/
/*                      文件 I/O                   */
/**************************************************/

/*++
 *  FspDeleteBackupFile
 *    删除备份文件（文件不存在视为成功）。
 *--*/
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
static NTSTATUS
FspDeleteBackupFile(
    _In_ const PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING BackupFile
    )
{
    NTSTATUS status;
    HANDLE fileHandle = NULL;
    OBJECT_ATTRIBUTES objAttrs;
    IO_STATUS_BLOCK ioStatusBlock;
    FILE_DISPOSITION_INFORMATION fileDispositionInfo;

    if ((FltObjects != NULL && FltObjects->Filter == NULL) ||
        !CoCheckUnicodeStringValidity(BackupFile)) {
        return STATUS_INVALID_PARAMETER;
    }

    InitializeObjectAttributes(
        &objAttrs,
        BackupFile,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL,
        NULL
        );
    
    status = FltCreateFileEx(
        FltObjects ? FltObjects->Filter : WkdFileSystemFilter,   /* 2026-09-23：FltObjects 可空（回滚收尾删备份文件路径），空时用全局过滤句柄 */
        FltObjects ? FltObjects->Instance : NULL,
        &fileHandle,
        NULL,
        DELETE | SYNCHRONIZE,
        &objAttrs,
        &ioStatusBlock,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_DELETE,
        /* 只打开已存在文件；不存在会返回 STATUS_OBJECT_NAME_NOT_FOUND */
        FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        NULL,
        0,
        /* 跳过共享访问检查 */
        IO_IGNORE_SHARE_ACCESS_CHECK
        );

    if (!NT_SUCCESS(status)) {
        if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
            status == STATUS_OBJECT_PATH_NOT_FOUND) {
            return STATUS_SUCCESS;
        }
        return status;
    }

    fileDispositionInfo.DeleteFile = TRUE;
    status = ZwSetInformationFile(
        fileHandle,
        &ioStatusBlock,
        &fileDispositionInfo,
        sizeof(fileDispositionInfo),
        FileDispositionInformation
        );

    FltClose(fileHandle);
    return status;
}

/*++
 *  FspExecuteBakcupFile
 *    将源文件内容分块复制到备份路径（64KB 缓冲，FILE_WRITE_THROUGH）。
 *    目录不存在时自动创建；FILE_CREATE 冲突回退 SUPERSEDE。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
static NTSTATUS
FspExecuteBakcupFile(
    _In_ const PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING BackupPath,
    _Out_opt_ PULONG64 bytesCopied
    )
{
    NTSTATUS status;
    PVOID copyBuffer = NULL;
    ULONG64 fileSize;
    HANDLE backupfileHandle = NULL;
    PFILE_OBJECT backupFileObject = NULL;

    if (!FltObjects || !CoCheckUnicodeStringValidity(BackupPath)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (bytesCopied) bytesCopied = 0;

    /* ---- Step 1: 文件大小预检 ---- */
    {
        FILE_STANDARD_INFORMATION stdInfo;

        status = FltQueryInformationFile(
            FltObjects->Instance,
            FltObjects->FileObject,
            &stdInfo,
            sizeof(stdInfo),
            FileStandardInformation,
            NULL
            );
        if (!NT_SUCCESS(status) || stdInfo.EndOfFile.QuadPart == 0) {
            return STATUS_FILE_INVALID;
        }

        fileSize = stdInfo.EndOfFile.QuadPart;
    }

    copyBuffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, WKD_IO_BUFFER_SIZE, WKD_FBE_IO_POOL_TAG);
    if (!copyBuffer) return STATUS_NO_MEMORY;

    /* ---- Step 2: 创建备份文件(分块) ---- */
    {
        LARGE_INTEGER offset;
        OBJECT_ATTRIBUTES objAttrs;
        IO_STATUS_BLOCK ioStatusBlock;

        InitializeObjectAttributes(
            &objAttrs,
            BackupPath,
            OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
            NULL,
            NULL
        );

        status = FltCreateFileEx(
            WkdFileSystemFilter,
            FltObjects->Instance,
            &backupfileHandle,
            &backupFileObject,
            GENERIC_WRITE | SYNCHRONIZE,
            &objAttrs,
            &ioStatusBlock,
            NULL,           // 指定文件流的初始分配大小
            FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM, // 文件属性设为隐藏+系统
            0,              /* 写入期间不共享 */
            FILE_CREATE,    /* 已存在则失败 */
            FILE_NON_DIRECTORY_FILE | FILE_WRITE_THROUGH | FILE_SYNCHRONOUS_IO_NONALERT,
            NULL,
            0,
            IO_IGNORE_SHARE_ACCESS_CHECK
        );

        if (!NT_SUCCESS(status)) {
            /* 若路径不存在，调用 FbepEnsureBackupDirectory 创建目录后重试 */
            if (status == STATUS_OBJECT_PATH_NOT_FOUND) {
                status = FbepEnsureBackupDirectory(BackupPath);
                if (NT_SUCCESS(status)) {
                    status = FltCreateFileEx(
                        WkdFileSystemFilter,
                        FltObjects->Instance,
                        &backupfileHandle,
                        &backupFileObject,
                        GENERIC_WRITE | SYNCHRONIZE,
                        &objAttrs,
                        &ioStatusBlock,
                        NULL,
                        FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM,
                        0,
                        FILE_CREATE,
                        FILE_NON_DIRECTORY_FILE | FILE_WRITE_THROUGH | FILE_SYNCHRONOUS_IO_NONALERT,
                        NULL,
                        0,
                        IO_IGNORE_SHARE_ACCESS_CHECK
                    );
                }
            }

            /* 若文件已存在，使用 FILE_SUPERSEDE 覆盖原文件 */
            if (status == STATUS_OBJECT_NAME_COLLISION) {
                status = FltCreateFileEx(
                    WkdFileSystemFilter,
                    FltObjects->Instance,
                    &backupfileHandle,
                    &backupFileObject,
                    GENERIC_WRITE | SYNCHRONIZE,
                    &objAttrs,
                    &ioStatusBlock,
                    NULL,
                    FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM,
                    0,
                    FILE_SUPERSEDE, // 文件覆盖
                    FILE_NON_DIRECTORY_FILE | FILE_WRITE_THROUGH | FILE_SYNCHRONOUS_IO_NONALERT,
                    NULL,
                    0,
                    IO_IGNORE_SHARE_ACCESS_CHECK
                );
            }

            if (!NT_SUCCESS(status)) goto Cleanup;
        }

        /* 分块复制；FILE_WRITE_THROUGH 下无扇区对齐顾虑 */
        offset.QuadPart = 0;
        while (offset.QuadPart < fileSize) {
            ULONG bytesRead = 0, bytesWritten = 0;
            ULONG64 readSize = WKD_IO_BUFFER_SIZE;
            ULONG64 remaining = fileSize - offset.QuadPart;
            if (remaining < readSize) {
                readSize = remaining;
            }

            status = FltReadFile(
                FltObjects->Instance,
                FltObjects->FileObject,
                &offset,
                readSize,
                copyBuffer,
                FLTFL_IO_OPERATION_NON_CACHED |
                FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                &bytesRead,
                NULL,
                NULL
            );

            if (!NT_SUCCESS(status)) {
                if (status == STATUS_END_OF_FILE) {
                    status = STATUS_SUCCESS;
                    break;
                }
                goto Cleanup;
            }

            if (bytesRead != readSize) {
                status = STATUS_UNSUCCESSFUL;
                goto Cleanup;
            }

            status = FltWriteFile(
                FltObjects->Instance,
                backupFileObject,
                &offset,
                bytesRead,
                copyBuffer,
                FLTFL_IO_OPERATION_NON_CACHED |
                FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
                &bytesWritten,
                NULL,
                NULL
            );

            if (!NT_SUCCESS(status) || bytesRead != bytesWritten) {
                status = STATUS_UNSUCCESSFUL;
                goto Cleanup;
            }

            offset.QuadPart += bytesWritten;
        }
    }

    if (bytesCopied) bytesCopied = fileSize;
    status = STATUS_SUCCESS;

Cleanup:
    if (backupFileObject) ObDereferenceObject(backupFileObject);
    if (backupfileHandle) FltClose(backupfileHandle);
    if (copyBuffer) ExFreePoolWithTag(copyBuffer, WKD_FBE_IO_POOL_TAG);
    if (!NT_SUCCESS(status)) FspDeleteBackupFile(FltObjects, BackupPath);
    return status;
}

/*++
 *  FbepRestoreFileFromBackup
 *    从备份恢复原始文件（FILE_OVERWRITE_IF 保留 ACL）。
 *    设置 FBE_ROLLBACK_SENTINEL 防止恢复写入被再次备份。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
static NTSTATUS
FbepRestoreFileFromBackup(
    _In_ PWKD_BACKUP_FILE backedupFile   /* 2026-09-23 修复：形参名统一为 backedupFile（函数体既用） */
    )
{
    NTSTATUS status;
    HANDLE SourceHandle = NULL;
    PFILE_OBJECT SourceFileObject = NULL;
    HANDLE TargetHandle = NULL;
    PFILE_OBJECT TargetFileObject = NULL;
    IO_STATUS_BLOCK ioStatusBlock;
    OBJECT_ATTRIBUTES objAttrs;
    PVOID CopyBuffer = NULL;
    LARGE_INTEGER Offset;
    ULONG bytesRead;

    PIRP SavedTopLevelIrp = IoGetTopLevelIrp();
    IoSetTopLevelIrp(FBE_ROLLBACK_SENTINEL);

    CopyBuffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, WKD_IO_BUFFER_SIZE, WKD_FBE_IO_POOL_TAG);
    if (CopyBuffer == NULL) {
        IoSetTopLevelIrp(SavedTopLevelIrp);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* 打开备份文件读 */
    InitializeObjectAttributes(
        &objAttrs,
        backedupFile->BackupPath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL,
        NULL
        );

    status = FltCreateFileEx(
        WkdFileSystemFilter,
        NULL,
        &SourceHandle,
        &SourceFileObject,
        GENERIC_READ | SYNCHRONIZE,
        &objAttrs,
        &ioStatusBlock,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ,
        FILE_OPEN,
        FILE_NON_DIRECTORY_FILE |
            FILE_SYNCHRONOUS_IO_NONALERT,
        NULL,
        0,
        IO_IGNORE_SHARE_ACCESS_CHECK
        );

    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(CopyBuffer, WKD_FBE_IO_POOL_TAG);
        IoSetTopLevelIrp(SavedTopLevelIrp);
        return status;
    }

    /* 打开/覆盖原始文件（保留 ACL，删除时重建） */
    InitializeObjectAttributes(
        &objAttrs,
        backedupFile->OriginalPath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL,
        NULL
        );

    status = FltCreateFileEx(
        WkdFileSystemFilter,
        NULL,
        &TargetHandle,
        &TargetFileObject,
        GENERIC_WRITE | SYNCHRONIZE | DELETE,
        &objAttrs,
        &ioStatusBlock,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        0,
        FILE_OVERWRITE_IF,
        FILE_NON_DIRECTORY_FILE |
            FILE_SYNCHRONOUS_IO_NONALERT,
        NULL,
        0,
        IO_IGNORE_SHARE_ACCESS_CHECK
        );

    if (!NT_SUCCESS(status)) {
        goto Cleanup;
    }

    Offset.QuadPart = 0;   /* 2026-09-23 修复：LARGE_INTEGER 须经 QuadPart 赋值（原 C2440） */

    /* 复制回原位置，限制到 BackupFileSize 排除非缓冲填充
     * （原 OriginalFileSize 字段撤销——完整拷贝语义下 BackupFileSize =
     * 原始内容大小，零长条目（Delete 重建空件）= 0 时循环不执行，
     * 末尾精确 EOF 重建空原件，语义等价） */
    while (Offset.QuadPart < (LONGLONG)backedupFile->BackupFileSize) {   /* 2026-09-23 修复：QuadPart 比较 */
        ULONG readSize = WKD_IO_BUFFER_SIZE;
        LONGLONG remaining = (LONGLONG)backedupFile->BackupFileSize - Offset.QuadPart;   /* 2026-09-23 修复：QuadPart 运算 */
        if (remaining < (LONGLONG)readSize) {
            readSize = (ULONG)remaining;
        }

        status = FltReadFile(
            NULL,
            SourceFileObject,
            &Offset,
            readSize,
            CopyBuffer,
            0,
            &bytesRead,
            NULL,
            NULL
            );

        if (!NT_SUCCESS(status) || bytesRead == 0) {
            if (status == STATUS_END_OF_FILE) {
                status = STATUS_SUCCESS;
            }
            break;
        }

        ULONG WriteSize = bytesRead;
        if (Offset.QuadPart + WriteSize > (LONGLONG)backedupFile->BackupFileSize) {   /* 2026-09-23 修复：QuadPart 运算 */
            WriteSize = (ULONG)((LONGLONG)backedupFile->BackupFileSize - Offset.QuadPart);   /* 2026-09-23 修复：QuadPart 运算 */
        }

        status = FltWriteFile(
            NULL,
            TargetFileObject,
            &Offset,
            WriteSize,
            CopyBuffer,
            0,
            NULL,
            NULL,
            NULL
            );

        if (!NT_SUCCESS(status)) {
            break;
        }

        Offset.QuadPart += WriteSize;   /* 2026-09-23 修复：QuadPart 运算 */
    }

    /* 设置精确 EOF（去除对齐填充） */
    if (NT_SUCCESS(status) && TargetFileObject != NULL) {
        FILE_END_OF_FILE_INFORMATION EofInfo;
        EofInfo.EndOfFile.QuadPart = (LONGLONG)backedupFile->BackupFileSize;
        FltSetInformationFile(
            NULL,
            TargetFileObject,
            &EofInfo,
            sizeof(EofInfo),
            FileEndOfFileInformation
            );
    }

Cleanup:
    if (TargetFileObject != NULL) {
        ObDereferenceObject(TargetFileObject);
    }
    if (TargetHandle != NULL) {
        FltClose(TargetHandle);
    }
    if (SourceFileObject != NULL) {
        ObDereferenceObject(SourceFileObject);
    }
    if (SourceHandle != NULL) {
        FltClose(SourceHandle);
    }
    if (CopyBuffer != NULL) {
        ExFreePoolWithTag(CopyBuffer, WKD_FBE_IO_POOL_TAG);
    }

    IoSetTopLevelIrp(SavedTopLevelIrp);

    return status;
}

/**************************************************/
/*                      条目管理                   */
/**************************************************/

/* 前向声明（FspDereferenceBackupFile 的归零路径调用 FbepFreeEntry，定义在后） */
static VOID
FbepFreeEntry(
    _In_ PWKD_BACKUP_FILE Entry
    );

/*++
 *  FspDereferenceBackupFile
 *    统一物理释放（RefCount 归零者调用）：删备份文件 + 释放自持路径内存
 *    + lookaside 归还。InterlockedDecrement 返回 0 = 本调用者是最后持有者
 *    → 执行释放；非零 → 还有其他持有方（链/驱逐/表借用），直接返回。
 *
 *    路径自持内存契约（2026-09-22 路径动态化配套）：OriginalPath
 *    （CoCopyUnicodeString）/ BackupPath（FspGenerateBackupPath）两块
 *    池内存由本归零路径 CoFreeUnicodeStringSafe 统一释放——归零即全量
 *    释放，条目生命周期闭环。
 *--*/
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
static LONG
FspDereferenceBackupFile(
    _Inout_ PWKD_BACKUP_FILE BackupFile
    )
{
    LONG Refs;

    if (!BackupFile) return MAXLONG;

    Refs = InterlockedDecrement(&BackupFile->RefCount);
    if (Refs == 0) {
        if (BackupFile->BackupFileSize > 0) {
            InterlockedAdd64(&WkdFileSystemEngine.FileBackup.Statistics.CurrentBackupDiskUsage,
                             -BackupFile->BackupFileSize);
        }
        if (BackupFile->BackupPath != NULL) {
            FspDeleteBackupFile(NULL, BackupFile->BackupPath);   /* 2026-09-23 修复：补 NULL FltObjects（定义 2 参，空值走全局过滤句柄） */
        }
        CoFreeUnicodeStringSafe(BackupFile->OriginalPath);
        CoFreeUnicodeStringSafe(BackupFile->BackupPath);
        FbepFreeEntry(BackupFile);
    }

    return Refs;
}

/*++
 *  FspAllocateWkdBackupFile
 *    lookaside 分配备份条目（零初始化 + 双链表初始化 + 引用初值 1）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
static PWKD_BACKUP_FILE
FspAllocateWkdBackupFile(
    VOID
    )
{
    PWKD_BACKUP_FILE backup;

    /* 2026-09-22 统一基建（Include\Common\Lookaside.h）：分配经 ExportParser
     * 特征码解析的 lookaside 函数指针，不直接链入 IAT（自保护策略）。
     * 快路径不保证零化——FBE 条目含链表/身份字段，显式零化必须保留。 */
    backup = (PWKD_BACKUP_FILE)CoAllocateLookaside(
        &WkdFileSystemEngine.FileBackup.Lookaside);
    if (backup) {
        RtlZeroMemory(backup, sizeof(WKD_BACKUP_FILE));
        InitializeListHead(&backup->LruLink);   /* 2026-10 全局化：仅 LruLink（ProcessLink 已废） */
        backup->RefCount = 1;      /* 调用方持有（即将入链；失败路径直接归还） */
    }

    return backup;
}

/*++
 *  FbepFreeEntry
 *    lookaside 释放备份条目（仅供未入链的分配失败路径直接归还；
 *    已入链条目的释放一律走 RefCount 归零 → FspDereferenceBackupFile）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
static VOID
FbepFreeEntry(
    _In_ PWKD_BACKUP_FILE Entry
    )
{
    WkdLookasideFree(&WkdFileSystemEngine.FileBackup.Lookaside, Entry);
}

/**************************************************/
/*              进程退出清理（Detach）             */
/**************************************************/

/* 2026-10 备份全局化：FbeDetachProcessContext 已撤销——备份条目生命周期
 * 与进程解绑（进程销毁不再触达条目；权威源 WkdFileSystemEngine.FileBackup），
 * Valid/RolledBack 全态回收由 LRU 驱逐（FbepEvictLruEntries）统一承担。 */

/**************************************************/
/*                      LRU 淘汰                   */
/**************************************************/

/*++
 *  FbepEvictLruEntries
 *    两阶段 LRU 驱逐：锁内 CAS 夺取最旧 Valid 条目，锁外卸载/删文件/释放。
 *    跳过 Pending 条目（I/O 进行中归属发起者）。
 *    每轮最多驱逐 128 条。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
static VOID
FbepEvictLruEntries(
    _In_ LONGLONG BytesNeeded
    )
{
    PWKD_BACKUP_FILE Entry;
    LIST_ENTRY *ListEntry;
    ULONG Evicted = 0;
    ULONG MaxEvict = 128;

    while (Evicted < MaxEvict) {
        LONGLONG Usage = InterlockedCompareExchange64(
            &WkdFileSystemEngine.FileBackup.Statistics.CurrentBackupDiskUsage, 0, 0);
        LONG TotalCount = InterlockedCompareExchange(
            &WkdFileSystemEngine.FileBackup.TotalBackupFiles, 0, 0);

        if (BytesNeeded > 0 &&
            Usage + BytesNeeded <= WkdFileSystemEngine.FileBackup.Config.MaxTotalBackupSize &&
            TotalCount < FBE_MAX_TOTAL_ENTRIES) {
            break;
        }
        if (BytesNeeded == 0 && TotalCount < FBE_MAX_TOTAL_ENTRIES) {
            break;
        }

        /* Phase 1：LRU 锁下定位最旧条目并 CAS Valid→Evicted 夺取所有权 */
        Entry = NULL;

        FltAcquirePushLockExclusive(&WkdFileSystemEngine.FileBackup.LruLock);

        ListEntry = WkdFileSystemEngine.FileBackup.LruHead.Flink;
        while (ListEntry != &WkdFileSystemEngine.FileBackup.LruHead) {
            PWKD_BACKUP_FILE backup = CONTAINING_RECORD(
                ListEntry, WKD_BACKUP_FILE, LruLink);

            LONG Prev = InterlockedCompareExchange(
                &backup->State, FbeEntryState_Evicted, FbeEntryState_Valid);

            /* 2026-10 备份全局化：Valid（未恢复快照）与 RolledBack（已回滚
             * 档案）均回收——原 RolledBack 由 FbeDetachProcessContext 兜底
             * 摘除，Detach 已撤销，此处直收（CAS 从 RolledBack→Evicted 不
             * 实际交换，State 保持 RolledBack 语义） */
            if (Prev == FbeEntryState_Valid || Prev == FbeEntryState_RolledBack) {
                RemoveEntryList(&backup->LruLink);
                /* 临时借用引用：保护锁外收尾期 BackupPath/BackupFileSize 读取 */
                InterlockedIncrement(&backup->RefCount);
                Entry = backup;
                break;
            }

            ListEntry = ListEntry->Flink;   /* 2026-09-23 修复：原误写 ListbackedupFile（未声明标识符） */
        }

        FltReleasePushLock(&WkdFileSystemEngine.FileBackup.LruLock);

        if (Entry == NULL) {
            break;
        }

        /* Phase 2：HashMap 摘除（孤立桶锁，键 = 条目路径副本）+ 物理释放。
         * 2026-10 备份全局化：条目无进程归属，容量域（TotalBackupFiles）
         * 本处直接校正（无 Detach 兜底计数）。 */
        CoRemoveHashMapEntry(&WkdFileSystemEngine.FileBackup.HashMap,
            (PVOID)Entry->OriginalPath->Buffer, Entry->OriginalPath->Length);   /* 2026-09-23 修复：backedupFile → Entry（外层 while 作用域变量；backup 为内层 for 局部不可见） */

        InterlockedDecrement(&WkdFileSystemEngine.FileBackup.TotalBackupFiles);

        InterlockedIncrement64(&WkdFileSystemEngine.FileBackup.Statistics.EntriesEvicted);

        FspDereferenceBackupFile(Entry);
        Evicted++;
    }
}

/**************************************************/
/*                      生命周期                   */
/**************************************************/

/*++
 *  FspInitializeBackupFile
 *    初始化备份引擎：HashMap 哈希表/LRU/lookaside/默认配置。
 *    FspInitializeBackupFile。
 *--*/
_Use_decl_annotations_
NTSTATUS
FspInitializeBackupFile(
    VOID
    )
{
    LONG PreviousState;


    

    /* HashMap：查重轴（键 = 原文件绝对路径，任意长度 key 由基建逐条目
     * pool 副本承载）。真引用回调（2026-09-22 路径键升级配套）——
     * 上键/查找 pin/摘键自动增减 Entry.RefCount（表引用域），归零者
     * 物理释放仍由显式 FspDereferenceBackupFile 在 PASSIVE 执行。 */
    {
        NTSTATUS status = CoInitializeHashMap(
            &WkdFileSystemEngine.FileBackup.HashMap,
            FBE_HASH_BUCKET_COUNT,
            TRUE,                   /* 桶级锁 */
            FbepMapReference,
            NULL,
            FbepMapDereference
            );

        if (!NT_SUCCESS(status)) {
            return status;
        }
    }

    InitializeListHead(&WkdFileSystemEngine.FileBackup.LruHead);
    FltInitializePushLock(&WkdFileSystemEngine.FileBackup.LruLock);
    WkdFileSystemEngine.FileBackup.TotalBackupFiles = 0;

    /* 2026-09-22 统一基建：CoInitializeLookaside（内部走 pfn 动态解析分配器；
     * depth 固定 0 = 系统默认动态调优，不再暴露缓存深度参数） */
    {
        NTSTATUS Lookasidestatus = CoInitializeLookaside(
            &WkdFileSystemEngine.FileBackup.Lookaside,
            sizeof(WKD_BACKUP_FILE),
            WKD_FBE_ENTRY_POOL_TAG,
            WkdLookasideNonPaged
            );

        if (!NT_SUCCESS(Lookasidestatus)) {
            return Lookasidestatus;
        }
    }

    /* 默认配置：沿用 SS 容量上限（2026-10 备份全局化：per-process 配额
     * MaxEntriesPerProcess 已废，收敛为 FBE_MAX_TOTAL_ENTRIES 全局上限） */
    WkdFileSystemEngine.FileBackup.Config.MaxTotalBackupSize = FBE_MAX_BACKUP_SIZE_DEFAULT;
    WkdFileSystemEngine.FileBackup.Config.MaxSingleFileSize = FBE_MAX_SINGLE_FILE_SIZE;
    WkdFileSystemEngine.FileBackup.Config.EnableWriteBackup = TRUE;
    WkdFileSystemEngine.FileBackup.Config.EnableRenameBackup = TRUE;
    WkdFileSystemEngine.FileBackup.Config.EnableDeleteBackup = TRUE;
    WkdFileSystemEngine.FileBackup.Config.EnableTruncateBackup = TRUE;

    WkdFileSystemEngine.FileBackup.NextBackupId = 0;



    return STATUS_SUCCESS;
}

/*++
 *  FbeShutdown
 *    关闭引擎：排空操作、经 HashMap 枚举兜底清场全部条目、删除 lookaside。
 *    2026-10 备份全局化：条目无进程归属（原按 OwningContext 分组 Detach
 *    已废），快照逐条归还借用引用，归零者唯一物理释放。
 *    枚举回调在桶共享锁内对条目 RefCount +1（快照借用），锁外处理完毕
 *    归还——销毁路径并发清场时双持有者账目对称，归零者唯一释放。
 *--*/
_Use_decl_annotations_
VOID
FbeShutdown(
    VOID
    )
{
    PWKD_BACKUP_FILE Entry;
    PWKD_BACKUP_FILE *Snapshot;
    SIZE_T SnapshotCount;
    SIZE_T i;
    FBEP_SNAPSHOT_CONTEXT SnapCtx;
    LONG ActiveCount;


    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
               "[WkDefender/FBE] Shutting down File Backup Engine...\n");

    ExWaitForRundownProtectionRelease(&WkdFileSystemEngine.RundownRef);

    /* 兜底清场：HashMap 全量枚举 → 快照借用的引用逐条归还（RefCount
     * 归零者物理释放）。Rundown 已排空 = 无在途备份/回滚。 */

    /* 容量探测：TotalBackupFiles（引擎自维护原子计数，= HashMap 条目数） */
    ActiveCount = InterlockedCompareExchange(
        &WkdFileSystemEngine.FileBackup.TotalBackupFiles, 0, 0);

    Snapshot = NULL;
    SnapshotCount = 0;
    if (ActiveCount > 0) {
        Snapshot = (PWKD_BACKUP_FILE*)ExAllocatePool2(
            POOL_FLAG_NON_PAGED,
            (SIZE_T)ActiveCount * sizeof(PWKD_BACKUP_FILE),
            WKD_FBE_ROLLBACK_POOL_TAG);

        if (Snapshot != NULL) {
            SnapCtx.Entries = Snapshot;
            SnapCtx.Count = 0;
            SnapCtx.Capacity = (SIZE_T)ActiveCount;

            /* 枚举收集（回调桶共享锁内借用 RefCount，快照指针稳定） */
            CoEnumerateHashMap(
                &WkdFileSystemEngine.FileBackup.HashMap,
                FbepSnapshotCallback,
                &SnapCtx
                );
            SnapshotCount = SnapCtx.Count;
        }
    }

    /* 快照处理：逐条归还借用（归零者物理释放）；2026-10 全局化——条目
     * 无进程归属，无需分组 Detach */
    for (i = 0; i < SnapshotCount; i++) {
        Entry = Snapshot[i];
        FspDereferenceBackupFile(Entry);   /* 归还快照借用；归零者物理释放 */
    }

    if (Snapshot != NULL) {
        ExFreePoolWithTag(Snapshot, WKD_FBE_ROLLBACK_POOL_TAG);
    }

    CoDeleteLookaside(&WkdFileSystemEngine.FileBackup.Lookaside);

    CoFreeHashMap(&WkdFileSystemEngine.FileBackup.HashMap);

    FltDeletePushLock(&WkdFileSystemEngine.FileBackup.LruLock);

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
               "[WkDefender/FBE] Shutdown complete. "
               "Created=%lld, Restored=%lld, Evicted=%lld\n",
               WkdFileSystemEngine.FileBackup.Statistics.BackupsCreated,
               WkdFileSystemEngine.FileBackup.Statistics.RollbackFilesRestored,
               WkdFileSystemEngine.FileBackup.Statistics.EntriesEvicted);
}

/*++
 *  FbepSnapshotCallback
 *    HashMap 枚举回调（桶共享锁内）：借用条目引用（快照指针稳定）并
 *    收集到 Shutdown 快照数组。仅原子操作，锁内合法。
 *--*/
static BOOLEAN
FbepSnapshotCallback(
    _In_ PVOID Key,
    _In_ ULONG KeySize,
    _In_ ULONG64 Value,
    _Inout_ PVOID Context
    )
{
    PFBEP_SNAPSHOT_CONTEXT SnapCtx = (PFBEP_SNAPSHOT_CONTEXT)Context;
    PWKD_BACKUP_FILE Entry = (PWKD_BACKUP_FILE)(ULONG_PTR)Value;

    UNREFERENCED_PARAMETER(Key);
    UNREFERENCED_PARAMETER(KeySize);

    if (SnapCtx->Count >= SnapCtx->Capacity) {
        return FALSE;   /* 容量耗尽提前终止（探测已预分配，理论不达） */
    }

    /* 快照借用：RefCount +1（锁内原子），并发销毁路径的摘链/释放被推迟 */
    InterlockedIncrement(&Entry->RefCount);   /* 2026-09-23 修复：backedupFile → Entry（回调局部变量） */
    SnapCtx->Entries[SnapCtx->Count++] = Entry;

    return TRUE;
}

/**************************************************/
/*          备份操作（查重/聚合/清理三层包装）        */
/**************************************************/

/*++
 *  FspFindOrCreateBackupFile
 *    备份条目的查找/创建统一包装（两阶段，对齐模块追踪域
 *    PsFindOrCreateModule 范式）。
 *
 *    前置：通用完整性指纹采集（CoQueryFileIdentity 一次拿齐
 *    VolumeSerial/FileId/FileSize/LastWriteTime 五元组，替代原
 *    FbepQueryFileIdentity + FbepGetFileSize 两次查询）→ 大小过滤。
 *    注意：入口指纹仅服务大小过滤 + 建卡快照——命中仲裁的现场指纹
 *    由 FspCheckBackedupFileIntegrality → CopCheckFileIntegrality
 *    内部在仲裁时点现查（2026-09-22 收敛，查询时点后移）。
 *
 *    Phase 1（查重仲裁）：路径键 CoLookupHashMapEntry 命中（pin 持有）
 *      → FspCheckBackedupFileIntegrality（Volume|FileId 掩码——删除重建哨兵）：
 *        匹配 → 复用（BackupsSkippedDuplicate++，*Entry=NULL +
 *        *Existing=TRUE，调用方跳过备份 IO）；
 *        不匹配（删除重建：同路径新文件）→ 旧条目离表（pin 归还），
 *        Phase 2 表替换——旧条目保留全局快照（仍可回滚），
 *        新实体接管查重索引。
 *
 *    Phase 2（创建）：条目数容量+驱逐 → 磁盘用量+驱逐 →
 *      FspAllocateWkdBackupFile（五元组快照+路径副本+BackupPath）→
 *      CoInsertHashMap（路径键）：
 *        成功 → 胜出（TotalBackupFiles++，*Entry=新条目 State=Pending，
 *        调用方执行备份 IO 后 FspBackupFileAttachProcess 全局挂载）；
 *        COLLISION → 重查赢家（pin）→ 身份仲裁：
 *          匹配 → 复用赢家释放自建（Existing=TRUE）；
 *          不匹配 → 摘旧键（表引用 -1）→ Retry 重插（attempts=3）；
 *          赢家被并发摘除（极端竞态）→ Retry。
 *
 *    失败路径统一 FspDereferenceBackupFile（归零者删副本 + lookaside 归还）。
 *
 *    IRQL：PASSIVE_LEVEL（CoQueryFileIdentity/驱逐全要求）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
static NTSTATUS
FspFindOrCreateBackupFile(
    _In_ const PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING FilePath,
    _In_ WKD_FS_OPERATION_TYPE OperationType,
    _Out_ PWKD_BACKUP_FILE* Backup
    )
{
    NTSTATUS status;
    PWKD_BACKUP_FILE backup = NULL;
    PWKD_HASH_MAP hashMap;
    WKD_FILE_IDENTITY fileIdentity;
    PUNICODE_STRING normalizedPath = NULL;

    if (!FltObjects || !CoCheckUnicodeStringValidity(FilePath) ||
        OperationType >= FbeOp_Max || !Backup) {
        return STATUS_INVALID_PARAMETER;
    }
    *Backup = NULL;

    hashMap = &WkdFileSystemEngine.FileBackup.HashMap;
    status = CoNormalizeDosPath(&normalizedPath, FilePath);
    if (!NT_SUCCESS(status)) goto Cleanup;

    /* 通用完整性指纹（五元组一次采集）；失败即跳过备份（无法建立
     * 查重身份——2026-09-22 原语义：查询失败 STATUS_FBE_SKIP） */
    status = CoQueryFileIdentity(
        FltObjects->Instance, FltObjects->FileObject, &fileIdentity);
    if (!NT_SUCCESS(status)) goto Cleanup;

    /* 零长度：Write/Rename 跳过；Delete 容忍（文件随后消失，空件条目
     * 保证回滚时可重建空原件） */
    if (fileIdentity.FileSize == 0 && OperationType != FbeOp_Delete) {
        return STATUS_FBE_SKIP;
    }

    if (fileIdentity.FileSize >
        WkdFileSystemEngine.FileBackup.Config.MaxSingleFileSize) {
        InterlockedIncrement64(
            &WkdFileSystemEngine.FileBackup.Statistics.BackupsSkippedSize);
        return STATUS_FBE_SKIP;
    }

    /* Phase 1：查重（pin 持有 → 锁外身份仲裁安全） */
    backup = (PWKD_BACKUP_FILE)CoLookupHashMapEntry(
        hashMap, FilePath->Buffer, FilePath->Length);
    if (backup) {
        if (FspCheckBackedupFileIntegrality(FltObjects, backup)) {
            InterlockedIncrement64(
                &WkdFileSystemEngine.FileBackup.Statistics.BackupsSkippedDuplicate);
            return STATUS_SUCCESS;
        }

        /* 删除重建（FileId 已变）：旧条目离表进 Phase 2 替换 */
        FspDereferenceBackupFile(backup);
    }

    /* 条目数容量检查 + 前瞻驱逐（2026-10 备份全局化激活：per-process 配额
     * 已废，总量收敛为本全局上限；驱逐现支持 RolledBack 回收） */
    if (InterlockedCompareExchange(
            &WkdFileSystemEngine.FileBackup.TotalBackupFiles, 0, 0) >=
        FBE_MAX_TOTAL_ENTRIES) {
        FbepEvictLruEntries(0);
        if (InterlockedCompareExchange(
                &WkdFileSystemEngine.FileBackup.TotalBackupFiles, 0, 0) >=
            FBE_MAX_TOTAL_ENTRIES) {
            InterlockedIncrement64(
                &WkdFileSystemEngine.FileBackup.Statistics.BackupsFailed);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }

    /* 总磁盘用量检查 + 驱逐（2026-10 激活；零长条目跳过——Delete 建卡语义） */
    if (fileIdentity.FileSize > 0 &&
        InterlockedCompareExchange64(
            &WkdFileSystemEngine.FileBackup.Statistics.CurrentBackupDiskUsage, 0, 0) +
        fileIdentity.FileSize >
        WkdFileSystemEngine.FileBackup.Config.MaxTotalBackupSize) {
        FbepEvictLruEntries(fileIdentity.FileSize);
        if (InterlockedCompareExchange64(
                &WkdFileSystemEngine.FileBackup.Statistics.CurrentBackupDiskUsage, 0, 0) +
            fileIdentity.FileSize >
            WkdFileSystemEngine.FileBackup.Config.MaxTotalBackupSize) {
            InterlockedIncrement64(
                &WkdFileSystemEngine.FileBackup.Statistics.BackupsFailed);
            return STATUS_DISK_FULL;
        }
    }

    backup = FspAllocateWkdBackupFile();
    if (!backup) {
        InterlockedIncrement64(
            &WkdFileSystemEngine.FileBackup.Statistics.BackupsFailed);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    backup->ProcessId = PsGetCurrentProcessId();
    backup->OperationType = OperationType;
    backup->VolumeSerialNumber = fileIdentity.VolumeSerialNumber;
    backup->FileId = fileIdentity.FileId;
    backup->LastWriteTime = fileIdentity.LastWriteTime;
    KeQuerySystemTime(&backup->Timestamp);
    InterlockedExchange(&backup->State, FbeEntryState_Pending);

    status = CoCopyUnicodeString(&backup->OriginalPath, normalizedPath);
    if (!NT_SUCCESS(status)) goto Cleanup;

    /* 备份路径动态构造（FspGenerateBackupPath 自持内存，
     * 随条目 RefCount 归零统一释放） */
    status = FspGenerateBackupPath(&backup->BackupPath, FilePath);
    if (!NT_SUCCESS(status)) {
        FspDereferenceBackupFile(backup);
        InterlockedIncrement64(
            &WkdFileSystemEngine.FileBackup.Statistics.BackupsFailed);
        return status;
    }

    /* Phase 2：CoInsertHashMap（AlreadyExists 原子完成 TOCTOU 二次判重
     * + 插入单步合议）+ COLLISION 仲裁（对齐模块域 Retry 范式） */
    {
        ULONG attempts = 3;

    Retry:
        if (0 == attempts--) {
            InterlockedIncrement64(
                &WkdFileSystemEngine.FileBackup.Statistics.BackupsFailed);
            status = STATUS_UNSUCCESSFUL;
            goto Cleanup;
        }

        status = CoInsertHashMap(hashMap,
            (PVOID)backup->OriginalPath->Buffer, backup->OriginalPath->Length,
            (ULONG64)(ULONG_PTR)backup, NULL);

        /* 2026-09-22 修复：原 `if (!status == STATUS_OBJECT_NAME_COLLISION)`
         * 运算符优先级错误（!status 恒 0/1，永不等于 0xC000003B）→
         * COLLISION 仲裁分支恒不可达（实际走 Cleanup 释放，表替换
         * 语义死代码）。取反纠正：COLLISION → 赢家仲裁；其他失败 → Cleanup。 */
        if (status == STATUS_OBJECT_NAME_COLLISION) {
            PWKD_BACKUP_FILE winner;

            /* 并发创建者胜出 → 重查赢家（pin）→ 身份仲裁 */
            winner = (PWKD_BACKUP_FILE)CoLookupHashMapEntry(
                hashMap, (PVOID)FilePath->Buffer, FilePath->Length);
            /* 极端竞态：赢家被摘 → 重试 */
            if (!winner) goto Retry;

            if (FspCheckBackedupFileIntegrality(FltObjects, winner)) {
                InterlockedIncrement64(
                    &WkdFileSystemEngine.FileBackup.Statistics.BackupsSkippedDuplicate);
                FspDereferenceBackupFile(winner);
                status = STATUS_SUCCESS;
                goto Cleanup;
            }

            /* 表替换（核心升级，语义对齐模块域）：赢家身份不匹配（赢家建卡后
             * 原文件被删除重建）→ 摘旧键、新条目接管——旧条目保留全局快照
             * （仍可回滚），仅查重索引易主 */
            FspDereferenceBackupFile(winner);   /* 还 pin */
            CoRemoveHashMapEntry(hashMap, FilePath->Buffer, FilePath->Length);
            goto Retry;
        } else if (!NT_SUCCESS(status)) {
            goto Cleanup;
        }
    }

    InterlockedIncrement64(
        &WkdFileSystemEngine.FileBackup.Statistics.BackupsCreated);
    InterlockedIncrement64(
        &WkdFileSystemEngine.FileBackup.Statistics.ActiveBackups);
    
    *Backup = backup;
    return STATUS_SUCCESS;

Cleanup:
    if (backup) FspDereferenceBackupFile(backup);
    InterlockedIncrement64(
        &WkdFileSystemEngine.FileBackup.Statistics.BackupsFailed);
    if (normalizedPath) CoFreeUnicodeStringSafe(normalizedPath);
    return status;
}

/*++
 *  FspBackupFileAttachProcess
 *    备份条目全局挂载（2026-10 备份全局化重写）——
 *    1) 去进程聚合链：条目仅挂全局 LRU（HashMap 权威已由 FindOrCreate 完成），
 *       生命周期与进程解绑，进程退出不再触达条目；
 *    2) 进程维度仅留 BackedUp 档案位：快照生效后于触发者进程的
 *       TrackedFileList 节点置 WkdTrackerBackedUp（尽力而为——进程已退出
 *       或 FileContext 挂载失败则静默跳过，条目权威源不受影响）；
 *    3) 返回失败时调用方以 FspBackupFileDetachProcess 摘键释放。
 *    LiveLock 挂载独立于 FileContext 锁（无嵌套），锁序更简。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
static NTSTATUS
FspBackupFileAttachProcess(
    _In_ PWKD_BACKUP_FILE BackupFile
    )
{
    PWKD_PROCESS wkdProcess = NULL;

    if (!BackupFile) return STATUS_INVALID_PARAMETER;

    /* 全局 LRU 挂载（容量总量控制轴；Lock 独立获取） */
    FltAcquirePushLockExclusive(&WkdFileSystemEngine.FileBackup.LruLock);
    InsertTailList(&WkdFileSystemEngine.FileBackup.LruHead, &BackupFile->LruLink);
    FltReleasePushLock(&WkdFileSystemEngine.FileBackup.LruLock);

    /* BackedUp 档案置位（尽力而为）：进程/上下文不存在则跳过——
     * 档案随进程生命周期，进程已亡 = 档案无意义。
     * FsCreateWkdFileContextLazy 双参签名（NTSTATUS + 出参）：Ensure 失败
     * 或上下文为 NULL 均静默跳过（fail-open，条目权威源不受影响）。 */
    wkdProcess = PsLookupWkdProcessByProcessId(BackupFile->ProcessId);
    if (wkdProcess != NULL) {
        PWKD_FILE_CONTEXT fileContext = NULL;
        NTSTATUS fcStatus = FsCreateWkdFileContextLazy(wkdProcess, &fileContext);
        if (NT_SUCCESS(fcStatus) && fileContext != NULL) {
            WkdAcquirePushLockExclusive(&fileContext->Lock);
            WkdPfcpSetTrackerBackedUpFlag(fileContext,
                BackupFile->VolumeSerialNumber, BackupFile->FileId);
            WkdReleasePushLockExclusive(&fileContext->Lock);
        }
        PsDereferenceWkdProcess(wkdProcess);
    }

    return STATUS_SUCCESS;
}

/*++
 *  FspBackupFileDetachProcess
 *    已上键条目的失败清理（FspFindOrCreateBackupFile 胜出后的对称逆）：
 *    摘键（幂等）+ 条目数归还（对 FindOrCreate 胜出段的 ++）+ 引用仲裁
 *    释放（归零者删备份副本 + lookaside 归还）。
 *    2026-10 备份全局化：仅在备份 IO/挂载失败路径调用（条目未生效）；
 *    Attach 成功后条目由驱逐/回滚/Shutdown 生命周期管辖。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
static VOID
FspBackupFileDetachProcess(
    _In_ PWKD_BACKUP_FILE BackupFile
    )
{
    CoRemoveHashMapEntry(&WkdFileSystemEngine.FileBackup.HashMap,
        BackupFile->OriginalPath->Buffer, BackupFile->OriginalPath->Length);

    InterlockedDecrement(&WkdFileSystemEngine.FileBackup.TotalBackupFiles);

    FspDereferenceBackupFile(BackupFile);
}

/*++
 *  FsPreWriteBackupFile
 *    IRP_MJ_WRITE 前 CoW 备份（copy-on-first-write）。
 *    三层包装骨架（2026-09-22 Cleanup 单出口收敛——原 15+ 失败点
 *    逐点释放收敛为 Cleanup 归口）。
 *--*/
_Use_decl_annotations_
NTSTATUS
FsPreWriteBackupFile(
    _In_ const PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING FilePath
    )
{
    NTSTATUS status;
    PWKD_BACKUP_FILE backedupFile = NULL;   /* 2026-09-23 加固：显式初始化防 goto Cleanup 引用未初始化路径 */
    ULONG64 bytesCopied;
    BOOLEAN Attached;

    if (!FltObjects || !CoCheckUnicodeStringValidity(FilePath)) {
        return STATUS_INVALID_PARAMETER;
    }

    Attached = FALSE;

    InterlockedIncrement64(&WkdFileSystemEngine.FileBackup.Statistics.TotalBackupRequests);

    /* 重入守卫：自身恢复路径写入跳过 */
    if (IoGetTopLevelIrp() == FBE_ROLLBACK_SENTINEL || 
        !WkdFileSystemEngine.FileBackup.Config.EnableWriteBackup ||
        !ExAcquireRundownProtection(&WkdFileSystemEngine.RundownRef)) {
        return STATUS_FBE_SKIP;
    }

    DbgBreakPoint();
    if (!FspShouldBackupFile(FilePath)) {
        InterlockedIncrement64(
            &WkdFileSystemEngine.FileBackup.Statistics.BackupsSkippedExtension);
        status = STATUS_FBE_SKIP;
        goto Cleanup;
    }

    DbgBreakPoint();
    /* 查找或创建（查重仲裁/容量/驱逐/上键——命中复用 *Entry=NULL） */
    status = FspFindOrCreateBackupFile(FltObjects, FilePath, FbeOp_Write, &backedupFile);
    if (!NT_SUCCESS(status) || backedupFile == NULL) {
        goto Cleanup;   /* SKIP/命中/失败——统计与释放由包装内自理 */
    }

    /* 备份 IO（胜出者执行；失败 Cleanup 摘键释放） */
    bytesCopied = 0;
    status = FspExecuteBakcupFile(FltObjects, backedupFile->BackupPath, &bytesCopied);
    if (!NT_SUCCESS(status)) {
        goto Cleanup;
    }

    backedupFile->BackupFileSize = bytesCopied;
    InterlockedExchange(&backedupFile->State, FbeEntryState_Valid);

    /* 全局挂载（LRU + BackedUp 档案位，2026-10 重写） */
    status = FspBackupFileAttachProcess(backedupFile);
    if (!NT_SUCCESS(status)) {
        goto Cleanup;
    }
    Attached = TRUE;

    /* 引擎统计（挂链成功归口；含峰值用量 CAS 回写） */
    InterlockedIncrement64(&WkdFileSystemEngine.FileBackup.Statistics.BackupsCreated);
    InterlockedAdd64(&WkdFileSystemEngine.FileBackup.Statistics.TotalBytesBackedUp, bytesCopied);
    {
        LONGLONG CurrentUsage = InterlockedAdd64(
            &WkdFileSystemEngine.FileBackup.Statistics.CurrentBackupDiskUsage, bytesCopied);
        LONGLONG PeakUsage;

        do {
            PeakUsage = InterlockedCompareExchange64(
                &WkdFileSystemEngine.FileBackup.Statistics.PeakBackupDiskUsage, 0, 0);
            if (CurrentUsage <= PeakUsage) break;
        } while (InterlockedCompareExchange64(
            &WkdFileSystemEngine.FileBackup.Statistics.PeakBackupDiskUsage,
            CurrentUsage,
            PeakUsage) != PeakUsage);
    }

Cleanup:
    if (backedupFile && !Attached) {   /* 2026-09-23 修复：Entry → backedupFile（本函数局部变量误写） */
        if (!NT_SUCCESS(status) && status != STATUS_FBE_SKIP) {
            InterlockedIncrement64(
                &WkdFileSystemEngine.FileBackup.Statistics.BackupsFailed);
        }
        FspBackupFileDetachProcess(backedupFile);   /* 摘键+条目数归还+释放 */
    }

    ExReleaseRundownProtection(&WkdFileSystemEngine.RundownRef);
    return status;
}

/*++
 *  FspPreSetInformationBackup
 *    IRP_MJ_SET_INFORMATION 前 CoW 备份（Rename/Delete/Truncate/SetAllocation）。
 *    Truncate/SetAllocation 为死代码分支（SS PreSetInfo 亦未接线）。
 *    Delete 操作文件可能随后不存在，零长度文件仍建条目。
 *    FsPreWriteBackupFile 同构骨架（2026-09-22 Cleanup 单出口收敛）。
 *--*/
_Use_decl_annotations_
NTSTATUS
FspPreSetInformationBackup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING FilePath,
    _In_ WKD_FS_OPERATION_TYPE OperationType
    )
{
    NTSTATUS status;
    PWKD_BACKUP_FILE backedupFile = NULL;   /* 2026-09-23 加固：显式初始化防 goto Cleanup 引用未初始化路径 */
    ULONG64 bytesCopied = 0;
    BOOLEAN Attached;

    backedupFile = NULL;
    Attached = FALSE;

    if (IoGetTopLevelIrp() == FBE_ROLLBACK_SENTINEL) {
        return STATUS_FBE_SKIP;
    }

    if (!FltObjects || !CoCheckUnicodeStringValidity(FilePath) ||
        OperationType >= FbeOp_Max) {
        return STATUS_INVALID_PARAMETER;
    }

    InterlockedIncrement64(&WkdFileSystemEngine.FileBackup.Statistics.TotalBackupRequests);

    /* 按操作类型检查配置开关 */
    switch (OperationType) {
    case FbeOp_Rename:
        if (!WkdFileSystemEngine.FileBackup.Config.EnableRenameBackup) return STATUS_FBE_SKIP;
        break;
    case FbeOp_Delete:
        if (!WkdFileSystemEngine.FileBackup.Config.EnableDeleteBackup) return STATUS_FBE_SKIP;
        break;
    case FbeOp_Truncate:
    case FbeOp_SetAllocation:
        /* 死代码：SS PreSetInfo 仅 Delete/Rename 调本函数，截断只监控不备份 */
        if (!WkdFileSystemEngine.FileBackup.Config.EnableTruncateBackup) return STATUS_FBE_SKIP;
        break;
    default:
        return STATUS_FBE_SKIP;
    }

    if (!ExAcquireRundownProtection(&WkdFileSystemEngine.RundownRef)) {
        return STATUS_FBE_SKIP;
    }

    if (!FspShouldBackupFile(FilePath)) {
        InterlockedIncrement64(
            &WkdFileSystemEngine.FileBackup.Statistics.BackupsSkippedExtension);
        status = STATUS_FBE_SKIP;
        goto Cleanup;
    }

    DbgBreakPoint();
    status = FspFindOrCreateBackupFile(FltObjects, FilePath, OperationType, &backedupFile);
    if (!NT_SUCCESS(status)) goto Cleanup;

    status = FspExecuteBakcupFile(FltObjects, backedupFile->BackupPath, &bytesCopied);
    if (!NT_SUCCESS(status)) goto Cleanup;

    backedupFile->BackupFileSize = bytesCopied;
    InterlockedExchange(&backedupFile->State, FbeEntryState_Valid);

    status = FspBackupFileAttachProcess(backedupFile);
    if (!NT_SUCCESS(status)) goto Cleanup;
    Attached = TRUE;

    /* 引擎统计（挂链成功归口；含峰值用量 CAS 回写） */
    InterlockedIncrement64(&WkdFileSystemEngine.FileBackup.Statistics.BackupsCreated);
    InterlockedAdd64(&WkdFileSystemEngine.FileBackup.Statistics.TotalBytesBackedUp, bytesCopied);
    {
        LONGLONG CurrentUsage = InterlockedAdd64(
            &WkdFileSystemEngine.FileBackup.Statistics.CurrentBackupDiskUsage, bytesCopied);
        LONGLONG PeakUsage;

        do {
            PeakUsage = InterlockedCompareExchange64(
                &WkdFileSystemEngine.FileBackup.Statistics.PeakBackupDiskUsage, 0, 0);
            if (CurrentUsage <= PeakUsage) break;
        } while (InterlockedCompareExchange64(
            &WkdFileSystemEngine.FileBackup.Statistics.PeakBackupDiskUsage,
            CurrentUsage,
            PeakUsage) != PeakUsage);
    }

Cleanup:
    if (backedupFile && !Attached) {
        if (!NT_SUCCESS(status) && status != STATUS_FBE_SKIP) {
            InterlockedIncrement64(
                &WkdFileSystemEngine.FileBackup.Statistics.BackupsFailed);
        }
        FspBackupFileDetachProcess(backedupFile);   /* 摘键+条目数归还+释放 */
    }

    ExReleaseRundownProtection(&WkdFileSystemEngine.RundownRef);
    return status;
}

/**************************************************/
/*                      回滚操作                   */
/**************************************************/

/*++
 *  FbepSendRollbackResult
 *    回滚完成后上送结果事件到 agent（FbeRollbackProcess 中
 *    BeEngineSubmitEvent(FileRollbackStarted) 的事件上报语义，wkd 结果导向）。
 *    agent 侧暂不解析（死代码：待 UI 消费接线），消息经 ALPC 0x300B 转发。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
static VOID
FbepSendRollbackResult(
    _In_ HANDLE ProcessId,
    _In_ FBE_ROLLBACK_RESULT Result,
    _In_ ULONG FilesRestored
    )
{
    NTSTATUS status;
    PWKD_MESSAGE msg;
    PWKD_MESSAGE_BODY_FILE_ROLLBACK body;

    msg = NtfCreateMessage(WkdMessage_FileRollbackResult, WkdMessage_SourceFile,
                           WkdMessage_PriorityNormal, sizeof(WKD_MESSAGE_BODY_FILE_ROLLBACK));
    if (msg == NULL) {
        return;
    }

    body = (PWKD_MESSAGE_BODY_FILE_ROLLBACK)msg->Body;
    body->ProcessId = ProcessId;
    body->Result = (ULONG)Result;
    body->FilesRestored = FilesRestored;

    status = NtfSendMessageAsync(msg);
    if (!NT_SUCCESS(status)) {
        NmFreeMessage(msg);
    }
}

/*++
 *  FbeRollbackProcess
 *    按进程回滚全部备份（两阶段：锁内 CAS 收集 → 无锁恢复）。
 *    逆序恢复（最新优先）以正确处理重命名链——全局 LRU 亦尾插，
 *    故 Blink 遍历 = 与原进程链 Blink 语义一致。
 *    2026-10 备份全局化：进程聚合链已废——Phase 1 改全局 LRU 遍历
 *    （LruLock Shared）按 ProcessId 过滤认领；无匹配条目返回
 *    FbeRollback_NoBackupsFound（替代原 FileContext/FbeBackupCount
 *    快速检查）。恢复后条目置 RolledBack 滞留 LRU，由驱逐
 *    （FbepEvictLruEntries 现支持 RolledBack 回收）统一清理。
 *    复杂度 O(全局条目数)，回滚为低频 ALPC 指令，可接受。
 *--*/
_Use_decl_annotations_
FBE_ROLLBACK_RESULT
FbeRollbackProcess(
    _In_ HANDLE ProcessId,
    _Out_opt_ PULONG FilesRestored
    )
{
    LIST_ENTRY *ListEntry;
    ULONG Restored = 0;
    ULONG Failed = 0;
    BOOLEAN Found = FALSE;
    NTSTATUS status;

    if (FilesRestored != NULL) {
        *FilesRestored = 0;
    }

    InterlockedIncrement64(&WkdFileSystemEngine.FileBackup.Statistics.RollbackRequests);

    if (!ExAcquireRundownProtection(&WkdFileSystemEngine.RundownRef)) {
        return FbeRollback_ShuttingDown;
    }

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
               "[WkDefender/FBE] RANSOMWARE ROLLBACK: PID=%lu (global entries=%ld)\n",
               HandleToULong(ProcessId),
               InterlockedCompareExchange(&WkdFileSystemEngine.FileBackup.TotalBackupFiles, 0, 0));

    /* 回滚开始事件（SS BeEngineSubmitEvent(FileRollbackStarted)）：wkd 结果导向，
     * 开始事件由末尾 FbepSendRollbackResult 结果通知覆盖（agent 为回滚发起方，已知开始）。 */

    /* 两阶段回滚：锁内收集条目，锁外处理 */

    #define FBE_ROLLBACK_STACK_BATCH    64
    PWKD_BACKUP_FILE StackBatch[FBE_ROLLBACK_STACK_BATCH];
    PWKD_BACKUP_FILE *RollbackBatch = StackBatch;
    ULONG BatchCapacity = FBE_ROLLBACK_STACK_BATCH;
    ULONG ClaimedCount = 0;
    BOOLEAN UsedPoolAlloc = FALSE;

    {
        /* 预分配上限 = 全局条目数（封顶 64KB/8B = 8192 条，沿用原容量规则） */
        ULONG EntryCount = (ULONG)InterlockedCompareExchange(
            &WkdFileSystemEngine.FileBackup.TotalBackupFiles, 0, 0);
        if (EntryCount > FBE_ROLLBACK_STACK_BATCH) {
            ULONG AllocCount = min(EntryCount, (64 * 1024) / sizeof(PWKD_BACKUP_FILE));
            ULONG AllocSize = AllocCount * sizeof(PWKD_BACKUP_FILE);

            if (AllocSize <= 64 * 1024) {
                RollbackBatch = (PWKD_BACKUP_FILE *)ExAllocatePool2(
                    POOL_FLAG_NON_PAGED, AllocSize, WKD_FBE_ROLLBACK_POOL_TAG);
                if (RollbackBatch != NULL) {
                    BatchCapacity = AllocCount;
                    UsedPoolAlloc = TRUE;
                } else {
                    RollbackBatch = StackBatch;
                }
            }
        }
    }

    /* Phase 1：全局 LRU 遍历（LruLock Shared；驱逐持 Exclusive 与其互斥，
     * 同一条目 CAS Valid→Pending/Evicted 唯一赢家），按 ProcessId 过滤
     * 认领，容量钳制 BatchCapacity */
    FltAcquirePushLockShared(&WkdFileSystemEngine.FileBackup.LruLock);

    for (ListEntry = WkdFileSystemEngine.FileBackup.LruHead.Blink;
         ListEntry != &WkdFileSystemEngine.FileBackup.LruHead && ClaimedCount < BatchCapacity;
         ListEntry = ListEntry->Blink) {

        PWKD_BACKUP_FILE Entry = CONTAINING_RECORD(
            ListEntry, WKD_BACKUP_FILE, LruLink);

        if (Entry->ProcessId != ProcessId) {
            continue;
        }
        Found = TRUE;

        if (InterlockedCompareExchange(&Entry->State,
                                       FbeEntryState_Pending,
                                       FbeEntryState_Valid) == FbeEntryState_Valid) {
            RollbackBatch[ClaimedCount++] = Entry;
        }
    }

    FltReleasePushLock(&WkdFileSystemEngine.FileBackup.LruLock);

    /* 无匹配条目（替代原 FileContext/FbeBackupCount 快速检查） */
    if (!Found) {
        ExReleaseRundownProtection(&WkdFileSystemEngine.RundownRef);
        return FbeRollback_NoBackupsFound;
    }

    /* Phase 2：无锁恢复 */
    for (ULONG i = 0; i < ClaimedCount; i++) {
        PWKD_BACKUP_FILE Entry = RollbackBatch[i];

        status = FbepRestoreFileFromBackup(Entry);
        if (NT_SUCCESS(status)) {
            InterlockedExchange(&Entry->State, FbeEntryState_RolledBack);
            Restored++;
            InterlockedIncrement64(&WkdFileSystemEngine.FileBackup.Statistics.RollbackFilesRestored);
            InterlockedAdd64(&WkdFileSystemEngine.FileBackup.Statistics.TotalBytesRolledBack,
                             Entry->BackupFileSize);

            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
                       "[WkDefender/FBE] Restored: %wZ (%lld bytes)\n",
                       Entry->OriginalPath,
                       Entry->BackupFileSize);
        } else {
            InterlockedExchange(&Entry->State, FbeEntryState_Valid);
            Failed++;

            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                       "[WkDefender/FBE] RESTORE FAILED: %wZ (0x%08X)\n",
                       Entry->OriginalPath, status);
        }
    }

    if (UsedPoolAlloc) {
        ExFreePoolWithTag(RollbackBatch, WKD_FBE_ROLLBACK_POOL_TAG);
    }

    if (FilesRestored != NULL) {
        *FilesRestored = Restored;
    }

    /* 回滚结果上送 agent（回滚事件上报语义；结果反馈给 UI 消费） */
    {
        FBE_ROLLBACK_RESULT fbResult =
            (Restored > 0 && Failed == 0) ? FbeRollback_Success :
            (Restored > 0)                ? FbeRollback_PartialSuccess :
                                            FbeRollback_IOError;
        FbepSendRollbackResult(ProcessId, fbResult, Restored);
    }

    if (Restored > 0 && Failed == 0) {
        InterlockedIncrement64(&WkdFileSystemEngine.FileBackup.Statistics.RollbacksSucceeded);
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                   "[WkDefender/FBE] ROLLBACK COMPLETE: %lu files restored for PID=%lu\n",
                   Restored, HandleToULong(ProcessId));
        ExReleaseRundownProtection(&WkdFileSystemEngine.RundownRef);
        return FbeRollback_Success;
    } else if (Restored > 0 && Failed > 0) {
        InterlockedIncrement64(&WkdFileSystemEngine.FileBackup.Statistics.RollbacksFailed);
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                   "[WkDefender/FBE] ROLLBACK PARTIAL: %lu restored, %lu failed for PID=%lu\n",
                   Restored, Failed, HandleToULong(ProcessId));
        ExReleaseRundownProtection(&WkdFileSystemEngine.RundownRef);
        return FbeRollback_PartialSuccess;
    } else {
        InterlockedIncrement64(&WkdFileSystemEngine.FileBackup.Statistics.RollbacksFailed);
        ExReleaseRundownProtection(&WkdFileSystemEngine.RundownRef);
        return FbeRollback_IOError;
    }
}

/* 2026-09-22 FbeCommitProcess 撤销：进程退出丢弃备份语义原由
 * FbeDetachProcessContext 承担；2026-10 备份全局化进一步撤销——
 * 条目生命周期与进程解绑，进程退出不再触达备份条目（FbeBackupList/
 * FbeDetachProcessContext/FsBackupDetachProcessContext 全链清除）。 */

/**************************************************/
/*                      查询操作（死代码）         */
/**************************************************/

/*++
 *  FbeGetStatistics
 *    获取统计快照。死代码：wkd 无查询流水线/UI 消费方，接口保留对齐 SS。
 *--*/
_Use_decl_annotations_
VOID
FbeGetStatistics(
    _Out_ PFBE_STATISTICS Statistics
    )
{
    RtlZeroMemory(Statistics, sizeof(FBE_STATISTICS));

    if (!ExAcquireRundownProtection(&WkdFileSystemEngine.RundownRef)) {
        return;
    }

    Statistics->TotalBackupRequests        = InterlockedCompareExchange64(&WkdFileSystemEngine.FileBackup.Statistics.TotalBackupRequests, 0, 0);
    Statistics->BackupsCreated             = InterlockedCompareExchange64(&WkdFileSystemEngine.FileBackup.Statistics.BackupsCreated, 0, 0);
    Statistics->BackupsSkippedDuplicate    = InterlockedCompareExchange64(&WkdFileSystemEngine.FileBackup.Statistics.BackupsSkippedDuplicate, 0, 0);
    Statistics->BackupsSkippedSize         = InterlockedCompareExchange64(&WkdFileSystemEngine.FileBackup.Statistics.BackupsSkippedSize, 0, 0);
    Statistics->BackupsSkippedExtension    = InterlockedCompareExchange64(&WkdFileSystemEngine.FileBackup.Statistics.BackupsSkippedExtension, 0, 0);
    Statistics->BackupsFailed              = InterlockedCompareExchange64(&WkdFileSystemEngine.FileBackup.Statistics.BackupsFailed, 0, 0);
    Statistics->TotalBytesBackedUp         = InterlockedCompareExchange64(&WkdFileSystemEngine.FileBackup.Statistics.TotalBytesBackedUp, 0, 0);
    Statistics->TotalBytesRolledBack       = InterlockedCompareExchange64(&WkdFileSystemEngine.FileBackup.Statistics.TotalBytesRolledBack, 0, 0);
    Statistics->RollbackRequests           = InterlockedCompareExchange64(&WkdFileSystemEngine.FileBackup.Statistics.RollbackRequests, 0, 0);
    Statistics->RollbacksSucceeded         = InterlockedCompareExchange64(&WkdFileSystemEngine.FileBackup.Statistics.RollbacksSucceeded, 0, 0);
    Statistics->RollbacksFailed            = InterlockedCompareExchange64(&WkdFileSystemEngine.FileBackup.Statistics.RollbacksFailed, 0, 0);
    Statistics->RollbackFilesRestored      = InterlockedCompareExchange64(&WkdFileSystemEngine.FileBackup.Statistics.RollbackFilesRestored, 0, 0);
    Statistics->EntriesEvicted             = InterlockedCompareExchange64(&WkdFileSystemEngine.FileBackup.Statistics.EntriesEvicted, 0, 0);
    Statistics->CurrentBackupDiskUsage     = InterlockedCompareExchange64(&WkdFileSystemEngine.FileBackup.Statistics.CurrentBackupDiskUsage, 0, 0);
    Statistics->PeakBackupDiskUsage        = InterlockedCompareExchange64(&WkdFileSystemEngine.FileBackup.Statistics.PeakBackupDiskUsage, 0, 0);

    ExReleaseRundownProtection(&WkdFileSystemEngine.RundownRef);
}

/*++
 *  FbeHasBackups
 *    检查进程是否有待处理备份。死代码：同 FbeGetStatistics。
 *    2026-10 备份全局化：进程链已废——遍历全局 LRU 按 ProcessId 匹配
 *    （LruLock Shared，O(全局条目数)；低频 ALPC 查询，可接受）。
 *--*/
_Use_decl_annotations_
BOOLEAN
FbeHasBackups(
    _In_ HANDLE ProcessId
    )
{
    LIST_ENTRY *ListEntry;
    BOOLEAN Found = FALSE;

    if (!ExAcquireRundownProtection(&WkdFileSystemEngine.RundownRef)) {
        return FALSE;
    }

    FltAcquirePushLockShared(&WkdFileSystemEngine.FileBackup.LruLock);
    for (ListEntry = WkdFileSystemEngine.FileBackup.LruHead.Flink;
         ListEntry != &WkdFileSystemEngine.FileBackup.LruHead;
         ListEntry = ListEntry->Flink) {

        PWKD_BACKUP_FILE Entry = CONTAINING_RECORD(
            ListEntry, WKD_BACKUP_FILE, LruLink);
        if (Entry->ProcessId == ProcessId) {
            Found = TRUE;
            break;
        }
    }
    FltReleasePushLock(&WkdFileSystemEngine.FileBackup.LruLock);

    ExReleaseRundownProtection(&WkdFileSystemEngine.RundownRef);
    return Found;
}

