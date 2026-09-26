/**************************************************/
/*                                                    */
/*  WkDefender 文件系统子系统——内部私有头              */
/*                                                    */
/*  【架构定位】仅供 FileSystem 目录内模块             */
/*  （FileSystem.c 编排器 + 11 个能力模块 .c，含        */
/*  2026-10 提取的 PreSetInformation/PreCreate/PreWrite）包含。 */
/*  FileSystem 目录之外的任何模块禁止 include 本头，    */
/*  一律走 Include\FileSystem.h（对外公共头）。          */
/*                                                    */
/*  本头内容：                                         */
/*    1. include 对外公共头（编排器服务、薄层导出       */
/*       声明、外部可见类型）                           */
/*    2. FileSystem 目录内独享的模块内部接口与数据结构  */
/*       （2026-10 头文件分层重构：能力模块内部 API     */
/*        从公共头迁入本头；公共头仅保留薄层/编排器/   */
/*        ALPC 等目录外模块消费面）                    */
/*                                                    */
/*  分层约定（2026-09-13 / 2026-10 头重构）：           */
/*    Include\FileSystem.h             对外公共头      */
/*    FileSystem\FileSystemInternal.h  内部私有头(本文件)*/
/*    FileSystem\FileSystem.c          编排器          */
/*    FileSystem\*.c                   分析能力模块     */
/*    Callbacks\FileSystemNotification.{c,h} 薄层      */
/*                                                    */
/*  Copyright (c) 2026 WkDefender                      */
/**************************************************/

#ifndef _WC_FILESYSTEM_INTERNAL_H_
#define _WC_FILESYSTEM_INTERNAL_H_

#pragma once

#include <ntifs.h>
#include <ntddk.h>
#include <fltkernel.h>
#include "../Common/HashMap.h"       /* WKD_HASH_MAP（FBE HashMap 查重轴，2026-09-22 收敛） */
#include "../Common/Utils.h"         /* CoCheckUnicodeStringValidity（ADS 检测内联助手依赖） */
#include "../Include/Common/Lookaside.h"   /* WKD_LOOKASIDE（Completion/Volume/Entry 池统一基建，2026-09-22 收敛） */

#include "../Include/FileSystem.h"  /* 对外公共头：生命周期 + 薄层导出 + 外部可见类型 */
#include "../Include/AccessControl.h"  /* 2026-10 头收口：访问控制公共头（受保护路径表 AcInitializeProctectedPathAccessControl/Shutdown） */
#include "../AccessControl/SelfProtectionEngine.h"  /* EDR 自保护：SP 引擎公共出口（回调经 AcShouldBlockFileAccess 裁决） */

/* ============================================================================
 * 一、ProcessFileContext：进程文件上下文（勒索评分，FileScan 姊妹模块）
 *    评分阈值常量（内部）+ 模块 API（2026-10 头重构：自公共头迁入）。
 *    对外仅暴露 WKD_PFCP_OP 与三个入口
 *    （WkdPfcpInitialize/Shutdown/NotifyFileOperation）——薄层经
 *    FsPreWriteNotifyCallback / FsPreSetInformationNotifyCallback 接线。
 * ========================================================================== */

#define WKD_PFCP_POOL_TAG           'cPFW'  /* WFPc - 进程文件上下文 */

/* 通知操作类型（薄层壳从 WKD_FLT_OP_* 映射，本模块不依赖消息层） */
typedef enum _WKD_PFCP_OP {
    WkdPfcpOp_Write = 0,
    WkdPfcpOp_Rename = 1,
    WkdPfcpOp_Delete = 2,
    WkdPfcpOp_Truncate = 3
} WKD_PFCP_OP;

/* 导出接口 */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
WkdPfcpInitialize(
    VOID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
WkdPfcpShutdown(
    VOID
    );

/* 文件操作通知（薄层 FspPreWrite/FsPreSetInformationNotifyCallback 调用）。
 * NewFileName 仅 RENAME 时传入（用于扩展名变更检测，可为 NULL）。 */
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
WkdPfcpNotifyFileOperation(
    _In_ HANDLE ProcessId,
    _In_ WKD_PFCP_OP OpType,
    _In_ PCUNICODE_STRING FileName,
    _In_opt_ PCUNICODE_STRING NewFileName
    );

/* 唯一文件链服务（2026-10 自 PostWrite FspTrackUniqueFileLocked 迁入收编）：
 * 共享 TrackedFileList 链的查/插/置位，供 PostWrite 唯一文件计数与 FBE
 * BackedUp 档案置位（BackupFile.c）使用。契约：调用方持 FileContext->Lock
 * 排他；节点惰性分配（NON_PAGED），生命周期随 WkdDestroyFileContext 回收。 */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
NTSTATUS
FspTrackFile(
    _Inout_ PWKD_FILE_CONTEXT FileContext,
    _In_ ULONG VolumeSerialNumber,
    _In_ ULONG64 FileId
    );

_IRQL_requires_max_(APC_LEVEL)
VOID
WkdPfcpSetTrackerBackedUpFlag(
    _Inout_ PWKD_FILE_CONTEXT FileContext,
    _In_ ULONG VolumeSerialNumber,
    _In_ ULONG64 FileId
    );

#define WKD_PFCP_MAX_CONTEXTS       256
#define WKD_PFCP_WINDOW_100NS       (1000LL * 10000LL)      /* 1 秒滚动窗口 */
#define WKD_PFCP_CONTEXT_TTL_100NS  (300LL * 1000LL * 10000LL) /* 5 分钟槽 TTL */
#define WKD_PFCP_CLEANUP_INTERVAL_MS 60000                  /* PeriodicTimer 上限 60s */

/* 勒索评分阈值（FSC_RANSOMWARE_*_THRESHOLD） */
#define WKD_PFCP_RENAME_THRESHOLD            40
#define WKD_PFCP_EXT_CHANGE_THRESHOLD        25
#define WKD_PFCP_DELETE_THRESHOLD            40
#define WKD_PFCP_MODIFY_THRESHOLD            60
#define WKD_PFCP_TOTAL_RENAME_THRESHOLD      100
#define WKD_PFCP_TOTAL_EXT_CHANGE_THRESHOLD  50

/* 分值（FscpDetectRansomwareBehavior 40/35/30/20/15/25/20） */
#define WKD_PFCP_SCORE_MASS_RENAME           40
#define WKD_PFCP_SCORE_EXT_CHANGE            35
#define WKD_PFCP_SCORE_MASS_DELETE           30
#define WKD_PFCP_SCORE_TOTAL_RENAME          20
#define WKD_PFCP_SCORE_TOTAL_EXT_CHANGE      15
#define WKD_PFCP_SCORE_COMBO_RENAME_EXT      25
#define WKD_PFCP_SCORE_MASS_MODIFY           20
#define WKD_PFCP_RANSOMWARE_THRESHOLD        70

/* ============================================================================
 * 二、FileBackupEngine：勒索 CoW 备份/回滚引擎
 *    模块 API + 公共常量/类型（2026-10 头重构：自公共头迁入）+ 内部结构。
 * ========================================================================== */

/* 池标签 */
#define WKD_FBE_POOL_TAG            'eBFK'  /* KFBe - 通用 */
#define WKD_FBE_ENTRY_POOL_TAG      'nBFK'  /* KFBn - Backup Entry */
#define WKD_FBE_IO_POOL_TAG         'iBFK'  /* KFBi - I/O Buffer */
#define WKD_FBE_ROLLBACK_POOL_TAG   'rBFK'  /* KFBr - Rollback */
#define WKD_FBE_PATH_POOL_TAG       'pBFK'  /* KFBp - 路径缓冲（死代码：FBE_PATH_POOL_TAG，
                                               SS 亦未使用——路径缓冲内嵌 WKD_BACKUP_FILE，无独立分配） */

/* 配置常量（沿用 SS FBE 默认值） */
#define FBE_MAX_BACKUP_SIZE_DEFAULT     ((LONGLONG)10 * 1024 * 1024 * 1024)  /* 10 GB 全局 */
#define FBE_MAX_SINGLE_FILE_SIZE        ((LONGLONG)100 * 1024 * 1024)        /* 100 MB 单文件 */
#define FBE_MAX_TRACKED_PROCESSES       1024
/* 2026-10 备份全局化：FBE_MAX_ENTRIES_PER_PROCESS（4096，per-process 配额）
 * 已废——配额收敛为 FBE_MAX_TOTAL_ENTRIES 全局上限 + LRU 前瞻驱逐。 */
#define FBE_MAX_TOTAL_ENTRIES           65536
#define FBE_HASH_BUCKET_COUNT           256
#define WKD_IO_BUFFER_SIZE              (64 * 1024)     /* 64 KB 拷贝缓冲 */
#define WKD_BACKUP_DIRECTORY         L"\\wkdbackup"

/* 备份条目状态机：Free→Pending→Valid→RolledBack/Evicted/Failed */
typedef enum _FBE_ENTRY_STATE {
    FbeEntryState_Free = 0,
    FbeEntryState_Pending,          /* 备份进行中 */
    FbeEntryState_Valid,            /* 备份完成，可回滚 */
    FbeEntryState_RolledBack,       /* 已回滚 */
    FbeEntryState_Evicted,          /* LRU 淘汰 */
    FbeEntryState_Failed            /* 备份失败 */
} FBE_ENTRY_STATE;

/* 备份操作类型 */
typedef enum _WKD_FS_OPERATION_TYPE {
    FbeOp_Write = 0,                /* IRP_MJ_WRITE 修改 */
    FbeOp_Rename,                   /* FileRenameInformation */
    FbeOp_Delete,                   /* FileDispositionInformation */
    FbeOp_Truncate,                 /* FileEndOfFileInformation（仅监控不备份，SS 语义） */
    FbeOp_SetAllocation,            /* FileAllocationInformation（死代码，SS 亦未接线） */
    FbeOp_Max
} WKD_FS_OPERATION_TYPE;

/* 备份条目：全局挂接 + 状态机 + 动态路径（FBE_ROLLBACK_RESULT 见公共头一区）
 * 2026-09-22 查重轴升级：HashMap 键 = OriginalPath（绝对路径，任意长度 key
 * 由 HashMap 逐条目 pool 副本承载）；命中后身份仲裁 = CopCheckFileIntegrality
 * （Volume|FileId 掩码，删除重建哨兵 FileId 不等 → 表替换语义对齐模块追踪域）。
 * 2026-09-22 路径动态化：OriginalPath/BackupPath 自持内存（CoCopyUnicodeString /
 * FspGenerateBackupPath 申请，头+缓冲两块池，CoFreeUnicodeStringSafe 统一释放，
 * 归零者 FspDereferenceBackupFile 执行）——内嵌缓冲 OriginalPathBuffer/
 * BackupPathBuffer 与 OriginalFileSize 字段撤销（恢复域以 BackupFileSize 为准：
 * 完整拷贝语义 = 原始内容大小，兼作回滚 EOF 依据）。
 * 2026-10 备份全局化：条目仅全局挂载（HashMap 权威 + LRU 总量控制），与进程
 * 生命周期解绑——原 ProcessLink（进程聚合轴）与 OwningContext（弱反向指针）
 * 字段删除；ProcessId 仅作回滚过滤/审计（FbeRollbackProcess/FbeHasBackups）。 */
typedef struct _WKD_BACKUP_FILE {
    volatile LONG RefCount;

    LIST_ENTRY LruLink;             /* 全局 LRU 链 */

    HANDLE ProcessId;               /* 触发者进程（回滚过滤/审计，非生命周期归属） */
    WKD_FS_OPERATION_TYPE OperationType;
    LARGE_INTEGER Timestamp;        /* 备份创建时间 */

    ULONG VolumeSerialNumber;       /* 身份快照：卷序列号（命中仲裁：Volume|FileId 掩码） */
    ULONG64 FileId;                 /* 身份快照：文件内部 ID（删除重建哨兵——命中仲裁字段） */
    LARGE_INTEGER LastWriteTime;    /* 身份快照：末写时间（in-place 覆写哨兵——只留档，
                                     * 不参与命中仲裁：同文件每次写入必变，参与会触发
                                     * 备份条目替换、CoW 备份点后移失效；回滚诊断素材） */

    PUNICODE_STRING OriginalPath;   /* 原始完整路径（CoCopyUnicodeString 动态申请，
                                     * CoFreeUnicodeStringSafe 释放——归零者） */
    PUNICODE_STRING BackupPath;     /* 备份路径（FspGenerateBackupPath 动态申请，
                                     * 同 CoCopyUnicodeString 布局：头+缓冲两块池，
                                     * CoFreeUnicodeStringSafe 统一释放） */
    ULONG64 BackupFileSize;         /* 备份文件实际字节数（完整拷贝语义 = 原始内容
                                     * 大小；回滚 EOF/容量统计依据——原 OriginalFileSize
                                     * 字段撤销，恢复域统一以本字段为准） */
    volatile LONG State;            /* 备份条目状态机（FBE_ENTRY_STATE 值；
                                     * 2026-09-23 补回：结构体重构时删除，BackupFile.c
                                     * 仍以 Interlocked 原子维护，故为 volatile LONG） */
} WKD_BACKUP_FILE, *PWKD_BACKUP_FILE;

#define STATUS_FBE_SKIP     ((NTSTATUS)0xE0FB0001L)

_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
FspInitializeBackupFile(
    VOID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
FbeShutdown(
    VOID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
FsPreWriteBackupFile(
    _In_ const PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING FilePath
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
FspPreSetInformationBackup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING FileName,
    _In_ WKD_FS_OPERATION_TYPE OpType
    );

/*++
 * FspIsBackupDirectory
 *   检查路径是否位于 WkdBackup 备份目录内（大小写不敏感子串匹配）。
 *   防 FBE 备份 I/O 递归（备份文件自身写入会重入 PreWrite/PreSetInfo）。
 *   实现在 FileSystem\FileBackupEngine.c（2026-09-22 自 PreSetInformation.c
 *   迁入，备份目录判定与路径构造同族收口）；PreWrite/PreSetInformation 共用。
 *--*/
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
BOOLEAN
FspIsBackupDirectory(
    _In_ PCUNICODE_STRING Directory
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
FBE_ROLLBACK_RESULT
FbeRollbackProcess(
    _In_ HANDLE ProcessId,
    _Out_opt_ PULONG FilesRestored
    );

/* 内部结构（对外仅暴露函数与 FBE_* 枚举/常量） */

/* 2026-10 备份全局化：FbeDetachProcessContext / 进程聚合轴（FbeBackupList）
 * 已撤销——备份条目生命周期与进程脱钩（权威源 WkdFileSystemEngine.FileBackup：
 * HashMap + 全局 LRU），进程销毁不再触达条目；总量由 LRU 前瞻驱逐
 * （FbepEvictLruEntries，Valid/RolledBack 均回收）与回滚完成清理控制。 */

/* 全局统计（死代码：无消费方，接口保留） */
typedef struct _FBE_STATISTICS {
    volatile LONG64 TotalBackupRequests;
    volatile LONG64 BackupsCreated;
    volatile LONG64 ActiveBackups;
    volatile LONG64 BackupsSkippedDuplicate;
    volatile LONG64 BackupsSkippedSize;
    volatile LONG64 BackupsSkippedExtension;
    volatile LONG64 BackupsFailed;
    volatile LONG64 TotalBytesBackedUp;
    volatile LONG64 TotalBytesRolledBack;
    volatile LONG64 RollbackRequests;
    volatile LONG64 RollbacksSucceeded;
    volatile LONG64 RollbacksFailed;
    volatile LONG64 RollbackFilesRestored;
    volatile LONG64 EntriesEvicted;
    volatile LONG64 CurrentBackupDiskUsage;
    volatile LONG64 PeakBackupDiskUsage;
} FBE_STATISTICS, *PFBE_STATISTICS;

/* 运行配置 */
typedef struct _FBE_CONFIG {
    LONGLONG MaxTotalBackupSize;
    LONGLONG MaxSingleFileSize;
    /* 2026-10 备份全局化：MaxEntriesPerProcess（per-process 配额）已废
     *（配额收敛为 FBE_MAX_TOTAL_ENTRIES 全局上限 + LRU 驱逐） */
    BOOLEAN EnableWriteBackup;
    BOOLEAN EnableRenameBackup;
    BOOLEAN EnableDeleteBackup;
    BOOLEAN EnableTruncateBackup;
} FBE_CONFIG, *PFBE_CONFIG;

/* 死代码：wkd 无查询流水线/UI 消费方，接口保留对齐 SS。 */
_IRQL_requires_max_(APC_LEVEL)
VOID
FbeGetStatistics(
    _Out_ PFBE_STATISTICS Statistics
    );

/* 死代码：同上。 */
_IRQL_requires_max_(APC_LEVEL)
BOOLEAN
FbeHasBackups(
    _In_ HANDLE ProcessId
    );

/* ============================================================================
 * 三、PostWrite：post-write 勒索行为检测模块
 *    模块 API + 常量（2026-10 头重构：自公共头迁入，FsPostWriteNotifyCallback
 *    主回调声明仍留公共头，薄层操作表引用）+ 进程活动槽（内部）。
 * ========================================================================== */

#define WKD_PWC_POOL_TAG                    'cWPW'  /* WPWc - Post-Write Context */

/*
 * 勒索行为检测阈值（PW_RANSOMWARE_* 系列）
 */
#define WKD_PWC_RANSOMWARE_WRITE_THRESHOLD  50      /* 每窗口写次数 */
#define WKD_PWC_RANSOMWARE_FILE_THRESHOLD   20      /* 每窗口唯一文件数 */
#define WKD_PWC_ENTROPY_HIGH_X100           750     /* 7.50 bits/byte（×100） */
#define WKD_PWC_ENTROPY_SUSPICIOUS_X100     650     /* 6.50 bits/byte（×100） */
#define WKD_PWC_ENTROPY_SAMPLE_SIZE         256     /* 熵采样字节数 */

/*
 * 写模式分析（PW_SMALL/LARGE_WRITE_*）
 */
#define WKD_PWC_SMALL_WRITE_THRESHOLD       4096
#define WKD_PWC_LARGE_WRITE_THRESHOLD       (1024 * 1024)
#define WKD_PWC_RAPID_WRITE_WINDOW_100NS    (1000LL * 10000LL)  /* 1s */

/*
 * 限速（PW_MAX_LOGS_PER_SECOND）
 */
#define WKD_PWC_MAX_LOGS_PER_SECOND         100

/*
 * 可疑度评分权重（PW_SCORE_*）
 */
#define WKD_PWC_SCORE_HIGH_ENTROPY          100
#define WKD_PWC_SCORE_DOUBLE_EXTENSION      80
#define WKD_PWC_SCORE_RAPID_WRITES          60
#define WKD_PWC_SCORE_HONEYPOT_ACCESS       200
#define WKD_PWC_SCORE_KNOWN_RANSOM_EXT      150
#define WKD_PWC_SCORE_FULL_FILE_OVERWRITE   40
#define WKD_PWC_SCORE_SEQUENTIAL_OVERWRITE  30
#define WKD_PWC_SCORE_LARGE_WRITE_OVERWRITE 20
#define WKD_PWC_SCORE_RAPID_FILE_MODIFICATIONS 70
#define WKD_PWC_ALERT_THRESHOLD             150
#define WKD_PWC_SCORE_DECAY_PER_SECOND      5
#define WKD_PWC_SCORE_MAX_ACCUMULATION      500


/*++
 * WKD_FS_POSTWRITE_CONTEXT
 *   单次写操作的分析上下文（主回调栈上构造）。PW_WRITE_CONTEXT。
 *--*/
typedef struct _WKD_FS_POSTWRITE_CONTEXT {
    HANDLE ProcessId;
    HANDLE ThreadId;
    ULONG_PTR BytesWritten;
    ULONG64 WriteOffset;
    ULONG64 FileSize;

    ULONG VolumeSerialNumber;
    ULONG64 FileId;
    BOOLEAN IsFullOverwrite;
    BOOLEAN IsAppend;
    BOOLEAN IsSequential;
    UINT8 Reserved1;

    LONG SuspicionScore;
    ULONG EntropyX100;
    BOOLEAN IsHighEntropy;
    BOOLEAN IsDoubleExtension;
    BOOLEAN IsKnownRansomwareExt;
    BOOLEAN IsHoneypotFile;
    BOOLEAN IsRapidWrite;
    BOOLEAN IsNewUniqueFile;
    UINT8 Reserved2[2];

    LARGE_INTEGER Timestamp;
} WKD_FS_POSTWRITE_CONTEXT, *PWKD_FS_POSTWRITE_CONTEXT;

/* 初始化 / 关闭（PASSIVE_LEVEL，编排器 FsInitializeFileSystemEngine/FsCleanup 接线） */
_IRQL_requires_max_(PASSIVE_LEVEL)
NTSTATUS
FspInitializePostWriteCallback(
    VOID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
WkdPwcShutdown(
    VOID
    );

/* 统计（原子读；精简版，ShadowStrikePostWriteGetStatistics） */
_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
WkdPwcGetStatistics(
    _Out_opt_ PULONG TotalPostWrites,
    _Out_opt_ PULONG HighEntropyWrites,
    _Out_opt_ PULONG RansomwareAlerts
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
WkdPwcGetErrorStatistics(
    _Out_opt_ PULONG InvalidContexts,
    _Out_opt_ PULONG MissingStreamContexts,
    _Out_opt_ PULONG AllocationFailures
    );

_IRQL_requires_max_(APC_LEVEL)
VOID
WkdPwcResetStatistics(
    VOID
    );

/* WKD_PWC_PROCESS_ACTIVITY（进程级写活动静态槽）已于 2026-10 收敛至
 * Process\ProcessMonitor.h 的 WKD_FILE_CONTEXT：随 WKD_PROCESS.FileContext
 * 纯惰性挂载（首个写事件分配、CAS 发布、专用 PushLock 排他域、唯一文件
 * 链表），生命周期随 PspDestroyProcess → WkdDestroyFileContext 统一回收；
 * WKD_PWC_FILE_TRACKER 同步迁移为链表载荷 WKD_FILE_TRACKER（LIST_ENTRY）。 */

/* ============================================================================
 * 四、USBDeviceControl：可移除设备控制
 *    模块 API + 公共常量/类型（2026-10 头重构：自公共头迁入；策略枚举
 *    WKD_UDC_DEVICE_POLICY 与卷钩子 WkdUdcCheckVolumePolicy/NotifyVolumeMount/
 *    NotifyVolumeDismount 声明留公共头，薄层 InstanceSetup/Teardown 消费）
 *    + 规则条目与卷追踪（内部）。
 * ========================================================================== */

#define WKD_UDC_POOL_TAG            'cDUW'  /* WUDc - USB Device Control */
#define WKD_UDC_DEVICE_POOL_TAG     'dDUW'  /* WUDd - Device Entry */

#define WKD_UDC_MAX_WHITELIST_ENTRIES   256
#define WKD_UDC_MAX_BLACKLIST_ENTRIES   256
#define WKD_UDC_MAX_TRACKED_VOLUMES     64
#define WKD_UDC_SERIAL_MAX_LENGTH       128
#define WKD_UDC_MAX_AUTORUN_SIZE        (64 * 1024)     /* 64 KB max autorun.inf */
#define WKD_UDC_STORAGE_QUERY_BUFFER_SIZE 1024
#define WKD_UDC_HARDWARE_ID_BUFFER_SIZE 512
#define WKD_UDC_MAX_PDO_DEPTH           64

/* WKD_UDC-VAL：公开 API/未来 IOCTL 边界校验，防止非法枚举值静默禁用执行
 * （WKD_UDC_DEVICE_POLICY 枚举定义于公共头六区，本头经 include 可见） */
#define WKD_UDC_IS_VALID_POLICY(p) \
    ((p) == WkdUdcPolicy_Allow    || (p) == WkdUdcPolicy_ReadOnly || \
     (p) == WkdUdcPolicy_Block    || (p) == WkdUdcPolicy_Audit)

#define WKD_UDC_IS_VALID_CLASS(c) \
    ((ULONG)(c) <= (ULONG)WkdUdcClass_Other)

/* 设备类型（UDC_DEVICE_CLASS） */
typedef enum _WKD_UDC_DEVICE_CLASS {
    WkdUdcClass_Unknown = 0,
    WkdUdcClass_MassStorage,    /* USB 大容量存储（U 盘/移动硬盘） */
    WkdUdcClass_CDROM,          /* USB CD/DVD */
    WkdUdcClass_HID,            /* 人机接口设备（键盘/鼠标） */
    WkdUdcClass_Network,        /* USB 网卡 */
    WkdUdcClass_Printer,        /* USB 打印机 */
    WkdUdcClass_Other           /* 未分类 */
} WKD_UDC_DEVICE_CLASS, *PWKD_UDC_DEVICE_CLASS;

/* 配置（UDC_CONFIG） */
typedef struct _WKD_UDC_CONFIG {

    WKD_UDC_DEVICE_POLICY DefaultPolicy;    /* 未列入设备的默认策略 */
    BOOLEAN             EnableAutorunBlocking;
    BOOLEAN             EnableWriteProtection;
    BOOLEAN             EnableAuditLogging;
    BOOLEAN             Enabled;            /* 总开关 */

} WKD_UDC_CONFIG, *PWKD_UDC_CONFIG;

/* 统计（UDC_STATISTICS，8 计数） */
typedef struct _WKD_UDC_STATISTICS {

    volatile LONG64     VolumeMounts;
    volatile LONG64     VolumeDismounts;
    volatile LONG64     WritesBlocked;
    volatile LONG64     WritesAllowed;
    volatile LONG64     VolumeAttachRejected;
    volatile LONG64     AutorunDetected;
    volatile LONG64     AutorunBlocked;
    volatile LONG64     PolicyChecks;

} WKD_UDC_STATISTICS, *PWKD_UDC_STATISTICS;

/* 设备规则条目（UDC_DEVICE_RULE） */
typedef struct _WKD_UDC_DEVICE_RULE {

    LIST_ENTRY          Link;

    /* 匹配条件（0 = 通配） */
    USHORT              VendorId;
    USHORT              ProductId;
    WCHAR               SerialNumber[WKD_UDC_SERIAL_MAX_LENGTH];
    USHORT              SerialNumberLength;     /* 0 = 匹配任意序列号 */

    /* 设备类过滤（Unknown = 匹配任意类） */
    WKD_UDC_DEVICE_CLASS DeviceClass;

    /* 应用策略 */
    WKD_UDC_DEVICE_POLICY Policy;

    /* 规则元数据 */
    LARGE_INTEGER       CreatedTime;
    ULONG               RuleId;

} WKD_UDC_DEVICE_RULE, *PWKD_UDC_DEVICE_RULE;

/* 已追踪卷（UDC_TRACKED_VOLUME） */
typedef struct _WKD_UDC_TRACKED_VOLUME {

    LIST_ENTRY          Link;

    /* 卷标识 */
    UNICODE_STRING      VolumeName;
    WCHAR               VolumeNameBuffer[260];
    ULONG               VolumeSerial;

    /* 设备信息 */
    USHORT              VendorId;
    USHORT              ProductId;
    WCHAR               SerialNumber[WKD_UDC_SERIAL_MAX_LENGTH];
    WKD_UDC_DEVICE_CLASS DeviceClass;

    /* 有效策略 */
    WKD_UDC_DEVICE_POLICY EffectivePolicy;

    /* 追踪 */
    LARGE_INTEGER       MountTime;
    PFLT_INSTANCE       Instance;       /* 该卷上的 minifilter 实例 */
    volatile LONG       WriteAttempts;
    volatile LONG       WriteBlocked;
    volatile LONG       FilesAccessed;

} WKD_UDC_TRACKED_VOLUME, *PWKD_UDC_TRACKED_VOLUME;

/*
 * 生命周期（UdcInitialize/UdcShutdown）
 */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
WkdUdcInitialize(
    VOID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
WkdUdcShutdown(
    VOID
    );

/*
 * 策略检查（minifilter 回调调用，UdcCheckVolumePolicy 等；卷附加/解除钩子
 * 声明在公共头六区，其余供 PreWrite/PreSetInformation 内部调用）
 */
_IRQL_requires_max_(APC_LEVEL)
BOOLEAN
WkdUdcIsWriteBlocked(
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    );

_IRQL_requires_max_(APC_LEVEL)
BOOLEAN
WkdUdcIsSetInfoBlocked(
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    );

_IRQL_requires_max_(APC_LEVEL)
BOOLEAN
WkdUdcCheckAutorun(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PCUNICODE_STRING FileName
    );

/*
 * 统计查询（UdcGetStatistics）
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdUdcGetStatistics(
    _Out_ PWKD_UDC_STATISTICS Statistics
    );

/*
 * 规则管理（UdcAddRule/UdcRemoveRule/UdcClearRules/UdcUpdateConfig）
 */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
WkdUdcAddRule(
    _In_ BOOLEAN IsBlacklist,
    _In_ USHORT VendorId,
    _In_ USHORT ProductId,
    _In_opt_ PCWSTR SerialNumber,
    _In_ WKD_UDC_DEVICE_CLASS DeviceClass,
    _In_ WKD_UDC_DEVICE_POLICY Policy,
    _Out_ PULONG RuleId
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
NTSTATUS
WkdUdcRemoveRule(
    _In_ ULONG RuleId
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
WkdUdcClearRules(
    VOID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
NTSTATUS
WkdUdcUpdateConfig(
    _In_ PWKD_UDC_CONFIG NewConfig
    );

/* ============================================================================
 * 五、PreSetInformation：SetInformation 前置回调流水线（2026-10 提取）
 *    主回调 FsPreSetInformationNotifyCallback 声明在公共头七区（薄层回调表
 *    直接引用）；备份豁免 FspIsBackupDirectory 实现随 owner 迁
 *    FileBackupEngine.c（2026-09-22，判定与路径构造同族收口），声明归 FBE 区。
 *    内部常量 WKD_FS_MAX_RENAME_BUFFER_SIZE 为文件内私有。
 * ========================================================================== */

/* ============================================================================
 * 六、PreCreate：Create 前置回调流水线（2026-10 提取，与 PreSetInformation 同批）
 *    主回调 FsPreCreateNotifyCallback 声明在公共头八区（薄层回调表
 *    IRP_MJ_CREATE 直接引用）；本地评分阈值（WKD_PC_BLOCK_THREAT_SCORE=75 /
 *    WKD_PC_ALERT_THREAT_SCORE=50）与访问模式辅助（PcpIs*）均为文件内私有。
 *    2026-10 FS_ENGINE 聚合：评分阈值宏上移本头（编排器 Config 镜像引用），
 *    判定逻辑仍走编译期宏；访问模式辅助（PcpIs*）仍为文件内私有。
 * ========================================================================== */

/* 本地威胁评分阈值（对齐 SS ShadowStrikePreCreate 的 BlockThreatScore=75 /
 * AlertThreatScore=50，wkd 迁移保持同值；判定走编译期宏） */
#define WKD_PC_BLOCK_THREAT_SCORE       75
#define WKD_PC_ALERT_THREAT_SCORE       50

/* ============================================================================
 * 七、PreWrite：Write 前置回调流水线（2026-10 提取，与 PreCreate/PreSetInformation
 *    同批）
 *    主回调 FsPreWriteNotifyCallback 声明在公共头九区（薄层回调表
 *    IRP_MJ_WRITE 直接引用）；文件对象 ID 查询辅助 FspQueryFileId
 *    （原薄层 WkdFspQueryFileId）为文件内 static。
 * ========================================================================== */

/* ============================================================================
 * 八、PreAcquireSection：代码执行映射前置回调流水线（2026-10 提取，与
 *    PreSetInformation/PreCreate/PreWrite 同批）
 *    主回调 FsPreAcquireSectionNotifyCallback 声明在公共头五区（薄层回调表
 *    IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION 直接引用）；模块内部常量
 *    与全部 API（PAS_*、WkdPas*、FspAuditMemeoryMapping）为 FileSystem 目录内
 *    使用，2026-10 头重构自公共头迁入本区。
 * ========================================================================== */

/* 执行保护掩码（文件轨回调快速跳过） */
#define PAS_EXECUTE_PROTECTION_MASK     (PAGE_EXECUTE | PAGE_EXECUTE_READ | \
                                         PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)

/* 映射分类标志（PAS_MAP_FLAG_* 16 位） */
#define PAS_MAP_FLAG_EXECUTABLE         0x00000001
#define PAS_MAP_FLAG_IMAGE              0x00000002
#define PAS_MAP_FLAG_WRITABLE           0x00000004
#define PAS_MAP_FLAG_CROSS_PROCESS      0x00000008
#define PAS_MAP_FLAG_UNSIGNED           0x00000010
#define PAS_MAP_FLAG_PACKED             0x00000020
#define PAS_MAP_FLAG_SUSPICIOUS_PATH    0x00000040
#define PAS_MAP_FLAG_TEMP_LOCATION      0x00000080
#define PAS_MAP_FLAG_NETWORK            0x00000100
#define PAS_MAP_FLAG_REMOVABLE          0x00000200
#define PAS_MAP_FLAG_ADS                0x00000400
#define PAS_MAP_FLAG_BLOCKED            0x00000800
#define PAS_MAP_FLAG_HOLLOWING_SUSPECT  0x00001000
#define PAS_MAP_FLAG_REFLECTIVE_SUSPECT 0x00002000
#define PAS_MAP_FLAG_EARLY_PROCESS      0x00004000
#define PAS_MAP_FLAG_SUSPENDED_THREAD   0x00008000

/* 行为标志（PAS_BEHAVIOR_* 8 位） */
#define PAS_BEHAVIOR_RAPID_MAPPING      0x00000001
#define PAS_BEHAVIOR_CROSS_PROCESS      0x00000002
#define PAS_BEHAVIOR_UNSIGNED_EXEC      0x00000004
#define PAS_BEHAVIOR_TEMP_EXEC          0x00000008
#define PAS_BEHAVIOR_MULTIPLE_TARGETS   0x00000010
#define PAS_BEHAVIOR_SELF_MODIFICATION  0x00000020
#define PAS_BEHAVIOR_HOLLOWING          0x00000040
#define PAS_BEHAVIOR_REFLECTIVE         0x00000080

/* 评分阈值（PAS_SUSPICION_* / MinBlockScore=85） */
#define PAS_SUSPICION_LOW_DEFAULT       15
#define PAS_SUSPICION_MEDIUM_DEFAULT    30
#define PAS_SUSPICION_HIGH_DEFAULT      65
#define PAS_SUSPICION_CRITICAL_DEFAULT  85
#define PAS_MIN_BLOCK_SCORE             PAS_SUSPICION_CRITICAL_DEFAULT
#define PAS_ANOMALY_THRESHOLD_DEFAULT   10

/* 模块表关联评分（2026-10）：表未命中 = loader 链路外的可执行映射暗道
 * （反射加载/手工映射——PsLoadImageNotifyRoutine 盲区，PreAcquireSection
 * Find/OrCreate 首见建卡的强信号；调优经 agent 策略通道观察后调整） */
#define WKD_PAS_SCORE_MODULE_FIRST_SEEN 20
#define PAS_HOLLOWING_EARLY_WINDOW_MS   5000

/* 单次可执行映射输入（回调壳 → FspAuditMemeoryMapping）。
 * PreMappedFlags 由回调壳把 B2 路径分析结果（WKD_FS_PATH_*）与卷类型
 * 判定预映射为 PAS_MAP_FLAG_* 增量（两宏集合分处不同文件，避免跨文件
 * 宏依赖）。 */
typedef struct _WKD_PAS_INPUT {
    HANDLE           ProcessId;       /* 映射发起进程 */
    ULONG            PageProtection;  /* 请求保护（含 SEC_IMAGE 位） */
    PCUNICODE_STRING FileName;        /* 映射文件路径（CACHE_ONLY 已查，可空） */
    ULONG            PathScore;       /* B2 路径分析分数（0-100，WkdFspCalcPathFlagScore） */
    ULONG            PreMappedFlags;  /* 预映射的 PAS_MAP_FLAG_* 增量 */
    BOOLEAN          ModuleFirstSeen; /* 模块表未命中（新建）→ loader 链路外可执行映射暗道
                                       * （2026-10：回调壳 Find/OrCreate 就地判定后预映射，
                                       * 与 PreMappedFlags 同构消费；NULL 关联 = FALSE） */
} WKD_PAS_INPUT, *PWKD_PAS_INPUT;

_IRQL_requires_max_(PASSIVE_LEVEL)
NTSTATUS
FspInitializePreAcquireSectionCallback(
    VOID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
WkdPasShutdown(
    VOID
    );

/* 处理一次可执行映射：更新进程画像、行为检测、评分融合。
 * 输出 Score（0-100，PAS 基础分 + B2 路径分封顶 +40）与
 * MappingFlags（PAS_MAP_FLAG_* 位图）。
 * 阻断决策由回调壳依据 Score 与 WKD_PAS_CONFIG.EnableBlocking 执行。 */
_IRQL_requires_max_(PASSIVE_LEVEL)
NTSTATUS
FspAuditMemeoryMapping(
    _In_ PWKD_PAS_INPUT Input,
    _Out_opt_ PULONG Score,
    _Out_opt_ PULONG MappingFlags
    );

/* Score 是否达到事件上送门槛（Config.SuspicionMedium） */
_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
WkdPasShouldReport(
    _In_ ULONG Score
    );

/* Score 是否达到阻断门槛（Config.EnableBlocking && Score>=MinBlockScore） */
_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
WkdPasShouldBlock(
    _In_ ULONG Score
    );

/* 统计计数（回调壳触发的三类结果） */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdPasNoteSelfProtectBlock(
    VOID
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdPasNoteBlocked(
    VOID
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdPasNoteAllowed(
    VOID
    );

/* 扫描 verdict 缓存统计（PostCreate 迁移 2026-09 补齐生产者后新增：
 * 回调壳 FsPreAcquireSectionNotifyCallback 在路径排除后查询 STREAM_CONTEXT verdict，
 * 恶意 verdict 直接强信号阻断，不受 EnableBlocking Audit 门控） */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdPasNoteCacheHit(
    VOID
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdPasNoteCacheMiss(
    VOID
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdPasNoteCacheBlock(
    VOID
    );

/* ============================================================================
 * 九、FS_ENGINE（核心对象）：文件系统子系统组件状态聚合（2026-10）
 *
 *    设计背景：对齐 ShadowStrike PhantomSensor 的 Xxx_GLOBAL_STATE 范式——
 *    SS 中 8 个文件系统组件（PreCreate/PreWrite/PreSetInfo/PreAcquireSection/
 *    PostCreate/PostWrite/USB/FBE）全部自持"门控 + Config + Statistics"状态单例；
 *    wkd 2026-10 迁移批次仅迁入判定主体（无状态纯函数），状态设施剥除。
 *    本分区将其聚合为单一核心对象 WKD_FILESYSTEM_ENGINE（嵌入式成员），一举两得：
 *      - 有状态组件（Pas/Poc/Pwc/Udc/Fbe）：State 类型与单例整体上移聚合，
 *        组件 .c 内直接引用引擎成员（Pas 侧 g_WkdPasState 宏别名已撤销，
 *        2026-10 收口去间接层——直呼 WkdFileSystemEngine.PreAcquireSection）；
 *      - 无状态组件（PreCreate/PreWrite/PreSetInfo）：补齐三件套
 *        （门控 + Config + Statistics），审计计数归位，行为零变化。
 *    中心字段 InitState 承接原 g_FsInitState（FileSystem.c 记账位图）。
 *
 *    实例 WkdFileSystemEngine 定义于 FileSystem.c（编排器）；本头 extern 供
 *    FileSystem 目录内模块引用。禁止目录外使用（内部私有头约束）。
 * ========================================================================== */

/* ---------- PreAcquireSection（原 WKD_FS_PREACQUIRESECTION_CONTEXT 全量） ---------- */

/* WKD_PAS_HASH_BUCKET 类型与 128 桶常量已删（2026-10 方案 B：逐记录 LRU/
 * 哈希表维护链零活调用者，整条拆除——verdict 缓存归 STREAM_CONTEXT、
 * LRU/容量职责归 WKD_PROCESS.SectionMapProfile 生命周期）。 */

/* 运行时配置（阻断默认 Audit——EnableBlocking=FALSE，对齐 wkd NamedPipeMonitor/
 * AppControl 惯例；自保护执行映射阻断不受本门控，强信号独立于评分）。 */
typedef struct _WKD_PAS_CONFIG {
    BOOLEAN EnableBlocking;            /* 评分≥MinBlockScore 是否阻断（默认 FALSE） */
    BOOLEAN EnableHollowingDetection;  /* 空心化检测（默认 TRUE） */
    BOOLEAN EnableInjectionDetection;  /* DLL 注入检测（默认 TRUE） */
    BOOLEAN EnableReflectiveDetection; /* 反射加载检测（默认 TRUE） */
    ULONG   MinBlockScore;             /* 阻断阈值（默认 85） */
    ULONG   SuspicionMedium;           /* 事件上送/可疑计数门槛（默认 30） */
    ULONG   AnomalyThreshold;          /* 快速映射异常阈值（默认 10/s） */
    ULONG   HollowingRecentExecThreshold;    /* 空心化：窗口内可执行映射数（默认 3） */
    ULONG   HollowingImageMappingThreshold;  /* 空心化：镜像映射数（默认 5） */
    ULONG   HollowingTotalMappingThreshold;  /* 空心化：总映射数（默认 20） */
    ULONG   HollowingEarlyProcessWindowMs;   /* 空心化：早期进程窗口 ms（默认 5000） */
} WKD_PAS_CONFIG, *PWKD_PAS_CONFIG;

/* 统计计数（原子，供 DbgPrint 与未来查询 API 消费） */
typedef struct _WKD_PAS_STATS {
    volatile LONG TotalPreCreateCalls;
    volatile LONG ExecuteMappings;
    volatile LONG ImageMappings;
    volatile LONG SuspiciousDetected;
    volatile LONG HollowingDetected;
    volatile LONG InjectionDetected;
    volatile LONG ReflectiveDetected;
    volatile LONG RapidDetected;
    volatile LONG Blocked;
    volatile LONG SelfProtectionBlocks;
    volatile LONG Allowed;
    volatile LONG CacheHits;           /* verdict 缓存命中（干净或恶意，均计数） */
    volatile LONG CacheMisses;         /* 无有效 verdict（无 context/未扫/已 Dirty） */
    volatile LONG CacheBlocks;         /* 恶意 verdict 强信号阻断 */
} WKD_PAS_STATS, *PWKD_PAS_STATS;

typedef struct _WKD_FS_PREACQUIRESECTION_CONTEXT {
    WKD_PAS_CONFIG     Config;
    WKD_PAS_STATS      Statistics;
    EX_PUSH_LOCK       ConfigLock;     /* 保护配置更新（未来 agent 策略下发） */

    /* 死代码（SS 原版独立上下文机制，已被 WKD_PROCESS 内嵌 SectionMapProfile
     * 取代，保留字段供死代码分区编译；MappingList/MappingLock/MappingCount/
     * HashTable[128] 逐记录表已删——2026-10 方案 B 维护链整条拆除） */
    LIST_ENTRY         ProcessContextList;
    EX_PUSH_LOCK       ProcessContextLock;
    volatile LONG      ProcessContextCount;
} WKD_FS_PREACQUIRESECTION_CONTEXT, *PWKD_FS_PREACQUIRESECTION_CONTEXT;

/* ---------- PostCreate（原匿名 struct g_WkdPocState 具名化） ---------- */

typedef struct _WKD_FS_POSTCREATE_CONTEXT {

    /* 限速（原子） */
    volatile LONG CurrentSecondLogs;
    volatile LONGLONG CurrentSecondStart;

    /* 配置（编译期默认，PocpInitializeDefaultConfig） */
    struct {
        BOOLEAN EnableContextCaching;   /* 名称缓存 */
        BOOLEAN EnableChangeTracking;   /* 变更跟踪（Dirty） */
        BOOLEAN EnableHandleContexts;   /* per-open handle context */
        BOOLEAN LogContextCreation;     /* 上下文创建日志（默认关） */
    } Config;

    /* 统计（全部原子） */
    struct {
        volatile LONG TotalPostCreates;
        volatile LONG ContextsCreated;
        volatile LONG ContextsReused;
        volatile LONG ContextsFailed;
        volatile LONG ContextsSkipped;
        volatile LONG DirectoriesSkipped;
        volatile LONG VolumeOpensSkipped;
        volatile LONG HandleContextsCreated;
        volatile LONG HandleContextsFailed;
        volatile LONG ScannedFiles;
        volatile LONG SignatureMismatches;
        volatile LONG InvalidContexts;
        volatile LONG DoubleFreeAttempts;
        LARGE_INTEGER StartTime;
    } Statistics;
} WKD_FS_POSTCREATE_CONTEXT, *PWKD_FS_POSTCREATE_CONTEXT;

/* ---------- PostWrite（原 WKD_FS_POSTWRITEL_CONTEXT） ---------- */

/* 全局状态（限速 + 统计；文件行为聚合已迁 WKD_PROCESS.FileContext，2026-10） */
typedef struct _WKD_FS_POSTWRITEL_CONTEXT {
    volatile LONG CurrentSecondLogs;
    LARGE_INTEGER CurrentSecondStart;
    EX_PUSH_LOCK RateLimitLock;

    UINT8 Reserved[8];

    struct {
        volatile LONG TotalPostWrites;
        volatile LONG HighEntropyWrites;
        volatile LONG DoubleExtensionWrites;
        volatile LONG RapidWriteDetections;
        volatile LONG HoneypotAccesses;
        volatile LONG RansomwareAlerts;
        volatile LONG SuspiciousOperations;
        volatile LONG UniqueFileModifications;
        volatile LONG EntropyCalculations;
        volatile LONG InvalidContexts;
        volatile LONG MissingStreamContexts;
        volatile LONG AllocationFailures;
    } Statistics;

    LARGE_INTEGER StartTime;
} WKD_FS_POSTWRITEL_CONTEXT, *PWKD_FS_POSTWRITEL_CONTEXT;

/* ---------- USBDeviceControl（原 WKD_UDC_STATE） ---------- */

typedef struct _WKD_UDC_STATE {

    /* 生命周期 */
    volatile LONG       State;          /* 0=uninit, 1=init, 2=ready, 3=shutdown */
    EX_RUNDOWN_REF      RundownRef;

    /* 设备规则 */
    LIST_ENTRY          WhitelistHead;
    LIST_ENTRY          BlacklistHead;
    EX_PUSH_LOCK        RulesLock;
    volatile LONG       WhitelistCount;
    volatile LONG       BlacklistCount;
    volatile LONG       NextRuleId;

    /* 已追踪卷 */
    LIST_ENTRY          VolumeListHead;
    EX_PUSH_LOCK        VolumeLock;
    volatile LONG       VolumeCount;

    /* 配置与统计 */
    WKD_UDC_CONFIG      Config;
    WKD_UDC_STATISTICS  Statistics;

    /* 卷分配器 */
    WKD_LOOKASIDE VolumeLookaside;      /* 2026-09-22 统一基建 */

} WKD_UDC_STATE, *PWKD_UDC_STATE;

/* 全局引擎状态 */
typedef struct _WKD_FS_FILEBACKUP_CONTEXT {
    /* 2026-09-22 查重/进程桶撤销：全局查重轴 = HashMap（WKD_HASH_MAP，
     * key = OriginalPath 路径缓冲，迭代 Value = PWKD_BACKUP_FILE；
     * no-op 引用回调——所有权走 Entry.RefCount 显式计数）；
     * 身份仲裁域 = VolumeSerial+FileId（CopCheckFileIntegrality，
     * 删除重建哨兵 → 条目替换语义）。2026-10 备份全局化：进程聚合轴
     * （原 FbeBackupList）撤销，条目生命周期与进程解绑。 */
    WKD_HASH_MAP        HashMap;

    LIST_ENTRY          LruHead;        /* 全局 LRU（最旧在前） */
    EX_PUSH_LOCK        LruLock;

    WKD_LOOKASIDE       Lookaside;   /* WKD_BACKUP_FILE（2026-09-22 统一基建） */

    volatile LONG64     NextBackupId;

    volatile LONG       TotalBackupFiles;   /* 全局备份条目计数（2026-09-23 补回：
                                             * 重构撤销进程桶时删除，BackupFile.c
                                             * 仍以原子增减维护 ≈ HashMap 条目数） */

    FBE_CONFIG          Config;
    FBE_STATISTICS      Statistics;
} WKD_FS_FILEBACKUP_CONTEXT, *PWKD_FS_FILEBACKUP_CONTEXT;

typedef struct _WKD_FS_PRECREATE_CONTEXT {
    /* CompletionContext lookaside（2026-10 从 PostCreate 迁入：快递单由
     * PreCreate 开单，仓库随开单方走——分配/释放/防双释全套生命周期
     * 收归本模块，PostCreate 主回调仅消费。2026-09-22 统一基建
     * （Include\Common\Lookaside.h），depth=0 系统动态调优） */
    WKD_LOOKASIDE CompletionLookaside;

    struct {
        ULONG       BlockThreatScore;   /* 默认 75 */
        ULONG       AlertThreatScore;   /* 默认 50 */
    } Config;
    struct {
        volatile LONG TotalPreCreateCalls;
        volatile LONG OperationsScanned;
        volatile LONG OperationsBlocked;
        volatile LONG OperationsExcluded;
        volatile LONG AccessControlBlocks;
    } Statistics;
} WKD_FS_PRECREATE_CONTEXT, *PWKD_FS_PRECREATE_CONTEXT;

/* PreWrite：CoW 备份职责在 FBE（WkdFileSystemEngine.Fbe），本件只记流水线自身统计。 */
typedef struct _WKD_FS_PREWRITE_CONTEXT {
    struct {
        volatile LONG TotalPreWriteCalls;
        volatile LONG SelfProtectionBlocks;
        volatile LONG OperationsExcluded;
        volatile LONG BackupRequests;       /* FBE 备份受理计数 */
    } Statistics;
} WKD_FS_PREWRITE_CONTEXT, *PWKD_FS_PREWRITE_CONTEXT;

/* PreSetInfo：SetInformation 强信号阻断统计。 */
typedef struct _WKD_FS_PRESETINFO_CONTEXT {
    struct {
        volatile LONG TotalPreCreateCalls;
        volatile LONG DeleteOperations;
        volatile LONG RenameOperations;
        volatile LONG HardLinkOperations;
        volatile LONG OperationsBlocked;
    } Statistics;
} WKD_FS_PRESETINFO_CONTEXT, *PWKD_FS_PRESETINFO_CONTEXT;

/* ---------- FileScan：蜜罐 canary（原 FileScan.c g_FsCanaryConfig 迁入） ---------- */

#define WKD_FS_MAX_CANARY_PATHS   64

typedef struct _WKD_FS_CANARY {
    UNICODE_STRING  Paths[WKD_FS_MAX_CANARY_PATHS];
    LONG   Count;
    EX_PUSH_LOCK    Lock;
} WKD_FS_CANARY, *PWKD_FS_CANARY;

/* ---------- 核心对象：文件系统子系统引擎 ---------- */

typedef struct _WKD_FILESYSTEM_ENGINE {
    volatile ULONG  InitState;      /* 原 g_FsInitState：初始化记账位图 */
    EX_RUNDOWN_REF  RundownRef;

    WKD_FS_CANARY   Canary;     /* FileScan ①：蜜罐 canary 配置 */
    WKD_HASH_MAP    HoneypotMap; /* FileScan ①：蜜罐文件名表（原 FileScanner.c 全局 g_FsHoneypotMap 迁入引擎，不再单独设全局变量） */

    WKD_FS_PRECREATE_CONTEXT    PreCreate;
    WKD_FS_POSTCREATE_CONTEXT   PostCreate;
    WKD_FS_PREWRITE_CONTEXT     PreWrite;
    WKD_FS_POSTWRITEL_CONTEXT   PostWrite;
    WKD_FS_FILEBACKUP_CONTEXT   FileBackup;
    WKD_FS_PRESETINFO_CONTEXT   PreSetInfo;
    WKD_FS_PREACQUIRESECTION_CONTEXT    PreAcquireSection;

    WKD_UDC_STATE           Udc;    
} WKD_FILESYSTEM_ENGINE, *PWKD_FILESYSTEM_ENGINE;

extern WKD_FILESYSTEM_ENGINE WkdFileSystemEngine;    /* 定义于 FileSystem.c（编排器），目录内模块共享 */

/* ---------- 无状态三件套生命周期（2026-10 统一例程式初始化） ----------
 * 与有状态组件对齐为 XxxInitialize/XxxShutdown 例程形态，由编排器
 * FsInitializeFileSystemEngine ⑧段/FsCleanup 接线（WKD_FS_INIT_PC/PW/PSI 位图）。
 * 实现恒成功（无资源装配，仅门控 + Config 镜像）——NTSTATUS 形态为后期
 * 拓展（策略下发/运行时资源清单）预留统一调用面，调用面无需再改。 */

_IRQL_requires_max_(PASSIVE_LEVEL)
NTSTATUS
FspInitializePreCreateCallback(
    VOID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
FspShutdownPreCreateContext(
    VOID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
NTSTATUS
FspInitializePreWriteCallback(
    VOID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
FspShutdownPreWriteContext(
    VOID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
NTSTATUS
FspInitializePreSetInformationCallback(
    VOID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
FspShutdownPreSetInfoContext(
    VOID
    );

/* ============================================================================
 * 十、敏感系统文件表：生命周期——已撤销（2026-09-22）
 *    原生命周期（FspSensitiveTableInitialize/Shutdown）随敏感表迁入
 *    AccessControl\FileProtection.c 一张表统一托管而删除：播种并入
 *    AcInitializeProctectedPathAccessControl（编排器 ⓪，WKD_FS_INIT_PROTECT），
 *    释放随 WkdFpShutdown。判定/动态注册经 Exempts 公共门面
 *    （AcIsSensitiveSystemFile / CoAdd|AcUnregisterSensitiveSystemPath，
 *    公共头 Exempts.h），内部声明不再入本头。
 * ========================================================================== */

/* ============================================================================
 * 十一、蜜罐文件名表：生命周期（2026-10 HashMap 化）
 *    表实例随 2026-10 引擎聚合：WkdFileSystemEngine.HoneypotMap（原
 *    FileScanner.c 全局 g_FsHoneypotMap 迁入引擎，不再单独设全局变量，对齐
 *    Canary 嵌入模式）+ 播种/查询/动态管理（FspIsHoneypotFile /
 *    WkdFsAdd|RemoveHoneypotPath，声明见十二区 FileScan 能力模块），实现宿主
 *    于 FileSystem\FileScanner.c（模块尾专节）；FileSystem.c 编排器仅跨文件
 *    调用本分区两函数（Init ⓪''/FailRollback/FsCleanup），前置声明要求同十区。
 * ========================================================================== */

_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
FspInitializeHoneypotMonitor(
    VOID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
FspShutdownHoneypotMonitor(
    VOID
    );

/* ============================================================================
 * 十二、FileScan：静态/统计分析能力（蜜罐/速率/排除/熵/路径分析）
 *    2026-10 头文件分层重构：自公共头三区整体迁入（薄层仅消费
 *    ExtIsScannableExtension/ExtIsCodeBearingExtension，声明留公共头二区；
 *    其余 API 仅 FileSystem 目录内模块互调）。
 * ========================================================================== */

/* 池标签（对齐旧 Filter.h 定义，文件备份引擎等共用） */
#define WKD_FSF_POOL_TAG            'fSWK'  /* 通用文件系统分析缓冲 */

/* 生命周期（编排器 FsInitializeFileSystemEngine/FsCleanup 内调，PASSIVE_LEVEL） */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
FspInitializeScanner(
    VOID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
FspShutdownScanner(
    VOID
    );

/* 蜜罐 canary：精确路径无条件阻断（agent 下发的勒索诱饵路径） */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
WkdFsAddCanaryPath(
    _In_ PCUNICODE_STRING Path
    );

_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
BOOLEAN
FspIsCanaryFile(
    _In_ PCUNICODE_STRING FilePath
    );

/* 蜜罐文件名判定（HashMap 精确匹配：FinalComponent 小写命中；表未初始化
 * 恒 FALSE。PASSIVE_LEVEL —— 查询经 CoDowncaseUnicodeString 归一化 + HashMap
 * 精确查找，对齐敏感表契约；PreCreate/PreWrite/PostWrite 调用点均 PASSIVE） */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
BOOLEAN
FspIsHoneypotFile(
    _In_ PCUNICODE_STRING FileName
    );

/* 双扩展诱饵检测（T1036.005 Masquerading）：最终扩展可执行/脚本（注册表
 * ExtIsExecutableExtension，内部剥前导点）+ 隐藏扩展 ∈ 诱饵伪装集合（注册表
 * WkdExtAttrDisguiseHidden）。纯逆序单遍扫描：域尾逆序定位文件名域（最后
 * '\' 后一位），再逆序取最后两个 '.'，倒数第二点～最后点之间为隐藏扩展
 * （修复旧正向 firstDot 方案多段点文件误取）。Extension 须以 '.' 开头
 * （调用方已持有最终扩展，避免二次定位；PostWrite 侧自提取后调用）。
 * PASSIVE_LEVEL。原 PostWrite.c WkdPwcpCheckDoubleExtension 独立实现
 * 语义逐行重叠，2026-10 已删除收敛到本函数。 */
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
BOOLEAN
FspDetectDoubleExtension(
    _In_ PCUNICODE_STRING FilePath,
    _In_ PCUNICODE_STRING Extension
    );

/* 蜜罐表：动态插入/移除（agent 下发自定义蜜罐文件名，弥补精确匹配对改名
 * 变体（passwords.txt.lock）的收窄面——变体名可另行注册）。
 * 约束：FileName 必须为纯文件名（不含路径分隔符 '\'）。 */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
WkdFsAddHoneypotPath(
    _In_ PCUNICODE_STRING FileName
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
BOOLEAN
WkdFsRemoveHoneypotPath(
    _In_ PCUNICODE_STRING FileName
    );

/* 敏感系统文件域已迁（2026-09-22 一张表两裁决域）：判定 FspIsSensitiveSystemFile
 * → Exempts 公共门面 AcIsSensitiveSystemFile；动态注册 WkdFsAdd|RemoveSensitiveSystemPath
 * → CoAdd|AcUnregisterSensitiveSystemPath（公共头 Exempts.h；位域统一为 WKD_FP_*，
 * 敏感域自动附加 WKD_FP_FLAG_SENSITIVE，双向过滤保行为契约）。 */

/* EDR 自保护阻断（T1562.001）已迁往 AccessControl\FileProtection.c（2026-10 头
 * 收口：公共入口经 Include\AccessControl.h，内部裁决 AcpShouldBlockFileAccessInternal
 * 经 AccessControl\AccessControlInternal.h），本头不再声明。 */

/* 硬链接目标是否为敏感路径（T1003.003） */
_IRQL_requires_max_(PASSIVE_LEVEL)
BOOLEAN
FspIsHardlinkSensitivePath(
    _In_ PCUNICODE_STRING FileName
    );

/* 卷影副本路径判定（\System Volume Information\ 或 @GMT-，T1490）
 * 仅 PASSIVE_LEVEL：FsRtlIsNameInExpression 文档 IRQL 要求；低资源下可能
 * raise STATUS_NO_MEMORY，实现内 __try 兜底（异常 fail-open 返回 FALSE）。 */
_IRQL_requires_(PASSIVE_LEVEL)
BOOLEAN
FspIsVolumeShadowCopyPath(
    _In_ PCUNICODE_STRING Path
    );

/* SetInformation 辅助：从用户缓冲安全提取 Rename/Link 目标路径（Ex 变体布局修正），
 * 调用者负责 ExFreePoolWithTag(NewFileName->Buffer, WKD_FSF_POOL_TAG)。 */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
FspGetRenameDestination(
    _In_ const PFLT_CALLBACK_DATA Data,
    _Out_ PUNICODE_STRING NewFileName
    );

/* 真实删除判定（FSC-3）：FileDispositionInformation 需 DeleteFile=TRUE，
 * 忽略 undete 清除标记操作，防污染勒索统计。 */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
BOOLEAN
FspCheckConfirmedDeletion(
    _In_ const PFLT_CALLBACK_DATA Data
    );

/* 写缓冲区熵（Q16 输出，供 agent 高熵加密检测分支）：内部经统一核心
 * CoCalculateEntropy + WkdEntropyX1000ToQ16（2026-09 收敛，原
 * WkdFsCalculateEntropyX100 / WkdFsEntropyToQ16 删除） */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
FspSampleWriteEntropy(
    _In_ const PFLT_CALLBACK_DATA Data,
    _Out_ PULONG Entropy
    );

/* 勒索窗口计数：1s 窗口 Write/Rename/Delete 速率，返回是否超阈值（RAPID_RATE）。
 * 载体为 WKD_PROCESS.FileContext（2026-09-22 自静态槽表两段收敛：写计数与
 * PostWrite PWC 评分域合并单计数器，窗口起点共享；进程表未收录/Ensure
 * 失败 fail-open 返回 FALSE）；实现在 FileScanner.c。 */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
FspTrackFileOperation(
    _In_ HANDLE ProcessId,
    _In_ ULONG OpType                /* WKD_FLT_OP_*（NotificationManager.h） */
    );

/* 综合路径分析（B2）：返回威胁分（0-100），Flags 输出供薄层补充评分。
 * 以下两个标志供 FsPreAcquireSectionNotifyCallback 预映射为 PAS_MAP_FLAG_* 使用 */
#define WKD_FS_PATH_ADS            0x00000001
#define WKD_FS_PATH_TEMP           0x00000004

_IRQL_requires_max_(PASSIVE_LEVEL)
ULONG
FspAnalyzeFilePath(
    _In_ PFLT_FILE_NAME_INFORMATION NameInformation,
    _Out_ PULONG Flags
    );

/* ============================================================================
 * 十三、NamedPipeMonitor：命名管道 C2/横向移动监控
 *    2026-10 头文件分层重构：薄层消费面（管道名长度上限、威胁等级/管道分类
 *    枚举、分类/阻断/统计 Note 系列 API）声明留公共头三区；本分区为
 *    FileSystem 目录内独享的初始化/关闭/统计查询与状态机常量。
 * ========================================================================== */

#define WKD_NPM_POOL_TAG               'mNWK'  /* WkNm */

#define WKD_NPM_RATE_LIMIT_WINDOW_MS   1000
#define WKD_NPM_RATE_LIMIT_MAX_CREATES 50
#define WKD_NPM_BOOT_PHASE_MS          120000  /* boot 期跳过窗口（ShadowFsIsBootPhase） */

#define WKD_NPM_STATE_UNINITIALIZED    0
#define WKD_NPM_STATE_INITIALIZING     1
#define WKD_NPM_STATE_READY            2

/* 系统管道验证结果（NpmSysPipe_*） */
typedef enum _WKD_NPM_SYS_PIPE_RESULT {
    WkdNpmSysPipe_NotSystem = 0,
    WkdNpmSysPipe_Validated = 1,
    WkdNpmSysPipe_Spoofed   = 2
} WKD_NPM_SYS_PIPE_RESULT, *PWKD_NPM_SYS_PIPE_RESULT;

/* 统计结构（NPM_STATISTICS 10 计数器） */
typedef struct _WKD_NPM_STATISTICS {
    volatile LONG64 TotalPipesCreated;
    volatile LONG64 TotalPipesConnected;        /* 连接检测未接入（死代码字段），恒 0 */
    volatile LONG64 TotalPipesBlocked;
    volatile LONG64 SuspiciousPipesDetected;
    volatile LONG64 C2PipesDetected;
    volatile LONG64 HighEntropyPipesDetected;
    volatile LONG64 CrossProcessConnections;    /* 连接检测未接入（死代码字段），恒 0 */
    volatile LONG64 SpoofedSystemPipes;
    volatile LONG64 EventsQueued;
    volatile LONG64 EventsDropped;
} WKD_NPM_STATISTICS, *PWKD_NPM_STATISTICS;

_IRQL_requires_max_(PASSIVE_LEVEL)
NTSTATUS
WkdNpmInitialize(
    VOID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
WkdNpmShutdown(
    VOID
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdNpmGetStatistics(
    _Out_ PWKD_NPM_STATISTICS Statistics
    );

/* ============================================================================
 * 十四、PostCreate：PostCreate verdict 缓存模块
 *    2026-10 头文件分层重构：薄层消费面（STREAM/HANDLE 上下文类型与注册
 *    标签、verdict 缓存命中查询、主回调声明）留公共头四区；本分区为
 *    FileSystem 目录内独享的 completion 传递、修改跟踪、统计与生命周期。
 * ========================================================================== */

#define WKD_POC_POOL_TAG                'cCPW'  /* WPcC - PostCreate Context */

#define WKD_COMPLETION_SIGNATURE      'pCcP'
#define FLT_STREAM_CONTEXT_SIGNATURE  'tXcS'
#define WKD_POC_HANDLE_CONTEXT_SIGNATURE  'tXcH'

#define WKD_SECURITY_COOKIE_SEED     0xDEADBEEFCAFEBABEULL

#define WKD_POC_COMPLETION_LOOKASIDE_DEPTH 64
#define WKD_POC_HANDLE_LOOKASIDE_DEPTH     256

#define WKD_POC_LOG_RATE_LIMIT_PER_SEC  50
#define WKD_POC_ONE_SECOND_100NS        10000000LL

/*++
 * WKD_COMPLETION_CONTEXT
 *   PreCreate → PostCreate verdict 传递（lookaside 分配 + 所有权防双释）。
 *--*/
typedef struct _WKD_COMPLETION_CONTEXT {
    ULONG Signature;                 /* WKD_COMPLETION_SIGNATURE */
    ULONG64 SecurityCookie;          /* 地址混合防伪 cookie */
    volatile LONG OwnershipToken;    /* 1 = owned */

    BOOLEAN WasScanned;              /* 已实际扫描 */
    BOOLEAN ScanResult;              /* TRUE = clean */
    UINT8 ThreatScore;               /* 0-100 */
    UINT8 Reserved1;

    LARGE_INTEGER PreCreateTime;
} WKD_COMPLETION_CONTEXT, *PWKD_COMPLETION_CONTEXT;

FORCEINLINE
_Must_inspect_result_
ULONG64
FspComputeSecurityCookie(
    _In_ PVOID ContextAddress
    )
{
    ULONG64 address = (ULONG64)(ULONG_PTR)ContextAddress;
    ULONG64 cookie = address ^ WKD_SECURITY_COOKIE_SEED;
    cookie = (cookie >> 17) | (cookie << 47);
    cookie ^= (address << 13);
    cookie ^= WKD_SECURITY_COOKIE_SEED;
    return cookie;
}

FORCEINLINE
_Must_inspect_result_
BOOLEAN
FsCheckStreamContextValidity(
    _In_ const PWKD_STREAM_CONTEXT Context
    )
{
    if (!Context || Context->Signature != FLT_STREAM_CONTEXT_SIGNATURE) {
        return FALSE;
    } 
    return (Context->SecurityCookie == FspComputeSecurityCookie(Context));
}

FORCEINLINE
BOOLEAN
WkdPocIsValidHandleContext(
    _In_opt_ PWKD_POC_HANDLE_CONTEXT Context
    )
{
    if (Context == NULL || Context->Signature != WKD_POC_HANDLE_CONTEXT_SIGNATURE) {
        return FALSE;
    }
    return (Context->SecurityCookie == FspComputeSecurityCookie(Context));
}

_Must_inspect_result_
FORCEINLINE BOOLEAN
WkdPocIsValidCompletionContext(
    _In_ PWKD_COMPLETION_CONTEXT Context
    )
{
    if (!Context || Context->Signature != WKD_COMPLETION_SIGNATURE) {
        return FALSE;
    }
    return (Context->SecurityCookie == FspComputeSecurityCookie(Context));
}

/*++
 * WkdPocNeedsRescan
 *   verdict 是否失效（PocNeedsRescan：未扫/已修改 → 需重扫）。
 *--*/
FORCEINLINE
BOOLEAN
WkdPocNeedsRescan(
    _In_opt_ PWKD_STREAM_CONTEXT Context
    )
{
    if (Context == NULL) {
        return TRUE;
    }
    if (!Context->Scanned) {
        return TRUE;
    }
    if (Context->Dirty) {
        return TRUE;
    }
    return FALSE;
}

/* 初始化 / 关闭（PASSIVE_LEVEL，编排器 FsInitializeFileSystemEngine/FsCleanup 接线） */
_IRQL_requires_max_(PASSIVE_LEVEL)
NTSTATUS
FspInitializePostCreateCallback(
    VOID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
WkdPocShutdown(
    VOID
    );

/* CompletionContext 分配/释放（能力模块 FsPreCreateNotifyCallback 分配；防双释） */
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS
FspAllocateCompletionContext(
    _Out_ PWKD_COMPLETION_CONTEXT* OutContext
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdPocFreeCompletionContext(
    _Inout_ PWKD_COMPLETION_CONTEXT* Context
    );

/* 修改跟踪（薄层 FspPreWrite/FsPreSetInformationNotifyCallback 调用，内部取/验/改/放） */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
NTSTATUS
FspMarkFileModified(
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    );

_IRQL_requires_max_(APC_LEVEL)
VOID
WkdPocInvalidateFileVerdict(
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    );

/* 统计（原子读；精简版，PocGetStatistics/PocGetErrorStatistics） */
_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
WkdPocGetStatistics(
    _Out_opt_ PULONG TotalPostCreates,
    _Out_opt_ PULONG ContextsCreated,
    _Out_opt_ PULONG ContextsReused,
    _Out_opt_ PULONG ContextsFailed
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
WkdPocGetErrorStatistics(
    _Out_opt_ PULONG SignatureMismatches,
    _Out_opt_ PULONG InvalidContexts,
    _Out_opt_ PULONG DoubleFreeAttempts
    );

_IRQL_requires_max_(APC_LEVEL)
VOID
WkdPocResetStatistics(
    VOID
    );


/* ADS检测（备用数据流，T1564.004 - NTFS File Attributes）：驱动器冒号（位置 2）后再现冒号 */
_Must_inspect_result_
FORCEINLINE BOOLEAN
FspDetectAlternateDataStream(
    _In_ PCUNICODE_STRING Stream
)
{
    return CoCheckUnicodeStringValidity(Stream);
}

#endif /* _WC_FILESYSTEM_INTERNAL_H_ */