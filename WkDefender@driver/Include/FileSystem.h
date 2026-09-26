/**************************************************/
/*                                                    */
/*  WkDefender 文件系统子系统——对外公共头             */
/*                                                    */
/*  【唯一对外入口】FileSystem 目录之外的内核模块        */
/*  （薄层 Callbacks\FileSystemNotification、          */
/*   WkdEntry、AlpcService、ProcessNotification 等）    */
/*  一律只允许包含本头，禁止直接包含                   */
/*  FileSystem\FileSystemInternal.h（内部私有头）。     */
/*                                                    */
/*  架构分层：                                         */
/*    Include\FileSystem.h                 对外公共头   */
/*    FileSystem\FileSystemInternal.h      内部私有头   */
/*    FileSystem\FileSystem.c              编排器      */
/*    FileSystem\*.c                       分析能力模块 */
/*    Callbacks\FileSystemNotification.{c,h} 薄层      */
/*                                                    */
/*  对外能力：                                         */
/*    - 生命周期：FsInitializeFileSystemEngine / FsCleanup             */
/*    - 备份服务：FsBackupRollbackProcess / FbeHasBackups             */
/*    - 薄层机制导出：CbRegisterFileSystemFilter /               */
/*      FsUnregisterFilter / FsSendYaraScanRequest /   */
/*      ExtIsScannableExtension / ExtIsCodeBearingExtension / */
/*      WkdFileSystemFilter / WkdFspIsBootPhase         */
/*    - 薄层回调壳消费的能力模块 API：                  */
/*      NamedPipeMonitor 分类面 / PostCreate 上下文体  */
/*      系 / UDC 卷策略钩子 / 六个 Pre/Post 主回调      */
/*                                                    */
/*  【2026-10 头文件分层重构】能力模块内部 API          */
/*  （FileScan/Pfcp/FBE/NPM 内部接口/POC 内部接口/     */
/*   Pas/PWC/UDC 内部接口/FspIsBackupDirectory）已迁入   */
/*  FileSystem\FileSystemInternal.h；本头仅保留         */
/*  FileSystem 目录外模块（薄层/编排/ALPC/进程回调）    */
/*  实际消费的声明面。                                 */
/*                                                    */
/*  Copyright (c) 2026 WkDefender                      */
/**************************************************/

#ifndef _WC_INCLUDE_FILESYSTEM_H_
#define _WC_INCLUDE_FILESYSTEM_H_

/* WKD_FILE_CONTEXT 前向 typedef（完整定义于 Process\ProcessMonitor.h）：公共头
 * 最小依赖原则——不引入 Process 域私有依赖链（FspTrackFile 等
 * FileSystemInternal.h 接口输入类型，2026-10 唯一文件链服务收编）。
 * 指针类型前向声明与完整 typedef 的
 * 类型相同，同编译单元重复合法（对齐 ProcessAccessProtection.h 先例）。
 * PWKD_PROCESS 同款前向（2026-10：FsCreateWkdFileContextLazy 声明随实现在
 * 公共头收口，勿再引 Process 域依赖链）。 */
typedef struct _WKD_FILE_CONTEXT *PWKD_FILE_CONTEXT;
typedef struct _WKD_PROCESS *PWKD_PROCESS;

#include <ntifs.h>
#include <ntddk.h>
#include <fltkernel.h>
/* 注意：本头先展开 ntifs.h 再展开 ntddk.h（wdm.h）。wdm.h 在 _NTIFS_INCLUDED_
 * 已定义时以 _KPROCESS/_KTHREAD 兼容基类型定义 PEPROCESS/PETHREAD；反之
 * ntifs.h 后展开则 PEPROCESS/PETHREAD 基类型不同 → C2371 重定义（2026-10
 * 实测：FileSystemInternal.h 原 ntddk→ntifs 倒序连锁炸 12 个编译单元）。 */

#include "../../WkDefender@agent/Common/YaraProtocol.h"  /* WKD_YARA_SCAN_VERDICT（薄层 YARA 端口） */
#include "Exempts.h"   /* WKD_EXTENSION_TYPE（FileClass 字段统一复用 Exempts 域扩展名注册表分类） */

/* ============================================================================
 * 一、外部服务与生命周期（编排器 FileSystem\FileSystem.c 实现）
 * ========================================================================== */

/* 回滚结果枚举（对齐 FileBackupEngine.h 原文，供 ALPC 服务消费方使用） */
typedef enum _FBE_ROLLBACK_RESULT {
    FbeRollback_Success = 0,
    FbeRollback_PartialSuccess,     /* 部分文件已恢复 */
    FbeRollback_NoBackupsFound,
    FbeRollback_IOError,
    FbeRollback_ShuttingDown,
    FbeRollback_InvalidProcess
} FBE_ROLLBACK_RESULT, *PFBE_ROLLBACK_RESULT;

/*++
 * FsInitializeFileSystemEngine
 *   文件系统子系统统一初始化（编排器入口）：
 *     FileScan（蜜罐/速率/排除/进程退出回调）→ UDC → Pfcp → PostCreate
 *     → PostWrite → 薄层注册（CbRegisterFileSystemFilter：minifilter + YARA 端口
 *     + StartFiltering）→ FspInitializePreAcquireSectionCallback（StartFiltering 后）→ FBE → NPM。
 *   失败非致命：各模块能力降级门控，不阻断驱动加载主流程。
 *--*/
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
FsInitializeFileSystemEngine(
    _In_ const PDRIVER_OBJECT DriverObject
    );

/*++
 * FsCleanup
 *   文件系统子系统统一卸载（编排器入口），按初始化逆序清理：
 *     NPM → FBE → Pas → PostWrite → PostCreate → Pfcp → UDC → FileScan
 *     → 薄层反注册（FsUnregisterFilter：关 YARA 端口 + FltUnregisterFilter）。
 *--*/
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
FsCleanup(
    _In_ PDRIVER_OBJECT DriverObject
    );

/*++
 * FsBackupRollbackProcess
 *   按进程回滚勒索 CoW 备份（封装 FbeRollbackProcess，语义）。
 *   供 ALPC SERVICE_ROLLBACK 调用。
 *--*/
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
FBE_ROLLBACK_RESULT
FsBackupRollbackProcess(
    _In_ HANDLE ProcessId,
    _Out_opt_ PULONG FilesRestored
    );

/*++
 * FsCreateWkdFileContextLazy（2026-10 声明随实现在公共头收口：
 * 原 ProcessMonitor.h 声明撤销，调用方统一经本公共头）
 *   取得（或首次惰性挂载）进程文件行为上下文——快路径无副作用原子读，
 *   慢路径 NON_PAGED 分配 + CAS 单向发布（输家取赢家）。返回 NULL 仅
 *   内存失败（fail-open：调用方跳过聚合，不阻塞 IO）。挂载方持
 *   WkdProcess 引用（Lookup +1 契约内），FileContext 生命周期随
 *   PspDestroyProcess → WkdDestroyFileContext 统一回收。
 *   调用域：PostWrite 写聚合 / FileScanner 速率计数 / FBE 备份聚合。
 *--*/
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
FsCreateWkdFileContextLazy(
    _Inout_ PWKD_PROCESS WkdProcess,
    _Out_opt_ PWKD_FILE_CONTEXT* WkdFileContext
    );

/* ============================================================================
 * 卷映射服务（FileSystem\VolumeManager.c 实现，2026-09-23 新增 / 对象化）
 *   卷设备 ↔ DOS 盘符映射单一事实源：全局单实例对象 WKD_VOLUME_MANAGER
 *   （rundown 生命周期 + 推锁读写分离 + A-Z 偏移映射表），初始化期主动构建，
 *   运行期正查/反查零符号链接查询。
 *   对外入口（Lookup/Add）持有 rundown（卸载排空后拒入 → fail-open）。
 *   命名沿袭迁移源（原 Common\FileUtils.c static 家族；盘符枚举逻辑自
 *   CoNormalizeDosPath 热路径迁出，DriverEntry 早期显式初始化，独立于
 *   FsInitializeFileSystemEngine）。
 *   消费方：Common\FileUtils.c CoNormalizeDosPath（正查 NT名→DOS名）。
 * ========================================================================== */

/*++
 * FsInitializeVolumeDeviceDosNameCache
 *   卷设备→DOS 路径映射主动构建（DriverEntry 早期调用，先于访问控制引擎
 *   播种；独立于 FS 子系统编排初始化）。恒成功（个别盘符枚举失败 = 无映射，
 *   静默跳过）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
FsInitializeVolumeDeviceDosNameCache(
    VOID
    );

/*++
 * FsLookupVolumeDosDeviceName
 *   正查：NT 设备名 → DOS 盘符名（零拷贝视图，指向缓存内嵌缓冲，
 *   缓存生命周期 = 驱动寿命，调用方不得释放）。
 *   持有 rundown + 推锁读锁（ExAcquirePushLockShared），多线程可并发；
 *   卸载排空后拒入（STATUS_DELETE_PENDING，fail-open）。
 *   使用约定：调用方必须以 NT_SUCCESS(status) 判定命中——勿将 NTSTATUS
 *   当布尔用（STATUS_SUCCESS == 0）。
 *--*/
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
NTSTATUS
FsLookupVolumeDosDeviceName(
    _In_ PCUNICODE_STRING NtDeviceName,
    _Out_ PCUNICODE_STRING* DosDeviceName
    );

/*++
 * FsLookupVolumeNtDeviceName
 *   反查：DOS 盘符名 → NT 卷设备名（与正查 FsLookupVolumeDosDeviceName
 *   成对）。A-Z 偏移定位 O(1)、纯内存查表、零符号链接查询——替代原
 *   AccessControl 播种期 FppDosPathToNtPath 的实时解析（2026-09-23）。
 *   输出零拷贝视图（指向缓存条目 'vdcn' 堆缓冲，驱动寿命），调用方不得
 *   释放；容错小写盘符（"x:" 亦接受）。
 *   持有 rundown + 推锁读锁（ExAcquirePushLockShared），多线程可并发；
 *   卸载排空后拒入（STATUS_DELETE_PENDING，fail-open）。
 *   使用约定：调用方必须以 NT_SUCCESS(status) 判定命中——勿将 NTSTATUS
 *   当布尔用（STATUS_SUCCESS == 0）。
 *   消费方：AccessControl\FileProtection.c AcpSeedBackupDirectories
 *   （播种备份目录时探测网络重定向卷 \Device\Mup / \Device\LanmanRedirector）。
 *--*/
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
NTSTATUS
FsLookupVolumeNtDeviceName(
    _In_ PCUNICODE_STRING DosDeviceName,
    _Out_ PCUNICODE_STRING* NtDeviceName
    );

/*++
 * FsRegisterVolumeDeviceDosNameCache
 *   写入/更新卷映射（A-Z 偏移定位 O(1)，DosDeviceName 必须为 "X:" 形态）。
 *   持有 rundown + 推锁写锁（ExAcquirePushLockExclusive）；运行期通常
 *   不出现（初始化构建 + 动态卷变更）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
FsRegisterVolumeDeviceDosNameCache(
    _In_ PCUNICODE_STRING NtDeviceName,
    _In_ PCUNICODE_STRING DosDeviceName
    );

/*++
 * FsCleanupVolumeDosNameCache
 *   卷映射管理器统一卸载（FsCleanup 逆序清理末段调用）：等待在途持有者
 *   退出并排空 rundown，此后对外入口拒入（fail-open）。幂等。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
VOID
FsCleanupVolumeDosNameCache(
    VOID
    );

/* ============================================================================
 * 二、薄层机制导出（实现于 Callbacks\FileSystemNotification.c）
 * ========================================================================== */

/* YARA FLT 通信端口内存标签（对齐原 Filter.h WKD_YARA_PORT_TAG） */
#define WKD_YARA_PORT_TAG   'pYWK'

/* 文件事件标志（事件上送层语义，对齐 agent DEF_FILE_FLAG_* 位）。
 * 【迁移 2026-10】自薄层上移公共头：薄层 FspSendFileEvent/PreWrite/PreCreate
 * 与能力模块 PreSetInformation（FsPreSetInformationNotifyCallback SHADOW_DELETE/RAPID_RATE）
 * 共用，薄层不再独立定义。 */
#define WKD_FS_FILE_FLAG_CANARY         0x00000001  /* 蜜罐 canary 文件命中（agent bit0） */
#define WKD_FS_FILE_FLAG_RAPID_RATE     0x00000002  /* 1s 窗口速率超阈值 → 高优先级 */
#define WKD_FS_FILE_FLAG_SHADOW_DELETE  0x00000004  /* 卷影副本删除（T1490） */
#define WKD_FS_FILE_FLAG_CREATE         0x00000008  /* 新文件创建 → WkdMessage_FileCreate */
#define WKD_FS_FILE_FLAG_SENSITIVE_WRITE 0x00000010 /* 敏感系统文件/卷影副本 写（T1003/T1490 变体，2026-10） */
#define WKD_FS_FILE_FLAG_CLIPBOARD     0x00000020 /* 剪贴板倾倒快速 temp 写入命中（T1115，2026-10 接线） */

/*++
 * FspSendFileEvent
 *   文件操作事件上送（Write/Rename/Delete/Truncate/HardLink/Attribute）到 agent，
 *   供勒索行为检测与因果图消费。实现在薄层 Callbacks\FileSystemNotification.c
 *   （去 static 导出）；PreWrite/PreCreate/PreSetInformation（能力模块）共用。
 *   OperationType 值对齐 WKD_FLT_OP_*（NotificationManager.h）。
 *--*/
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
FspSendFileEvent(
    _In_ ULONG OperationType,
    _In_ PCUNICODE_STRING FilePath,
    _In_ ULONG FileSize,
    _In_ ULONG FileEntropy,
    _In_ ULONG Flags,
    _In_ LONGLONG WriteOffset,
    _In_ ULONG BytesWritten,
    _In_ ULONG64 FileId
    );

/*++
 * CbRegisterFileSystemFilter
 *   薄层注册：minifilter 注册 + 创建 YARA 专用 FLT 端口 + StartFiltering。
 *   纯注册职责：分析能力模块初始化统一由编排器 FsInitializeFileSystemEngine 负责
 *   （2026-09-13 整合）。StartFiltering 后由编排器接续 FspInitializePreAcquireSectionCallback
 *   （回调经 IsActive 门控安全跳过初始化窗口）。
 *--*/
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
CbRegisterFileSystemFilter(
    _In_ PDRIVER_OBJECT DriverObject
    );

/*++
 * FsUnregisterFilter
 *   薄层反注册：关闭 YARA 端口 + FltUnregisterFilter。
 *   纯反注册职责：能力模块逆序清理由编排器 FsCleanup 负责。
 *--*/
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
FsUnregisterFilter(
    _In_ PDRIVER_OBJECT DriverObject
    );

/*++
 * FsSendYaraScanRequest
 *   同步阻塞式 YARA 扫描请求（fail-open）。
 *   必须在 PASSIVE_LEVEL 调用；仅 PreCreate/PreCleanup 等 PASSIVE 回调使用。
 *--*/
_IRQL_requires_max_(PASSIVE_LEVEL)
WKD_YARA_SCAN_VERDICT
FsSendYaraScanRequest(
    _In_ PUNICODE_STRING FilePath,
    _In_ ULONG ProcessId
    );

/*++
 * WkdFileSystemFilter
 *   minifilter 句柄全局变量（FltRegisterFilter 成功注册后有效；登录后直到
 *   FltUnregisterFilter 前保持非 NULL）。FileBackupEngine FltCreateFile /
 *   PostCreate FltAllocateContext 直接依赖。定义于
 *   Callbacks\FileSystemNotification.c。
 *--*/
extern PFLT_FILTER WkdFileSystemFilter;

/*++
 * WkdFspIsBootPhase
 *   一次性锁死的 boot 窗口判断（驱动加载后 120s）。导出供 PostCreate
 *   模块（FsPostCreateNotifyCallback boot 防御）与薄层各回调共用。
 *--*/
_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
WkdFspIsBootPhase(
    VOID
    );

/* ============================================================================
 * 三、NamedPipeMonitor：薄层消费面（薄层 CbpPreCreateNotifyCallbackPipe 调用）
 *    [2026-10 头重构] 初始化/关闭/统计查询/状态机常量迁
 *    FileSystem\FileSystemInternal.h 十三区；本区仅保留薄层消费的分类
 *    API 与类型（WkdNpmClassToThreatLevel 返回类型依赖 THREAT_LEVEL）。
 * ========================================================================== */

/* 管道名最大长度（薄层栈缓冲 WKD_NPM_MAX_PIPE_NAME_CCH） */
#define WKD_NPM_MAX_PIPE_NAME_CCH      256

/* 威胁等级（NpmThreat_*） */
typedef enum _WKD_NPM_THREAT_LEVEL {
    WkdNpmThreat_None      = 0,
    WkdNpmThreat_Low       = 25,
    WkdNpmThreat_Medium    = 50,
    WkdNpmThreat_High      = 75,
    WkdNpmThreat_Critical  = 100
} WKD_NPM_THREAT_LEVEL, *PWKD_NPM_THREAT_LEVEL;

/* 管道分类（NpmClass_* 11 类） */
typedef enum _WKD_NPM_PIPE_CLASS {
    WkdNpmClass_Unknown         = 0,
    WkdNpmClass_System,                 /* Windows 系统管道（lsass 等） */
    WkdNpmClass_KnownApplication,       /* 已知合法应用管道 */
    WkdNpmClass_C2_CobaltStrike,        /* CobaltStrike beacon 模式 */
    WkdNpmClass_C2_Meterpreter,         /* Meterpreter 管道模式 */
    WkdNpmClass_C2_PsExec,              /* PsExec 服务管道 */
    WkdNpmClass_C2_Impacket,            /* Impacket/WMIExec 管道 */
    WkdNpmClass_C2_Generic,             /* 通用 C2 模式 */
    WkdNpmClass_HighEntropy,            /* 可疑随机化名 */
    WkdNpmClass_Suspicious,             /* 其他可疑模式 */
    WkdNpmClass_SpoofedSystem           /* 系统管道名被非预期进程创建（T1036） */
} WKD_NPM_PIPE_CLASS, *PWKD_NPM_PIPE_CLASS;

_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
WkdNpmIsActive(
    VOID
    );

/*++
 * WkdNpmPreCreateNamedPipe
 *   命名管道创建分析（纯分类引擎，供 minifilter 回调调用）。
 *   内部编排：系统管道验证（限速豁免）→ 速率限制 → C2 模式/熵分类，
 *   并同步累计统计计数。不执行阻断/上送（接入层职责）。
 *
 * Arguments:
 *   PipeName        - 管道名（去除 \Device\NamedPipe\ 前缀后的最终组件）。
 *   NameLengthBytes - 管道名字节长（不含 NUL）。
 *   CreatorImageName- 创建者进程映像名（PsGetProcessImageFileName，ANSI）。
 *   OutThreatScore  - 输出威胁分 [0,100]。
 *
 * Return Value:
 *   WKD_NPM_PIPE_CLASS 分类；Unknown/System 表示无害。
 *--*/
_IRQL_requires_max_(PASSIVE_LEVEL)
WKD_NPM_PIPE_CLASS
WkdNpmPreCreateNamedPipe(
    _In_ PCWSTR PipeName,
    _In_ USHORT NameLengthBytes,
    _In_z_ PCSTR CreatorImageName,
    _Out_ PULONG OutThreatScore
    );

/*++
 * WkdNpmIsBlockworthy
 *   阻断判定：系统管道冒充无条件；C2 类管道威胁分 >= 90（对齐 SS）。
 *
 * Return Value:
 *   TRUE 应阻断 / FALSE 仅上报。
 *--*/
_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
WkdNpmIsBlockworthy(
    _In_ WKD_NPM_PIPE_CLASS Classification,
    _In_ ULONG ThreatScore
    );

/*++
 * WkdNpmClassToThreatLevel
 *   分类+威胁分 → 威胁等级（分级：>=90 Critical / >=70 High /
 *   >=50 Medium / >=25 Low）。
 *--*/
_IRQL_requires_max_(DISPATCH_LEVEL)
WKD_NPM_THREAT_LEVEL
WkdNpmClassToThreatLevel(
    _In_ WKD_NPM_PIPE_CLASS Classification,
    _In_ ULONG ThreatScore
    );

/*++
 * WkdNpmNoteBlocked
 *   接入层执行阻断后调用，累计 TotalPipesBlocked 统计。
 *--*/
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdNpmNoteBlocked(
    VOID
    );

/*++
 * WkdNpmNoteEventQueued / WkdNpmNoteEventDropped
 *   接入层上送命名管道事件成功/失败时调用，NpmQueueEvent 的
 *   EventsQueued / EventsDropped 统计语义（wkd 事件队列由 NotificationManager
 *   承载，此处只累计命名管道模块自身视角的入队/丢弃计数）。
 *--*/
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdNpmNoteEventQueued(
    VOID
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdNpmNoteEventDropped(
    VOID
    );

/* ============================================================================
 * 四、PostCreate：薄层消费面（上下文注册 + verdict 缓存命中 + 主回调）
 *    [2026-10 头重构] Completion 传递/修改跟踪/统计/生命周期迁
 *    FileSystem\FileSystemInternal.h 十四区；本区保留薄层 FLT 上下文注册
 *    依赖的类型/标签（WKD_STREAM_CONTEXT 结构内嵌字段依赖其自有枚举
 *    与长度宏，一并保留）与 WkdPocHasFreshVerdict/FsPostCreateNotifyCallback。
 * ========================================================================== */

/* FLT 上下文注册标签（FltAllocateContext 池标签，对齐 WKD_POC_POOL_TAG 风格） */
#define WKD_STREAM_CONTEXT_TAG      'cSPW'  /* WPcS - Stream Context */
#define WKD_POC_HANDLE_CONTEXT_TAG      'cHPW'  /* WPcH - Handle Context */

#define WKD_POC_MAX_CACHED_NAME         256
#define WKD_POC_MAX_CACHED_EXTENSION    32

typedef enum _WKD_POC_TRACKING_FLAGS {
    WkdPocTrackingNone        = 0x00000000,
    WkdPocTrackingScanned     = 0x00000001,  /* 已扫描 */
    WkdPocTrackingCached      = 0x00000002,  /* verdict 已缓存 */
    WkdPocTrackingModified    = 0x00000004,  /* 已修改 */
    WkdPocTrackingAds         = 0x00000080,  /* 含备用数据流 */
    WkdPocTrackingEncrypted   = 0x00000100,  /* EFS 加密 */
    WkdPocTrackingCompressed  = 0x00000200,
    WkdPocTrackingSparse      = 0x00000400,
    WkdPocTrackingHidden      = 0x00000800,
    WkdPocTrackingSystem      = 0x00001000,
    WkdPocTrackingReadOnly    = 0x00002000,
    WkdPocTrackingTemporary   = 0x00004000,
    WkdPocTrackingNetwork     = 0x00008000,  /* 网络卷 */
    WkdPocTrackingRemovable   = 0x00010000,  /* 可移除卷 */
} WKD_POC_TRACKING_FLAGS;

/*++
 * WKD_STREAM_CONTEXT
 *   挂载于文件流（FLT_STREAM_CONTEXT）的跟踪状态。
 *   核心：verdict 缓存（Scanned/Dirty/ThreatScore）+ 变更检测基线
 *   （ScanFileSize/LastWriteTime/FileId）+ 分类/属性缓存。
 *--*/
typedef struct _WKD_STREAM_CONTEXT {
    ULONG Signature;                 /* FLT_STREAM_CONTEXT_SIGNATURE */
    ULONG64 SecurityCookie;          /* 地址混合防伪 cookie */

    /* 文件标识与变更基线 */
    LONGLONG FileId;
    ULONG VolumeSerialNumber;
    LONGLONG ScanFileSize;           /* 扫描时文件大小（变更检测） */
    LARGE_INTEGER LastWriteTime;     /* 扫描时最后写时间（变更检测） */
    LARGE_INTEGER CreationTime;

    /* 名称缓存（可选，供日志/取证） */
    WCHAR CachedFileName[WKD_POC_MAX_CACHED_NAME];
    USHORT CachedFileNameLength;
    WCHAR CachedExtension[WKD_POC_MAX_CACHED_EXTENSION];
    USHORT CachedExtensionLength;

    /* 分类与属性（分类统一复用 Exempts 域 WKD_EXTENSION_TYPE，见 Include\Exempts.h） */
    WKD_EXTENSION_TYPE FileClass;
    ULONG FileAttributes;

    /* verdict 缓存 */
    BOOLEAN Scanned;                 /* 已扫描且结果有效 */
    BOOLEAN ScanResult;              /* TRUE = clean */
    LARGE_INTEGER ScanTime;
    UINT8 ThreatScore;               /* 0-100（agent 评分，仅记录） */
    ULONG ScanVerdictTTL;            /* 记录 TTL，不驱动失效（wkd 无 ScanCache） */
    UINT8 Reserved1[3];

    /* 变更跟踪 */
    BOOLEAN Dirty;                   /* 已修改 → verdict 失效 */
    UINT8 Reserved2[3];
    volatile LONG OpenCount;
    volatile LONG WriteCount;
    LARGE_INTEGER FirstWriteTime;
    LARGE_INTEGER LastModifyTime;

    /* 跟踪标志（吸附/属性/卷类型） */
    WKD_POC_TRACKING_FLAGS TrackingFlags;

    LARGE_INTEGER ContextCreateTime;
    LARGE_INTEGER LastAccessTime;

    EX_PUSH_LOCK Lock;
} WKD_STREAM_CONTEXT, *PWKD_STREAM_CONTEXT;

/*++
 * WKD_POC_HANDLE_CONTEXT
 *   挂载于流句柄（FLT_STREAMHANDLE_CONTEXT）的 per-open 状态。
 *   本期采集 open 元数据；WritePerformed 等布尔待 PostWrite 迁移时启用。
 *--*/
typedef struct _WKD_POC_HANDLE_CONTEXT {
    ULONG Signature;                 /* WKD_POC_HANDLE_CONTEXT_SIGNATURE */
    ULONG64 SecurityCookie;

    HANDLE ProcessId;
    HANDLE ThreadId;
    ACCESS_MASK DesiredAccess;
    ULONG CreateOptions;
    ULONG ShareAccess;

    LARGE_INTEGER OpenTime;
    EX_PUSH_LOCK Lock;
} WKD_POC_HANDLE_CONTEXT, *PWKD_POC_HANDLE_CONTEXT;

/* 主回调（薄层 FspPostCreate 转发；函数体自带 DRAINING/IRQL 守卫） */
_IRQL_requires_max_(DISPATCH_LEVEL)
FLT_POSTOP_CALLBACK_STATUS
FsPostCreateNotifyCallback(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    );

/* 缓存命中判断（薄层 FspPreCleanup 与能力模块 FsPreCreateNotifyCallback
 * 调用，免重复扫描） */
_IRQL_requires_max_(APC_LEVEL)
BOOLEAN
WkdPocHasFreshVerdict(
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    );

/* ============================================================================
 * 五、PreAcquireSection：主回调（薄层操作表 IRP_MJ_ACQUIRE_FOR_SECTION_
 *     SYNCHRONIZATION 直接引用）
 *    [2026-10 头重构] 模块内部常量（PAS_*）与全部检测 API
 *    （FspAuditMemeoryMapping/WkdPas*）迁 FileSystem\FileSystemInternal.h
 *    八区；主回调实现于 FileSystem\PreAcquireSection.c（检测引擎同文件）。
 * ========================================================================== */

/*++
 * FsPreAcquireSectionNotifyCallback
 *   IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION Pre 回调：可执行映射编排壳
 *   （2026-10 自薄层迁入，原 CbpPreAcquireSectionNotifyCallback，与检测引擎
 *   FspAuditMemeoryMapping 同文件 FileSystem\PreAcquireSection.c）：
 *     初始化/类型守卫（SyncTypeCreateSection）→ 执行保护快速路径 → 内核/System/
 *     可信进程跳过 → CACHE_ONLY 路径查询 → 自保护强信号阻断 → 路径排除 →
 *     verdict 缓存强信号阻断 → B2 路径/卷类型预映射 → FspAuditMemeoryMapping
 *     检测 → 事件上送 + 评分上报 → EnableBlocking 门控阻断（阻断统一
 *     STATUS_ACCESS_DENIED + FLT_PREOP_COMPLETE；全部 fail-open）。
 *   IRQL：PASSIVE_LEVEL。薄层回调表直接引用（FLT 注册签名：
 *   PFLT_PREOP_CALLBACK_STATUS）。
 *--*/
_IRQL_requires_max_(PASSIVE_LEVEL)
FLT_PREOP_CALLBACK_STATUS
FsPreAcquireSectionNotifyCallback(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
    );

/* ============================================================================
 * 六、USBDeviceControl：薄层消费面（卷挂载/解除追踪钩子 + 策略枚举）
 *    [2026-10 头重构] 生命周期/写保护/autorun/统计/规则管理 API 与
 *    DEVICE_CLASS/CONFIG/STATISTICS 类型迁 FileSystem\FileSystemInternal.h
 *    四区；本区仅保留薄层 FspInstanceSetup/FspInstanceTeardownComplete
 *    消费的策略判定与卷追踪函数（返回/入参依赖 WKD_UDC_DEVICE_POLICY）。
 * ========================================================================== */

/* 设备访问策略（UDC_DEVICE_POLICY） */
typedef enum _WKD_UDC_DEVICE_POLICY {
    WkdUdcPolicy_Allow = 0,     /* 完全访问 */
    WkdUdcPolicy_ReadOnly,      /* 只读，写操作阻断 */
    WkdUdcPolicy_Block,         /* 卷附加整体拒绝 */
    WkdUdcPolicy_Audit          /* 仅记录，不阻断 */
} WKD_UDC_DEVICE_POLICY, *PWKD_UDC_DEVICE_POLICY;

/* 策略检查（InstanceSetup 调用；fail-safe：UDC 未初始化/禁用 → 返回 TRUE 放行附加） */
_IRQL_requires_max_(PASSIVE_LEVEL)
_Must_inspect_result_
BOOLEAN
WkdUdcCheckVolumePolicy(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Out_ PWKD_UDC_DEVICE_POLICY Policy
    );

/* 卷追踪（InstanceSetup/TeardownComplete 回调调用，UdcNotifyVolumeMount 等） */
_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
WkdUdcNotifyVolumeMount(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ WKD_UDC_DEVICE_POLICY Policy
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
VOID
WkdUdcNotifyVolumeDismount(
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    );

/* ============================================================================
 * 七、PreSetInformation：主回调（薄层操作表 IRP_MJ_SET_INFORMATION 直接引用）
 *    [2026-10 头重构] 备份豁免 FspIsBackupDirectory 迁 FileSystem\
 *    FileSystemInternal.h 五区（PreWrite/PreSetInformation 目录内共用）。
 * ========================================================================== */

/*++
 * FsPreSetInformationNotifyCallback
 *   IRP_MJ_SET_INFORMATION Pre 回调：删除/重命名/硬链接/截断/属性 的 CoW 备份
 *   + 强信号阻断（自保护/敏感文件/凭据硬链接）+ 事件上送 + 勒索评分接线。
 *   IRQL：PASSIVE_LEVEL（分页 I/O/KernelMode 快速放行，无需 Post 回调）。
 *   实现在 FileSystem\PreSetInformation.c；薄层回调表直接引用（FLT 注册
 *   签名：PFLT_PREOP_CALLBACK_STATUS）。
 *--*/
_IRQL_requires_max_(PASSIVE_LEVEL)
FLT_PREOP_CALLBACK_STATUS
FsPreSetInformationNotifyCallback(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
    );

/* ============================================================================
 * 八、PreCreate：主回调（薄层操作表 IRP_MJ_CREATE 直接引用）
 *    [2026-10 头重构] 本地评分阈值与访问模式辅助均为 PreCreate.c 文件内
 *    私有/内部头六区，本头不涉及。
 * ========================================================================== */

/*++
 * FsPreCreateNotifyCallback
 *   IRP_MJ_CREATE Pre 回调：补齐后的完整检测流水线（对齐 SS
 *   ShadowStrikePreCreate 语义 + wkd 模块化裁剪）：
 *     蜜罐 canary → 快速跳过（内核/分页/System/可信）→ 进程/路径排除
 *     → USB autorun 阻断 → EDR 自保护阻断 → 扩展名判定 → G2 收敛
 *     （纯读+非 code-bearing）→ verdict 缓存命中 → 速率/敏感 flag
 *     → boot 期跳过 → 本地威胁评分（≥75 阻断/≥50 上报）→ 同步 YARA
 *     扫描（fail-open）→ FILE_CREATE 创建事件 → PostCreate verdict 传递。
 *   阻断统一 STATUS_ACCESS_DENIED + FLT_PREOP_COMPLETE；全部 fail-open。
 *   实现在 FileSystem\PreCreate.c；薄层回调表直接引用（FLT 注册
 *   签名：PFLT_PREOP_CALLBACK_STATUS）。
 *--*/
_IRQL_requires_max_(PASSIVE_LEVEL)
FLT_PREOP_CALLBACK_STATUS
FsPreCreateNotifyCallback(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
    );

/* ============================================================================
 * 九、PreWrite：主回调（薄层操作表 IRP_MJ_WRITE 直接引用）
 *    [2026-10 头重构] 文件对象 ID 查询辅助 FspQueryFileId 为 PreWrite.c
 *    文件内 static，本头不涉及。
 * ========================================================================== */

/*++
 * FsPreWriteNotifyCallback
 *   IRP_MJ_WRITE Pre 回调：自保护/UDC 只读卷/canary 蜜罐三级阻断 + 快速跳过
 *     （内核/分页/零长度）→ 修改标记（verdict 失效）→ 蜜罐/速率/敏感 flag
 *     → boot 跳过 → 勒索评分接线 → FBE CoW 备份（备份目录豁免）→ 扩展名
 *     命中上送文件事件（熵 Q16）。
 *   阻断统一 STATUS_ACCESS_DENIED + FLT_PREOP_COMPLETE；全部 fail-open
 *   （WkdUdcIsWriteBlocked 未初始化/禁用返回 FALSE 放行）。
 *   实现在 FileSystem\PreWrite.c；薄层回调表直接引用（FLT 注册
 *   签名：PFLT_PREOP_CALLBACK_STATUS）。
 *--*/
_IRQL_requires_max_(PASSIVE_LEVEL)
FLT_PREOP_CALLBACK_STATUS
FsPreWriteNotifyCallback(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
    );

/* ============================================================================
 * 十、PostWrite：主回调（薄层操作表 IRP_MJ_WRITE Post 槽直接引用）
 *    [2026-10 头重构] 模块常量/类型/生命周期/统计迁 FileSystem\
 *    FileSystemInternal.h 三区。
 * ========================================================================== */

/* 主回调（实现于 FileSystem\PostWrite.c；函数体自带 DRAINING/IRQL 守卫） */
_IRQL_requires_max_(DISPATCH_LEVEL)
FLT_POSTOP_CALLBACK_STATUS
FsPostWriteNotifyCallback(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    );

/* ============================================================================
 * 十一、PreCleanup：主回调（薄层操作表 IRP_MJ_CLEANUP 直接引用）
 *    [2026-10 迁移] 自薄层 FspPreCleanup 迁入 FileSystem\ProcessFileContext.c
 *    （对齐 ⑦⑧⑨ 回调更名惯例）；YARA 端口原语 FsSendYaraScanRequest 仍属
 *    薄层导出面（公共头二区），本回调经声明调用。
 * ========================================================================== */

/*++
 * FsPreCleanupNotifyCallback
 *   IRP_MJ_CLEANUP Pre 回调：Cleanup 重扫（用户决策②，2026-09）——文件
 *   生命周期终点前的最后一次 YARA 重扫窗口（恶意内容可能在打开期间写入、
 *   PreCreate 扫描时未检出）。
 *     内核模式/系统进程/可信进程放行 → boot 期跳过 → 可扫描扩展名前置过滤
 *     → verdict 缓存有效（Scanned && !Dirty）免重扫 → 同步 YARA 重扫
 *     （FsSendYaraScanRequest，fail-open 语义）→ 命中 Deny 阻断
 *     （STATUS_ACCESS_DENIED + FLT_PREOP_COMPLETE，最后一次句柄引用处
 *     完成 I/O 前阻断）。
 *   wkd 简化版（决策②）：不挂 stream context / 不跟踪 Dirty 位（成本由
 *   ExtIsScannableExtension 前置过滤 + scanner 自身豁免控制）。
 *   语义对齐 PhantomSensor ShadowStrikePreCleanup（FilterRegistration.c
 *   L588+）。实现在 FileSystem\ProcessFileContext.c；薄层回调表直接引用
 *   （FLT 注册签名：PFLT_PREOP_CALLBACK_STATUS）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
FLT_PREOP_CALLBACK_STATUS
FsPreCleanupNotifyCallback(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
    );

#endif /* _WC_INCLUDE_FILESYSTEM_H_ */