/**************************************************/
/*                                                    */
/*  WkDefender Exempts 子系统 —— 唯一对外公共头         */
/*                                                    */
/*  【架构】2026-09-22 子系统整体提升至顶层 Exempts\     */
/*  （原 Common\Exempts\），公共契约聚合于本头：         */
/*    1. 排除子系统门面（生命周期/统一判定/规则管理）；   */
/*    2. 扩展名注册表（对外查询 + 动态注册）；           */
/*    3. 敏感域门面（AcIsSensitiveSystemFile 等，        */
/*       权威存储在 AccessControl\FileProtection）。     */
/*  消费者只依赖本头，不接触子系统内部（ExemptsInternal.h  */
/*  私有头与 ExemptExtension.c 实现细节）。              */
/*                                                    */
/*  【扩展名注册表】唯一对外入口 = 扩展名分类/属性查询 API。*/
/*  FileSystem 各能力模块（PostCreate / FileScanner /   */
/*  FileBackupEngine / PostWrite）经本头消费统一注册表，  */
/*  禁止直接引用 Exempts\ExemptExtension.c 内静态表。    */
/*                                                    */
/*  【数据源】Exempts\ExemptExtension.c 扩展名注册表区    */
/*  （单一权威表，聚合迁移自）：                        */
/*    - PostCreate.c    g_WkdPocExtensionTable        */
/*    - FileScanner.c   g_FsScannableExtensions       */
/*    - FileScanner.c   documentExts                  */
/*    - FileBackupEngine.c g_FbeBackupExtensions      */
/*    - Callbacks\FileSystemNotification.c g_FsCodeBearingExtensions */
/*      （代码承载四子集 41 项，2026-10 收编）         */
/*                                                    */
/*  【语义模型】主分类（单值）                              */
/*  + 正交属性位掩码：一张表回答"分类/能扫/能备份/    */
/*  能当诱饵/代码承载"五个问题。                       */
/*                                                    */
/*  【查找】WKD_HASH_MAP 哈希表（2026-10 hashmap 化）： */
/*    初始化时以静态权威表 g_WkdExtRegistry 为种子灌入；*/
/*    key = 小写扩展名（不带前导点，字节序），value =    */
/*    主分类+属性位编码；查询逐字符 ASCII 大小写折叠后  */
/*    哈希 —— APC_LEVEL 安全（不触分页、不分配）。      */
/*    支持动态注册/卸载（WkdExtRegister/WkdExtUnregister，*/
/*    PASSIVE_LEVEL）；生命周期参与 Exempts 子系统。    */
/*                                                    */
/*  Copyright (c) 2026 WkDefender                      */
/**************************************************/

#ifndef _WC_INCLUDE_EXEMPTS_H_
#define _WC_INCLUDE_EXEMPTS_H_

/* WKD_PROCESS 前向 typedef（完整定义于 Process\ProcessMonitor.h）：公共头
 * 最小依赖原则——不引入 Process 域私有依赖链。指针类型前向声明与完整
 * typedef 的类型相同，同编译单元重复合法（对齐 ProcessAccessProtection.h
 * /ProcessModuleTracker.h 先例；类型不同才会触发 C2371 重定义）。 */
typedef struct _WKD_PROCESS *PWKD_PROCESS;

#include <ntddk.h>
/* 注意：仅需 ntddk.h（wdm.h）类型面。勿再引入 ntifs.h——它与 wdm.h 的
 * PEPROCESS/PETHREAD 声明不同基类型，在同一编译单元先于 wdm.h 展开会
 * 触发 C2371 重定义（2026-10 实测：FileSystem.h 引入本头后连锁炸 POC）。 */

/* ============================================================================
 * 主分类枚举
 *   0-12 对齐原 POC 分类语义（Unknown..Temporary，旧
 *   WKD_POC_FILE_CLASS 枚举已删除，FileClass 字段直用本类型）；
 *   13+ 为注册表聚合补齐的资产类（源：FBE 备份白名单独有项）。
 * ========================================================================== */
typedef enum _WKD_EXTENSION_TYPE {
    WkdExtTypeUnknown      = 0,
    WkdExtTypeExecutable   = 1,
    WkdExtTypeScript       = 2,
    WkdExtTypeDocument     = 3,
    WkdExtTypeArchive      = 4,
    WkdExtTypeMedia        = 5,
    WkdExtTypeData         = 6,
    WkdExtTypeConfig       = 7,
    WkdExtTypeCertificate  = 8,
    WkdExtTypeDatabase     = 9,
    WkdExtTypeBackup       = 10,
    WkdExtTypeLog          = 11,
    WkdExtTypeTemporary    = 12,
    WkdExtTypeSourceCode   = 13,   /* 源码资产（c/cpp/h/java/py/rb/rs/...） */
    WkdExtTypeDesign       = 14,   /* 设计/工程模型（ai/dwg/dxf/sld*、step/stl） */
    WkdExtTypeDiskImage    = 15,   /* 磁盘/虚拟机镜像（vhd/vhdx/vmdk） */
    WkdExtMax
} WKD_EXTENSION_TYPE, *PWKD_EXTENSION_TYPE;

/* ============================================================================
 * 正交语义属性（位掩码，可叠加）
 * ========================================================================== */
typedef enum _WKD_EXT_ATTR {
    WkdExtAttrNone           = 0x0000,
    WkdExtAttrScannable      = 0x0001,  /* agent 侧 YARA 扫描范围   （原 g_FsScannableExtensions） */
    WkdExtAttrBackupTarget   = 0x0002,  /* 勒索防护备份白名单      （原 g_FbeBackupExtensions）   */
    WkdExtAttrDisguiseHidden = 0x0004,  /* 双扩展诱饵合法隐藏扩展名 （原 documentExts）           */
    WkdExtAttrRansomware     = 0x0008,  /* 已知勒索加密后缀 IOC（原 PostWrite g_WkdPwcRansomwareExtensions） */
    WkdExtAttrCodeBearing    = 0x0010,  /* 代码承载扩展名（原 Callbacks\FileSystemNotification.c
                                         *  g_FsCodeBearingExtensions，2026-10 收编：执行/脚本/
                                         *  文档/压缩四子集 41 项；bin 分类保持 Data，位语义独立） */
} WKD_EXT_ATTR, *PWKD_EXT_ATTR;

/* ============================================================================
 * 注册表表项
 *   Extension 恒为小写、不带前导点；LengthInBytes 预计算（免 wcslen）。
 * ========================================================================== */
typedef struct _WKD_EXTENSION_ENTRY {
    PCWSTR         Extension;      /* 小写、不带前导点 */
    USHORT         LengthInBytes;  /* 预计算长度（字节） */
    WKD_EXTENSION_TYPE  Type;          /* 主分类（单值） */
    USHORT         Attributes;     /* WKD_EXT_ATTR 位或 */
} WKD_EXTENSION_ENTRY, *PWKD_EXTENSION_ENTRY;

/* ============================================================================
 * 查询 API（实现：Exempts\ExemptExtension.c 扩展名注册表区）
 *   入参 PCUNICODE_STRING 扩展名可带或不带前导点，内部统一剥点小写归一，
 *   经 WKD_HASH_MAP 哈希查询（Rundown 保护，与 Exempts 子系统共生命周期）。
 *   全部 APC_LEVEL 安全（哈希查询共享推锁；调用方须保证 IRQL <= APC_LEVEL）。
 * ========================================================================== */

/* 主分类查询（PostCreate 消费；未知/未登记返回 WkdExtTypeUnknown） */
_IRQL_requires_max_(APC_LEVEL)
WKD_EXTENSION_TYPE
CoClassifyExtension(
    _In_ PCUNICODE_STRING Extension
    );

/* agent 侧 YARA 扫描范围判定（FileScanner ExtIsScannableExtension 转发） */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
BOOLEAN
ExtIsScannableExtension(
    _In_ PCUNICODE_STRING Extension
    );

/* 勒索防护备份白名单判定（FileBackupEngine FspShouldBackupFile） */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
BOOLEAN
ExtShouldBackupFile(
    _In_ PCUNICODE_STRING Extension
    );

/* 双扩展诱饵合法隐藏扩展名判定（FileScanner/PostWrite 双扩展检测） */
_IRQL_requires_max_(APC_LEVEL)
BOOLEAN
WkdExtIsDisguiseHidden(
    _In_ PCUNICODE_STRING Extension
    );

/* 可执行/脚本载体判定：Class ∈ {Executable, Script}
 * （对齐原 g_FsExecutableExtensions 语义——含 bat/ps1 等脚本；
 *  双扩展诱饵最终扩展判定消费） */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
BOOLEAN
ExtIsExecutableExtension(
    _In_ PCUNICODE_STRING Extension
    );

/* 已知勒索加密后缀 IOC 判定（原 PostWrite.c g_WkdPwcRansomwareExtensions
 * 36 项收敛入注册表，2026-10；.java 因与 SourceCode key 冲突且标勒索会
 * 误报正常 Java 源码而剔除，实为 35 项）。这些项 Class 恒为 Unknown
 * （加密后缀无文件类型语义）、仅带 WkdExtAttrRansomware 位，故
 * CoClassifyExtension 对其返回 Unknown 属正常，调用方勿以 Unknown 判"未登记"。 */
_IRQL_requires_max_(APC_LEVEL)
BOOLEAN
ExtIsRansomware(
    _In_ PCUNICODE_STRING Extension
    );

/* 代码承载扩展名判定（原 Callbacks\FileSystemNotification.c g_FsCodeBearingExtensions，
 * 2026-10 收编：执行/脚本/文档/压缩四子集 41 项；Callbacks ExtIsCodeBearingExtension
 * 薄层转发）。G2 扫描范围收敛消费：纯读 + 非 code-bearing 跳同步扫描。 */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
BOOLEAN
ExtIsCodeBearingExtension(
    _In_ PCUNICODE_STRING Extension
    );

/* ============================================================================
 * 动态注册/卸载（2026-10 hashmap 化新增；PASSIVE_LEVEL）
 *   运行期增删扩展名条目（agent 威胁情报扩展名规则热更新）。
 *   注册：重复 key 返回 STATUS_OBJECT_NAME_COLLISION（不覆盖现有条目，
 *   与 CoInsertHashMap 语义一致；先卸载再注册可更新属性）。
 *   卸载：条目不存在返回 STATUS_NOT_FOUND。
 *   子系统清理窗口内调用均返回 STATUS_SHUTDOWN_IN_PROGRESS（Rundown 拒绝）。
 * ========================================================================== */

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
WkdExtRegister(
    _In_ PCUNICODE_STRING Extension,
    _In_ WKD_EXTENSION_TYPE Class,
    _In_ USHORT Attributes
    );

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
WkdExtUnregister(
    _In_ PCUNICODE_STRING Extension
    );

//=============================================================================
// 枚举类型
//=============================================================================

// 排除规则类型
typedef enum _EXEMPT_RULE_TYPE {
    ExemptRule_Path = 0,            // 路径前缀排除
    ExemptRule_Extension = 1,       // 文件扩展名排除
    ExemptRule_ProcessName = 2,     // 进程名排除
    ExemptRule_ProcessId = 3,       // PID 排除
    ExemptRule_MaxValue
} EXEMPT_RULE_TYPE;

// 排除规则标志
typedef enum _EXEMPT_FLAGS {
    EXEMPT_FLAG_NONE           = 0x00, // 无特殊标志
    EXEMPT_FLAG_CASE_SENSITIVE = 0x01, // 大小写敏感
    EXEMPT_FLAG_WILDCARD       = 0x02, // 通配符匹配
    EXEMPT_FLAG_RECURSIVE      = 0x04, // 递归子目录
    EXEMPT_FLAG_TEMPORARY      = 0x08, // 临时排除（自动过期）
    EXEMPT_FLAG_SYSTEM         = 0x10  // 系统排除（不可移除）
} EXEMPT_FLAGS;

// 排除评估判决
typedef enum _EXEMPT_VERDICT {
    ExemptVerdict_Trusted = 0,      // 进程完全可信，跳过威胁评分
    ExemptVerdict_NotTrusted,       // 进程不受信任
} EXEMPT_VERDICT;

// 排除匹配原因
typedef enum _EXEMPT_REASON {
    ExemptReason_None = 0,          // 未匹配任何排除
    ExemptReason_PathExclusion,     // 路径排除匹配
    ExemptReason_ExtensionMatch,    // 扩展名排除匹配
    ExemptReason_ProcessNameMatch,  // 进程名排除匹配
    ExemptReason_PidExclusion,      // PID 排除匹配
    ExemptReason_TrustedParent,     // 父进程可信继承
    ExemptReason_SystemExclusion,   // 系统关键进程
    ExemptReason_ManualExclusion,   // 手动排除（用户主动信任）
    ExemptReason_MaxValue
} EXEMPT_REASON;
typedef EXEMPT_REASON *PEXEMPT_REASON;

//=============================================================================
// 常量
//=============================================================================

//=============================================================================
// 函数声明 — 门面（Exempts.c）
//  唯一对外接口。内部封装各组件（Manager/Pid/Path）。
//=============================================================================

//---------------------------------------------------------------------------
// 生命周期
//---------------------------------------------------------------------------

_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
ExtInitializeExemptionEngine(
    VOID
    );

_IRQL_requires_(PASSIVE_LEVEL)
VOID
ExemptsCleanup(
    VOID
    );

//---------------------------------------------------------------------------
// 判定与进程生命周期
//---------------------------------------------------------------------------

// 统一排除入口判定（EDR 自保护 → 路径/进程名排除 → TrustedPID）
_IRQL_requires_(PASSIVE_LEVEL)
EXEMPT_VERDICT
CoExemptProcessEvaluation(
    _In_ PWKD_PROCESS WkdProcess,
    _Out_opt_ PEXEMPT_REASON Reason
    );

// 进程创建播种（原 CoExemptCreatedProcess）：判定路径/进程名/父继承排除，命中写可信位图
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
CoExemptCreatedProcess(
    _In_ HANDLE ProcessId,
    _In_opt_ HANDLE ParentProcessId,
    _In_opt_ PCUNICODE_STRING ImagePath,
    _Out_ PBOOLEAN Exempt
    );

// 进程终止通知：清理可信集 + 回收 PID 规则表 TTL=0 条目
_IRQL_requires_(PASSIVE_LEVEL)
VOID
ExemptsOnProcessTerminate(
    _In_ HANDLE ProcessId
    );

// 热路径可信查询（门面转发，持全局 rundown 保护）
_IRQL_requires_max_(APC_LEVEL)
BOOLEAN
ExtShouldTrutProcess(
    _In_ HANDLE ProcessId
    );

//---------------------------------------------------------------------------
// 规则管理门面（转发 ExemptsManager 存储仓库）
//---------------------------------------------------------------------------

_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
ExemptsAddPathExclusion(
    _In_ PCUNICODE_STRING Path,
    _In_ UINT8 Flags,
    _In_ ULONG TTLSeconds
    );

_IRQL_requires_(PASSIVE_LEVEL)
BOOLEAN
ExemptsRemovePathExclusion(
    _In_ PCUNICODE_STRING Path
    );

_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
ExemptsAddExtensionExclusion(
    _In_ PCUNICODE_STRING Extension,
    _In_ UINT8 Flags
    );

_IRQL_requires_(PASSIVE_LEVEL)
BOOLEAN
ExemptsRemoveExtensionExclusion(
    _In_ PCUNICODE_STRING Extension
    );

_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
ExemptsAddProcessExclusion(
    _In_ PCUNICODE_STRING ProcessName,
    _In_ UINT8 Flags
    );

_IRQL_requires_(PASSIVE_LEVEL)
BOOLEAN
ExemptsRemoveProcessExclusion(
    _In_ PCUNICODE_STRING ProcessName
    );

_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
ExemptsAddPidExclusion(
    _In_ HANDLE ProcessId,
    _In_opt_ ULONG TTLSeconds
    );

_IRQL_requires_(PASSIVE_LEVEL)
BOOLEAN
ExemptsRemovePidExclusion(
    _In_ HANDLE ProcessId
    );

_IRQL_requires_(PASSIVE_LEVEL)
VOID
ExemptsClearExclusions(
    _In_ EXEMPT_RULE_TYPE Type
    );

//---------------------------------------------------------------------------
// 敏感系统文件表（2026-09-22 编排层承接）
//  权威存储 = AccessControl\FileProtection 的 WkdProtectedFileMap（一张表，
//  统一位域）：原 FileScanner.c g_FsSensitiveMap 静态槽双表拆除——敏感表与
//  EDR 自保护表同 key 归一化（CoNormalizeDosPath 小写 DOS）、同款父目录上溯、
//  同款覆盖语义、FLAG_DIRECTORY 同值，合并零语义冲突（位域统一见下）。
//  分层：本头（公共契约）→ Exempts.c（编排门面转发）→ FileProtection.c
//  （私有头实现：播种/查询/HashMap）——消费者只依赖本头。
//---------------------------------------------------------------------------

/* 共享路径表 Value 位域（FileProtection.c WkdProtectedFileMap Value）：
 * 原两套位空间同位不同义（FS 敏感 DELETE=0x01 vs FP 写 0x01），统一为单一
 * 语义集；FS 播种位按 DELETE=0x02/RENAME=0x04/HARDLINK=0x10 重映射。
 * 裁决域语义（2026-09-22 讨论定案）：FLAG_SENSITIVE 标记敏感域条目——
 * 自保护裁决（AcpShouldBlockFileAccessInternal）对敏感条目放行（保持原
 * 敏感分支统计口径）；敏感判定只认敏感条目（自保护条目永不误报评分信号）。
 * 操作位含义按域解读：自保护域 WRITE/DELETE/RENAME/EXECUTE = 拒绝；
 * 敏感域 DELETE/RENAME/HARDLINK = 破坏性操作阻断信号（写/打开=允许并记录
 * 上送 SENSITIVE_WRITE 评分，删/改名=拒绝+可信豁免，硬链接=无条件拒绝）。 */
#define WKD_FP_BLOCK_WRITE       0x00000001   /* 阻断写（自保护域） */
#define WKD_FP_BLOCK_DELETE      0x00000002   /* 阻断删除（两域共用） */
#define WKD_FP_BLOCK_RENAME      0x00000004   /* 阻断改名（两域共用） */
#define WKD_FP_BLOCK_MAPPING     0x00000008   /* 阻断执行映射（自保护域） */
#define WKD_FP_BLOCK_HARDLINK    0x00000010   /* 阻断硬链接（敏感域，T1003.003） */
#define WKD_FP_FLAG_SENSITIVE    0x40000000   /* 敏感域条目（评分/审计信号源） */
#define WKD_FP_FLAG_DIRECTORY    0x80000000   /* 目录条目（命中后代文件） */

#endif /* _WC_INCLUDE_EXEMPTS_H_ */
