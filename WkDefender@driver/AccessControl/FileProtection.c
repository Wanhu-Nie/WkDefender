/**************************************************/
/*                                                    */
/*  WkDefender 受保护路径表（一张表 · 双裁决域）        */
/*                                                    */
/*  【迁移】2026-10 自 FileSystem\FileScanner.c 迁入    */
/*    （原 g_FsProtectPaths 静态后缀匹配表 +           */
/*    AcpShouldBlockFileAccessInternal）。后缀匹配存在绕过面    */
/*    （任意目录同名文件误保护 / 真身改名后失保护），    */
/*    改为绝对路径 + 目录路径的 HashMap 维护。          */
/*                                                    */
/*  【架构】2026-09-22 敏感系统文件域并入本表（原        */
/*    FileSystem\FileScanner.c g_FsSensitiveMap 撤销）： */
/*    一张 WkdProtectedFileMap，Value 位域统一（Exempts.h），*/
/*    WKD_FP_FLAG_SENSITIVE 区分裁决域——               */
/*      自保护域：WRITE/DELETE/RENAME/EXECUTE 拒绝      */
/*               （AcpShouldBlockFileAccessInternal）；  */
/*      敏感域：  写/打开=允许并记录（调用方上送         */
/*               SENSITIVE_WRITE 评分）、删/改名=拒绝信号 */
/*               （PreSetInfo 敏感分支消费）、硬链接=     */
/*               无条件拒绝（T1003.003）。               */
/*    分层：Exempts.c（公共门面）→ 本文件（私有实现）。  */
/*                                                    */
/*  【依赖】                                           */
/*    Common\HashMap  — 路径表（key = 路径字符串）      */
/*    Exempts  — ExtShouldTrutProcess 豁免   */
/*    Common\Utils    — CoCheckUnicodeStringValidity / */
/*                      CoGetBasenameFromPath          */
/*                                                    */
/*  【同步】HashMap 自带桶级推锁，查询 ≤ APC_LEVEL；     */
/*    播种/增删仅在 PASSIVE_LEVEL 的初始化与配置路径调用。*/
/*                                                    */
/*  Copyright (c) 2026 WkDefender                      */
/**************************************************/

#include "../Include/AccessControl.h"    /* 2026-10 头收口：本模块公共 API 声明（6 个公共入口） */
#include "AccessControlInternal.h"       /* 2026-10 头收口：私有声明（AcpShouldBlockFileAccessInternal + 引擎 rundown 访问） */
#include "../Common/HashMap.h"
#include "../Common/Utils.h"
#include "../Include/FileUtils.h"    /* CoNormalizeDosPath / CoTrimTrailingSeparator（2026-09-23 迁移至 FileUtils.c） */
#include "../Include/Exempts.h"
#include "../Include/FileSystem.h"    /* FsLookupVolumeNtDeviceName 卷映射反查（2026-09-23 替代 FppDosPathToNtPath） */
#include <ntstrsafe.h>                   /* RtlStringCchLengthW（AcpSeedSensitiveVolumeMetadata）；
                                          * 2026-09-23 修复：Rtl* 字符串安全函数在 ntstrsafe.h，
                                          * strsafe.h 仅提供 StringCch*（无 Rtl 前缀） */

/**************************************************/
/*                 模块内常量（私有）                */
/**************************************************/

/* EDR 自身文件全维度阻断（写/删/改名/执行映射）——仅本模块播种期使用 */
#define FPP_BLOCK_SELF_FILE                                             \
    (WKD_FP_BLOCK_WRITE | WKD_FP_BLOCK_DELETE |                         \
     WKD_FP_BLOCK_RENAME | WKD_FP_BLOCK_MAPPING)

/* 敏感系统文件播种组合（原 FS 位空间重映射 2026-09-22：DEL/RENAME/HARDLINK） */
#define FPP_SENSITIVE_DELETE_RENAME         \
    (WKD_FP_BLOCK_DELETE | WKD_FP_BLOCK_RENAME)

/**************************************************/
/*   私有工具前向声明（2026-10 编译修复）            */
/*   使用先于定义：C 语言要求 static 函数先声明       */
/*   后使用（AcpSeedSelf 等历史顺序遗留）。   */
/**************************************************/

static NTSTATUS AcpSeedSensitivePaths(VOID);
static NTSTATUS AcpSeedSensitiveVolumeMetadata(VOID);

_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
static NTSTATUS
AcpRegisterProtectedPath(
    _In_ PCUNICODE_STRING ProtectedPath,
    _In_ ULONG Flags, 
    _In_ BOOLEAN IsDirectory
    );

#define FPP_SENSITIVE_DELETE_RENAME_HARDLINK \
    (FPP_SENSITIVE_DELETE_RENAME | WKD_FP_BLOCK_HARDLINK)

/**************************************************/
/*                      全局状态                   */
/**************************************************/

/* 受保护路径表（2026-09-23 挂载）：key = CoNormalizeDosPath 归一化小写 DOS
 * 绝对路径（"c:\wkdefender\..."，'\' 分隔、无尾部分隔符、卷根 "X:\" 为
 * 最低层级），Value = WKD_FP_BLOCK_* + WKD_FP_FLAG_DIRECTORY。
 * 纯值语义（无引用计数）→ Reference/Dereference 用 no-op 模板满足
 * CoInitializeHashMap 的对称契约。
 * 【2026-09-23 修复】原 static 全局 WkdProtectedFileMap 已挂载到访问控制
 * 子系统引擎对象（g_SpEngine->ProtectedFileMap，AccessControlInternal.h）
 * ——表生命周期与引擎一致：AcInitializeAccessControlEngine 建表、
 * SpShutdownSelfProtectionEngine 释放（WkdFpShutdown 并入引擎卸载，
 * 原 FileSystem.c L115 建表调用与 WkdEntry 两处 WkdFpShutdown 调用已删除）。 */

/**************************************************/
/*                  内部辅助：播种                  */
/**************************************************/

/*++
 * AcpSeedSelf
 *   播种本驱动映像自身：
 *     ① 驱动 .sys 文件条目（IoQueryFullDriverPath，\??\C:\... 形态，
 *        CoNormalizeDosPath 归一化 → 文件精确条目，FPP_BLOCK_SELF_FILE）；
 *     ② 驱动所在目录条目（含尾 "\" 的目录串，IsDirectory=TRUE → 表条目
 *        带 WKD_FP_FLAG_DIRECTORY，命中目录全部后代）。
 *   key 统一走 CoNormalizeDosPath（格式二：去 \??\ 前缀 + 转小写 DOS）。
 *   失败仅丢该条目（fail-open）。
 *
 *   【2026-09-23 修复】
 *     - 原 sibling 拼接（同目录 WkDefender@driver.dll）引用未定义标识符
 *       dllName（隐式函数声明 + sizeof(函数)=1，拷入函数地址 1 字节，
 *       注册损坏 key）——分支整体删除，目录条目（②）已覆盖同目录所有文件；
 *     - 原末段内联截取循环 `for (ULONG i = len - 1; i >= 0; i--)`：ULONG
 *       下溢恒真死循环 + 越界读 + lastSep 覆盖语义错误——修复后于
 *       2026-09-23 整体迁出为 Common\FileUtils.c CoGetDirectoryFromPath
 *       （零拷贝视图），本函数经该公共函数提取目录；
 *     - 原 `normalizedPath = NULL;` 误置（AcpRegisterProtectedPath 不接管
 *       入参）致 Cleanup 不释放 → 泄漏；CoNormalizeDosPath 失败路径亦泄漏
 *       fullPath.Buffer —— 均改统一 Cleanup 释放。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
static
NTSTATUS
AcpSeedSelf(
    _In_ const PDRIVER_OBJECT DriverObject
    )
{
    NTSTATUS status;
    UNICODE_STRING fullPath;
    UNICODE_STRING directory;

    if (!DriverObject) return STATUS_INVALID_PARAMETER;

    status = IoQueryFullDriverPath(DriverObject, &fullPath);
    if (!NT_SUCCESS(status)) return status;

    /* ---- Step 1: 注册 .sys 自身 ---- */
    status = AcpRegisterProtectedPath(&fullPath, FPP_BLOCK_SELF_FILE, FALSE);
    if (!NT_SUCCESS(status)) goto Cleanup;

    /* ---- Step 2: 注册 .sys 所在目录 ---- */
    if (NT_SUCCESS(CoGetDirectoryFromPath(&fullPath, &directory))) {
        status = AcpRegisterProtectedPath(&directory, FPP_BLOCK_SELF_FILE, TRUE);
    }

Cleanup:
    ExFreePool(fullPath.Buffer);
    return status;
}

/*++
 * AcpSeedBackupDirectories
 *   播种各本地卷的备份目录 <盘>:\WkdBackup（目录条目，写/删阻断）。
 *   与 FileBackupEngine 的备份路径构造（卷前缀 + \WkdBackup\N.bak）对齐；
 *   网络重定向卷不支持备份（FBE 亦拒绝），经卷映射缓存反查（O(1)，
 *   2026-09-23 替代原符号链接实时解析）探测后跳过。
 *   key 统一小写 DOS：构造 "X:\WkdBackup" 走 CoNormalizeDosPath（兜底路径）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
static
VOID
AcpSeedBackupDirectories(
    VOID
    )
{
    /* 网络重定向卷探测前缀（RTL_CONSTANT_STRING 编译期常量，零运行期构造；
     * 命名对齐 BackupFile.c 既有同款常量；2026-09-23 替代原
     * FppPathStartsWith 包装——调用点直接 RtlPrefixUnicodeString） */
    static const UNICODE_STRING MupPrefix =
        RTL_CONSTANT_STRING(L"\\Device\\Mup");
    static const UNICODE_STRING LanmanPrefix =
        RTL_CONSTANT_STRING(L"\\Device\\LanmanRedirector");
    static const WCHAR BackupName[] = L"WkdBackup";

    for (WCHAR drive = L'A'; drive <= L'Z'; drive++) {
        WCHAR dosRoot[3] = { drive, L':', L'\0' };
        WCHAR dosBackup[3 + sizeof(BackupName) / sizeof(WCHAR)];
        UNICODE_STRING dosVolume;
        PCUNICODE_STRING ntVolume;      /* 卷映射缓存零拷贝视图（2026-09-23：不得释放） */
        UNICODE_STRING backupDir;

        RtlInitUnicodeString(&dosVolume, dosRoot);
        if (!NT_SUCCESS(FsLookupVolumeNtDeviceName(&dosVolume, &ntVolume))) {
            continue;
        }

        /* \Device\Mup 是网络 I/O 的“总入口”：它是一个内核模式组件，负责汇聚和路由所有使用 UNC 路径（如 \\server\share）的远程文件系统访问请求。它本身不处理具体的网络协议，而是决定将请求交给哪个已注册的网络重定向器（UNC Provider）。
         * \Device\LanmanRedirector 是具体的“SMB 客户端”：它是微软 SMB/CIFS 协议的重定向器设备对象，是实际与远程服务器通信、处理文件请求的组件。它的驱动是 MRxSmb，运行在 RDBSS（重定向驱动器缓冲子系统）之上。
         * 它们的关系在 Windows Vista 及之后变得更加紧密。当一个网络重定向器（如 LanmanRedirector）通过 FsRtlRegisterUncProviderEx 注册时，MUP 会在对象管理器中创建一个符号链接，将重定向器的设备名（\Device\LanmanRedirector）指向 MUP 设备对象（\Device\Mup）。
         * 这意味着，在现代 Windows 中，所有通过网络重定向器的 I/O（包括映射驱动器），最终都会先经过 \Device\Mup，再由它转发给对应的重定向器。*/
        /* ntVolume 为卷映射缓存零拷贝视图（'vdcn' 堆缓冲，驱动寿命）——不得释放 */
        if (RtlPrefixUnicodeString(&MupPrefix, ntVolume, TRUE) ||
            RtlPrefixUnicodeString(&LanmanPrefix, ntVolume, TRUE)) {
            continue;
        }
        
        /* 构造 "X:\WkdBackup"（DOS 形态，key 归一化全权交给入库 API） */
        dosBackup[0] = drive;
        dosBackup[1] = L':';
        dosBackup[2] = L'\\';
        RtlCopyMemory(&dosBackup[3], BackupName, sizeof(BackupName));

        RtlInitUnicodeString(&backupDir, dosBackup);
        AcpRegisterProtectedPath(&backupDir, WKD_FP_BLOCK_WRITE | WKD_FP_BLOCK_DELETE, TRUE);
    }
}

/**************************************************/
/*                      生命周期                   */
/**************************************************/

_Use_decl_annotations_
NTSTATUS
AcInitializeProctectedPathAccessControl(
    _In_ const PDRIVER_OBJECT DriverObject
    )
/*++
Routine Description:
    初始化受保护路径表并播种内置条目（驱动映像绝对路径 + 各卷备份目录）。
    agent 自身文件路径在 agent 首次 ALPC 连接时经 WkdFpRegisterSelfProcessPath
    补齐（驱动加载期无法推导其安装目录）。

Arguments:
    DriverObject - 驱动对象（解析自身映像路径）。

Return Value:
    STATUS_SUCCESS / STATUS_NO_MEMORY（表建失败 → 自保护降级为不阻断）。
--*/
{
    NTSTATUS status;

    if (!DriverObject) return STATUS_INVALID_PARAMETER;

    status = CoInitializeHashMap(
        &g_SpEngine->ProtectedFileMap,
        64,
        TRUE,                       /* 桶级锁 */
        CoHashMapNoopReference,     /* 纯值语义 Value，无需引用计数 */
        NULL,
        CoHashMapNoopDereference);
    if (!NT_SUCCESS(status)) return status;

    AcpSeedSelf(DriverObject);
    AcpSeedBackupDirectories();

    /* 敏感域播种（原 FS Init ⓪' FspSensitiveTableInitialize，2026-09-22
     * 并入一张表）：敏感静态条目表（\SystemRoot 相对 + 任意绝对路径）+
     * 逐卷 NTFS 元数据，条目自动附加 WKD_FP_FLAG_SENSITIVE；播种失败
     * 静默（fail-open，条目丢弃不致命） */
    AcpSeedSensitivePaths();
    AcpSeedSensitiveVolumeMetadata();

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
VOID
WkdFpShutdown(
    VOID
    )
/*++
Routine Description:
    释放受保护路径表。幂等（未初始化直接返回）。
    2026-09-23 挂载：表随引擎对象，调用时机移入 SpShutdownSelfProtectionEngine
    （引擎释放、g_SpEngine 置空之前）；此处仍判空防御（外部误调不崩溃）。
--*/
{
    if (g_SpEngine == NULL) {
        return;
    }

    CoFreeHashMap(&g_SpEngine->ProtectedFileMap);
}

/**************************************************/
/*                      规则管理                   */
/**************************************************/

_Use_decl_annotations_
static
NTSTATUS
AcpRegisterProtectedPath(
    _In_ PCUNICODE_STRING ProtectedPath,
    _In_ ULONG Flags,
    _In_ BOOLEAN IsDirectory
    )
/*++
Routine Description:
    注册受保护路径（绝对路径 / 目录路径）。已存在同名 key 时先摘除再插入，
    语义为覆盖标志（HashMap 插入不更新既有 Value）。

Arguments:
    Path        - 任意形态绝对路径（DOS "C:\..." / \??\ / \Device\ 均可，
                  CoNormalizeDosPath 统一为小写 DOS key）。
    Flags       - WKD_FP_BLOCK_* 组合（不得为 0，否则条目永不命中）。
    IsDirectory - TRUE = 目录条目（命中后代文件）；FALSE = 文件精确条目。

Return Value:
    STATUS_SUCCESS / STATUS_INVALID_PARAMETER / STATUS_NO_MEMORY。
--*/
{
    NTSTATUS status;
    PUNICODE_STRING key = NULL;

    if (!CoCheckUnicodeStringValidity(ProtectedPath) || Flags == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    status = CoNormalizeDosPath(&key, ProtectedPath);
    if (!NT_SUCCESS(status)) return status;

    if (IsDirectory) {
        Flags |= WKD_FP_FLAG_DIRECTORY;
    }

    /* 覆盖语义：先摘除既有条目（noop Dereference，安全） */
    CoRemoveHashMapEntry(&g_SpEngine->ProtectedFileMap, key->Buffer, key->Length);
    status = CoInsertHashMap(&g_SpEngine->ProtectedFileMap, key->Buffer, key->Length, (ULONG64)Flags, NULL);
    
    CoFreeUnicodeStringSafe(key);
    return status;
}

_Use_decl_annotations_
BOOLEAN
AcUnregisterSensitiveSystemPath(
    PCUNICODE_STRING Path
    )
/*++
Routine Description:
    注销受保护路径。运行期公共入口：先获取访问控制子系统引擎 rundown
    （引擎关闭中 → fail-open 返回 FALSE，不访问路径表）。

Arguments:
    Path - 注册时使用的绝对路径（任意形态，归一化后比对，小写不敏感）。

Return Value:
    TRUE = 原条目存在且已移除。
--*/
{
    PUNICODE_STRING key = NULL;
    BOOLEAN removed;

    /* 2026-10 单例化：直接访问全局唯一实例 g_SpEngine（原 SppGetEngineRundownRef
     * 转发已删）。NULL（引擎未建/已清空）→ 退化直行；Acquire 失败（关闭中/
     * 已排空）→ fail-open 返回，不访问路径表。 */
    if (g_SpEngine == NULL || !ExAcquireRundownProtection(&g_SpEngine->RundownRef)) {
        return FALSE;
    }

    if (!CoCheckUnicodeStringValidity(Path)) {
        removed = FALSE;
        goto Cleanup;
    }

    if (!NT_SUCCESS(CoNormalizeDosPath(&key, Path))) {
        removed = FALSE;
        goto Cleanup;
    }

    /* 去掉尾部分隔符，与 AcpRegisterProtectedPath 入库口径一致 */
    CoTrimTrailingSeparator(key);

    removed = CoRemoveHashMapEntry(&g_SpEngine->ProtectedFileMap, key->Buffer, key->Length);

    CoFreeUnicodeStringSafe(key);

Cleanup:
    if (g_SpEngine != NULL) ExReleaseRundownProtection(&g_SpEngine->RundownRef);
    return removed;
}

_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
static BOOLEAN
AcpQueryProtectedPathFlags(
    _In_ PCUNICODE_STRING Path,
    _Out_ PULONG Flags
    )
/*++
Routine Description:
    查询路径命中的表条目 Flags（原 AcpQueryProtectedPathFlags，2026-09-22
    随敏感表合并公开）：先用完整路径查一次（文件/目录条目均命中），
    未命中则沿 '\' 逐级上溯父目录（仅目录条目命中）。
    key 统一为 CoNormalizeDosPath 归一化小写 DOS 路径（热路径每 IO 一次
    非分页分配，与 Exempts 同款成本；卷缓存规避盘符解析）。
    上溯最低层级为卷根 "X:\"：根条目查一次后终止，不再上溯裸 "X:"。
    【修复记录】原 `if (!value)` 反转 bug（查不到反命中且 Flags=0 / 查到
    反跳过继续上溯——整表失效）——2026-09-22 修正为 `if (value)`。

Arguments:
    Path  - 待判定绝对路径（minifilter 归一化名，NT 设备路径形态；
            CoNormalizeDosPath 格式一转换为小写 DOS 后比对）。
    Flags - 命中时写回标志位（含 WKD_FP_FLAG_SENSITIVE/DIRECTORY，
            调用方按裁决域自行过滤解读）。

Return Value:
    TRUE = 命中表条目。
--*/
{
    PUNICODE_STRING normalizedPath = NULL;
    BOOLEAN found = FALSE;
    BOOLEAN fullLevel = TRUE;

    if (!CoCheckUnicodeStringValidity(Path) || !Flags) {
        return FALSE;
    }
    *Flags = 0;

    if (!NT_SUCCESS(CoNormalizeDosPath(&normalizedPath, Path))) {
        return FALSE;
    }

    for (;;) {
        PVOID value = CoLookupHashMapEntry(&g_SpEngine->ProtectedFileMap,
            normalizedPath->Buffer, normalizedPath->Length);

        if (value) {
            ULONG flags = (ULONG)(ULONG_PTR)value;

            /* 目录条目可命中后代；文件条目仅在完整路径层命中 */
            if (fullLevel || (flags & WKD_FP_FLAG_DIRECTORY)) {
                *Flags = flags;
                found = TRUE;
                break;
            }
        }

        fullLevel = FALSE;

        /* 上溯一级：截到上一个 '\' 边界（不含分隔符，并去掉新尾部的 '\'） */
        {
            USHORT chars = (USHORT)(normalizedPath->Length / sizeof(WCHAR));

            while (chars > 0 && normalizedPath->Buffer[chars - 1] != L'\\') chars--;
            if (chars == 0) break;

            while (chars > 0 && normalizedPath->Buffer[chars - 1] == L'\\') chars--;
            if (chars == 0) break;

            normalizedPath->Length = (USHORT)(chars * sizeof(WCHAR)); 
        }
    }

    CoFreeUnicodeStringSafe(normalizedPath);
    return found;
}

_Use_decl_annotations_
VOID
WkdFpRegisterSelfProcessPath(
    HANDLE ProcessId
    )
/*++
Routine Description:
    EDR 自身进程注册：解析 ProcessId 的镜像绝对路径，文件名为
    WkDefender@agent.exe / WkDefender@agent.dll 时注册为受保护文件。
    用于 agent 连接驱动时补齐其安装目录（加载期不可推导）。失败静默。
    运行期公共入口：先获取访问控制子系统引擎 rundown（引擎关闭中 →
    fail-open 直接返回，不访问路径表）。

Arguments:
    ProcessId - 待注册进程（ALPC 连接方的 ClientId.UniqueProcess）。
--*/
{
    PEPROCESS process = NULL;
    PUNICODE_STRING imagePath = NULL;
    UNICODE_STRING basename;
    UNICODE_STRING agentExeName;
    UNICODE_STRING agentDllName;

    if (ProcessId == NULL) {
        return;
    }

    /* 2026-10 单例化：直接访问全局唯一实例 g_SpEngine。NULL（引擎未建/
     * 已清空）→ 退化直行；Acquire 失败（关闭中/已排空）→ fail-open 返回。 */
    if (g_SpEngine == NULL || !ExAcquireRundownProtection(&g_SpEngine->RundownRef)) {
        return;
    }

    RtlInitUnicodeString(&agentExeName, L"WkDefender@agent.exe");
    RtlInitUnicodeString(&agentDllName, L"WkDefender@agent.dll");

    if (!NT_SUCCESS(PsLookupProcessByProcessId(ProcessId, &process))) {
        goto Cleanup;
    }

    if (!NT_SUCCESS(SeLocateProcessImageName(process, &imagePath)) ||
        imagePath == NULL) {
        goto CleanupDeref;
    }

    if (NT_SUCCESS(CoGetBasenameFromPath(imagePath, &basename)) &&
        (RtlEqualUnicodeString(&basename, &agentExeName, TRUE) ||
         RtlEqualUnicodeString(&basename, &agentDllName, TRUE))) {
        (VOID)AcpRegisterProtectedPath(imagePath, FPP_BLOCK_SELF_FILE, FALSE);
    }

    ExFreePool(imagePath);

CleanupDeref:
    ObDereferenceObject(process);

Cleanup:
    if (g_SpEngine != NULL) ExReleaseRundownProtection(&g_SpEngine->RundownRef);
}

/* ============================================================================
 * 敏感系统文件域（2026-09-22 自 FileSystem\FileScanner.c g_FsSensitiveMap
 * 迁入，一张表统一托管——原表撤销，见本文件头【架构】）：
 *   - 播种系统固有敏感路径（表条目统一绝对路径形态：\SystemRoot\ 或盘符
 *     开头，CoNormalizeDosPath 归一化；另含逐卷根 NTFS 元数据注入），条目
 *     自动附加 WKD_FP_FLAG_SENSITIVE 域标记；静态播种与运行期动态注册
 *     （AcRegisterSensitiveSystemPath）统一走
 *     AcpRegisterProtectedPath + SENSITIVE 位（2026-09-23 归一，原
 *     FppSeedSensitiveEntry 已删除）；
 *   - EFI 引导目录不播种（无盘符 ESP 卷号不可推导，agent 经
 *     AcRegisterSensitiveSystemPath 动态注册）；
 *   - 播种位重映射：原 FS DELETE=0x01/RENAME=0x02/HARDLINK=0x04 →
 *     FP DELETE=0x02/RENAME=0x04/HARDLINK=0x10（Exempts.h 统一位域）；
 *   - 裁决分域：自保护裁决对 SENSITIVE 条目放行（AcpShouldBlockFileAccess
 *     Internal 域过滤），敏感判定只认 SENSITIVE 条目（双向过滤语义保真）。
 * ========================================================================== */

/* 播种源条目：绝对路径（统一形态——"\SystemRoot\" 或盘符 "C:\" 开头均可，
 * CoNormalizeDosPath 归一化为小写 DOS key；2026-09-23 泛化：表内条目一律
 * 全路径书写，不再区分相对/绝对双形态）。敏感播种统一走
 * AcpRegisterProtectedPath + WKD_FP_FLAG_SENSITIVE（原 FppSeedSensitiveEntry
 * 已删除——归一化/入库职责与注册函数重叠，功能并入后按 AcRegisterSensitiveSystemPath
 * 同范式附加域标记，fail-open 由调用点 (VOID) 强转承载） */
typedef struct _WKD_SENSITIVE_SEED {
    PCWSTR  Path;                /* 绝对路径 */
    ULONG   Flags;
    BOOLEAN IsDirectory;
} WKD_SENSITIVE_SEED;

static const WKD_SENSITIVE_SEED WkdSensitivePathSeeds[] = {
    /* 注册表 hive（文件条目：删/改/硬链接全阻断位） */
    { L"\\SystemRoot\\System32\\config\\SAM",      FPP_SENSITIVE_DELETE_RENAME_HARDLINK, FALSE },
    { L"\\SystemRoot\\System32\\config\\SECURITY", FPP_SENSITIVE_DELETE_RENAME_HARDLINK, FALSE },
    { L"\\SystemRoot\\System32\\config\\SYSTEM",   FPP_SENSITIVE_DELETE_RENAME_HARDLINK, FALSE },
    { L"\\SystemRoot\\System32\\config\\SOFTWARE", FPP_SENSITIVE_DELETE_RENAME_HARDLINK, FALSE },
    { L"\\SystemRoot\\System32\\config\\DEFAULT",  FPP_SENSITIVE_DELETE_RENAME_HARDLINK, FALSE },
    /* 关键系统可执行（文件条目：删/改） */
    { L"\\SystemRoot\\System32\\lsass.exe",    FPP_SENSITIVE_DELETE_RENAME, FALSE },
    { L"\\SystemRoot\\System32\\csrss.exe",    FPP_SENSITIVE_DELETE_RENAME, FALSE },
    { L"\\SystemRoot\\System32\\smss.exe",     FPP_SENSITIVE_DELETE_RENAME, FALSE },
    { L"\\SystemRoot\\System32\\wininit.exe",  FPP_SENSITIVE_DELETE_RENAME, FALSE },
    { L"\\SystemRoot\\System32\\winlogon.exe", FPP_SENSITIVE_DELETE_RENAME, FALSE },
    { L"\\SystemRoot\\System32\\services.exe", FPP_SENSITIVE_DELETE_RENAME, FALSE },
    { L"\\SystemRoot\\System32\\ntoskrnl.exe", FPP_SENSITIVE_DELETE_RENAME, FALSE },
    { L"\\SystemRoot\\System32\\hal.dll",      FPP_SENSITIVE_DELETE_RENAME, FALSE },
    { L"\\SystemRoot\\System32\\ntdll.dll",    FPP_SENSITIVE_DELETE_RENAME, FALSE },
    { L"\\SystemRoot\\System32\\kernel32.dll", FPP_SENSITIVE_DELETE_RENAME, FALSE },
    /* 目录条目（命中后代 = 原包含匹配语义；精确目录路径天然防
     *  c:\notwindows\system32\drivers 类边界误报） */
    { L"\\SystemRoot\\System32\\drivers", FPP_SENSITIVE_DELETE_RENAME, TRUE },
    { L"\\SystemRoot\\Boot",              FPP_SENSITIVE_DELETE_RENAME, TRUE },
};

/*++
 * AcpSeedSensitivePaths
 *   播种敏感域静态条目：表条目统一为绝对路径形态（\SystemRoot\ 或盘符开头，
 *   CoNormalizeDosPath 归一化为小写 DOS key 后入库；2026-09-23 泛化——不再
 *   区分相对/绝对双形态，表内可直接承载任意路径，与运行期动态通道
 *   AcRegisterSensitiveSystemPath（AcRegisterSensitiveSystemPath）互补）。合法表条目语义
 *   与原 g_FsSensitivePaths 保真（后缀匹配 → 文件精确条目；包含匹配 → 目录
 *   条目；Block 位逐条不变）。
 *   入库统一 AcpRegisterProtectedPath + WKD_FP_FLAG_SENSITIVE（原
 *   FppSeedSensitiveEntry 已删，域标记范式对齐 AcRegisterSensitiveSystemPath）；
 *   fail-open：失败条目丢弃，表内其余条目照常生效。
 *   EFI 引导目录不在此播种（无盘符 ESP 卷号不可推导，见专节头注释）。
 *--*/
_Use_decl_annotations_
static NTSTATUS
AcpSeedSensitivePaths(
    VOID
    )
{
    NTSTATUS status;

    for (ULONG i = 0; i < ARRAYSIZE(WkdSensitivePathSeeds); i++) {
        UNICODE_STRING path;

        RtlInitUnicodeString(&path, WkdSensitivePathSeeds[i].Path);
        status = AcpRegisterProtectedPath(
            &path,
            WkdSensitivePathSeeds[i].Flags | WKD_FP_FLAG_SENSITIVE,
            WkdSensitivePathSeeds[i].IsDirectory
        );
        if (!NT_SUCCESS(status)) return status;
    }

    /* Boot 管理器（\bootmgr，位于系统卷根而非 \Windows 目录）：
     *   \SystemRoot → "c:\windows" → 截卷根 "c:\" → 拼 "bootmgr" 入库 */
    {
        UNICODE_STRING usSystemRootNt;
        PUNICODE_STRING usSystemRootDos = NULL;
        UNICODE_STRING usBootMgr;
        WCHAR bootMgr[16];
        ULONG rootChars;
        ULONG offset;
        
        RtlInitUnicodeString(&usSystemRootNt, L"\\SystemRoot\\");
        status = CoNormalizeDosPath(&usSystemRootDos, &usSystemRootNt);
        if (!NT_SUCCESS(status)) return status;

        rootChars = (usSystemRootDos->Length / sizeof(WCHAR) >= 3 &&
                     usSystemRootDos->Buffer[2] == L'\\') ? 3 : 2;
        RtlCopyMemory(bootMgr, usSystemRootDos->Buffer, rootChars * sizeof(WCHAR));

        offset = rootChars;
        if (rootChars == 2) bootMgr[offset++] = L'\\';
        RtlCopyMemory(&bootMgr[offset], L"bootmgr", 8 * sizeof(WCHAR));

        RtlInitUnicodeString(&usBootMgr, bootMgr);
        status = AcpRegisterProtectedPath(
            &usBootMgr, FPP_SENSITIVE_DELETE_RENAME | WKD_FP_FLAG_SENSITIVE, FALSE);

        CoFreeUnicodeStringSafe(usSystemRootDos);
    }

    return status;
}

/*++
 * AcpSeedSensitiveVolumeMetadata
 *   播种 NTFS 元数据文件：任意本地卷根均存在（原后缀匹配天然跨卷）→
 *   逐盘符注入（26 盘符全注入，未挂载盘符条目永不命中、无害，免运行时
 *   卷枚举）。$Extend 改目录条目（命中 $UsnJrnl/$Quota/$ObjId 等子树 =
 *   覆盖实际篡改面，较原精确命中范围略扩）。
 *--*/
_Use_decl_annotations_
static NTSTATUS
AcpSeedSensitiveVolumeMetadata(
    VOID
    )
{
    NTSTATUS status;
    static const WCHAR MetadataFiles[][16] = {
        L"$MFT", L"$MFTMirr", L"$LogFile", L"$Volume", L"$AttrDef",
        L"$Bitmap", L"$Boot", L"$BadClus", L"$Secure", L"$UpCase",
        L"$Extend"
    };

    for (WCHAR drive = L'A'; drive <= L'Z'; drive++) {
        WCHAR meta[24] = { 0 };
        UNICODE_STRING usMetadataDos = {
            .Buffer = meta,
            .Length = 0,
            .MaximumLength = sizeof(meta)
        };
        PUNICODE_STRING usMetadataNt = NULL;
        UNICODE_STRING usExtend;

        meta[0] = drive;
        meta[1] = L':';
        meta[2] = L'\\';
        usMetadataDos.Length = 3 * sizeof(WCHAR);

        status = FsLookupVolumeNtDeviceName(&usMetadataDos, &usMetadataNt);
        if (!NT_SUCCESS(status)) continue;

        for (ULONG i = 0; i < ARRAYSIZE(MetadataFiles); i++) {
            SIZE_T metaCch = 0;

            RtlStringCbLengthW(MetadataFiles[i], sizeof(MetadataFiles[i]), &metaCch);
            RtlCopyMemory(&meta[3], MetadataFiles[i], metaCch);

            RtlInitUnicodeString(&usMetadataDos, meta);
            status = AcpRegisterProtectedPath(&usMetadataDos,
                FPP_SENSITIVE_DELETE_RENAME | WKD_FP_FLAG_SENSITIVE, FALSE);
            if (!NT_SUCCESS(status)) return status;
        }        
    }

    return STATUS_SUCCESS;
}

/*++
 * AcRegisterSensitiveSystemPath
 *   敏感域动态注册（编排层 AcRegisterSensitiveSystemPath 的实现承载）：强制
 *   附加 WKD_FP_FLAG_SENSITIVE 域标记后入库——与自保护域 AcpRegisterProtectedPath
 *   同表同覆盖语义，域标记由本 API 自动打（调用方 Flags 只传操作位）。
 *   运行期公共入口：先获取访问控制子系统引擎 rundown（引擎关闭中 →
 *   fail-open 返回 STATUS_INVALID_DEVICE_STATE，不访问路径表）。
 *--*/
_Use_decl_annotations_
NTSTATUS
AcRegisterSensitiveSystemPath(
    PCUNICODE_STRING Path,
    ULONG Flags,
    BOOLEAN IsDirectory
    )
{
    NTSTATUS status;

    if (Flags == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    /* 2026-10 单例化：直接访问全局唯一实例 g_SpEngine。NULL → 退化直行；
     * Acquire 失败（引擎关闭中/已排空）→ fail-open 返回，不访问路径表。 */
    if (g_SpEngine == NULL || !ExAcquireRundownProtection(&g_SpEngine->RundownRef)) {
        return STATUS_INVALID_DEVICE_STATE;   /* 引擎关闭中/已排空：卸载窗口 fail-open */
    }

    /* 同 key 跨域覆盖为合法操作（覆盖后域随最新注册切换） */
    status = AcpRegisterProtectedPath(Path, Flags | WKD_FP_FLAG_SENSITIVE, IsDirectory);

    if (g_SpEngine != NULL) ExReleaseRundownProtection(&g_SpEngine->RundownRef);
    return status;
}

/*++
 * AcIsSensitiveSystemFile
 *   敏感域判定（原 FileScanner.c FspIsSensitiveSystemFile，2026-09-22 迁入
 *   一张表统一托管）：命中带 WKD_FP_FLAG_SENSITIVE 的条目后按操作位输出
 *   三 Boolean；自保护条目（无 SENSITIVE 标记）永不误报评分信号。
 *   【行为契约保真】写/打开=允许并记录（调用方上送 SENSITIVE_WRITE）；
 *   删/改名=拒绝信号（PreSetInfo 敏感分支消费，可信豁免在调用方）；
 *   硬链接=无条件拒绝信号（T1003.003）。
 *   运行期公共入口：先获取访问控制子系统引擎 rundown（引擎关闭中 →
 *   fail-open 返回 FALSE，不访问路径表）。
 *--*/
_Use_decl_annotations_
BOOLEAN
AcIsSensitiveSystemFile(
    PCUNICODE_STRING FilePath,
    _Out_opt_ PBOOLEAN BlockDelete,
    _Out_opt_ PBOOLEAN BlockRename,
    _Out_opt_ PBOOLEAN BlockHardLink
    )
{
    ULONG flags;
    BOOLEAN result;

    if (!CoCheckUnicodeStringValidity(FilePath)) {
        return FALSE;
    }
    if (BlockDelete) *BlockDelete = FALSE;
    if (BlockRename) *BlockRename = FALSE;
    if (BlockHardLink) *BlockHardLink = FALSE;

    if (!ExAcquireRundownProtection(&g_SpEngine->RundownRef)) {
        return FALSE;
    }

    if (!AcpQueryProtectedPathFlags(FilePath, &flags)) {
        result = FALSE;
        goto Cleanup;
    }

    /* 双向过滤：只认敏感域条目 */
    if (!(flags & WKD_FP_FLAG_SENSITIVE)) {
        result = FALSE;
        goto Cleanup;
    }

    if (BlockDelete) {
        *BlockDelete = (flags & WKD_FP_BLOCK_DELETE) != 0;
    }
    if (BlockRename) {
        *BlockRename = (flags & WKD_FP_BLOCK_RENAME) != 0;
    }
    if (BlockHardLink) {
        *BlockHardLink = (flags & WKD_FP_BLOCK_HARDLINK) != 0;
    }
    result = TRUE;

Cleanup:
    ExReleaseRundownProtection(&g_SpEngine->RundownRef);
    return result;
}

/**************************************************/
/*                    EDR 自保护裁决                */
/**************************************************/

_Use_decl_annotations_
BOOLEAN
AcpShouldBlockFileAccessInternal(
    _In_ HANDLE ProcessId,
    _In_ PCUNICODE_STRING FileName,
    _In_ ACCESS_MASK DesiredAccess,
    _In_ BOOLEAN IsWriteOp
    )
/*++
Routine Description:
    EDR 自保护阻断裁决（T1562.001）：受保护路径上的写/删/改名/执行映射。
    豁免可信进程（ExtShouldTrutProcess），防系统正常维护被误阻断。

Arguments:
    ProcessId     - 发起进程。
    FileName      - 文件路径（minifilter 归一化名，NT 设备路径形态）。
    DesiredAccess - 期望访问掩码（PreSetInformation 传 0，由 IsWriteOp 表达）。
    IsWriteOp     - 写类操作（rename/delete 等不落 DesiredAccess 的场景）。

Return Value:
    TRUE = 阻断（调用方返回 STATUS_ACCESS_DENIED）。
--*/
{
    ULONG flags;
    BOOLEAN wantWrite;
    BOOLEAN wantDelete;
    BOOLEAN wantExecute;

    if (!ProcessId || ExtShouldTrutProcess(ProcessId) ||
        !CoCheckUnicodeStringValidity(FileName)) {
        return FALSE;
    }

    wantWrite = (DesiredAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA)) != 0;
    wantDelete = (DesiredAccess & DELETE) != 0;
    /* FILE_EXECUTE - 请求以“可执行”方式打开文件 (IRP_MJ_CREATE) "不可靠"
     * SECTION_MAP_EXECUTE - 请求将文件映射为可执行内存
     *      (IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION) */
    wantExecute = (DesiredAccess & SECTION_MAP_EXECUTE) != 0;

    if (!AcpQueryProtectedPathFlags(FileName, &flags)) {
        return FALSE;
    }

    if (flags & WKD_FP_FLAG_SENSITIVE) {
        /* 敏感域条目（评分/审计信号源）不参与自保护裁决：写/打开=允许并
         * 记录（SENSITIVE_WRITE 上送），删/改名阻断由 PreSetInformation
         * 敏感分支承接（原统计口径不漂移）。 */
        return FALSE;
    }

    if ((wantWrite && (flags & WKD_FP_BLOCK_WRITE)) ||
        (wantDelete && (flags & WKD_FP_BLOCK_DELETE)) ||
        (wantExecute && (flags & WKD_FP_BLOCK_MAPPING)) ||
        (IsWriteOp && (flags & WKD_FP_BLOCK_RENAME))) {
        return TRUE;
    }

    return FALSE;
}
