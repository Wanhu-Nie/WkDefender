/**************************************************/
/*                                                    */
/*  WkDefender 访问控制子系统公共头                     */
/*                                                    */
/*  【架构定位】（2026-10 收口）：                    */
/*    访问控制/自保护域对外公共 API 的唯一头：          */
/*      - 受保护路径表公共入口（EDR 自保护 T1562.001   */
/*        + 敏感系统文件域，实现于                     */
/*        AccessControl\FileProtection.c）；          */
/*      - 访问控制引擎公共入口（实现于                 */
/*        AccessControl\AccessControlEngine.c，       */
/*        2026-10 由 SelfProtectionEngine.c 重命名）  */
/*        保留在 AccessControl\SelfProtectionEngine.h */
/*        （本头不重复，两者职责互补）。               */
/*                                                    */
/*  【分层】公共头 → 编排门面（Exempts.c 敏感域        */
/*    转发）→ FileProtection.c 私有实现（声明见       */
/*    AccessControl\AccessControlInternal.h，         */
/*    禁止 AccessControl 目录外包含）。               */
/*                                                    */
/*  【Rundown 契约】本头各运行期公共入口内部统一       */
/*    获取访问控制子系统引擎 EX_RUNDOWN_REF：         */
/*    引擎未建/关闭中 → 获取失败 → fail-open 直接     */
/*    返回（不访问路径表，卸载窗口安全收敛）。         */
/*    初始化（AcInitializeProctectedPathAccessControl）  */
/*    与收尾（WkdFpShutdown）为确定性上下文，不接      */
/*    rundown（见 WkdEntry DriverUnload 时序）。       */
/*                                                    */
/*  Copyright (c) 2026 WkDefender                      */
/**************************************************/

#ifndef _WKD_ACCESS_CONTROL_H_
#define _WKD_ACCESS_CONTROL_H_

#pragma once

#include <ntifs.h>
#include "Exempts.h"   /* 共享路径表 Value 位域（WKD_FP_BLOCK_ 系与 WKD_FP_FLAG_ 系，2026-09-22 统一两域位空间） */

#ifdef __cplusplus
extern "C" {
#endif

/*++
 * AcInitializeProctectedPathAccessControl
 *   建表并播种内置受保护路径（本驱动映像绝对路径 + 各卷 \WkdBackup
 *   备份目录 + 敏感系统文件域种子）。失败非致命：表为空即不阻断（fail-open）。
 *
 * Arguments:
 *    DriverObject - 驱动对象（IoQueryFullDriverPath 解析自身映像路径）。
 *
 * Return Value:
 *    STATUS_SUCCESS / STATUS_NO_MEMORY。
 *
 * Note:
 *   确定性上下文（DriverEntry 初始化期，无并发），不获取引擎 rundown。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
AcInitializeProctectedPathAccessControl(
    _In_ const PDRIVER_OBJECT DriverObject
    );

/*++
 * WkdFpShutdown
 *   释放路径表（CoFreeHashMap）。幂等。
 *
 * Note:
 *   确定性上下文（DriverUnload 收尾期；2026-10 自 FsCleanup 移交
 *   WkdEntry——须在引擎 rundown 排空与 Exempts 门面停止之后调用，
 *   保证本头运行期公共入口无在途使用者）。不获取引擎 rundown。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
VOID
WkdFpShutdown(
    VOID
    );

/*++
 * AcUnregisterSensitiveSystemPath
 *   注销受保护路径。返回 TRUE = 原存在并已移除。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
BOOLEAN
AcUnregisterSensitiveSystemPath(
    _In_ PCUNICODE_STRING Path
    );

/*++
 * WkdFpRegisterSelfProcessPath
 *   EDR 自身进程注册：解析 ProcessId 的镜像绝对路径，校验文件名为
 *   WkDefender@agent.exe/.dll 后注册为受保护文件。用于 agent 连接驱动
 *   时补齐其安装目录（驱动加载期无法推导）。失败静默（仅该路径失保护）。
 *
 * Arguments:
 *    ProcessId - 待注册进程（ALPC 连接方的 ClientId）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
VOID
WkdFpRegisterSelfProcessPath(
    _In_ HANDLE ProcessId
    );

/*++
 * AcRegisterSensitiveSystemPath
 *   敏感域动态注册（编排层 AcRegisterSensitiveSystemPath 的实现承载）：
 *   强制附加 WKD_FP_FLAG_SENSITIVE 域标记后入库（与自保护域
 *   AcpRegisterProtectedPath 同表同覆盖语义——域标记由本 API 自动打，
 *   调用方 Flags 只传操作位）。
 *
 * Arguments:
 *    Path        - 任意形态绝对路径（CoNormalizeDosPath 统一为小写 DOS key）。
 *    Flags       - WKD_FP_BLOCK_* 操作位组合（不得为 0）。
 *    IsDirectory - TRUE = 目录条目（命中后代文件）。
 *
 * Return Value:
 *    STATUS_SUCCESS / STATUS_INVALID_PARAMETER / STATUS_NO_MEMORY。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
AcRegisterSensitiveSystemPath(
    _In_ PCUNICODE_STRING Path,
    _In_ ULONG Flags,
    _In_ BOOLEAN IsDirectory
    );

/*++
 * AcIsSensitiveSystemFile
 *   敏感域判定（原 FileScanner.c FspIsSensitiveSystemFile，2026-09-22 迁入
 *   一张表统一托管）：命中带 WKD_FP_FLAG_SENSITIVE 的条目后按操作位输出
 *   三 Boolean（自保护条目因无 SENSITIVE 域标记永不误报）。
 *   【行为契约保真】写/打开=允许并记录（调用方上送 SENSITIVE_WRITE 评分）；
 *   删/改名=拒绝信号（PreSetInfo 敏感分支消费，可信豁免在调用方）；
 *   硬链接=无条件拒绝信号（T1003.003 强信号）。
 *
 * Arguments:
 *    FilePath     - 待判定绝对路径。
 *    BlockDelete / BlockRename / BlockHardLink - 仅命中时写回。
 *
 * Return Value:
 *    TRUE = 命中敏感域条目。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
BOOLEAN
AcIsSensitiveSystemFile(
    _In_ PCUNICODE_STRING FilePath,
    _Out_opt_ PBOOLEAN BlockDelete,
    _Out_opt_ PBOOLEAN BlockRename,
    _Out_opt_ PBOOLEAN BlockHardLink
    );

#ifdef __cplusplus
}
#endif

#endif /* _WKD_ACCESS_CONTROL_H_ */