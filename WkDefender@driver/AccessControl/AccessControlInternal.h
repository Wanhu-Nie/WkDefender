/**************************************************/
/*                                                    */
/*  WkDefender 访问控制子系统私有头                     */
/*                                                    */
/*  【约束】（2026-10 头收口）：                      */
/*    仅 AccessControl\ 目录内 .c 文件包含；          */
/*    外部（FileSystem / Exempts / ALPC / WkdEntry）  */
/*    一律经 Include\AccessControl.h 公共头。          */
/*                                                    */
/*  【内容】                                          */
/*    - 自保护裁决内部封装（仅供 SelfProtectionEngine  */
/*      封装转调，外部禁止直接调用——统一经 SP 引擎     */
/*      公共出口，保证卸载窗口 rundown 收敛）；        */
/*    - 全局唯一引擎实例 g_SpEngine（定义于            */
/*      AccessControlEngine.c，子系统内部组件可直接    */
/*      访问；NULL = 引擎未建/已清空，访问方退化直行）。*/
/*                                                    */
/*  Copyright (c) 2026 WkDefender                      */
/**************************************************/

#ifndef _WKD_ACCESS_CONTROL_INTERNAL_H_
#define _WKD_ACCESS_CONTROL_INTERNAL_H_

#pragma once

#include <ntifs.h>
#include "SelfProtectionEngine.h"   /* 引擎公共出口（PWKD_ACCESS_CONTROL_ENGINE 类型等） */
#include "../Common/HashMap.h"      /* WKD_HASH_MAP 类型（ProtectedFileMap 引擎成员，2026-09-23 挂载） */

/* ============================================================================
 * 引擎主结构（2026-10 单例化：自 AccessControlEngine.c 移入私有头，供子系统
 * 内部组件直接访问全局唯一实例 g_SpEngine 的成员；外部禁止包含本头）。
 * ============================================================================ */
struct _WKD_ACCESS_CONTROL_ENGINE {
    EX_RUNDOWN_REF              RundownRef;             /* 唯一生命周期保护（外部异步入口使用） */

    /* 受保护路径表（2026-09-23 挂载：原 AccessControl\FileProtection.c 静态
     * 全局 WkdProtectedFileMap 迁入引擎对象）。依赖 ExAllocatePoolZero 零初始化
     * （Entries==NULL → CoFreeHashMap 幂等直接返回）；建表由
     * AcInitializeAccessControlEngine 内 AcInitializeProctectedPathAccessControl
     * 完成（g_SpEngine=engine 赋值后），释放由 SpShutdownSelfProtectionEngine
     * 内 WkdFpShutdown 完成（引擎主结构释前）。 */
    WKD_HASH_MAP                ProtectedFileMap;

    /* 子模块句柄（2026-09-03 恢复） */
    struct _WKD_CALLBACK_PROTECTION*    CallbackProtection;     /* CP 子对象句柄 */
    struct _WKD_ANTIUNLOAD_PROTECTION*  AntiUnloadProtection;   /* AU 子对象句柄 */
    struct _WKD_ANTIDEBUG_PROTECTION*   AntiDebugProtection;    /* AD 子对象句柄 */
    struct _WKD_INTEGRITY_PROTECTION*   IntegrityProtection;    /* IM 子对象句柄 */
    struct _WKD_REGISTRY_PROTECTION*    RegistryProtection;     /* RG 子对象句柄（注册表自保护消费者） */
};

/*++ 全局唯一引擎实例（2026-10 单例化）
 *
 *   定义于 AccessControlEngine.c（原 SelfProtectionEngine.c），去 static
 *   供子系统内部组件直接访问。原 SppGetEngineRundownRef() 转发函数已删除，
 *   内部组件（如 FileProtection.c 的公共运行期入口）以此实例的 RundownRef
 *   做卸载窗口生命周期保护。NULL = 引擎未建/已清空，访问方需退化直行。
 *--*/
_IRQL_requires_max_(PASSIVE_LEVEL)
extern
PWKD_ACCESS_CONTROL_ENGINE
g_SpEngine;

/*++
 * AcpShouldBlockFileAccessInternal
 *   EDR 自保护裁决：受保护路径上的写/删/改名/执行映射是否应阻断。
 *   豁免可信进程（ExtShouldTrutProcess，防系统维护误阻断）。
 *
 *   【内部组件】仅供 SelfProtectionEngine 封装转调（AcShouldBlockFileAccess
 *   内部获取引擎 rundown 后调用本函数）；本函数自身不再获取 rundown
 *   （调用方已持，嵌套获取无意义）。外部（FileSystem 回调等）禁止直接
 *   调用——统一经 SP 引擎公共出口，保证卸载窗口 rundown 收敛。
 *
 * Arguments:
 *    ProcessId     - 发起进程。
 *    FileName      - 文件路径（minifilter 归一化名，NT 设备路径形态）。
 *    DesiredAccess - 期望访问掩码（0 = 由 IsWriteOp 表达写意图）。
 *    IsWriteOp     - 写类操作（rename/delete 等不落 DesiredAccess 的场景）。
 *
 * Return Value:
 *    TRUE = 阻断。
 *--*/
_IRQL_requires_max_(PASSIVE_LEVEL)
BOOLEAN
AcpShouldBlockFileAccessInternal(
    _In_ HANDLE ProcessId,
    _In_ PCUNICODE_STRING FileName,
    _In_ ACCESS_MASK DesiredAccess,
    _In_ BOOLEAN IsWriteOp
    );

#endif /* _WKD_ACCESS_CONTROL_INTERNAL_H_ */