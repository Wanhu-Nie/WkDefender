/*++
    Include/Common/Lookaside.h - 通用类型安全 Lookaside 池公共头（分页 / 非分页）

    Purpose:
        全项目 Lookaside 池唯一公共契约头（2026-09-22 自 Common\Lookaside.h
        提升至 Include 层级，对齐 Include\Exempts.h / Include\FileSystem.h
        的「实现居模块目录、契约住公共头」分层范式）。

        消除 NPAGED_LOOKASIDE_LIST / PAGED_LOOKASIDE_LIST
        初始化/分配/释放的样板代码，提供编译期类型安全和统一的生命周期管理。
        所有模块的固定大小对象池化均通过此层完成。

    Design:
        WKD_LOOKASIDE 是薄封装层，持有 NPAGED_LOOKASIDE_LIST 或
        PAGED_LOOKASIDE_LIST（union）+ 类型/元数据。
        WKD_LOOKASIDE_DECLARE 宏为指定类型生成类型安全的分配/释放函数。

        分配/释放统一经 ExportParser 特征码解析的 lookaside 函数指针
        （pfnExAllocateFromNPagedLookasideList 等），不直接链入 IAT——
       规避内核 lookaside 导出的 EDR 免疫面（对齐项目自保护策略）；
        未解析成功时回退 ExAllocatePoolWithTag（等价语义，仅无缓存复用）。

        内存类型由 CoInitializeLookaside 的 Type 参数决定（depth 固定为 0 =
        系统默认动态调优，不暴露缓存深度参数），分配标志自动推导：
          - WkdLookasideNonPaged：非分页，分配标志 = POOL_RAISE_IF_ALLOCATION_FAILURE | POOL_NX_ALLOCATION
          - WkdLookasidePaged   ：分页，   分配标志 = POOL_RAISE_IF_ALLOCATION_FAILURE

        注意 IRQL 约束：
          - 分页 lookaside 的分配/释放只能在 PASSIVE_LEVEL / APC_LEVEL；
          - 非分页 lookaside 的分配/释放可在 <= DISPATCH_LEVEL 使用。

        注意零化契约：CoAllocateLookaside 经 lookaside 快路径分配
        **不保证零化**，调用方对安全敏感字段（链表/签名/指针）必须显式
        RtlZeroMemory 或全字段初始化（各模块分配点已有此类处理）。

    Usage:
        // 1. 初始化（PASSIVE_LEVEL）— 指定内存类型
        CoInitializeLookaside(&g_MyLookaside, sizeof(MY_ENTRY), PoolTag_MyE, WkdLookasideNonPaged);

        // 2. 分配（非分页：<= DISPATCH_LEVEL；分页：<= APC_LEVEL）
        PMY_ENTRY p = (PMY_ENTRY)CoAllocateLookaside(&g_MyLookaside);
        RtlZeroMemory(p, sizeof(MY_ENTRY));   // lookaside 快路径不保证零化

        // 3. 释放（IRQL 约束同分配）
        WkdLookasideFree(&g_MyLookaside, p);

        // 4. 销毁（PASSIVE_LEVEL）
        CoDeleteLookaside(&g_MyLookaside);

    Copyright (c) WkDefender Team
--*/

#pragma once

#include <ntifs.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 类型定义
 * ============================================================================ */

//
// Lookaside 内存类型
//
typedef enum _WKD_LOOKASIDE_TYPE {
    WkdLookasideNonPaged = 0,   // 非分页（NonPagedPoolNx + POOL_NX_ALLOCATION），可 <= DISPATCH_LEVEL 使用
    WkdLookasidePaged ,         // 分页（PagedPool），仅 PASSIVE/APC_LEVEL 使用
    WkdLookasideUnknown
} WKD_LOOKASIDE_TYPE, *PWKD_LOOKASIDE_TYPE;

//
// Lookaside 池描述符
//
// 注意：union List 必须位于结构体开头。内部 NPAGED_LOOKASIDE_LIST 的
// SLIST_HEADER（16 字节对齐要求）需从结构起点对齐，故置其于 offset 0。
// 结构整体按 16 字节对齐，保证嵌入其它结构（WKD_CALLBACK_PROTECTION）
// 时，只要宿主基址 16 对齐（NonPagedPoolNx 池分配即满足），NPagedList 即正确对齐。
//
typedef struct DECLSPEC_ALIGN(16) _WKD_LOOKASIDE {
    //
    // 底层 Lookaside 句柄（置于开头以保证对齐）
    //
    union {
        NPAGED_LOOKASIDE_LIST NPagedList;   // 非分页 Lookaside 句柄（别名）
        PAGED_LOOKASIDE_LIST  PagedList;    // 分页 Lookaside 句柄（别名）
    } List;

    WKD_LOOKASIDE_TYPE Type;            // 内存类型（分页 / 非分页）

    SIZE_T ElementSize;                 // 单个元素大小（字节）
    ULONG PoolTag;                      // 四字符池标签

    //
    // 诊断统计（原子操作，无锁读取）
    //
    volatile LONG ActiveAllocated;      // 当前已分配数量
    volatile LONG TotalAllocated;       // 累计分配次数
    volatile LONG PeakAllocated;        // 峰值已分配数量
} WKD_LOOKASIDE, *PWKD_LOOKASIDE;

/* ============================================================================
 * 公共 API
 * ============================================================================ */

//
// 初始化 Lookaside 池（PASSIVE_LEVEL）
//
// ElementSize: 单个元素的大小（字节），必须 > 0
// PoolTag:     四字符池标签
// Type:        内存类型（分页 / 非分页），决定底层池类型与分配标志
//
// 内部将 depth 固定为 0（系统默认动态调优），不再暴露缓存深度参数。
//
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
CoInitializeLookaside(
    _Out_ PWKD_LOOKASIDE Lookaside,
    _In_ SIZE_T ElementSize,
    _In_ ULONG PoolTag,
    _In_ WKD_LOOKASIDE_TYPE Type
    );

//
// 销毁 Lookaside 池（PASSIVE_LEVEL）
// 调用前须确保所有已分配元素已释放。
// 仍有残留元素时打印 DbgPrint 警告（Debug 构建）。
//
_IRQL_requires_(PASSIVE_LEVEL)
VOID
CoDeleteLookaside(
    _Inout_ PWKD_LOOKASIDE Lookaside
    );

//
// 分配元素
// 非分页: <= DISPATCH_LEVEL；分页: <= APC_LEVEL。
// 返回 NULL 表示分配失败（池耗尽或系统分配失败）。
// 注意：返回的指针内容**不保证零化**（lookaside 快路径复用块），
// 安全敏感字段须调用方显式清零/初始化。
//
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
_Ret_maybenull_
PVOID
CoAllocateLookaside(
    _Inout_ PWKD_LOOKASIDE Lookaside
    );

//
// 释放元素
// 非分页: <= DISPATCH_LEVEL；分页: <= APC_LEVEL。
// Element 必须是由 CoAllocateLookaside 返回的非 NULL 指针。
// 释放后指针内容不确定，调用者不应再访问。
//
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdLookasideFree(
    _Inout_ PWKD_LOOKASIDE Lookaside,
    _In_ _Post_invalid_ PVOID Element
    );

/* ============================================================================
 * 类型安全宏封装
 *
 * 用法示例（在 .h 中声明，在 .c 中使用）：
 *
 *   // 头文件中声明
 *   WKD_LOOKASIDE_DECLARE(WkdCpLookaside, WKD_CALLBACK_ENTRY);
 *
 *   // 源文件中分配
 *   PWKD_CALLBACK_ENTRY entry = WkdCpLookasideAllocate(&g_Lookaside);
 *
 *   // 源文件中释放
 *   WkdCpLookasideFree(&g_Lookaside, entry);
 * ============================================================================ */

#define WKD_LOOKASIDE_DECLARE(LookasideName, ElementType)                     \
                                                                                \
    static __forceinline                                                      \
    _Must_inspect_result_                                                     \
    _Ret_maybenull_                                                           \
    ElementType*                                                              \
    LookasideName##Allocate(                                                  \
        _Inout_ PWKD_LOOKASIDE L                                              \
        )                                                                     \
    {                                                                         \
        return (ElementType*)CoAllocateLookaside(L);                         \
    }                                                                         \
                                                                                \
    static __forceinline                                                      \
    VOID                                                                      \
    LookasideName##Free(                                                      \
        _Inout_ PWKD_LOOKASIDE L,                                             \
        _In_ _Post_invalid_ ElementType* E                                     \
        )                                                                     \
    {                                                                         \
        WkdLookasideFree(L, (PVOID)(E));                                      \
    }

#ifdef __cplusplus
}
#endif
