/**************************************************/
/*                                                    */
/*  WkDefender 文件系统子系统——编排器                 */
/*                                                    */
/*  职责（2026-09-13 重构）：                          */
/*    统一调度 FileSystem 目录内 8 个能力模块           */
/*    （FileScan / USBDeviceControl /                  */
/*     ProcessFileContext / PostCreate /        */
/*     PostWrite / FileBackupEngine /           */
/*     NamedPipeMonitor / PreAcquireSection）与         */
/*    薄层（Callbacks\FileSystemNotification）的         */
/*    生命周期管理，并向子系统外部暴露统一服务          */
/*    （FsInitializeFileSystemEngine / FsCleanup / 备份回滚服务）。      */
/*                                                    */
/*  架构分层：                                         */
/*    Include\FileSystem.h                对外公共头     */
/*    FileSystem\FileSystemInternal.h     内部私有头     */
/*    FileSystem\FileSystem.c       编排器(本文件)      */
/*    FileSystem\*.c                分析能力模块        */
/*    Callbacks\FileSystemNotification.{c,h} 薄层      */
/*                                                    */
/*  初始化顺序（经薄层 CbRegisterFileSystemFilter 的              */
/*  StartFiltering 分界）：                            */
/*    FileScan → UDC → Pfcp → Poc → Pwc →             */
/*    薄层注册（minifilter+端口+StartFiltering）→       */
/*    Pas → FBE → NPM                                 */
/*                                                    */
/*  清理顺序（严格逆序）：                             */
/*    NPM → FBE → Pas → Pwc → Poc → Pfcp → Udc →      */
/*    FileScan → 薄层反注册（关端口+反注册）            */
/*                                                    */
/*  Copyright (c) 2026 WkDefender                      */
/**************************************************/

#include <ntifs.h>
#include <ntddk.h>
#include <fltkernel.h>

#include "FileSystemInternal.h"   /* 内部私有头（2026-10 头重构更名）：include 公共头 + 内部接口 */
#include "../Process/ProcessMonitor.h"   /* WKD_PROCESS/WKD_FILE_CONTEXT 完整定义 + FsCreateWkdFileContextLazy 声明（2026-10 自 PostWrite 迁入） */

/**************************************************/
/*                   全局状态                      */
/**************************************************/

/* 子系统初始化位图（编排器内独享；各模块 Shutdown 自带 is-active 门控，
 * 位图仅用于失败路径的精确逆序回退与 DriverEntry 状态查询） */
#define WKD_FS_INIT_SCAN        0x00000001  /* FspInitializeScanner    成功 */
#define WKD_FS_INIT_UDC         0x00000002  /* WkdUdcInitialize       成功 */
#define WKD_FS_INIT_PFCP        0x00000004  /* WkdPfcpInitialize      成功 */
#define WKD_FS_INIT_POC         0x00000008  /* FspInitializePostCreateCallback       成功 */
#define WKD_FS_INIT_PWC         0x00000010  /* FspInitializePostWriteCallback       成功 */
#define WKD_FS_INIT_FILTER      0x00000020  /* CbRegisterFileSystemFilter       成功（薄层注册） */
#define WKD_FS_INIT_PAS         0x00000040  /* FspInitializePreAcquireSectionCallback       成功 */
#define WKD_FS_INIT_FBE         0x00000080  /* FspInitializeBackupFile          成功 */
#define WKD_FS_INIT_NPM         0x00000100  /* WkdNpmInitialize       成功 */
#define WKD_FS_INIT_PC          0x00000200  /* FspInitializePreCreateCallback  成功 */
#define WKD_FS_INIT_PW          0x00000400  /* FspInitializePreWriteCallback   成功 */
#define WKD_FS_INIT_PSI         0x00000800  /* FspInitializePreSetInformationCallback 成功 */
/* WKD_FS_INIT_PROTECT 0x00001000 已废弃（2026-09-23 挂载）：受保护路径表建表随
 * 访问控制子系统引擎（AcInitializeAccessControlEngine 内 AcInitializeProctectedPathAccessControl，
 * 表已内嵌 g_SpEngine->ProtectedFileMap），不再由文件系统子系统编排。 */
#define WKD_FS_INIT_HONEY       0x00004000  /* FspInitializeHoneypotMonitor 成功（蜜罐文件名表，FileScan 模块） */

/* 文件系统子系统核心对象（2026-10 组件状态聚合，类型见内部私有头九分区）：
 *  - InitState：初始化位图（编排器内独享；各模块 Shutdown 自带 is-active 门控，
 *    位图仅用于失败路径的精确逆序回退与 DriverEntry 状态查询）；
 *  - Pas/Poc/Pwc/Udc/Fbe：有状态组件（各 .c 内宏别名收口）；
 *  - PreCreate/PreWrite/PreSetInfo：无状态组件三件套（门控+Config+Stats）。 */
WKD_FILESYSTEM_ENGINE WkdFileSystemEngine;

/**************************************************/
/*              FsInitializeFileSystemEngine / FsCleanup           */
/**************************************************/

/*++
 * FsInitializeFileSystemEngine
 *   文件系统子系统统一初始化（编排器入口）。
 *
 *   顺序说明（2026-09-13 重构，与薄层原 CbInitializeFileSystemNotification
 *   + WkdEntry 中 FspInitializeBackupFile/WkdNpmInitialize 三段拼接等价）：
 *     ① FileScan（蜜罐/速率/排除/进程退出回调）——与薄层无关的独立模块；
 *     ② UDC / Pfcp ——fault-tolerant 门控，当前保持注释禁用（未接入流水线）；
 *     ③ Poc / Pwc ——verdict 缓存与 post-write 检测；
 *     ④ CbRegisterFileSystemFilter（薄层）：minifilter 注册 + YARA 端口 + StartFiltering；
 *     ⑤ FspInitializePreAcquireSectionCallback：StartFiltering 生效后初始化，回调经 WkdPasIsActive()
 *        门控安全跳过初始化窗口；
 *     ⑥ FspInitializeBackupFile：依赖薄层创建的 FilterHandle（FltCreateFileEx 需非 NULL）；
 *     ⑦ WkdNpmInitialize：依赖薄层注册的 IRP_MJ_CREATE_NAMED_PIPE 回调。
 *     ⑧ 无状态流水线组件三件套（PreCreate/PreWrite/PreSetInfo）：统一例程式
 *        生命周期（2026-10），不依赖薄层/其他模块，恒成功。
 *
 *   失败策略：各能力模块失败非致命（对应能力降级，不阻断驱动加载主流程）；
 *   仅薄层注册（CbRegisterFileSystemFilter）失败视为子系统级失败——此时逆序回退已
 *   初始化的能力模块并返回错误，调用方（WkdEntry）不置 INIT_FS，卸载时
 *   不再触碰本子系统。
 *--*/
_Use_decl_annotations_
NTSTATUS
FsInitializeFileSystemEngine(
    _In_ const PDRIVER_OBJECT DriverObject
    )
{
    NTSTATUS status;
    ULONG initState = 0;

    if (!DriverObject) return STATUS_INVALID_PARAMETER;

    RtlZeroMemory(&WkdFileSystemEngine, sizeof(WKD_FILESYSTEM_ENGINE));
    ExInitializeRundownProtection(&WkdFileSystemEngine.RundownRef);

    /* ---- Step 1: 受保护路径（AccessControl\FileProtection）----
     * EDR 自保护的权威存储，PreCreate/PreWrite/PreSetInfo/PreAcquireSection
     * 四路自保护判定均查本表。
     * 【2026-09-23 挂载】建表调用已迁入访问控制子系统引擎初始化
     * （AcInitializeAccessControlEngine 内 AcInitializeProctectedPathAccessControl，
     * 表内嵌 g_SpEngine->ProtectedFileMap）——FS 引擎初始化窗口期
     * （本 Step 至 SP 引擎建立之间）公共入口判空 fail-open 放行，表空不阻断。
     * 失败非致命（fail-open），与下方各 Step 降级策略一致。 */

    /* ---- Step 2: 蜜罐文件 ----
     * 预填 12 条内置蜜罐名 + 支持动态增删（agent 下发自定义蜜罐名，见
     * WkdFsAddHoneypotPath）。失败非致命：表空 → 判定恒 FALSE，仅失去
     * canary 勒索评分信号（fail-open，对齐上述两表降级策略）。 */
    status = FspInitializeHoneypotMonitor();
    if (NT_SUCCESS(status)) initState |= WKD_FS_INIT_HONEY;

    /* ① FileScan：静态/统计分析能力（蜜罐 canary/速率表/排除表/进程退出回调）。
     *    失败非致命：失去静态阻断与速率计数能力，过滤主流程仍可运行。 */
    status = FspInitializeScanner();
    if (NT_SUCCESS(status)) initState |= WKD_FS_INIT_SCAN;

    /* ② USB 设备控制（只读卷写保护/autorun）：fail-safe 门控，未初始化放行。
     *    当前未接入流水线（薄层 InstanceSetup/PreCreate/PreWrite 回调对未
     *    初始化模块安全放行），保持注释禁用——与薄层原代码一致。 */
    //status = WkdUdcInitialize();
    //if (!NT_SUCCESS(status)) {
    //    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
    //        "[WkDefender] WkdUdcInitialize failed (non-fatal): 0x%X\n", status);
    //} else {
    //    initState |= WKD_FS_INIT_UDC;
    //}

    /* ②' 勒索行为评分（ProcessFileContext）：失败非致命（仅失去弱信号评分上报）。
     *     当前保持注释禁用——与薄层原代码一致。 */
    //status = WkdPfcpInitialize();
    //if (!NT_SUCCESS(status)) {
    //    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
    //        "[WkDefender] WkdPfcpInitialize failed (non-fatal): 0x%X\n", status);
    //} else {
    //    initState |= WKD_FS_INIT_PFCP;
    //}

    status = FspInitializePreCreateCallback();
    if (NT_SUCCESS(status)) initState |= WKD_FS_INIT_PC;

    status = FspInitializePostCreateCallback();
    if (NT_SUCCESS(status)) initState |= WKD_FS_INIT_POC;

    status = FspInitializePreWriteCallback();
    if (NT_SUCCESS(status)) initState |= WKD_FS_INIT_PW;

    status = FspInitializePostWriteCallback();
    if (NT_SUCCESS(status)) initState |= WKD_FS_INIT_PWC;

    status = FspInitializePreAcquireSectionCallback();
    if (NT_SUCCESS(status)) initState |= WKD_FS_INIT_PAS;

    status = FspInitializePreSetInformationCallback();
    if (NT_SUCCESS(status)) initState |= WKD_FS_INIT_PSI;

    status = FspInitializeBackupFile();
    if (NT_SUCCESS(status)) initState |= WKD_FS_INIT_FBE;

    status = CbRegisterFileSystemFilter(DriverObject);
    if (NT_SUCCESS(status)) initState |= WKD_FS_INIT_FILTER;

    /* ⑦ 命名管道监控：依赖薄层注册的 IRP_MJ_CREATE_NAMED_PIPE 回调。
     *    WkdNpmIsActive() 状态门控覆盖初始化窗口（回调先于 Initialize
     *    触发时安全跳过，对齐 FBE State 门控）。阻断默认关（Audit）。
     *    初始化失败非致命（仅失去命名管道 C2/冒充检测能力）。 */
    //status = WkdNpmInitialize();
    //if (NT_SUCCESS(status)) initState |= WKD_FS_INIT_NPM;

    WkdFileSystemEngine.InitState = initState;
    return STATUS_SUCCESS;

Rollback:
    /* 逆序回退已成功初始化的能力模块（未含 NPM/FBE/Pas/三件套——位于薄层
     * 注册之后，绝不会走到；未含薄层注册——注册本身失败，FltUnregisterFilter
     * 由薄层内部 Cleanup 处理） */
    if (initState & WKD_FS_INIT_PWC)  WkdPwcShutdown();
    if (initState & WKD_FS_INIT_POC)  WkdPocShutdown();
    if (initState & WKD_FS_INIT_SCAN) FspShutdownScanner();
    if (initState & WKD_FS_INIT_HONEY) FspShutdownHoneypotMonitor();
    /* 受保护路径表【2026-10 时序移交】：不在 FS 内部失败回退释放——引擎
     * rundown 未排空前释放存在 ALPC/IRP 线程 UAF 窗口；改由 WkdEntry
     * Cleanup 在 SpShutdownSelfProtectionEngine 之后统一释放。 */
    WkdFileSystemEngine.InitState = 0;
    return status;
}

/*++
 * FsCleanup
 *   文件系统子系统统一卸载（编排器入口），严格逆序：
 *     三件套 → NPM → FBE → Pas → Pwc → Poc → Pfcp → Udc → FileScan → 薄层反注册。
 *   各模块清理自带 is-active/is-initialized 门控（Shutdown 幂等），
 *   位图仅用于失败路径的精确回退，此处按全量逆序调用即可。
 *--*/
_Use_decl_annotations_
VOID
FsCleanup(
    _In_ PDRIVER_OBJECT DriverObject
    )
{
    /* 子系统级卸载竞态防护：等待所有在途（已 Acquire）的流水线回调退出；
     * 此后新回调经壳 Acquire 失败直接放行（fail-open），后续逆序清理安全。 */
    ExWaitForRundownProtectionRelease(&WkdFileSystemEngine.RundownRef);

    /* 无状态流水线组件三件套清理（逆序对称：编排 ⑧ 最后初始化 → 最优先清理）。
     * 无资源可释，仅清门控；Shutdown 例程幂等，按位图精确门控。 */
    if (WkdFileSystemEngine.InitState & WKD_FS_INIT_PSI) {
        FspShutdownPreSetInfoContext();
    }
    if (WkdFileSystemEngine.InitState & WKD_FS_INIT_PW) {
        FspShutdownPreWriteContext();
    }
    if (WkdFileSystemEngine.InitState & WKD_FS_INIT_PC) {
        FspShutdownPreCreateContext();
    }

    /* 命名管道监控清理（先于 Pas/薄层反注册，回调仍引用其状态） */
    if (WkdFileSystemEngine.InitState & WKD_FS_INIT_NPM) {
        WkdNpmShutdown();
    }

    /* 勒索 CoW 备份/回滚引擎清理（先于薄层反注册，回调仍引用 FBE 状态） */
    if (WkdFileSystemEngine.InitState & WKD_FS_INIT_FBE) {
        FbeShutdown();
    }

    /* 代码执行映射检测引擎逆序清理（先于回调反注册，状态门控已置位） */
    if (WkdFileSystemEngine.InitState & WKD_FS_INIT_PAS) {
        WkdPasShutdown();
    }

    /* PostWrite 行为检测清理：反注册进程退出回调 + 清空 64 槽活动表 */
    if (WkdFileSystemEngine.InitState & WKD_FS_INIT_PWC) {
        WkdPwcShutdown();
    }

    /* PostCreate verdict 缓存清理 */
    if (WkdFileSystemEngine.InitState & WKD_FS_INIT_POC) {
        WkdPocShutdown();
    }

    /* 勒索行为评分（ProcessFileContext）清理（定时器/槽表） */
    if (WkdFileSystemEngine.InitState & WKD_FS_INIT_PFCP) {
        WkdPfcpShutdown();
    }

    /* USB 设备控制清理 */
    if (WkdFileSystemEngine.InitState & WKD_FS_INIT_UDC) {
        WkdUdcShutdown();
    }

    /* 静态分析能力模块清理：移除进程退出回调 + 释放蜜罐 canary + 重置活动表 */
    if (WkdFileSystemEngine.InitState & WKD_FS_INIT_SCAN) {
        FspShutdownScanner();
    }

    /* 薄层反注册：关闭 YARA 端口 + FltUnregisterFilter（最后执行） */
    if (WkdFileSystemEngine.InitState & WKD_FS_INIT_FILTER) {
        FsUnregisterFilter(DriverObject);
    }

    /* 蜜罐文件名表清理（FileScanner 模块；⓪'' 在 ⓪' 敏感表之后初始化 →
     * 逆序先于敏感表释放；无跨模块依赖，独立 HashMap 随即可安全销毁） */
    if (WkdFileSystemEngine.InitState & WKD_FS_INIT_HONEY) {
        FspShutdownHoneypotMonitor();
    }

    /* 受保护路径表清理【2026-09-23 挂载】：原清理由 WkdFpShutdown 承担，
     * 已随表迁入访问控制子系统引擎对象——释放并入 SpShutdownSelfProtectionEngine
     * 内部（引擎 rundown 排空 + g_SpEngine 置空之前完成），WkdEntry
     * DriverUnload/Cleanup 中的两处 WkdFpShutdown 调用已删除（引擎释放后调用
     * 将 UAF）。此处仅保留历史注释，无实际动作。 */

    /* 卷映射管理器清理（FileSystem\VolumeManager.c，2026-09-23 对象化重构）：
     * 独立于 InitState 位图——DriverEntry 早期无条件初始化、无失败模式；
     * 置于薄层反注册/蜜罐表之后：Image/FS/Process/Exempts 多域运行期正查
     * （CoNormalizeDosPath → FsLookupVolumeDosDeviceName）的最后消费路径
     * 退出后再排空 rundown，此后新查询拒入 fail-open（STATUS_DELETE_PENDING）。 */
    FsCleanupVolumeDosNameCache();

    WkdFileSystemEngine.InitState = 0;
}

/**************************************************/
/*            备份服务（FBE 统一封装面）             */
/**************************************************/

/*++
 * FsBackupRollbackProcess
 *   按进程回滚勒索 CoW 备份（封装 FbeRollbackProcess）。
 *   供 ALPC SERVICE_ROLLBACK 调用。
 *--*/
_Use_decl_annotations_
FBE_ROLLBACK_RESULT
FsBackupRollbackProcess(
    _In_ HANDLE ProcessId,
    _Out_opt_ PULONG FilesRestored
    )
{
    return FbeRollbackProcess(ProcessId, FilesRestored);
}

/**************************************************/
/*               敏感系统文件表（已迁移）           */
/**************************************************/

/**************************************************/
/*               敏感系统文件表（已迁移）           */
/**************************************************/

/* 敏感系统文件域已迁（2026-09-22 定稿：一张表两裁决域）——原表
 * （g_FsSensitiveMap）2026-10 回迁 FileScanner 后再次整块迁入
 * AccessControl\FileProtection.c，与 EDR 自保护表共用 WkdProtectedFileMap
 * 一张 HashMap（WKD_FP_FLAG_SENSITIVE 域标记 + 双向过滤）。编排器生命周期
 * 调用（Init ⓪' / FailRollback / FsCleanup 的 FspSensitiveTable*）随之撤销：
 * 播种并入 AcInitializeProctectedPathAccessControl（⓪，WKD_FS_INIT_PROTECT），
 * 释放随 WkdFpShutdown。判定/动态注册经 Exempts 公共门面
 * （AcIsSensitiveSystemFile / CoAdd|AcUnregisterSensitiveSystemPath）。 */

/**************************************************/
/*        文件行为上下文 Ensure（自 PostWrite 迁入）       */
/**************************************************/

/*++
 * FsCreateWkdFileContextLazy
 *   取得（或首次惰性挂载）进程文件行为上下文（2026-10 自 PostWrite 私有
 *   ProcessActivity[64] 静态槽迁入，纯惰性指针范式；2026-09-22 去 static
 *   改 Ensure 契约公开——FileScanner 速率计数合并 FileContext 载体共用；
 *   2026-10 实现随调用面收敛迁入本编排器文件）。
 *
 *   快路径：FileContext 已挂载 → 直接返回（绝大多数文件事件）；
 *   慢路径：首次文件事件分配 WKD_FILE_CONTEXT（NON_PAGED），初始化推锁与
 *     链表头，随后 InterlockedCompareExchangePointer CAS 发布（NULL→指针
 *     单向，永不替换）；NULL 返回仅内存失败一种（fail-open，不阻塞 IO）。
 *--*/
_Use_decl_annotations_
NTSTATUS
FsCreateWkdFileContextLazy(
    _Inout_ PWKD_PROCESS WkdProcess,
    _Out_opt_ PWKD_FILE_CONTEXT* WkdFileContext
    )
{
    PWKD_FILE_CONTEXT fileContext;
    
    if (!WkdProcess) return STATUS_INVALID_PARAMETER;
    if (WkdFileContext) *WkdFileContext = NULL;

    /* ---- Step 1: 快速路径（无副作用原子读：CAS(&p,NULL,NULL) 非 NULL 时不动 p） ---- */
    fileContext = (PWKD_FILE_CONTEXT)InterlockedCompareExchangePointer(
        &WkdProcess->FileContext, NULL, NULL);
    if (fileContext) {
        if (WkdFileContext) *WkdFileContext = fileContext;
        return STATUS_SUCCESS;
    }
    
    /* ---- Step 2: 慢速路径——惰性创建WKD_FILE_CONTEXT ---- */
    fileContext = ExAllocatePoolZero(NonPagedPoolNx, sizeof(WKD_FILE_CONTEXT), 'filC');
    if (!fileContext) return STATUS_NO_MEMORY;

    ExInitializePushLock(&fileContext->Lock);
    InitializeListHead(&fileContext->TrackedFileList);

    /* ---- Step 3: CAS 发布——单向 NULL→指针；输家释放副本并改用赢家上下文 */
    if (InterlockedCompareExchangePointer(
        &WkdProcess->FileContext, fileContext, NULL) != NULL) {
        ExFreePoolWithTag(fileContext, 'filC');
        fileContext = WkdProcess->FileContext;   /* 赢家已发布，直接复用 */
    }

    if (WkdFileContext) *WkdFileContext = fileContext;
    return STATUS_SUCCESS;
}