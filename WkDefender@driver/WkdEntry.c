//#include "Common/Utils.h"
//#include "Common/HashSet.h"
//#include "Notification/MessageSync.h"
//#include "Notification/NotificationManager.h"
//#include "Process/ProcessMonitor.h"
//#include "Callbacks/ProcessNotification.h"

//#include "Callbacks/ObjectNotification.h"
//#include "Callbacks/ImageNotification.h"   /* 步骤3：镜像加载回调（独立模块，DEC-05） */
//#include "Object/ObjectManager.h"
//#include "Memory/MemorySignature.h"
//#include "Memory/AmsiBypassDetector.h"
//#include "Syscall/SyscallMonitor.h"
//#include "AnalysisEngine/AnalysisEngine.h"
//#include "AnalysisEngine/IocAppControl.h"
//#include "ThreatScoring/ThreatScoring.h"
//#include "Include/Exempts.h"
//#include "Process/ProcessPairContext.h"
#include "Include/FileSystem.h"      /* 文件系统子系统对外公共头（编排器 FsInitializeFileSystemEngine/FsCleanup + 备份服务，
                                        2026-09-13 重构：外部一律走 Include\FileSystem.h，
                                        禁止直接包含 FileSystem\FileSystemInternal.h 内部私有头） */
#include "Include/AccessControl.h"   /* 2026-10 头收口：访问控制公共头（受保护路径表收尾 WkdFpShutdown，移交至引擎排空后） */
#include <ntifs.h>

/* ==================================================================
 * [能力开放阶段-1] 2026-08-10：基础框架验证通过后开放的核心监控能力
 * 已开放：Utils / MessageSync / ProcessPairContext / NotificationManager
 *        / AnalysisEngine / ThreatScoring / Exempts / ProcessMonitor
 *        / ProcessNotify / ImageNotify
 * 未开放：ThreadNotify / ObjectNotify / Fs(minifilter) / FBE / NPM
 *        / Ms(MemorySignature) / ABD / AC(AppControl) / Sm(Syscall ETW)
 * ================================================================== */
#include "Common/Utils.h"
#include "Common/ExportParser.h"
#include "Notification/MessageSync.h"
#include "Process/ProcessPairContext.h"
#include "Notification/NotificationManager.h"
#include "Notification/AlpcService.h"
#include "AnalysisEngine/AnalysisEngine.h"
#include "ThreatScoring/ThreatScoring.h"
#include "Include/Exempts.h"
#include "Process/ProcessMonitor.h"
#include "Callbacks/ProcessNotification.h"
#include "Callbacks/ImageNotification.h"
#include "Callbacks/ThreadNotification.h"
#include "Callbacks/ObjectNotification.h"   /* 恢复：对象回调（OB PreOperation 剥离/监控），2026-09-03 */
#include "Callbacks/RegistryNotification.h" /* 恢复：注册表回调节点（CM），2026-09-03 */
#include "AccessControl/SelfProtectionEngine.h"   /* 自防护引擎（编排 CP/AU/AD/IM/RG） */
#include "Process/ProcessAccessProtection.h"       /* Pap 进程访问保护引擎（受保护进程剥离，2026-09-05） */
#include "Process/ThreadAccessProtection.h"        /* Tap 线程访问保护引擎（线程级剥离，2026-09-05） */
#include "ETW/ETWProvider.h"                       /* ETW Provider（ETW 迁移 2026-09-07，独立子系统） */
#include "Memory/MemoryRegionVerify.h"             /* 内存区域定时一致性校验（2026-09-10） */

/* 子系统初始化标记 — 用于 DriverEntry 统一回退清理 */
#define INIT_NTF        0x00000001  /* NtfInitializeService */
#define INIT_AE         0x00000002  /* AeInitialize */
#define INIT_TS         0x00000004  /* TsInitialize */
#define INIT_EXEMPT     0x00000008  /* ExtInitializeExemptionEngine */
#define INIT_FS         0x00000010  /* FsInitializeFileSystemEngine（文件系统子系统编排器：能力模块 + 薄层注册） */
#define INIT_PM         0x00000020  /* PmInitialize */
#define INIT_CB_PROCESS 0x00000040  /* CbProcessNotifyInitialize */
#define INIT_CB_THREAD  0x00000080  /* CbThreadNotifyInitialize */
#define INIT_CB_OBJECT  0x00000100  /* CbInitializeObjectNotify */
#define INIT_CB_IMAGE   0x00000200  /* CbInitializeImageNotification */
#define INIT_MS         0x00000400  /* MsInitialize */
#define INIT_SCM        0x00000800  /* SmInitialize */
#define INIT_ABD        0x00001000  /* AbdInitialize */
#define INIT_AC         0x00002000  /* IocAppControlInitialize */
#define INIT_MT         0x00010000  /* PsInitializeMoudleTracker（全局镜像对象表） */
#define INIT_SP         0x00020000  /* AcInitializeAccessControlEngine */
#define INIT_ETW        0x00040000  /* EtwProviderInitialize（ETW 迁移 2026-09-07） */
#define INIT_PAP        0x00080000  /* PapShutdown：进程访问保护 */
#define INIT_TAP        0x00100000  /* TapShutdown：线程访问保护 */
#define INIT_MVP        0x00200000  /* MvpShutdown：内存区域验证 */
#define INIT_CB_REG     0x00400000  /* CbShutdownRegistryNotify：注册表回调保护 */

//
// 自防护引擎句柄（2026-10 单例化）：全局唯一实例 g_SpEngine 的定义已移入
// AccessControlEngine.c（去 static），WkdEntry 不再持有引擎句柄——生命周期
// API 全部无参化（AcInitializeAccessControlEngine / SpShutdownSelfProtectionEngine）。
//

//
// 需要保护的内核回调函数地址通过各回调模块的 getter 获取
// （回调处理函数本身为 static，见 CbGet*NotifyCallback）
//

VOID DriverUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[WkDefender] Driver unload ...\n");

    /* 清理定时器一致性校验器（最先执行：其回调持有进程引用并遍历进程表，
     * 必须最先排空回调线程；之后回调不可能再进入，后续清理无并发竞态） */
    MvpShutdown();

    /* 按初始化的逆序清理 */
    //TsShutdown(WkdTsEngine);
    //WkdSyncCancelAll(&g_SyncMgr);
    //AeCleanup();
    //IocAppControlShutdown();
    //ScmCleanup();
    //MsCleanup();
    //AbdCleanup();
    //CbObjectNotifyCleanup();
    //CbThreadNotifyCleanup();
    //CbProcessNotifyCleanup();
    //PmCleanup();
    //NmCleanup();
    //ImgNotifyCleanup();         /* 步骤3：镜像加载回调逆序清理 */
    /* 文件系统子系统逆序清理（2026-09-13 重构：编排器统一 NPM → FBE → Pas
     * → Pwc → Poc → Pfcp → Udc → FileScan → 薄层反注册；回调状态门控已就位） */
    FsCleanup(DriverObject);

    /* 清理对象回调。须先于 SpEngineShutdown 注销，
     * 保证 SpEngineShutdown 的 rundown 排空能一致收敛。
     * （2026-09-03 恢复：ObjectNotify 重新参与编译；
     *   2026-09-05：句柄危险位剥离已移入 OB 回调内 Pap/Tap 审计主链，
     *   不再进入自防护引擎） */
    CbObjectNotifyCleanup();

    /* 清理 Pap 进程访问防护运行时（2026-09-05 判定逻辑上移机制层后，
     * 运行时随 Callbacks/ObjectNotification.c 托管；须在 OB 回调注销之后：
     * 回调内判定入口已不可能再进入，运行时状态一致收敛）。 */
    PapShutdown();

    /* 清理 Tap 线程访问防护运行时（2026-09-05 判定逻辑上移机制层后，
     * 运行时随 Callbacks/ObjectNotification.c 托管；须在 OB 回调注销之后：
     * 回调内判定入口已不可能再进入，运行时状态一致收敛）。 */
    TapShutdown();

    /* 清理注册表回调节点（独立 CM 回调节点）。须先于 SpEngineShutdown 注销：
     * 使不再有 CM 回调进入 SpEngineShouldBlockRegistryAccess（获取引擎 rundown），
     * 保证 RG 关闭前无并发判定。
     * （2026-09-03 恢复：RegistryCallback 重新参与编译） */
    CbShutdownRegistryNotify();

    /* 清理自防护引擎（2026-09-03 恢复；2026-10 单例化无参）：
     * 统一逆序关闭 CP/AU/AD/IM/RG，内部清空并释放全局实例 g_SpEngine */
    SpShutdownSelfProtectionEngine();

    /* 清理 ALPC 通信服务（先停，杜绝卸载窗口的规则推送竞态） */
    AlpcCleanupService();

    /* 清理全局镜像对象表（先于进程清理；残留视图引用时内部跳过 free 防 bugcheck） */
    MtCleanup();

    /* 清理排除子系统（在 TsShutdown 之前、PmCleanup 之后） */
    ExemptsCleanup();

    /* 受保护路径表收尾（2026-09-23 挂载：表已内嵌引擎对象 g_SpEngine->
     * ProtectedFileMap，释放并入 SpShutdownSelfProtectionEngine 内部——
     * 引擎 rundown 排空 + g_SpEngine 置空之前完成，此处无需再调用；
     * 原 WkdFpShutdown() 调用已删除（置于此处将因引擎已释放而 UAF）。 */

    /* 清理 ETW Provider（独立子系统；置于所有潜在事件写入方之后停止，
     * 保证 in-flight 写入排空时无新事件源引用 Provider） */
    EtwProviderShutdown();

    /* 关闭导出解析子引擎（最后执行：所有依赖方均已清理，复位 pfn* 指针） */
    ExportParserTeardown();

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[WkDefender] Driver unloaded successfully.\n");
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegPath)
{
    NTSTATUS status;
    ULONG initFlags = 0;

    UNREFERENCED_PARAMETER(RegPath);

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[WkDefender] Driver loading ...\n");
    DriverObject->DriverUnload = DriverUnload;

    /* 初始化全局 DriverObject 用于模块遍历 */
    CoRecordWkdDriverObject(DriverObject);

    /* 0.0 未文档化导出函数解析（最先于所有依赖方，供各子系统经 pfn* 使用）。
     *     必需项缺失会返回错误，非必需项缺失仅记录（调用点自行判空降级）。 */
    status = CoInitializeExportParser();
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "[WkDefender] CoInitializeExportParser failed: 0x%X\n", status);
        goto Cleanup;
    }

    /* 0. 卷映射主动构建（FileSystem\VolumeManager.c，2026-09-23 重构）：
     * 盘符枚举（\DosDevices\X: → \Device\...）脱离 CoNormalizeDosPath 热路径
     * 前移至初始化：A-Z 偏移映射 + 推锁读写分离，运行期正查/反查零符号链接
     * 查询。须早于访问控制引擎播种（AcpSeedSelf/AcpSeedBackupDirectories 的
     * CoNormalizeDosPath 正查依赖本映射）；独立于 FS 子系统初始化。 */
    FsInitializeVolumeDeviceDosNameCache();

    /* 0. 初始化同步消息基础设施 */
    WkdSyncInitialize(&g_SyncMgr);

    /* 0.1 初始化进程对位图表 */
    WkdPairTableInitialize();

    /* 0.2 ETW Provider（独立子系统，ETW 迁移 2026-09-07）
     *     非致命：失败不影响其余子系统加载；ETW 仅作为 ALPC 断连时的
     *     旁路观测信道与诊断通道。本期不接入任何现有回调（ProcessNotify
     *     等 EtwWrite 接线为下一阶段），仅 9xx 诊断事件自产验证连通性。 */
    // status = EtwProviderInitialize();
    // if (!NT_SUCCESS(status)) {
    //     DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
    //         "[WkDefender] EtwProviderInitialize failed (non-fatal): 0x%X\n", status);
    // } else {
    //     initFlags |= INIT_ETW;
    //     EtwWriteDiagnosticEvent(WkdMessage_DriverStarted, 0x0001, 2, 0,
    //         L"WkDefender", L"ETW Provider 初始化成功");
    // }

    /* 1. 通知管理器（最先初始化，其他模块依赖消息系统）
     *    注册 ALPC 转发回调（B1 修复），异步消息不再被丢弃 */
     status = NtfInitializeServiceWithCallback();
    //if (!NT_SUCCESS(status)) {
    //    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
    //        "[WkDefender] NtfInitializeService failed: 0x%X\n", status);
    //    goto Cleanup;
    //}
    initFlags |= INIT_NTF;

    /* 2. 分析引擎（IocEngine + IoaEngine） */
    // status = AeInitialize();
    // if (!NT_SUCCESS(status)) {
    //     DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
    //         "[WkDefender] AeInitialize failed: 0x%X\n", status);
    //     goto Cleanup;
    // }
    // initFlags |= INIT_AE;

    /* 2.1 AppControl 执行策略引擎（AnalysisEngine 家族判定分区）
     *     默认 Audit 模式 + 门控关闭（IocAcEnabled()=FALSE，零行为变化）；
     *     规则表就绪，判定激活待 Agent 策略 / 规则推送通道。 */
    //status = IocAppControlInitialize();
    //if (!NT_SUCCESS(status)) {
    //    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
    //        "[WkDefender] IocAppControlInitialize failed: 0x%08X\n", status);
    //    goto Cleanup;
    //}
    //initFlags |= INIT_AC;

    /* 3. 威胁评分引擎 */
    // status = TsInitialize(&WkdTsEngine);
    // if (!NT_SUCCESS(status)) {
    //     DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
    //         "[WkDefender] TsInitialize failed: 0x%X\n", status);
    //     goto Cleanup;
    // }
    // initFlags |= INIT_TS;

    /* 2.1 排除子系统（在 PmInitialize 之前，进程创建回调需要 CoExemptProcessEvaluation）
     * 2026-08-10 恢复：Exempts 重新引入并验证加载正常。 */
    status = ExtInitializeExemptionEngine();
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "[WkDefender] ExtInitializeExemptionEngine failed (non-fatal): 0x%X\n", status);
        /* 非致命：排除子系统不可用时所有进程走正常流程 */
    } else {
        initFlags |= INIT_EXEMPT;
    }

    /* 3.3 自防护引擎（已从编译排除，2026-09-03；2026-10 单例化无参）：
     *     统一编排 CP+AU+AD+IM+SHA。原逻辑在 CbThreadNotifyInitialize 之后
     *     创建并初始化；排除后不注册引擎。失败非致命，仅丧失自保护能力。 */
    status = AcInitializeAccessControlEngine();
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "[WkDefender] AcInitializeAccessControlEngine failed (non-fatal): 0x%08X\n", status);
    } else initFlags |= INIT_SP;

    /* 2. 进程监控器（进程追踪基础设施） */
    status = PmInitialize();
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "[WkDefender] PmInitialize failed: 0x%X\n", status);
        goto Cleanup;
    }
    initFlags |= INIT_PM;

    /* 3. 进程/线程回调注册 */
    status = CbProcessNotifyInitialize();
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
            "[WkDefender] CbProcessNotifyInitialize failed: 0x%X\n", status);
        goto Cleanup;
    }
    initFlags |= INIT_CB_PROCESS;

    /* 3.1 枚举已有进程填充全局进程表（回调已注册，并发创建不丢失） */
    status = PmEnumerateProcesses();
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "[WkDefender] PmEnumerateProcesses failed (non-fatal): 0x%X\n", status);
    }

    /* 3.1.1 全局镜像对象表（2026-08-11：须在 CbInitializeImageNotification 之前；
     *        PsFindOrCreateModule 依赖表，失败则禁用镜像监控，避免撞未初始化表） */
    status = PsInitializeMoudleTracker();
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "[WkDefender] PsInitializeMoudleTracker failed (image monitor disabled): 0x%X\n", status);
    } else {
        initFlags |= INIT_MT;

        /* 3.2 镜像加载回调（独立模块，DEC-05）：经 ALPC 异步上送 ImageLoad 给 agent
         *     触发机制 B 内存 YARA。非致命，失败仅失去镜像加载可见性。
         */
        status = CbInitializeImageNotification();
        if (!NT_SUCCESS(status)) {
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                "[WkDefender] CbInitializeImageNotification failed (non-fatal): 0x%X\n", status);
        } else {
            initFlags |= INIT_CB_IMAGE;
        }
    }

    /* 
     * 3.2 线程回调注册（独立于 CbProcessNotifyInitialize，检测跨进程线程创建/DLL注入） 
     * 其注册时机晚于3.1，确保当前所有进程均被记录
     */
    status = CbThreadNotifyInitialize();
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "[WkDefender] CbThreadNotifyInitialize failed (non-fatal): 0x%X\n", status);
        /* 非致命，继续运行但失去线程监控能力 */
    } else {
        initFlags |= INIT_CB_THREAD;
    }

    /* 3.4 注册表回调节点（独立 CM 回调节点，注册表自保护消费方）。
     *     在自防护引擎（含 RG 注册表自保护初始化）之后注册，保证消费方已
     *     就绪；失败非致命，仅丧失注册表写保护，不阻断加载。 */
    // status = CbInitializeRegistryNotify(DriverObject);
    // if (!NT_SUCCESS(status)) {
    //    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
    //        "[WkDefender] CbInitializeRegistryNotify failed (non-fatal): 0x%08X\n", status);
    // } else {
    //    initFlags |= INIT_CB_REG;
    // }

    /* 1.1 文件系统子系统统一初始化（编排器入口）。
     *     内部顺序：FileScan → UDC（注释禁用）→ Pfcp（注释禁用）→ Poc → Pwc
     *     → 薄层注册（minifilter + YARA 专用 FLT 端口 + StartFiltering，与
     *     ALPC 主通道并存互不污染）→ Pas（代码执行映射检测）→ FBE（勒索
     *     CoW 备份/回滚）→ NPM（命名管道 C2/冒充检测）。
     *     失败不阻断加载（各能力模块失败非致命，fail-open；仅薄层注册失败
     *     视为子系统级失败，内部已逆序回退，不置 INIT_FS）。 */
    status = FsInitializeFileSystemEngine(DriverObject);
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "[WkDefender] FsInitializeFileSystemEngine failed (non-fatal): 0x%X\n", status);
    } else {
        initFlags |= INIT_FS;
    }
    
    /* 3.5 Pap 进程访问防护运行时（判定逻辑随 Callbacks/ObjectNotification.c 托管；
     *     此处仅完成运行时/速率状态初始化）。
     *     必须在 CbInitializeObjectNotify 之前初始化（OB 回调依赖就绪）。
     *     失败非致命：仅丧失受保护进程剥离能力，不阻断加载。 */
    // status = PapInitialize();
    // if (!NT_SUCCESS(status)) {
    //     DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
    //         "[WkDefender] PapInitialize failed (non-fatal): 0x%08X\n", status);
    // } else {
    //     initFlags |= INIT_PAP;
    // }

    /* 3.6 Tap 线程访问保护引擎（线程级剥离策略侧，机制侧为 ObjectNotify）。
     *     依赖 Pap 等级查询（只读路径），须在 Pap 之后初始化。
     *     失败非致命：仅丧失线程级剥离能力，不阻断加载。 */
    // status = TapInitialize();
    // if (!NT_SUCCESS(status)) {
    //     DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
    //         "[WkDefender] TapInitialize failed (non-fatal): 0x%08X\n", status);
    // } else {
    //     initFlags |= INIT_TAP;
    // }

    /* 4. Ob 回调（进程/线程 PreOperation：Pap/Tap 审计主链完成受保护进程
     *     句柄危险位剥离 + 敏感访问监控上报（IOA 引擎）。
     *     2026-09-05：AU 句柄剥离删除，不再复用引擎级入口。非致命失败继续。 */
    //status = CbInitializeObjectNotify();
    //if (!NT_SUCCESS(status)) {
    //    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
    //        "[WkDefender] CbInitializeObjectNotify failed (non-fatal): 0x%X\n", status);
    //    /* 非致命，继续运行但失去对象回调监控/剥离能力 */
    //} else {
    //    initFlags |= INIT_CB_OBJECT;
    //}

    /* 5. 内存签名扫描器（SyscallHijack 依赖） */
    //status = MsInitialize();
    //if (!NT_SUCCESS(status)) {
    //    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
    //        "[WkDefender] MsInitialize failed: 0x%X\n", status);
    //    goto Cleanup;
    //}
    //initFlags |= INIT_MS;

    /* 5.1 AMSI 绕过检测器（T1562.001）
     *     自注册镜像回调追踪 amsi.dll + 30s worker 周期扫描。
     *     非致命：失败仅失去 AMSI 绕过检测能力。 */
    //status = AbdInitialize();
    //if (!NT_SUCCESS(status)) {
    //    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
    //        "[WkDefender] AbdInitialize failed: 0x%X\n", status);
    //} else {
    //    initFlags |= INIT_ABD;
    //}

    /* 5.2 内存区域定时一致性校验器（2026-09-10）。
     * 依赖进程表（PmInitialize/PmEnumerateProcesses/CbProcessNotifyInitialize
     * 均已就绪）与进程创建回调基线（Phase 0.1）；周期枚举当前 VAD 与
     * RegionList 对账，接续 PASSIVE_LEVEL 定时线程。
     * 失败非致命：仅失去一致性兜底，事件轨/基线仍可增量工作。 */
    // status = MvpInitialize();
    // if (!NT_SUCCESS(status)) {
    //     DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
    //         "[WkDefender] MvpInitialize failed (non-fatal): 0x%X\n", status);
    // } else {
    //     initFlags |= INIT_MVP;
    // }

    /* 6. Syscall ETW 监控 */
    //status = SmInitialize();
    //if (!NT_SUCCESS(status)) {
    //   DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
    //       "[WkDefender] SmInitialize failed: 0x%X\n", status);
    //   goto Cleanup;
    //}
    //initFlags |= INIT_SCM;

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[WkDefender] All subsystems initialized successfully.\n");
    return STATUS_SUCCESS;

Cleanup:
    /* 逆序清理已成功初始化的子系统 */
    //if (initFlags & INIT_MS)       MsCleanup();
    //if (initFlags & INIT_ABD)      AbdCleanup();
    //if (initFlags & INIT_CB_OBJECT) CbObjectNotifyCleanup();
    //if (initFlags & INIT_CB_THREAD) CbThreadNotifyCleanup();
    //if (initFlags & INIT_CB_PROCESS) CbProcessNotifyCleanup();
    //if (initFlags & INIT_PM)       PmCleanup();
    if (initFlags & INIT_FS)       FsCleanup(DriverObject);   /* 编排器统一逆序：NPM→FBE→Pas→Pwc→Poc→Pfcp→Udc→Scan→薄层反注册 */
    //if (initFlags & INIT_CB_IMAGE) ImgNotifyCleanup();
    if (initFlags & INIT_MVP)      MvpShutdown();
    if (initFlags & INIT_EXEMPT)   ExemptsCleanup();
    if (initFlags & INIT_MT)       MtCleanup();
    if (initFlags & INIT_CB_OBJECT) CbObjectNotifyCleanup();
    if (initFlags & INIT_PAP)      PapShutdown();
    if (initFlags & INIT_TAP)      TapShutdown();
    if (initFlags & INIT_CB_REG)   CbShutdownRegistryNotify();
    if (initFlags & INIT_SP) {
        SpShutdownSelfProtectionEngine();   /* 2026-10 单例化无参（内部清空 g_SpEngine） */
    }
    /* 受保护路径表收尾（2026-09-23 挂载）：表已内嵌引擎对象，释放并入
     * SpShutdownSelfProtectionEngine 内部（引擎 rundown 排空 + g_SpEngine
     * 置空之前完成），此处无需再调用；原 WkdFpShutdown() 调用已删除
     * （置于 SP 引擎 shutdown 之后将因引擎已释放而 UAF）。 */
    if (initFlags & INIT_ETW)      EtwProviderShutdown();
    //if (initFlags & INIT_TS)       TsShutdown(WkdTsEngine);
    //if (initFlags & INIT_AC)       IocAppControlShutdown();
    //if (initFlags & INIT_AE)       AeCleanup();
    //if (initFlags & INIT_NTF)      NmCleanup();

    /* 关闭导出解析子引擎（最先初始化，最后清理） */
    ExportParserTeardown();

    return status;
}
