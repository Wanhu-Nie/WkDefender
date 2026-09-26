/**************************************************/
/*  PreAcquireSection 代码执行映射检测              */
/*  PreAcquireSection.c（重功能实现）      */
/*                                                  */
/*  活代码：FspAuditMemeoryMapping 检测流水线（分类/   */
/*    行为检测/评分）+ PreAcquireSection Pre 回调壳   */
/*    （FsPreAcquireSectionNotifyCallback，2026-10   */
/*    自薄层迁入）；逐进程画像内嵌 WKD_PROCESS。      */
/*  死代码分区：扫描缓存/LRU/独立链表上下文/查询 API  */
/*    （保留功能面落位，标注不接入原因）。            */
/**************************************************/

#include <fltKernel.h>
#include <ntifs.h>
#include "../Common/Utils.h"   /* WkdAcquirePushLock* 推锁封装 */
#include "../Process/ProcessMonitor.h"   /* WKD_PAS_PROCESS_PROFILE 内嵌于 WKD_PROCESS */
#include "FileSystemInternal.h"   /* 内部私有头（2026-10 头重构更名）：include 公共头 + 内部接口 */
#include "../Notification/NotificationManager.h"   /* WkdMessage_SectionMap / WKD_MESSAGE_BODY_SECTION_MAP（回调壳事件上送） */
#include "../AnalysisEngine/AnalysisEngine.h"      /* AeReportIndicatorPair 评分上报（回调壳） */
#include "../Include/Exempts.h"             /* ExtShouldTrutProcess 可信进程豁免（回调壳） */
#include "../ThreatScoring/ThreatScoring.h"        /* TsIndicator_* / TsSourceBehavioral 指示枚举（回调壳） */

/*++
 * 模块职责：
 *   代码执行映射检测——IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION 的 Pre
 *   回调（SyncTypeCreateSection + 执行保护）用于在映射发生时拦截：
 *     - 进程空心化 / DLL 注入 / 反射加载 / 快速映射行为检测
 *     - 逐进程映射画像（WKD_PROCESS 内嵌 SectionMapProfile，窗口计数）
 *     - 评分融合（PAS 基础分 + FileScan B2 路径分析分），阻断决策 Audit 门控
 *   迁移来源：ShadowStrike Callbacks/FileSystem/PreAcquireSection.c
 *
 *   阻断决策在本文件 FsPreAcquireSectionNotifyCallback（评分 + EnableBlocking 门控 +
 *     自保护执行映射强信号阻断）；跨进程映射注入归 SyscallHijack.c
 *     NtMapViewOfSection case（agent 0x6005/0x6006 消费链）。
 *
 * 依赖缺口标注：
 *   - 空心化"全线程挂起"信号依赖 ZwQuerySystemInformation（成本高，死代码）
 *   - 扫描缓存（SS ScanCache）在 wkd 无对应，缓存命中分支以 WkdYaraVerdict 占位
 *--*/

#pragma warning(push)
#pragma warning(disable: 4505)  /* unreferenced local function（死代码分区） */
#pragma warning(disable: 4100)  /* unreferenced formal parameter */

/**************************************************/
/*                      常量定义                   */
/**************************************************/

#define WKD_PAS_POOL_TAG            'aSWK'  /* WkSa */

/* 执行保护掩码 / 分类标志 / 行为标志 / 评分阈值均定义于 PreAcquireSection.h
 * （供 Filter.c 回调壳共用），此处仅保留本模块内部阈值，避免宏重复定义。 */
#define PAS_TIME_WINDOW_100NS       (1000LL * 10000LL)   /* 1 秒窗口 */
#define PAS_MAX_TRACKED_MAPPINGS    4096
/* 空心化阈值已提为 Config 字段（Hollowing* ，默认 3/5/20），
 * 原常量宏 PAS_HOLLOWING_RECENT_EXEC/IMAGE_MAP/TOTAL_MAP 废弃删除。 */

/**************************************************/
/*                      结构体声明                 */
/**************************************************/

/* WKD_PAS_MAPPING_RECORD（表记录 + 栈评分载体）已整条删除（2026-10 方案 B）：
 * 逐记录 LRU/哈希表维护链零活调用者（verdict 缓存归 STREAM_CONTEXT、
 * 画像归 WKD_PROCESS.SectionMapProfile），评分载体由 FspAuditMemeoryMapping
 * 局部 flags 变量承担，判定/评分函数签名直接吃 ULONG MappingFlags。 */

typedef struct _WKD_PAS_PROCESS_CONTEXT {
    HANDLE       ProcessId;
    LARGE_INTEGER ProcessCreateTime;    /* 防 PID 复用 */

    volatile UINT64 TotalMappings;
    volatile UINT64 ExecutableMappings;
    volatile UINT64 ImageMappings;
    volatile UINT64 SuspiciousMappings;
    volatile UINT64 BlockedMappings;

    volatile LONG RecentMappings;
    volatile LONG RecentExecutables;
    LARGE_INTEGER WindowStartTime;

    ULONG        BehaviorFlags;
    ULONG        SuspicionScore;
    BOOLEAN      IsHollowingSuspect;
    BOOLEAN      IsInjectionSuspect;
    BOOLEAN      IsReflectiveSuspect;

    volatile BOOLEAN Removed;
    volatile BOOLEAN IsEarlyProcess;

    volatile LONG RefCount;
    LIST_ENTRY   ListEntry;
} WKD_PAS_PROCESS_CONTEXT, *PWKD_PAS_PROCESS_CONTEXT;

typedef struct _WKD_PAS_SUSPICIOUS_PATH {
    PCWSTR Pattern;
    USHORT LengthInBytes;
} WKD_PAS_SUSPICIOUS_PATH;

/* 可疑路径表（g_SuspiciousPaths 11 条） */
static const WKD_PAS_SUSPICIOUS_PATH g_WkdPasSuspiciousPaths[] = {
    { L"\\Temp\\",                  12 },
    { L"\\TMP\\",                   10 },
    { L"\\AppData\\Local\\Temp\\",  40 },
    { L"\\Windows\\Temp\\",         28 },
    { L"\\Users\\Public\\",         28 },
    { L"\\ProgramData\\",           26 },
    { L"\\Downloads\\",             22 },
    { L"\\Recycle",                 16 },
    { L"$Recycle.Bin",              24 },
    { L"\\staging\\",               18 },
    { L"\\cache\\",                 14 },
};

#define WKD_PAS_SUSPICIOUS_PATH_COUNT \
    (sizeof(g_WkdPasSuspiciousPaths) / sizeof(g_WkdPasSuspiciousPaths[0]))

/**************************************************/
/*                      函数声明                   */
/*  活代码：FspAuditMemeoryMapping/Initialize/Shutdown */
/*  死代码：旧独立链表上下文管理 + 路径检测（被      */
/*    WKD_PROCESS 内嵌 SectionMapProfile 与 Filter.c */
/*    B2 路径分析取代，保留供死代码分区编译）。       */
/**************************************************/

_IRQL_requires_(PASSIVE_LEVEL)
static PWKD_PAS_PROCESS_CONTEXT
WkdPasLookupProcessContext(
    _In_ HANDLE ProcessId,
    _In_ BOOLEAN CreateIfNotFound
    );

_IRQL_requires_(PASSIVE_LEVEL)
static VOID
WkdPasReferenceProcessContext(
    _Inout_ PWKD_PAS_PROCESS_CONTEXT Context
    );

_IRQL_requires_(PASSIVE_LEVEL)
static VOID
WkdPasDereferenceProcessContext(
    _Inout_ PWKD_PAS_PROCESS_CONTEXT Context
    );

_IRQL_requires_(PASSIVE_LEVEL)
static BOOLEAN
WkdPasContainsSubstringW(
    _In_ PCUNICODE_STRING String,
    _In_ PCWSTR Substring,
    _In_ USHORT SubstringLength
    );

_IRQL_requires_(PASSIVE_LEVEL)
static BOOLEAN
WkdPasIsSuspiciousPath(
    _In_ PCUNICODE_STRING FilePath
    );

/**************************************************/
/*                      函数实现                   */
/**************************************************/

/*
 * 映射分类（PaspClassifyMapping）：
 *   执行保护 → EXECUTABLE；PAGE_EXECUTE_READWRITE/WRITECOPY → WRITABLE；
 *   SEC_IMAGE → IMAGE（PE 镜像加载 vs 数据节加执行权限）。
 */
_IRQL_requires_(PASSIVE_LEVEL)
static ULONG
WkdPasClassifyMapping(
    _In_ ULONG PageProtection
    )
{
    ULONG flags = 0;

    if (PageProtection & PAS_EXECUTE_PROTECTION_MASK) {
        flags |= PAS_MAP_FLAG_EXECUTABLE;
    }
    if ((PageProtection & PAGE_EXECUTE_READWRITE) ||
        (PageProtection & PAGE_EXECUTE_WRITECOPY)) {
        flags |= PAS_MAP_FLAG_WRITABLE;
    }
    if (PageProtection & SEC_IMAGE) {
        flags |= PAS_MAP_FLAG_IMAGE;
    }
    return flags;
}

/*
 * 文件名可疑（SectionTracker 迁移 2026-08，SecpIsSuspiciousName L2639）：
 *   双扩展名 + 可疑尾扩展（.exe/.dll/.scr）或超长文件名（>200 字符）。
 *   全程长度边界安全的 UNICODE_STRING 遍历（MED-6 约定，无 wcsrchr/wcslen）。
 */
_IRQL_requires_(PASSIVE_LEVEL)
static BOOLEAN
WkdPasIsSuspiciousName(
    _In_ PCUNICODE_STRING FilePath
    )
{
    USHORT charLen;
    USHORT fileNameStart = 0;
    USHORT fileNameLen;
    USHORT dotCount = 0;
    USHORT lastDot = 0;
    USHORT i;
    UNICODE_STRING extension;

    if (FilePath == NULL || FilePath->Buffer == NULL || FilePath->Length == 0) {
        return FALSE;
    }

    charLen = (USHORT)(FilePath->Length / sizeof(WCHAR));

    /* 提取文件名部分（最后一个 \ 之后） */
    for (i = 0; i < charLen; i++) {
        if (FilePath->Buffer[i] == L'\\') {
            fileNameStart = i + 1;
        }
    }

    fileNameLen = (USHORT)(charLen - fileNameStart);
    if (fileNameLen == 0) {
        return FALSE;
    }

    /* 统计点并找最后一点 */
    for (i = fileNameStart; i < charLen; i++) {
        if (FilePath->Buffer[i] == L'.') {
            dotCount++;
            lastDot = i;
        }
    }

    /* 双扩展名 + 可疑尾扩展（对齐 SS：.exe/.dll/.scr） */
    if (dotCount >= 2 && lastDot > fileNameStart) {
        static const UNICODE_STRING PasExeExt = RTL_CONSTANT_STRING(L".exe");
        static const UNICODE_STRING PasDllExt = RTL_CONSTANT_STRING(L".dll");
        static const UNICODE_STRING PasScrExt = RTL_CONSTANT_STRING(L".scr");

        extension.Buffer = &FilePath->Buffer[lastDot];
        extension.Length = (USHORT)((charLen - lastDot) * sizeof(WCHAR));
        extension.MaximumLength = extension.Length;

        if (RtlEqualUnicodeString(&extension, &PasExeExt, TRUE) ||
            RtlEqualUnicodeString(&extension, &PasDllExt, TRUE) ||
            RtlEqualUnicodeString(&extension, &PasScrExt, TRUE)) {
            return TRUE;
        }
    }

    /* 超长文件名（>200 字符）— 规避手法 */
    if (fileNameLen > 200) {
        return TRUE;
    }

    return FALSE;
}

/*
 * 评分（PaspCalculateSuspicionScore，上限 100）：
 *   WRITABLE+25 / 可疑路径+20 / Temp+15 / ADS+30 / Hollowing+35 /
 *   Reflective+40 / EarlyProcess+10 / 行为 RAPID+15 / HOLLOWING+20 / REFLECTIVE+25
 */
_IRQL_requires_(PASSIVE_LEVEL)
static ULONG
WkdPasCalculateSuspicionScore(
    _In_ ULONG MappingFlags,
    _In_opt_ PWKD_PAS_PROCESS_PROFILE Profile
    )
{
    ULONG score = 0;

    if (MappingFlags & PAS_MAP_FLAG_WRITABLE)            score += 25;
    if (MappingFlags & PAS_MAP_FLAG_SUSPICIOUS_PATH)     score += 20;
    if (MappingFlags & PAS_MAP_FLAG_TEMP_LOCATION)       score += 15;
    if (MappingFlags & PAS_MAP_FLAG_ADS)                 score += 30;
    if (MappingFlags & PAS_MAP_FLAG_HOLLOWING_SUSPECT)   score += 35;
    if (MappingFlags & PAS_MAP_FLAG_REFLECTIVE_SUSPECT)  score += 40;
    if (MappingFlags & PAS_MAP_FLAG_EARLY_PROCESS)       score += 10;

    if (Profile != NULL) {
        if (Profile->BehaviorFlags & PAS_BEHAVIOR_RAPID_MAPPING) score += 15;
        if (Profile->BehaviorFlags & PAS_BEHAVIOR_HOLLOWING)     score += 20;
        if (Profile->BehaviorFlags & PAS_BEHAVIOR_REFLECTIVE)    score += 25;
    }

    return (score > 100) ? 100 : score;
}

/*
 * 逐进程映射画像更新（PaspUpdateProcessMetrics）：
 *   1s 窗口滚动计数，超早期进程窗口清除 IsEarlyProcess。
 */
_IRQL_requires_(PASSIVE_LEVEL)
static VOID
WkdPasUpdateProcessMetrics(
    _Inout_ PWKD_PAS_PROCESS_PROFILE Profile,
    _In_ ULONG MappingFlags
    )
{
    LARGE_INTEGER currentTime;
    LARGE_INTEGER timeDiff;

    KeQuerySystemTime(&currentTime);

    timeDiff.QuadPart = currentTime.QuadPart - Profile->WindowStartTime.QuadPart;
    if (timeDiff.QuadPart > PAS_TIME_WINDOW_100NS) {
        InterlockedExchange(&Profile->RecentMappings, 0);
        InterlockedExchange(&Profile->RecentExecutables, 0);
        Profile->WindowStartTime = currentTime;
        /* 早期进程窗口清除由调用方 FspAuditMemeoryMapping 依据 Core.CreateTime
         * 判定（profile 无创建时刻冗余字段，WKD_KPROCESS.Core.CreateTime 承担）。 */
    }

    InterlockedIncrement64((PLONG64)&Profile->TotalMappings);
    InterlockedIncrement(&Profile->RecentMappings);

    if (MappingFlags & PAS_MAP_FLAG_EXECUTABLE) {
        InterlockedIncrement64((PLONG64)&Profile->ExecutableMappings);
        InterlockedIncrement(&Profile->RecentExecutables);
    }
    if (MappingFlags & PAS_MAP_FLAG_IMAGE) {
        InterlockedIncrement64((PLONG64)&Profile->ImageMappings);
    }
}

/*
 * 进程空心化检测（PaspDetectHollowingPattern 4 信号）：
 *   ① 窗口内可执行映射>3；② ImageMappings>5 且 Total<20（占比）；
 *   ③ 早期进程+W+RX；④ 早期进程+全线程挂起。
 */
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
static BOOLEAN
FsDetectProcessHollowing(
    _In_ PWKD_PAS_PROCESS_PROFILE Profile,
    _In_ ULONG MappingFlags
    )
{
    ULONG recentExecs;
    UINT64 imageMappings;
    UINT64 totalMappings;

    recentExecs = (ULONG)InterlockedCompareExchange(&Profile->RecentExecutables, 0, 0);
    imageMappings = (UINT64)InterlockedCompareExchange64(
        (volatile LONG64*)&Profile->ImageMappings, 0, 0);
    totalMappings = (UINT64)InterlockedCompareExchange64(
        (volatile LONG64*)&Profile->TotalMappings, 0, 0);

    if (recentExecs > (ULONG)WkdFileSystemEngine.PreAcquireSection.Config.HollowingRecentExecThreshold) {
        return TRUE;
    }
    if (imageMappings > (UINT64)WkdFileSystemEngine.PreAcquireSection.Config.HollowingImageMappingThreshold &&
        totalMappings < (UINT64)WkdFileSystemEngine.PreAcquireSection.Config.HollowingTotalMappingThreshold) {
        return TRUE;
    }
    if (Profile->IsEarlyProcess &&
        (MappingFlags & PAS_MAP_FLAG_WRITABLE)) {
        return TRUE;
    }
    /* 早期进程+全线程挂起（空心化第 4 信号）：WkdPasIsProcessSuspended 已死代码
     * 落位（见文件末尾补遗分区），ZwQuerySystemInformation 全量枚举成本高，
     * 活路径不调用；接入时评估改用进程挂起缓存或 agent 侧线程验证。 */
    return FALSE;
}

/*
 * DLL 注入检测（PaspDetectInjectionPattern）：
 *   跨进程映射，或 W+RX 且来自网络/可移除。
 *   注：SS 的 NETWORK/REMOVABLE 标志从未置位（死分支）；wkd 由回调壳
 *   WkdFspGetVolumeNetworkRemovable 补齐生产者，本分支在 wkd 激活。
 */
_IRQL_requires_(PASSIVE_LEVEL)
static BOOLEAN
WkdPasDetectInjectionPattern(
    _In_ PWKD_PAS_PROCESS_PROFILE Profile,
    _In_ ULONG MappingFlags
    )
{
    UNREFERENCED_PARAMETER(Profile);

    if (MappingFlags & PAS_MAP_FLAG_CROSS_PROCESS) {
        return TRUE;
    }
    if ((MappingFlags & PAS_MAP_FLAG_WRITABLE) &&
        (MappingFlags & (PAS_MAP_FLAG_NETWORK | PAS_MAP_FLAG_REMOVABLE))) {
        return TRUE;
    }
    return FALSE;
}

/*
 * 反射加载检测（PaspDetectReflectiveLoading）：
 *   W+RX + 可疑路径 / Temp / 窗口内可执行映射>2。
 */
_IRQL_requires_(PASSIVE_LEVEL)
static BOOLEAN
WkdPasDetectReflectiveLoading(
    _In_ PWKD_PAS_PROCESS_PROFILE Profile,
    _In_ ULONG MappingFlags
    )
{
    ULONG recentExecs;

    if (MappingFlags & PAS_MAP_FLAG_WRITABLE) {
        if (MappingFlags & PAS_MAP_FLAG_SUSPICIOUS_PATH) {
            return TRUE;
        }
        if (MappingFlags & PAS_MAP_FLAG_TEMP_LOCATION) {
            return TRUE;
        }
        recentExecs = (ULONG)InterlockedCompareExchange(&Profile->RecentExecutables, 0, 0);
        if (recentExecs > 2) {
            return TRUE;
        }
    }
    return FALSE;
}

/*
 * 安全子串搜索（PaspContainsSubstringW，长度感知不依赖空终止）。
 */
_IRQL_requires_(PASSIVE_LEVEL)
static BOOLEAN
WkdPasContainsSubstringW(
    _In_ PCUNICODE_STRING String,
    _In_ PCWSTR Substring,
    _In_ USHORT SubstringLength
    )
{
    SIZE_T stringLen;
    SIZE_T subLen;
    SIZE_T i, j;
    BOOLEAN match;

    if (String == NULL || String->Buffer == NULL || Substring == NULL) {
        return FALSE;
    }
    stringLen = String->Length / sizeof(WCHAR);
    subLen = SubstringLength / sizeof(WCHAR);

    if (subLen == 0 || subLen > stringLen) {
        return FALSE;
    }
    for (i = 0; i <= stringLen - subLen; i++) {
        match = TRUE;
        for (j = 0; j < subLen; j++) {
            WCHAR a = String->Buffer[i + j];
            WCHAR b = Substring[j];
            if (a >= L'A' && a <= L'Z') a += (L'a' - L'A');
            if (b >= L'A' && b <= L'Z') b += (L'a' - L'A');
            if (a != b) { match = FALSE; break; }
        }
        if (match) {
            return TRUE;
        }
    }
    return FALSE;
}

_IRQL_requires_(PASSIVE_LEVEL)
static BOOLEAN
WkdPasIsSuspiciousPath(
    _In_ PCUNICODE_STRING FilePath
    )
{
    ULONG i;

    if (FilePath == NULL || FilePath->Buffer == NULL || FilePath->Length == 0) {
        return FALSE;
    }
    for (i = 0; i < WKD_PAS_SUSPICIOUS_PATH_COUNT; i++) {
        if (WkdPasContainsSubstringW(FilePath,
                                     g_WkdPasSuspiciousPaths[i].Pattern,
                                     g_WkdPasSuspiciousPaths[i].LengthInBytes)) {
            return TRUE;
        }
    }
    return FALSE;
}

/**************************************************/
/*              进程上下文管理（链表）              */
/*  死代码：SS 原版独立上下文机制，已被 WKD_PROCESS */
/*  内嵌 SectionMapProfile 取代（进程退出随          */
/*  PspDestroyProcess 统一回收）。保留实现供编译，   */
/*  活路径经 PsLookupWkdProcessByProcessId。         */
/**************************************************/

_IRQL_requires_(PASSIVE_LEVEL)
static PWKD_PAS_PROCESS_CONTEXT
WkdPasLookupProcessContext(
    _In_ HANDLE ProcessId,
    _In_ BOOLEAN CreateIfNotFound
    )
{
    PLIST_ENTRY entry;
    PWKD_PAS_PROCESS_CONTEXT context = NULL;
    PWKD_PAS_PROCESS_CONTEXT newContext = NULL;

    WkdAcquirePushLockShared(&WkdFileSystemEngine.PreAcquireSection.ProcessContextLock);

    for (entry = WkdFileSystemEngine.PreAcquireSection.ProcessContextList.Flink;
         entry != &WkdFileSystemEngine.PreAcquireSection.ProcessContextList;
         entry = entry->Flink) {
        context = CONTAINING_RECORD(entry, WKD_PAS_PROCESS_CONTEXT, ListEntry);
        if (context->ProcessId == ProcessId && !context->Removed) {
            InterlockedIncrement(&context->RefCount);
            WkdReleasePushLockShared(&WkdFileSystemEngine.PreAcquireSection.ProcessContextLock);
            return context;
        }
    }

    WkdReleasePushLockShared(&WkdFileSystemEngine.PreAcquireSection.ProcessContextLock);

    if (!CreateIfNotFound) {
        return NULL;
    }

    newContext = (PWKD_PAS_PROCESS_CONTEXT)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(WKD_PAS_PROCESS_CONTEXT), WKD_PAS_POOL_TAG);
    if (newContext == NULL) {
        return NULL;
    }
    RtlZeroMemory(newContext, sizeof(WKD_PAS_PROCESS_CONTEXT));
    newContext->ProcessId = ProcessId;
    newContext->RefCount = 2;   /* 链表引用 + 调用者引用 */
    KeQuerySystemTime(&newContext->ProcessCreateTime);
    KeQuerySystemTime(&newContext->WindowStartTime);
    newContext->IsEarlyProcess = TRUE;
    InitializeListHead(&newContext->ListEntry);

    WkdAcquirePushLockExclusive(&WkdFileSystemEngine.PreAcquireSection.ProcessContextLock);

    for (entry = WkdFileSystemEngine.PreAcquireSection.ProcessContextList.Flink;
         entry != &WkdFileSystemEngine.PreAcquireSection.ProcessContextList;
         entry = entry->Flink) {
        context = CONTAINING_RECORD(entry, WKD_PAS_PROCESS_CONTEXT, ListEntry);
        if (context->ProcessId == ProcessId && !context->Removed) {
            InterlockedIncrement(&context->RefCount);
            WkdReleasePushLockExclusive(&WkdFileSystemEngine.PreAcquireSection.ProcessContextLock);
            ExFreePoolWithTag(newContext, WKD_PAS_POOL_TAG);
            return context;
        }
    }

    InsertTailList(&WkdFileSystemEngine.PreAcquireSection.ProcessContextList, &newContext->ListEntry);
    InterlockedIncrement(&WkdFileSystemEngine.PreAcquireSection.ProcessContextCount);

    WkdReleasePushLockExclusive(&WkdFileSystemEngine.PreAcquireSection.ProcessContextLock);

    return newContext;
}

_IRQL_requires_(PASSIVE_LEVEL)
static VOID
WkdPasReferenceProcessContext(
    _Inout_ PWKD_PAS_PROCESS_CONTEXT Context
    )
{
    if (Context != NULL) {
        InterlockedIncrement(&Context->RefCount);
    }
}

_IRQL_requires_(PASSIVE_LEVEL)
static VOID
WkdPasDereferenceProcessContext(
    _Inout_ PWKD_PAS_PROCESS_CONTEXT Context
    )
{
    LONG newRef;

    if (Context == NULL) {
        return;
    }

    newRef = InterlockedDecrement(&Context->RefCount);
    if (newRef > 0) {
        return;
    }

    WkdAcquirePushLockExclusive(&WkdFileSystemEngine.PreAcquireSection.ProcessContextLock);

    if (InterlockedCompareExchange(&Context->RefCount, 0, 0) == 0) {
        if (!IsListEmpty(&Context->ListEntry)) {
            RemoveEntryList(&Context->ListEntry);
            InitializeListHead(&Context->ListEntry);
            InterlockedDecrement(&WkdFileSystemEngine.PreAcquireSection.ProcessContextCount);
        }
        WkdReleasePushLockExclusive(&WkdFileSystemEngine.PreAcquireSection.ProcessContextLock);
        ExFreePoolWithTag(Context, WKD_PAS_POOL_TAG);
        return;
    }

    WkdReleasePushLockExclusive(&WkdFileSystemEngine.PreAcquireSection.ProcessContextLock);
}

/**************************************************/
/*              主检测流水线（活代码）              */
/**************************************************/

/*
 * 处理一次可执行映射（ShadowStrikePreAcquireSection 行为检测主体）。
 * 由本文件 FsPreAcquireSectionNotifyCallback 在 SyncTypeCreateSection+执行保护、已查名
 * 后调用。内部：
 *   1) 查找进程权威副本 WKD_PROCESS（SectionMapProfile 内嵌，PID 复用防护内建）；
 *   2) 分类 + 预映射标志（B2 路径/卷类型已在回调壳映射为 PreMappedFlags）；
 *   3) 早期进程窗口（创建后 5s）过期清除（依据 Core.CreateTime）；
 *   4) 更新画像计数 → 行为检测（空心化/注入/反射/快速映射）；
 *   5) 评分融合（PAS 基础分 + B2 路径分封顶 +40）；
 *   6) 写回画像、输出 Score/MappingFlags。
 * 阻断决策（EnableBlocking 门控 + 自保护强信号）在回调壳执行，本函数只计算不阻断。
 */
_Use_decl_annotations_
NTSTATUS
FspAuditMemeoryMapping(
    _In_ PWKD_PAS_INPUT Input,
    _Out_opt_ PULONG Score,
    _Out_opt_ PULONG MappingFlags
    )
{
    PWKD_PROCESS wkdProcess;
    PWKD_PAS_PROCESS_PROFILE profile;
    ULONG flags;
    ULONG score = 0;
    LARGE_INTEGER currentTime;

    if (Score != NULL) *Score = 0;
    if (MappingFlags != NULL) *MappingFlags = 0;

    
    if (Input == NULL || Input->ProcessId == (HANDLE)(ULONG_PTR)4) {
        return STATUS_SUCCESS;
    }
    if (!(Input->PageProtection & PAS_EXECUTE_PROTECTION_MASK)) {
        return STATUS_SUCCESS;   /* 仅执行映射 */
    }

    /* 统计 */
    InterlockedIncrement(&WkdFileSystemEngine.PreAcquireSection.Statistics.TotalPreCreateCalls);
    InterlockedIncrement(&WkdFileSystemEngine.PreAcquireSection.Statistics.ExecuteMappings);
    if (Input->PageProtection & SEC_IMAGE) {
        InterlockedIncrement(&WkdFileSystemEngine.PreAcquireSection.Statistics.ImageMappings);
    }

    /* 查找进程权威副本（FORCEINLINE 哈希表查找；Dereference 前持有引用防并发销毁） */
    wkdProcess = PsLookupWkdProcessByProcessId(Input->ProcessId);
    if (wkdProcess == NULL) {
        InterlockedIncrement(&WkdFileSystemEngine.PreAcquireSection.Statistics.Allowed);
        return STATUS_SUCCESS;
    }
    PsReferenceWkdProcess(wkdProcess);
    profile = &wkdProcess->SectionMapProfile;

    /* 早期进程窗口（创建后 5s）过期清除（窗口可配：Config.HollowingEarlyProcessWindowMs），
     * 依据 Core.CreateTime */
    if (profile->IsEarlyProcess) {
        KeQuerySystemTime(&currentTime);
        if (currentTime.QuadPart - wkdProcess->Core.CreateTime.QuadPart >
            (LONGLONG)WkdFileSystemEngine.PreAcquireSection.Config.HollowingEarlyProcessWindowMs * 10000) {
            profile->IsEarlyProcess = FALSE;
        }
    }

    /* 分类 + 预映射标志（B2 路径/卷类型）+ 早期进程 */
    /* 评分载体 = 局部 flags（2026-10 方案 B：栈上 record 删除，LRU 逐记录追踪为死代码） */
    flags = WkdPasClassifyMapping(Input->PageProtection);
    flags |= Input->PreMappedFlags;
    if (profile->IsEarlyProcess) {
        flags |= PAS_MAP_FLAG_EARLY_PROCESS;
    }

    /* 文件名可疑（SectionTracker 迁移 2026-08，SecpIsSuspiciousName）：
     * 双扩展名 + 可疑尾扩展 / 超长文件名 → 置 SUSPICIOUS_PATH（评分 +20）。
     * 注：匿名可执行 Section（SS ExecuteAnonymous=150/LargeAnonymous=80）在
     * minifilter 文件轨不触发（无文件 IRP），归 syscall 轨 NtCreateSection
     * 捕获（SmInitialize 激活后补，死代码预留）。 */
    if (Input->FileName != NULL &&
        WkdPasIsSuspiciousName(Input->FileName)) {
        flags |= PAS_MAP_FLAG_SUSPICIOUS_PATH;
    }

    /* 先更新画像计数，再行为检测（对齐 SS：检测读 RecentExecutables） */
    WkdPasUpdateProcessMetrics(profile, flags);

    /* 空心化（4 信号；全线程挂起信号为死代码） */
    if (WkdFileSystemEngine.PreAcquireSection.Config.EnableHollowingDetection &&
        FsDetectProcessHollowing(profile, flags)) {
        flags |= PAS_MAP_FLAG_HOLLOWING_SUSPECT;
        InterlockedOr((PLONG)&profile->BehaviorFlags, PAS_BEHAVIOR_HOLLOWING);
        profile->IsHollowingSuspect = TRUE;
        score += 30;
        InterlockedIncrement(&WkdFileSystemEngine.PreAcquireSection.Statistics.HollowingDetected);
    }

    /* DLL 注入（跨进程映射 / W+RX 且网络·可移除卷） */
    if (WkdFileSystemEngine.PreAcquireSection.Config.EnableInjectionDetection &&
        WkdPasDetectInjectionPattern(profile, flags)) {
        InterlockedOr((PLONG)&profile->BehaviorFlags, PAS_BEHAVIOR_CROSS_PROCESS);
        profile->IsInjectionSuspect = TRUE;
        score += 25;
        InterlockedIncrement(&WkdFileSystemEngine.PreAcquireSection.Statistics.InjectionDetected);
    }

    /* 反射加载（W+RX + 可疑路径/Temp/快速） */
    if (WkdFileSystemEngine.PreAcquireSection.Config.EnableReflectiveDetection &&
        WkdPasDetectReflectiveLoading(profile, flags)) {
        flags |= PAS_MAP_FLAG_REFLECTIVE_SUSPECT;
        InterlockedOr((PLONG)&profile->BehaviorFlags, PAS_BEHAVIOR_REFLECTIVE);
        profile->IsReflectiveSuspect = TRUE;
        score += 35;
        InterlockedIncrement(&WkdFileSystemEngine.PreAcquireSection.Statistics.ReflectiveDetected);
    }

    /* 快速映射异常（窗口内 > AnomalyThreshold=10） */
    if (InterlockedCompareExchange(&profile->RecentMappings, 0, 0) >
        (LONG)WkdFileSystemEngine.PreAcquireSection.Config.AnomalyThreshold) {
        InterlockedOr((PLONG)&profile->BehaviorFlags, PAS_BEHAVIOR_RAPID_MAPPING);
        score += 15;
        InterlockedIncrement(&WkdFileSystemEngine.PreAcquireSection.Statistics.RapidDetected);
    }

    /* 模块表关联增益（2026-10）：表未命中 = loader 链路外的可执行映射暗道
     * （反射加载/手工映射——PsLoadImageNotifyRoutine 盲区首见；Input->
     * ModuleFirstSeen 由回调壳 Find/OrCreate 就地判定后预映射，与
     * PreMappedFlags 同构消费。命中既有可信模块（loader 常态）零增益） */
    if (Input->ModuleFirstSeen) {
        score += WKD_PAS_SCORE_MODULE_FIRST_SEEN;
    }

    /* 评分融合：PAS 基础分（含行为累计） + B2 路径分（封顶 +40 防双重计数） */
    {
        ULONG baseScore = WkdPasCalculateSuspicionScore(flags, profile);
        if (baseScore > score) score = baseScore;
    }
    if (Input->PathScore > 0) {
        ULONG pathAdd = (Input->PathScore < 40) ? Input->PathScore : 40;
        score = (score > 100 - pathAdd) ? 100 : (score + pathAdd);
    }

    /* 写回进程级峰值分（仅更高时更新） */
    if (score > (ULONG)InterlockedCompareExchange(&profile->SuspicionScore, 0, 0)) {
        InterlockedExchange((PLONG)&profile->SuspicionScore, (LONG)score);
    }

    /* 可疑映射统计 */
    if (score >= WkdFileSystemEngine.PreAcquireSection.Config.SuspicionMedium) {
        InterlockedIncrement(&WkdFileSystemEngine.PreAcquireSection.Statistics.SuspiciousDetected);
        InterlockedIncrement64((PLONG64)&profile->SuspiciousMappings);
    }

    if (Score != NULL) *Score = score;
    if (MappingFlags != NULL) *MappingFlags = flags;

    PsDereferenceWkdProcess(wkdProcess);
    return STATUS_SUCCESS;
}

/**************************************************/
/*            状态/配置/统计访问器                 */
/*  供 Filter.c 回调壳使用，不暴露内部全局。        */
/**************************************************/



_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
WkdPasShouldReport(
    _In_ ULONG Score
    )
{
    return Score >= WkdFileSystemEngine.PreAcquireSection.Config.SuspicionMedium;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
WkdPasShouldBlock(
    _In_ ULONG Score
    )
{
    return WkdFileSystemEngine.PreAcquireSection.Config.EnableBlocking &&
           Score >= WkdFileSystemEngine.PreAcquireSection.Config.MinBlockScore;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdPasNoteSelfProtectBlock(
    VOID
    )
{
    InterlockedIncrement(&WkdFileSystemEngine.PreAcquireSection.Statistics.SelfProtectionBlocks);
}

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdPasNoteBlocked(
    VOID
    )
{
    InterlockedIncrement(&WkdFileSystemEngine.PreAcquireSection.Statistics.Blocked);
}

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdPasNoteAllowed(
    VOID
    )
{
    InterlockedIncrement(&WkdFileSystemEngine.PreAcquireSection.Statistics.Allowed);
}

/* verdict 缓存统计（回调壳 FsPreAcquireSectionNotifyCallback 查询 STREAM_CONTEXT verdict 后计数） */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdPasNoteCacheHit(
    VOID
    )
{
    InterlockedIncrement(&WkdFileSystemEngine.PreAcquireSection.Statistics.CacheHits);
}

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdPasNoteCacheMiss(
    VOID
    )
{
    InterlockedIncrement(&WkdFileSystemEngine.PreAcquireSection.Statistics.CacheMisses);
}

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
WkdPasNoteCacheBlock(
    VOID
    )
{
    InterlockedIncrement(&WkdFileSystemEngine.PreAcquireSection.Statistics.CacheBlocks);
}

/**************************************************/
/*              初始化 / 清理（活代码）             */
/**************************************************/

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
FspInitializePreAcquireSectionCallback(
    VOID
    )
{

    RtlZeroMemory(&WkdFileSystemEngine.PreAcquireSection, sizeof(WkdFileSystemEngine.PreAcquireSection));

    /* 配置默认值：阻断 Audit（默认关，仅上报+评分），检测全开 */
    WkdFileSystemEngine.PreAcquireSection.Config.EnableBlocking = FALSE;
    WkdFileSystemEngine.PreAcquireSection.Config.EnableHollowingDetection = TRUE;
    WkdFileSystemEngine.PreAcquireSection.Config.EnableInjectionDetection = TRUE;
    WkdFileSystemEngine.PreAcquireSection.Config.EnableReflectiveDetection = TRUE;
    WkdFileSystemEngine.PreAcquireSection.Config.MinBlockScore = PAS_MIN_BLOCK_SCORE;
    WkdFileSystemEngine.PreAcquireSection.Config.SuspicionMedium = PAS_SUSPICION_MEDIUM_DEFAULT;
    WkdFileSystemEngine.PreAcquireSection.Config.AnomalyThreshold = PAS_ANOMALY_THRESHOLD_DEFAULT;
    /* 空心化阈值提为可配（Config.Hollowing* 默认 3/5/20/5000） */
    WkdFileSystemEngine.PreAcquireSection.Config.HollowingRecentExecThreshold = 3;
    WkdFileSystemEngine.PreAcquireSection.Config.HollowingImageMappingThreshold = 5;
    WkdFileSystemEngine.PreAcquireSection.Config.HollowingTotalMappingThreshold = 20;
    WkdFileSystemEngine.PreAcquireSection.Config.HollowingEarlyProcessWindowMs = PAS_HOLLOWING_EARLY_WINDOW_MS;

    ExInitializePushLock(&WkdFileSystemEngine.PreAcquireSection.ConfigLock);

    /* 死代码字段（SS 原版独立上下文机制，保留初始化供死代码分区编译） */
    InitializeListHead(&WkdFileSystemEngine.PreAcquireSection.ProcessContextList);
    ExInitializePushLock(&WkdFileSystemEngine.PreAcquireSection.ProcessContextLock);
    /* MappingList/MappingLock/HashTable[128] 初始化已删（2026-10 方案 B：
     * 逐记录 LRU/哈希表维护链零活调用者，引擎字段同步移除） */

    return STATUS_SUCCESS;
}

/*
 * 清理（PaspShutdown）。由 Filter.c FsCleanup 调用。
 * 画像随 WKD_PROCESS 释放，此处仅置状态标志 + 清空死代码链表。
 */
_IRQL_requires_(PASSIVE_LEVEL)
VOID
WkdPasShutdown(
    VOID
    )
{
    PLIST_ENTRY entry;
    PWKD_PAS_PROCESS_CONTEXT context;

    /* 死代码链表（正常为空；SS 原版独立上下文已在迁移中废弃） */
    WkdAcquirePushLockExclusive(&WkdFileSystemEngine.PreAcquireSection.ProcessContextLock);
    while (!IsListEmpty(&WkdFileSystemEngine.PreAcquireSection.ProcessContextList)) {
        entry = RemoveHeadList(&WkdFileSystemEngine.PreAcquireSection.ProcessContextList);
        context = CONTAINING_RECORD(entry, WKD_PAS_PROCESS_CONTEXT, ListEntry);
        ExFreePoolWithTag(context, WKD_PAS_POOL_TAG);
    }
    WkdReleasePushLockExclusive(&WkdFileSystemEngine.PreAcquireSection.ProcessContextLock);
}

/**************************************************/
/*        死代码补遗分区（SS 功能面补全）            */
/*  以下为 SS PreAcquireSection 未随活路径迁移的     */
/*  机制/接口层功能，保留实现供未来接入，标注接入前提 */
/*  与不接入原因。全部 static + 4505 抑制未引用警告。 */
/**************************************************/

/* 全线程挂起检测（空心化第 4 信号）依赖的系统进程信息结构（对齐 SS
 * PAS_SYSTEM_* L132-182）。SYSTEM_PROCESS_INFORMATION 未在 WDK 头完整导出，
 * 自定义布局（对齐 SS）。 */
typedef struct _WKD_PAS_SYSTEM_THREAD_INFORMATION {
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER CreateTime;
    ULONG WaitTime;
    PVOID StartAddress;
    CLIENT_ID ClientId;
    KPRIORITY Priority;
    LONG BasePriority;
    ULONG ContextSwitches;
    ULONG ThreadState;
    ULONG WaitReason;
} WKD_PAS_SYSTEM_THREAD_INFORMATION, *PWKD_PAS_SYSTEM_THREAD_INFORMATION;

typedef struct _WKD_PAS_SYSTEM_PROCESS_INFORMATION {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    KPRIORITY BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivatePageCount;
    LARGE_INTEGER ReadOperationCount;
    LARGE_INTEGER WriteOperationCount;
    LARGE_INTEGER OtherOperationCount;
    LARGE_INTEGER ReadTransferCount;
    LARGE_INTEGER WriteTransferCount;
    LARGE_INTEGER OtherTransferCount;
    WKD_PAS_SYSTEM_THREAD_INFORMATION Threads[1];
} WKD_PAS_SYSTEM_PROCESS_INFORMATION, *PWKD_PAS_SYSTEM_PROCESS_INFORMATION;

#define WKD_PAS_SYSTEM_PROCESS_INFO_CLASS  5   /* SystemProcessInformation */
#define WKD_PAS_THREAD_STATE_WAITING       5   /* KTHREAD_STATE::Waiting */
#define WKD_PAS_WAIT_REASON_SUSPENDED      5   /* KWAIT_REASON::Suspended */

/* 死代码常量已删（2026-10 方案 B）：WKD_PAS_MAX_TRACKED_RECORDS /
 * WKD_PAS_MAPPING_TIMEOUT_100NS 唯一消费者为逐记录维护链（已整条拆除）。 */

/* ZwQuerySystemInformation 函数指针（仿 ProcessMonitor.c L249-256，规避链接期
 * 未导出；死代码函数内 MmGetSystemRoutineAddress 自取）。 */
typedef NTSTATUS (*WKD_PAS_PFN_ZwQuerySystemInformation)(
    _In_ ULONG SystemInformationClass,
    _Inout_ PVOID SystemInformation,
    _In_ ULONG SystemInformationLength,
    _Out_opt_ PULONG ReturnLength
    );

/*
 * 全线程挂起检测（空心化第 4 信号，死代码PaspIsProcessSuspended L794-916）。
 * ZwQuerySystemInformation(SystemProcessInformation) 全量枚举 → 目标进程全部
 * 线程 ThreadState==Waiting && WaitReason==Suspended → 空心化强信号。
 * 成本高（256KB~4MB 缓冲 + 全线程遍历），活路径不调用；接入时评估改用进程挂起
 * 状态缓存或 agent 侧线程验证（ProcessThreads WptValidateThread 死代码）。
 */
_IRQL_requires_(PASSIVE_LEVEL)
static BOOLEAN
WkdPasIsProcessSuspended(
    _In_ HANDLE ProcessId
    )
{
    NTSTATUS status;
    PVOID buffer = NULL;
    ULONG bufferSize = 256 * 1024;
    ULONG returnLength = 0;
    PWKD_PAS_SYSTEM_PROCESS_INFORMATION wkdProcessInfo;
    BOOLEAN hasSuspendedThreads = FALSE;
    UNICODE_STRING usName;
    WKD_PAS_PFN_ZwQuerySystemInformation pfnQuery;

    if (KeGetCurrentIrql() > PASSIVE_LEVEL) {
        return FALSE;
    }

    RtlInitUnicodeString(&usName, L"ZwQuerySystemInformation");
    pfnQuery = (WKD_PAS_PFN_ZwQuerySystemInformation)
        MmGetSystemRoutineAddress(&usName);
    if (pfnQuery == NULL) {
        return FALSE;
    }

    buffer = ExAllocatePool2(POOL_FLAG_PAGED, bufferSize, WKD_PAS_POOL_TAG);
    if (buffer == NULL) {
        return FALSE;
    }

    status = pfnQuery(WKD_PAS_SYSTEM_PROCESS_INFO_CLASS, buffer, bufferSize, &returnLength);

    if (status == STATUS_INFO_LENGTH_MISMATCH) {
        ExFreePoolWithTag(buffer, WKD_PAS_POOL_TAG);
        bufferSize = returnLength + (64 * 1024);
        if (bufferSize > 4 * 1024 * 1024) {
            return FALSE;
        }
        buffer = ExAllocatePool2(POOL_FLAG_PAGED, bufferSize, WKD_PAS_POOL_TAG);
        if (buffer == NULL) {
            return FALSE;
        }
        status = pfnQuery(WKD_PAS_SYSTEM_PROCESS_INFO_CLASS, buffer, bufferSize, NULL);
    }

    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(buffer, WKD_PAS_POOL_TAG);
        return FALSE;
    }

    wkdProcessInfo = (PWKD_PAS_SYSTEM_PROCESS_INFORMATION)buffer;
    for (;;) {
        if (wkdProcessInfo->UniqueProcessId == ProcessId) {
            ULONG threadCount = wkdProcessInfo->NumberOfThreads;
            ULONG suspendedCount = 0;
            PWKD_PAS_SYSTEM_THREAD_INFORMATION threadInfo;

            if (threadCount == 0) {
                break;
            }
            threadInfo = wkdProcessInfo->Threads;
            for (ULONG i = 0; i < threadCount; i++) {
                if (threadInfo[i].ThreadState == WKD_PAS_THREAD_STATE_WAITING &&
                    threadInfo[i].WaitReason == WKD_PAS_WAIT_REASON_SUSPENDED) {
                    suspendedCount++;
                }
            }
            /* 全部线程挂起才判空心化强信号（对齐 SS：单线程挂起意义弱） */
            if (suspendedCount > 0 && suspendedCount == threadCount) {
                hasSuspendedThreads = TRUE;
            }
            break;
        }
        if (wkdProcessInfo->NextEntryOffset == 0) {
            break;
        }
        wkdProcessInfo = (PWKD_PAS_SYSTEM_PROCESS_INFORMATION)(
            (PUCHAR)wkdProcessInfo + wkdProcessInfo->NextEntryOffset);
    }

    ExFreePoolWithTag(buffer, WKD_PAS_POOL_TAG);
    return hasSuspendedThreads;
}

/*
 * 逐记录 LRU/哈希表维护链已整条删除（2026-10 方案 B，原 SS PaspInsertRecord/
 * PaspEvictOldestRecords/PaspAllocateRecord/PaspCleanupStaleRecords/PaspHashFileId）：
 * 零活调用者（表入口 Insert/Allocate/Cleanup 唯一引用是定义本身），verdict
 * 缓存职责归 STREAM_CONTEXT、LRU/容量职责归 WKD_PROCESS.SectionMapProfile
 * 生命周期（画像随进程回收，无需定时器/容量管理）。
 */

/* 进程映射画像查询已删（2026-10 方案 B，原 ShadowStrikeQueryProcessMappingContext
 * L2921-2964 对齐占位）：活数据在 WKD_PROCESS.SectionMapProfile，经
 * PsLookupWkdProcessByProcessId 读取（引用保护防并发销毁），本函数零调用者。 */

/* 进程退出清理（死代码：画像随 PspDestroyProcess 统一回收，本函数为 SS
 * ShadowStrikeRemoveProcessMappingContext 接口对齐占位，无实际清理动作） */
_IRQL_requires_(PASSIVE_LEVEL)
static VOID
WkdPasRemoveProcessMappingContext(
    _In_ HANDLE ProcessId
    )
{
    UNREFERENCED_PARAMETER(ProcessId);
}

/* 配置更新（死代码，ShadowStrikeUpdatePreAcquireSectionConfig L3037-3071。
 * 接入前提：agent 策略下发通道。接入时需同步访问器（WkdPasShouldBlock 等）加锁，
 * 当前 Config 仅初始化时设置不可变，无竞态）。 */
_IRQL_requires_(PASSIVE_LEVEL)
static NTSTATUS
WkdPasUpdateConfig(
    _In_ PWKD_PAS_CONFIG Config
    )
{
    if (Config == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    WkdAcquirePushLockExclusive(&WkdFileSystemEngine.PreAcquireSection.ConfigLock);
    WkdFileSystemEngine.PreAcquireSection.Config = *Config;
    WkdReleasePushLockExclusive(&WkdFileSystemEngine.PreAcquireSection.ConfigLock);
    return STATUS_SUCCESS;
}

/* 配置获取（死代码，ShadowStrikeGetPreAcquireSectionConfig L3086-3107） */
_IRQL_requires_(PASSIVE_LEVEL)
static NTSTATUS
WkdPasGetConfig(
    _Out_ PWKD_PAS_CONFIG Config
    )
{
    if (Config == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    WkdAcquirePushLockShared(&WkdFileSystemEngine.PreAcquireSection.ConfigLock);
    *Config = WkdFileSystemEngine.PreAcquireSection.Config;
    WkdReleasePushLockShared(&WkdFileSystemEngine.PreAcquireSection.ConfigLock);
    return STATUS_SUCCESS;
}

/* 扩展统计（死代码，ShadowStrikeGetPreAcquireSectionExtendedStats L3120-3142） */
_IRQL_requires_(PASSIVE_LEVEL)
static NTSTATUS
WkdPasGetExtendedStats(
    _Out_ PWKD_PAS_STATS Stats
    )
{
    if (Stats == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    
    return STATUS_SUCCESS;
}

#pragma warning(pop)

/**************************************************/
/*   PreAcquireSection Pre 回调壳（2026-10 迁入）   */
/*  迁移自薄层 Callbacks\FileSystemNotification.c  */
/*  CbpPreAcquireSectionNotifyCallback 段：        */
/*   编排壳（FsPreAcquireSectionNotifyCallback） + */
/*   私有辅助（WkdFspGetVolumeNetworkRemovable /   */
/*   FspSectionMapIndicator / FspSendSectionMapEvent） */
/*   与检测引擎 FspAuditMemeoryMapping 同文件落位。 */
/**************************************************/

/* 卷类型判定（网络/可移除）：补齐 SS 注入检测 NETWORK/REMOVABLE 标志的生产者 */
_IRQL_requires_(APC_LEVEL)
_Must_inspect_result_
static NTSTATUS
WkdFspGetVolumeNetworkRemovable(
    _In_ PFLT_VOLUME Volume,
    _Out_ PBOOLEAN IsNetwork,
    _Out_ PBOOLEAN IsRemovable
    )
{
    NTSTATUS status;
    FLT_VOLUME_PROPERTIES volumeProperties;
    ULONG bytesReturned;
    
    if (!Volume || !IsNetwork || !IsRemovable) {
        return STATUS_INVALID_PARAMETER;
    }
    *IsNetwork = FALSE;
    *IsRemovable = FALSE;

    status = FltGetVolumeProperties(Volume, &volumeProperties,
        sizeof(FLT_VOLUME_PROPERTIES), &bytesReturned);
    if (NT_SUCCESS(status)) {
        if (volumeProperties.DeviceCharacteristics & FILE_REMOTE_DEVICE) {
            *IsNetwork = TRUE;
        }
        if (volumeProperties.DeviceCharacteristics & FILE_REMOVABLE_MEDIA) {
            *IsRemovable = TRUE;
        }
    }
}

/* 映射标志 → 指示器（按行为严重度优先级取最严重一个） */
static TS_INDICATOR_TYPE
FspSectionMapIndicator(
    _In_ ULONG MappingFlags
    )
{
    if (MappingFlags & PAS_MAP_FLAG_HOLLOWING_SUSPECT) {
        return TsIndicator_Ioa_SectionMapHollowing;
    }
    if (MappingFlags & PAS_MAP_FLAG_REFLECTIVE_SUSPECT) {
        return TsIndicator_Ioa_SectionMapReflective;
    }
    if (MappingFlags & PAS_MAP_FLAG_WRITABLE) {
        return TsIndicator_Ioa_SectionMapExecutable;
    }
    if (MappingFlags & PAS_MAP_FLAG_SUSPICIOUS_PATH) {
        return TsIndicator_Ioa_SectionMapExecutable;
    }
    return TsIndicator_Unknow;
}

/* 区段映射事件上送（0x1308，仿 FspSendNamedPipeEvent 变长范式）。
 * 文件轨 Origin=0；syscall 轨复用本 body（Origin=1/2），FilePath 可空。 */
_IRQL_requires_(PASSIVE_LEVEL)
static VOID
FspSendSectionMapEvent(
    _In_ HANDLE ProcessId,
    _In_ PCUNICODE_STRING FilePath,
    _In_ ULONG PageProtection,
    _In_ ULONG MappingFlags,
    _In_ ULONG SuspicionScore,
    _In_ ULONG Origin,
    _In_ BOOLEAN WasBlocked
    )
{
    NTSTATUS status;
    PWKD_MESSAGE msg;
    PWKD_MESSAGE_BODY_SECTION_MAP body;
    ULONG bodySize;
    USHORT copyLen;

    copyLen = (FilePath->Length > MAX_PATH * sizeof(WCHAR)) ?
              (MAX_PATH * sizeof(WCHAR)) : FilePath->Length;

    bodySize = sizeof(WKD_MESSAGE_BODY_SECTION_MAP) + copyLen;
    msg = NtfCreateMessage(WkdMessage_SectionMap, WkdMessage_SourceFile,
                           WkdMessage_PriorityHigh, bodySize);
    if (msg == NULL) {
        return;
    }

    body = (PWKD_MESSAGE_BODY_SECTION_MAP)msg->Body;
    body->ProcessId = ProcessId;
    body->ThreadId = PsGetCurrentThreadId();
    body->PageProtection = PageProtection;
    body->SectionType = (PageProtection & SEC_IMAGE) ? 1 : 0;
    body->MappingFlags = MappingFlags;
    body->SuspicionScore = SuspicionScore;
    body->Origin = Origin;
    body->Flags = WasBlocked ? 1 : 0;
    body->SectionHandle = 0;
    body->BaseAddress = 0;
    body->RegionSize = 0;
    KeQuerySystemTime(&body->Timestamp);
    body->FilePath.Buffer = (PWSTR)(body + 1);
    body->FilePath.Length = copyLen;
    body->FilePath.MaximumLength = copyLen;
    RtlCopyMemory(body->FilePath.Buffer, FilePath->Buffer, copyLen);

    status = NtfSendMessageAsync(msg);
    if (!NT_SUCCESS(status)) {
        NmFreeMessage(msg);
    }
}

/*++
 * FsPreAcquireSectionNotifyCallback
 *   IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION Pre 回调（编排壳）：
 *     初始化守卫 → SyncTypeCreateSection 类型守卫 → 执行保护快速路径
 *     → 内核/System/可信进程跳过 → CACHE_ONLY 路径查询 → 自保护强信号阻断
 *     → 路径排除 → STREAM_CONTEXT verdict 缓存强信号阻断（PostCreate 迁移
 *     2026-09 激活）→ B2 路径/卷类型预映射 → FspAuditMemeoryMapping 检测
 *     → 事件上送 + 评分上报 → EnableBlocking 门控阻断（阻断统一
 *     STATUS_ACCESS_DENIED + FLT_PREOP_COMPLETE；全部 fail-open）。
 *   【迁移 2026-10】自薄层 Callbacks\FileSystemNotification.c 迁入，
 *   static 去除（原 CbpPreAcquireSectionNotifyCallback），声明入公共头
 *   Include\FileSystem.h 九分区；薄层回调表 IRP_MJ_ACQUIRE_FOR_SECTION_
 *   SYNCHRONIZATION 引用改为公共头声明。
 *--*/
/* 卸载竞态防护（2026-10）：入口 Acquire（守卫之后）、所有出口经 Cleanup
 * 统一 ExReleaseRundownProtection；Acquire 失败（卸载清理期）→ fail-open 放行。
 * 注意：Acquire 之前的守卫出口（就绪门控/参数/SyncType/非执行映射/受信）直接
 * return（未获取不可 Release）；Acquire 之后新增出口必须 goto Cleanup——严禁
 * 直接 return，漏 Release 将导致 FsCleanup 的 ExWaitForRundownProtectionRelease
 * 永久挂起。 */
_Use_decl_annotations_
FLT_PREOP_CALLBACK_STATUS
FsPreAcquireSectionNotifyCallback(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
    )
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    ULONG pathFlags = 0;
    ULONG pathScore = 0;
    BOOLEAN isNetwork = FALSE;
    BOOLEAN isRemovable = FALSE;
    ULONG preMappedFlags = 0;
    WKD_PAS_INPUT input;
    ULONG score = 0;
    ULONG mapFlags = 0;
    HANDLE pid;
    TS_INDICATOR_TYPE indicator;
    FLT_PREOP_CALLBACK_STATUS result = FLT_PREOP_SUCCESS_NO_CALLBACK;
    PWKD_MODULE mappedModule = NULL;    /* 模块表关联对象（pin 持有至 Cleanup 配对释放） */
    BOOLEAN moduleExisting = FALSE;
    BOOLEAN moduleFirstSeen = FALSE;
    PWKD_STREAM_CONTEXT streamCtx = NULL;
    ULONG dwPageProtection;

    if (!Data || !FltObjects || !CompletionContext) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    *CompletionContext = NULL;

    /* boot 期跳过（ShadowFsIsBootPhase） */
    //if (WkdFspIsBootPhase()) {
    //    return FLT_PREOP_SUCCESS_NO_CALLBACK;
    //}

    pid = PsGetCurrentProcessId();
    dwPageProtection = Data->Iopb->Parameters.AcquireForSectionSynchronization.PageProtection;
    if (Data->RequestorMode == KernelMode ||
        Data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType !=
            SyncTypeCreateSection ||
        !(dwPageProtection & PAS_EXECUTE_PROTECTION_MASK) ||
        !ExAcquireRundownProtection(&WkdFileSystemEngine.RundownRef) ||
        ExtShouldTrutProcess(pid)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetFileNameInformation(
        Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_CACHE_ONLY, &nameInfo);
    if (!NT_SUCCESS(status)) goto Cleanup;

    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status)) goto Cleanup;

    /* 自保护：阻止 EDR 自身文件被执行映射（强信号，不受 EnableBlocking 门控） */
    if (AcShouldBlockFileAccess(pid, &nameInfo->Name, SECTION_MAP_EXECUTE, FALSE)) {
        WkdPasNoteSelfProtectBlock();
        
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        result = FLT_PREOP_COMPLETE;
        goto Cleanup;
    }

    /* ============================================================ */
    /* verdict 缓存强信号阻断（2026-09 激活）：PostCreate 迁移补齐     */
    /* 生产者（STREAM_CONTEXT 挂载 YARA verdict：Scanned/ScanResult）， */
    /* 此处消费CacheLookup 路径（L1527-1542）——恶意 verdict   */
    /* 立即阻断（Score=100 语义），不受 EnableBlocking Audit 门控     */
    /* （与自保护同类强信号）。Dirty/未扫 → verdict 失效不阻断。       */
    /* ============================================================ */
    {
        status = FltGetStreamContext(
            FltObjects->Instance,
            FltObjects->FileObject,
            (PFLT_CONTEXT*)&streamCtx
        );

        if (NT_SUCCESS(status)) {
            if (FsCheckStreamContextValidity(streamCtx) &&
                !WkdPocNeedsRescan(streamCtx)) {

                WkdPasNoteCacheHit();

                if (!streamCtx->ScanResult) {
                    /* 恶意 verdict → 强信号阻断（CACHE HIT - BLOCK） */
                    WkdPasNoteCacheBlock();
                    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                    Data->IoStatus.Information = 0;
                    result = FLT_PREOP_COMPLETE;
                    goto Cleanup;
                }
            } else {
                WkdPasNoteCacheMiss();
            }          
        } else {
            WkdPasNoteCacheMiss();
        }
    }

    /* ============================================================ */
    /* 模块表关联（2026-10）：可执行 section 映射 → Find/OrCreate     */
    /* WKD_MODULE（表级对象）。本阶段镜像未映射、无 ImageBase，        */
    /* INSTANCE 归 LoadImage 回调（保留，loader 路径通常已建 → 直接    */
    /* 命中，PE 事实/签名状态 FltMgr 侧直接可读）；反射/手工暗道首见    */
    /* 建卡：FileId+LastWriteTime 强身份 + 空壳（PE 事实留白，待       */
    /* LoadImage 替换补全接管）。身份查询 = FltMgr 原生通道（2026-10   */
    /* Instance 透传：section 映射必有 Instance → FltQueryInformation  */
    /* File；PASSIVE），首败全零包 → 身份降级，不影响主判定流。pin     */
    /* 持有至 Cleanup 统一释放（所有出口经 goto Cleanup 语义保证配对）。     */
    /* ============================================================ */
    status = PsFindOrCreateModule(&nameInfo->Name, NULL, FltObjects,
                                  &mappedModule, &moduleExisting);
    if (NT_SUCCESS(status)) {
        moduleFirstSeen = !moduleExisting;
    } else {
        /* 失败 fail-open：跳过模块关联增益，主判定流（B2/画像/评分）不受影响 */
        mappedModule = NULL;
        moduleFirstSeen = FALSE;
    }

    pathScore = FspAnalyzeFilePath(nameInfo, &pathFlags);

    /* 卷类型判定（网络/可移除 → 注入检测生产者） */
    //if (FltObjects != NULL && FltObjects->Volume != NULL) {
    //    WkdFspGetVolumeNetworkRemovable(FltObjects->Volume, &isNetwork, &isRemovable);
    //}

    /* 把 B2 路径标志 + 卷类型预映射为 PAS_MAP_FLAG_*（两宏集合跨文件） */
    if (pathFlags & WKD_FS_PATH_ADS) {
        preMappedFlags |= PAS_MAP_FLAG_ADS;
    }
    if (pathFlags & WKD_FS_PATH_TEMP) {
        preMappedFlags |= PAS_MAP_FLAG_TEMP_LOCATION;
    }
    if (pathFlags & ~(WKD_FS_PATH_ADS | WKD_FS_PATH_TEMP)) {
        preMappedFlags |= PAS_MAP_FLAG_SUSPICIOUS_PATH;
    }
    if (isNetwork) {
        preMappedFlags |= PAS_MAP_FLAG_NETWORK;
    }
    if (isRemovable) {
        preMappedFlags |= PAS_MAP_FLAG_REMOVABLE;
    }

    /* 检测引擎（分类/行为检测/评分融合） */
    RtlZeroMemory(&input, sizeof(input));
    input.ProcessId = pid;
    input.PageProtection = dwPageProtection;
    input.FileName = &nameInfo->Name;
    input.PathScore = pathScore;
    input.PreMappedFlags = preMappedFlags;
    input.ModuleFirstSeen = moduleFirstSeen;
    status = FspAuditMemeoryMapping(&input, &score, &mapFlags);

    /* 事件上送（score≥Medium 或阻断命中） */
    //if (NT_SUCCESS(status) && WkdPasShouldReport(score)) {
    //    FspSendSectionMapEvent(pid, &nameInfo->Name, dwPageProtection, mapFlags,
    //                           score, 0, FALSE);
    //}

    /* 评分上报（severity=0 → AeReportIndicatorPair 内部查 G_IocSeverityMap） */
    //indicator = FspSectionMapIndicator(mapFlags);
    //if (indicator != TsIndicator_Unknow) {
    //    AeReportIndicatorPair(pid, pid, TsSourceBehavioral, indicator, 0);
    //}

    /* Audit 门控阻断（默认 EnableBlocking=FALSE 仅上报+评分） */
    //if (WkdPasShouldBlock(score)) {
    //    WkdPasNoteBlocked();
    //    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    //    Data->IoStatus.Information = 0;
    //    result = FLT_PREOP_COMPLETE;
    //    goto Cleanup;
    //}

    //WkdPasNoteAllowed();

Cleanup:
    if (streamCtx) FltReleaseContext((PFLT_CONTEXT)streamCtx);
    if (nameInfo) FltReleaseFileNameInformation(nameInfo);
    if (mappedModule != NULL) {
        PsDereferenceWkdModule(mappedModule);   /* 模块表关联 pin 配对释放 */
        mappedModule = NULL;
    }
    ExReleaseRundownProtection(&WkdFileSystemEngine.RundownRef);
    return result;
}
