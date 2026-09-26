/**************************************************/
/*  NamedPipeMonitor 命名管道 C2/横向移动监控        */
/*  NamedPipeMonitor.c（重功能实现）       */
/*                                                   */
/*  活代码：分类引擎（C2 表/系统管道冒充/熵）+ 限速   */
/*          + boot 窗口 + 统计 + 阻断判定            */
/*  死代码：管道跟踪表 + LRU + 连接检测（见分区注释） */
/**************************************************/

#include "FileSystemInternal.h"   /* 内部私有头（2026-10 头重构更名）：include 公共头 + 内部接口 */
#include "../Common/Utils.h"   /* WkdAcquirePushLock* 推锁封装 */
#include <ntstrsafe.h>

/**************************************************/
/*                      常量定义                   */
/**************************************************/

#define WKD_NPM_ENTROPY_THRESHOLD_FIXED 4300    /* 4.2 bits * 1024 */

/**************************************************/
/*                      内部结构                   */
/**************************************************/

/* 已知 C2 管道模式项（NPM_KNOWN_PATTERN） */
typedef struct _WKD_NPM_KNOWN_PATTERN {
    PCWSTR             Pattern;
    USHORT             PatternLengthBytes;      /* 不含 NUL */
    UCHAR              MatchType;               /* 0=精确 1=前缀 2=包含 */
    WKD_NPM_PIPE_CLASS Classification;
    ULONG              BaseThreatScore;
} WKD_NPM_KNOWN_PATTERN, *PWKD_NPM_KNOWN_PATTERN;

/* 系统管道→预期创建者映射（NPM_SYSTEM_PIPE_MAP） */
typedef struct _WKD_NPM_SYSTEM_PIPE_MAP {
    PCWSTR PipeName;
    PCSTR  ExpectedCreators[4];
} WKD_NPM_SYSTEM_PIPE_MAP, *PWKD_NPM_SYSTEM_PIPE_MAP;

/* 已知 C2 管道模式表（g_KnownC2Patterns 39 条） */
static const WKD_NPM_KNOWN_PATTERN g_WkdNpmC2Patterns[] = {
    /* CobaltStrike */
    { L"MSSE-",         8,  1, WkdNpmClass_C2_CobaltStrike, 90 },
    { L"msagent_",      10, 1, WkdNpmClass_C2_CobaltStrike, 90 },
    { L"postex_",       10, 1, WkdNpmClass_C2_CobaltStrike, 95 },
    { L"postex_ssh_",   14, 1, WkdNpmClass_C2_CobaltStrike, 95 },
    { L"status_",       10, 1, WkdNpmClass_C2_CobaltStrike, 70 },
    { L"DserNamePipe",  16, 1, WkdNpmClass_C2_CobaltStrike, 85 },
    { L"srvsvc_",       10, 1, WkdNpmClass_C2_CobaltStrike, 80 },
    { L"wkssvc_",       10, 1, WkdNpmClass_C2_CobaltStrike, 80 },
    { L"ntsvcs_",       10, 1, WkdNpmClass_C2_CobaltStrike, 80 },
    { L"scerpc_",       10, 1, WkdNpmClass_C2_CobaltStrike, 80 },
    { L"interprocess_", 16, 2, WkdNpmClass_C2_CobaltStrike, 80 },

    /* PsExec 服务管道 */
    { L"PSEXESVC",      10, 0, WkdNpmClass_C2_PsExec, 70 },
    { L"psexesvc",      10, 0, WkdNpmClass_C2_PsExec, 70 },
    { L"PSEXECSVC",     10, 0, WkdNpmClass_C2_PsExec, 70 },
    { L"csexec",        8,  1, WkdNpmClass_C2_PsExec, 65 },
    { L"PAExec",        8,  1, WkdNpmClass_C2_PsExec, 65 },
    { L"remcom",        8,  1, WkdNpmClass_C2_PsExec, 60 },
    { L"RemCom_comm",   12, 1, WkdNpmClass_C2_PsExec, 70 },

    /* Meterpreter */
    { L"meterpreter",   12, 1, WkdNpmClass_C2_Meterpreter, 95 },
    { L"metsrv",        8,  1, WkdNpmClass_C2_Meterpreter, 90 },

    /* Impacket */
    { L"__output",      10, 1, WkdNpmClass_C2_Impacket, 75 },
    { L"__aexec",       10, 1, WkdNpmClass_C2_Impacket, 75 },

    /* 通用 C2（Havoc/BruteRatel/Sliver/Mythic/Covenant 等） */
    { L"havoc",         8,  1, WkdNpmClass_C2_Generic, 90 },
    { L"demon_",        8,  1, WkdNpmClass_C2_Generic, 85 },
    { L"demoagent_",    12, 1, WkdNpmClass_C2_Generic, 85 },
    { L"brc4_",         8,  1, WkdNpmClass_C2_Generic, 90 },
    { L"sliver",        8,  1, WkdNpmClass_C2_Generic, 85 },
    { L"mythic",        8,  1, WkdNpmClass_C2_Generic, 85 },
    { L"gruntsvc",      10, 1, WkdNpmClass_C2_Generic, 85 },
    { L"dceservice",    12, 1, WkdNpmClass_C2_Generic, 80 },
    { L"poshc2",        8,  1, WkdNpmClass_C2_Generic, 80 },
    { L"nimplant",      10, 1, WkdNpmClass_C2_Generic, 85 },

    /* 可疑（通用包含匹配） */
    { L"SpoolSS_LPC",   12, 1, WkdNpmClass_Suspicious, 65 },
    { L"beacon",        8,  2, WkdNpmClass_Suspicious, 55 },
    { L"implant",       8,  2, WkdNpmClass_Suspicious, 55 },
    { L"payload",       8,  2, WkdNpmClass_Suspicious, 50 },
    { L"backdoor",      10, 2, WkdNpmClass_Suspicious, 60 },
    { L"c2pipe",        8,  2, WkdNpmClass_Suspicious, 55 },
    { L"evil",          6,  2, WkdNpmClass_Suspicious, 50 },
};

/* 系统管道→预期创建者映射表（g_SystemPipeMappings 20 条，T1036 防御） */
static const WKD_NPM_SYSTEM_PIPE_MAP g_WkdNpmSystemPipes[] = {
    /* LSASS 专属 */
    { L"lsass",             { "lsass.exe", NULL } },
    { L"lsarpc",            { "lsass.exe", NULL } },
    { L"samr",              { "lsass.exe", NULL } },
    { L"netlogon",          { "lsass.exe", NULL } },
    { L"protected_storage", { "lsass.exe", NULL } },

    /* 服务控制管理器 */
    { L"scerpc",            { "services.exe", NULL } },
    { L"svcctl",            { "services.exe", NULL } },
    { L"ntsvcs",            { "services.exe", "svchost.exe", NULL } },

    /* 通用 Windows 服务（svchost 承载） */
    { L"browser",           { "svchost.exe", NULL } },
    { L"wkssvc",            { "svchost.exe", NULL } },
    { L"srvsvc",            { "svchost.exe", NULL } },
    { L"winreg",            { "svchost.exe", "services.exe", NULL } },
    { L"eventlog",          { "svchost.exe", NULL } },
    { L"epmapper",          { "svchost.exe", NULL } },
    { L"atsvc",             { "svchost.exe", NULL } },
    { L"DAV RPC SERVICE",   { "svchost.exe", NULL } },

    /* 打印后台 */
    { L"spoolss",           { "spoolsv.exe", NULL } },

    /* 系统初始化 */
    { L"InitShutdown",      { "wininit.exe", NULL } },

    /* Windows Search */
    { L"MsFteWds",          { "SearchIndexer", NULL } },
    { L"msfte",             { "SearchIndexer", NULL } },
};

/**************************************************/
/*                 生命周期状态 / 统计              */
/**************************************************/

static volatile LONG g_NpmState = WKD_NPM_STATE_UNINITIALIZED;
static WKD_NPM_STATISTICS g_NpmStats;

/* boot 期窗口（ShadowFsIsBootPhase）：系统启动后 120s 内跳过分析，
 * 防 csrss/lsass/services 早期管道洪泛挂起。窗口结束后原子锁死为 0。 */
static volatile LONG g_NpmBootPhaseActive = FALSE;

/* 速率限制（1s 窗口 CAS，NpmCheckRateLimit） */
static LARGE_INTEGER g_NpmRateWindowStart;
static volatile LONG g_NpmRateWindowCount;

/**************************************************/
/*                 boot 窗口 / 限速                 */
/**************************************************/

_IRQL_requires_max_(DISPATCH_LEVEL)
static BOOLEAN
WkdNpmIsBootPhase(
    VOID
    )
{
    if (ReadNoFence(&g_NpmBootPhaseActive)) {
        LARGE_INTEGER now;
        now.QuadPart = KeQueryUnbiasedInterruptTime();
        if (now.QuadPart >= (LONGLONG)WKD_NPM_BOOT_PHASE_MS * 10000LL) {
            InterlockedExchange(&g_NpmBootPhaseActive, FALSE);
        } else {
            return TRUE;
        }
    }
    return FALSE;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
static BOOLEAN
WkdNpmCheckRateLimit(
    VOID
    )
{
    LARGE_INTEGER now;
    LONGLONG oldStart;

    KeQuerySystemTime(&now);
    oldStart = InterlockedCompareExchange64(&g_NpmRateWindowStart.QuadPart, 0, 0);

    if (now.QuadPart - oldStart > (LONGLONG)WKD_NPM_RATE_LIMIT_WINDOW_MS * 10000LL) {
        LONGLONG swapped = InterlockedCompareExchange64(
            &g_NpmRateWindowStart.QuadPart, now.QuadPart, oldStart);
        if (swapped == oldStart) {
            InterlockedExchange(&g_NpmRateWindowCount, 1);
            return TRUE;
        }
    }
    return (InterlockedIncrement(&g_NpmRateWindowCount) <= WKD_NPM_RATE_LIMIT_MAX_CREATES);
}


/**************************************************/
/*                管道分类 / 验证                  */
/**************************************************/

/* ANSI 大小写不敏感相等（NpmImageNameEquals） */
_IRQL_requires_max_(DISPATCH_LEVEL)
static BOOLEAN
WkdNpmImageNameEquals(
    _In_z_ PCSTR A,
    _In_z_ PCSTR B
    )
{
    CHAR ca, cb;

    if (A == NULL || B == NULL) {
        return FALSE;
    }
    while (*A != '\0' && *B != '\0') {
        ca = *A;
        cb = *B;
        if (ca >= 'A' && ca <= 'Z') ca += ('a' - 'A');
        if (cb >= 'A' && cb <= 'Z') cb += ('a' - 'A');
        if (ca != cb) {
            return FALSE;
        }
        A++;
        B++;
    }
    return (*A == '\0' && *B == '\0');
}

/*
 * 管道分类（NpmClassifyPipe）：
 *   先精确/前缀/包含匹配 39 条 C2 模式；未命中则高熵判定
 *   （熵>4.2bit 且名长≥8 → HighEntropy，Score=55+(熵-4300)/100 cap 85）。
 */
_IRQL_requires_(PASSIVE_LEVEL)
static WKD_NPM_PIPE_CLASS
WkdNpmClassifyPipe(
    _In_ PCWSTR PipeName,
    _In_ USHORT NameLengthBytes,
    _Out_ PULONG ThreatScore
    )
{
    USHORT nameChars = NameLengthBytes / sizeof(WCHAR);
    ULONG entropy1024;
    ULONG i;

    *ThreatScore = 0;
    if (PipeName == NULL || nameChars == 0) {
        return WkdNpmClass_Unknown;
    }

    for (i = 0; i < ARRAYSIZE(g_WkdNpmC2Patterns); i++) {
        const WKD_NPM_KNOWN_PATTERN* pat = &g_WkdNpmC2Patterns[i];
        USHORT patChars = pat->PatternLengthBytes / sizeof(WCHAR);

        switch (pat->MatchType) {
        case 0: /* 精确 */
            if (nameChars == patChars &&
                _wcsnicmp(PipeName, pat->Pattern, patChars) == 0) {
                *ThreatScore = pat->BaseThreatScore;
                return pat->Classification;
            }
            break;
        case 1: /* 前缀 */
            if (nameChars >= patChars &&
                _wcsnicmp(PipeName, pat->Pattern, patChars) == 0) {
                *ThreatScore = pat->BaseThreatScore;
                return pat->Classification;
            }
            break;
        case 2: /* 包含 */
            if (nameChars >= patChars) {
                USHORT j;
                for (j = 0; j <= nameChars - patChars; j++) {
                    if (_wcsnicmp(&PipeName[j], pat->Pattern, patChars) == 0) {
                        *ThreatScore = pat->BaseThreatScore;
                        return pat->Classification;
                    }
                }
            }
            break;
        }
    }

    /* 统一熵核心（2026-09 收敛 WkdNpmCalculateEntropy）：自统计频次
     *（ASCII 0-127，原 Npm 语义）→ CoCalculateEntropyFromFrequency（×1000、
     * 4096 定点）→ WkdEntropyX1000ToX1024 保持阈值/评分公式不动 */
    {
        ULONG freq[256] = { 0 };
        USHORT k;

        for (k = 0; k < nameChars; k++) {
            if (PipeName[k] < 128) {
                freq[PipeName[k]]++;
            }
        }
        entropy1024 = WkdEntropyX1000ToX1024(
            CoCalculateEntropyFromFrequency(freq, nameChars));
    }
    if (entropy1024 > WKD_NPM_ENTROPY_THRESHOLD_FIXED && nameChars >= 8) {
        *ThreatScore = 55 + (entropy1024 - WKD_NPM_ENTROPY_THRESHOLD_FIXED) / 100;
        if (*ThreatScore > 85) {
            *ThreatScore = 85;
        }
        return WkdNpmClass_HighEntropy;
    }

    return WkdNpmClass_Unknown;
}

/*
 * 系统管道冒充验证（NpmValidateSystemPipe，T1036）：
 *   管道名匹配系统表且创建者匹配预期 → Validated；名匹配但创建者不符 → Spoofed。
 */
_IRQL_requires_(PASSIVE_LEVEL)
static WKD_NPM_SYS_PIPE_RESULT
WkdNpmValidateSystemPipe(
    _In_ PCWSTR PipeName,
    _In_ USHORT NameLengthChars,
    _In_z_ PCSTR CreatorImageName
    )
{
    ULONG i, j;

    for (i = 0; i < ARRAYSIZE(g_WkdNpmSystemPipes); i++) {
        SIZE_T sysLen = wcslen(g_WkdNpmSystemPipes[i].PipeName);
        if (NameLengthChars == (USHORT)sysLen &&
            _wcsnicmp(PipeName, g_WkdNpmSystemPipes[i].PipeName, sysLen) == 0) {
            for (j = 0; g_WkdNpmSystemPipes[i].ExpectedCreators[j] != NULL; j++) {
                if (WkdNpmImageNameEquals(CreatorImageName,
                                          g_WkdNpmSystemPipes[i].ExpectedCreators[j])) {
                    return WkdNpmSysPipe_Validated;
                }
            }
            return WkdNpmSysPipe_Spoofed;
        }
    }
    return WkdNpmSysPipe_NotSystem;
}

/**************************************************/
/*              主分析入口（分类引擎）              */
/**************************************************/

/*
 * WkdNpmPreCreateNamedPipe — 命名管道创建分析（纯分类引擎）。
 * 内部编排（NpMonPreCreateNamedPipe 语义）：
 *   Phase 1 系统管道验证（限速豁免）→ Spoofed 直接返回并计数；
 *   Phase 2 速率限制 → C2 模式/熵分类 → 计数。
 * 阻断/上送/评分由接入层（Filter.c CbpPreCreateNotifyCallbackPipe）决策。
 */
_Use_decl_annotations_
WKD_NPM_PIPE_CLASS
WkdNpmPreCreateNamedPipe(
    _In_ PCWSTR PipeName,
    _In_ USHORT NameLengthBytes,
    _In_z_ PCSTR CreatorImageName,
    _Out_ PULONG OutThreatScore
    )
{
    WKD_NPM_PIPE_CLASS cls;
    USHORT nameChars = NameLengthBytes / sizeof(WCHAR);
    WKD_NPM_SYS_PIPE_RESULT sysResult;

    if (OutThreatScore) {
        *OutThreatScore = 0;
    }
    if (PipeName == NULL || CreatorImageName == NULL || nameChars == 0) {
        return WkdNpmClass_Unknown;
    }

    /* Phase 1: 系统管道验证（限速豁免路径 — 冒充检测不可被限速绕过） */
    sysResult = WkdNpmValidateSystemPipe(PipeName, nameChars, CreatorImageName);
    if (sysResult == WkdNpmSysPipe_Validated) {
        return WkdNpmClass_System;
    }
    if (sysResult == WkdNpmSysPipe_Spoofed) {
        InterlockedIncrement64(&g_NpmStats.TotalPipesCreated);
        InterlockedIncrement64(&g_NpmStats.SpoofedSystemPipes);
        InterlockedIncrement64(&g_NpmStats.SuspiciousPipesDetected);
        if (OutThreatScore) {
            *OutThreatScore = 95;   /* 冒充阻断分 */
        }
        return WkdNpmClass_SpoofedSystem;
    }

    /* Phase 2: 速率限制（防管道创建洪泛 DoS） */
    if (!WkdNpmCheckRateLimit()) {
        return WkdNpmClass_Unknown;
    }

    /* Phase 3: 通用分类（C2 模式 + 熵） */
    InterlockedIncrement64(&g_NpmStats.TotalPipesCreated);
    cls = WkdNpmClassifyPipe(PipeName, NameLengthBytes, OutThreatScore);

    switch (cls) {
    case WkdNpmClass_C2_CobaltStrike:
    case WkdNpmClass_C2_Meterpreter:
    case WkdNpmClass_C2_PsExec:
    case WkdNpmClass_C2_Impacket:
    case WkdNpmClass_C2_Generic:
        InterlockedIncrement64(&g_NpmStats.C2PipesDetected);
        InterlockedIncrement64(&g_NpmStats.SuspiciousPipesDetected);
        break;
    case WkdNpmClass_HighEntropy:
        InterlockedIncrement64(&g_NpmStats.HighEntropyPipesDetected);
        InterlockedIncrement64(&g_NpmStats.SuspiciousPipesDetected);
        break;
    case WkdNpmClass_Suspicious:
        InterlockedIncrement64(&g_NpmStats.SuspiciousPipesDetected);
        break;
    default:
        break;
    }
    return cls;
}

/**************************************************/
/*             阻断判定 / 威胁等级 / 统计            */
/**************************************************/

_Use_decl_annotations_
BOOLEAN
WkdNpmIsBlockworthy(
    _In_ WKD_NPM_PIPE_CLASS Classification,
    _In_ ULONG ThreatScore
    )
{
    /* 系统管道冒充：无条件阻断（对齐 SS，T1036） */
    if (Classification == WkdNpmClass_SpoofedSystem) {
        return TRUE;
    }
    /* 已知 C2 管道且威胁分达标：阻断（threatScore >= 90） */
    if (Classification >= WkdNpmClass_C2_CobaltStrike &&
        Classification <= WkdNpmClass_C2_Generic &&
        ThreatScore >= 90) {
        return TRUE;
    }
    return FALSE;
}

_Use_decl_annotations_
WKD_NPM_THREAT_LEVEL
WkdNpmClassToThreatLevel(
    _In_ WKD_NPM_PIPE_CLASS Classification,
    _In_ ULONG ThreatScore
    )
{
    if (Classification == WkdNpmClass_SpoofedSystem) {
        return WkdNpmThreat_Critical;
    }
    if (ThreatScore >= 90) return WkdNpmThreat_Critical;
    if (ThreatScore >= 70) return WkdNpmThreat_High;
    if (ThreatScore >= 50) return WkdNpmThreat_Medium;
    if (ThreatScore >= 25) return WkdNpmThreat_Low;
    return WkdNpmThreat_None;
}

_Use_decl_annotations_
VOID
WkdNpmNoteBlocked(
    VOID
    )
{
    InterlockedIncrement64(&g_NpmStats.TotalPipesBlocked);
}

_Use_decl_annotations_
VOID
WkdNpmGetStatistics(
    _Out_ PWKD_NPM_STATISTICS Stats
    )
{
    RtlZeroMemory(Stats, sizeof(*Stats));
    if (ReadNoFence(&g_NpmState) != WKD_NPM_STATE_READY) {
        return;
    }
    Stats->TotalPipesCreated       = InterlockedCompareExchange64(&g_NpmStats.TotalPipesCreated,       0, 0);
    Stats->TotalPipesConnected     = InterlockedCompareExchange64(&g_NpmStats.TotalPipesConnected,     0, 0);
    Stats->TotalPipesBlocked       = InterlockedCompareExchange64(&g_NpmStats.TotalPipesBlocked,       0, 0);
    Stats->SuspiciousPipesDetected = InterlockedCompareExchange64(&g_NpmStats.SuspiciousPipesDetected, 0, 0);
    Stats->C2PipesDetected         = InterlockedCompareExchange64(&g_NpmStats.C2PipesDetected,         0, 0);
    Stats->HighEntropyPipesDetected = InterlockedCompareExchange64(&g_NpmStats.HighEntropyPipesDetected, 0, 0);
    Stats->CrossProcessConnections = InterlockedCompareExchange64(&g_NpmStats.CrossProcessConnections,  0, 0);
    Stats->SpoofedSystemPipes      = InterlockedCompareExchange64(&g_NpmStats.SpoofedSystemPipes,       0, 0);
    Stats->EventsQueued            = InterlockedCompareExchange64(&g_NpmStats.EventsQueued,             0, 0);
    Stats->EventsDropped           = InterlockedCompareExchange64(&g_NpmStats.EventsDropped,            0, 0);
}

_Use_decl_annotations_
VOID
WkdNpmNoteEventQueued(
    VOID
    )
{
    InterlockedIncrement64(&g_NpmStats.EventsQueued);
}

_Use_decl_annotations_
VOID
WkdNpmNoteEventDropped(
    VOID
    )
{
    InterlockedIncrement64(&g_NpmStats.EventsDropped);
}

/**************************************************/
/*              初始化 / 清理                      */
/**************************************************/

_Use_decl_annotations_
NTSTATUS
WkdNpmInitialize(
    VOID
    )
{
    LONG prevState;

    prevState = InterlockedCompareExchange(
        &g_NpmState, WKD_NPM_STATE_INITIALIZING, WKD_NPM_STATE_UNINITIALIZED);
    if (prevState != WKD_NPM_STATE_UNINITIALIZED) {
        return STATUS_ALREADY_INITIALIZED;
    }

    RtlZeroMemory(&g_NpmStats, sizeof(g_NpmStats));
    KeQuerySystemTime(&g_NpmRateWindowStart);
    g_NpmRateWindowCount = 0;
    InterlockedExchange(&g_NpmBootPhaseActive, TRUE);

    MemoryBarrier();
    InterlockedExchange(&g_NpmState, WKD_NPM_STATE_READY);

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[WkDefender] NamedPipeMonitor initialized (%u C2 patterns, %u system pipes)\n",
        (ULONG)ARRAYSIZE(g_WkdNpmC2Patterns),
        (ULONG)ARRAYSIZE(g_WkdNpmSystemPipes));
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
VOID
WkdNpmShutdown(
    VOID
    )
{
    LONG prevState;

    prevState = InterlockedCompareExchange(
        &g_NpmState, WKD_NPM_STATE_UNINITIALIZED, WKD_NPM_STATE_READY);
    if (prevState != WKD_NPM_STATE_READY) {
        return;
    }
    InterlockedExchange(&g_NpmBootPhaseActive, FALSE);
}

_Use_decl_annotations_
BOOLEAN
WkdNpmIsActive(
    VOID
    )
{
    return (ReadNoFence(&g_NpmState) == WKD_NPM_STATE_READY && !WkdNpmIsBootPhase());
}

/**************************************************/
/*  死代码分区：管道跟踪表 + LRU + 连接检测          */
/*                                                   */
/*  功能面完整落位（NPM_PIPE_ENTRY +         */
/*  NpmTrackPipe + NpmEvictLruEntries），未接入：     */
/*    - wkd 管道事件一次性上送 agent（消息总线覆盖）， */
/*      agent 因果图承担跨进程关联，内核无消费方；    */
/*    - SS 连接检测本身亦未实现（NPM_PIPE_EVENT.      */
/*      ConnectorProcessId 恒 NULL，无写入者）。      */
/*  接入前提：需在 Filter.c 连接路径（IRP_MJ_CREATE  */
/*  on \Device\NamedPipe\）追踪 ConnectorPid。        */
/**************************************************/

#pragma warning(push)
#pragma warning(disable: 4505)  /* unreferenced local function */
#pragma warning(disable: 4100)  /* unreferenced formal parameter */

#define WKD_NPM_HASH_TABLE_SIZE          128
#define WKD_NPM_MAX_TRACKED_PIPES        2048
#define WKD_NPM_MAX_CONNECTIONS_PER_PIPE 64

typedef struct _WKD_NPM_PIPE_ENTRY {
    LIST_ENTRY ListEntry;               /* 哈希桶链 */
    LIST_ENTRY LruEntry;                /* LRU 链 */

    WCHAR PipeName[WKD_NPM_MAX_PIPE_NAME_CCH];
    USHORT PipeNameLength;
    HANDLE CreatorProcessId;
    CHAR CreatorImageName[16];
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER LastAccessTime;

    WKD_NPM_PIPE_CLASS Classification;
    WKD_NPM_THREAT_LEVEL ThreatLevel;
    ULONG ThreatScore;

    volatile LONG ConnectionCount;      /* 连接计数（死代码：连接检测未接入） */
    volatile LONG ReferenceCount;
    BOOLEAN IsBlocked;
    BOOLEAN IsMonitored;
} WKD_NPM_PIPE_ENTRY, *PWKD_NPM_PIPE_ENTRY;

typedef struct _WKD_NPM_HASH_BUCKET {
    LIST_ENTRY List;
    EX_PUSH_LOCK Lock;
    volatile LONG Count;
} WKD_NPM_HASH_BUCKET, *PWKD_NPM_HASH_BUCKET;

/* 前向声明：WkdNpmTrackPipe 调用定义于其后的 WkdNpmEvictLruEntries */
_IRQL_requires_(PASSIVE_LEVEL)
static VOID
WkdNpmEvictLruEntries(
    _In_ ULONG Count
    );

static WKD_NPM_HASH_BUCKET g_NpmHashTable[WKD_NPM_HASH_TABLE_SIZE];
static LIST_ENTRY g_NpmLruList;
static EX_PUSH_LOCK g_NpmLruLock;
static volatile LONG g_NpmTotalEntries;

/* DJB2 哈希（大小写不敏感，NpmHashPipeName） */
_IRQL_requires_max_(DISPATCH_LEVEL)
static ULONG
WkdNpmHashPipeName(
    _In_ PCWSTR PipeName,
    _In_ USHORT NameLengthBytes
    )
{
    ULONG hash = 5381;
    USHORT chars = NameLengthBytes / sizeof(WCHAR);

    for (USHORT i = 0; i < chars; i++) {
        WCHAR c = PipeName[i];
        if (c >= L'A' && c <= L'Z') {
            c += (L'a' - L'A');
        }
        hash = ((hash << 5) + hash) + (ULONG)c;
    }
    return hash % WKD_NPM_HASH_TABLE_SIZE;
}

_IRQL_requires_(PASSIVE_LEVEL)
static PWKD_NPM_PIPE_ENTRY
WkdNpmAllocateEntry(
    VOID
    )
{
    PWKD_NPM_PIPE_ENTRY entry = (PWKD_NPM_PIPE_ENTRY)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(WKD_NPM_PIPE_ENTRY), WKD_NPM_POOL_TAG);
    if (entry != NULL) {
        RtlZeroMemory(entry, sizeof(WKD_NPM_PIPE_ENTRY));
        entry->ReferenceCount = 1;
    }
    return entry;
}

/* 创建跟踪（去重 + LRU 插入；NpmTrackPipe）。死代码：接入层未调用。 */
_IRQL_requires_(PASSIVE_LEVEL)
static NTSTATUS
WkdNpmTrackPipe(
    _In_ PCWSTR PipeName,
    _In_ USHORT NameLengthBytes,
    _In_ HANDLE CreatorPid,
    _In_z_ PCSTR CreatorImageName,
    _In_ WKD_NPM_PIPE_CLASS Classification,
    _In_ ULONG ThreatScore
    )
{
    ULONG bucket;
    PWKD_NPM_PIPE_ENTRY entry;
    USHORT copyLen;
    PLIST_ENTRY listEntry;
    BOOLEAN duplicate = FALSE;

    if (InterlockedCompareExchange(&g_NpmTotalEntries, 0, 0) >= WKD_NPM_MAX_TRACKED_PIPES) {
        WkdNpmEvictLruEntries(64);
    }

    bucket = WkdNpmHashPipeName(PipeName, NameLengthBytes);

    WkdAcquirePushLockExclusive(&g_NpmHashTable[bucket].Lock);

    for (listEntry = g_NpmHashTable[bucket].List.Flink;
         listEntry != &g_NpmHashTable[bucket].List;
         listEntry = listEntry->Flink) {
        PWKD_NPM_PIPE_ENTRY existing = CONTAINING_RECORD(listEntry, WKD_NPM_PIPE_ENTRY, ListEntry);
        if (existing->PipeNameLength == NameLengthBytes &&
            _wcsnicmp(existing->PipeName, PipeName, NameLengthBytes / sizeof(WCHAR)) == 0) {
            InterlockedIncrement(&existing->ConnectionCount);
            KeQuerySystemTime(&existing->LastAccessTime);
            if (ThreatScore > existing->ThreatScore) {
                existing->ThreatScore = ThreatScore;
                existing->Classification = Classification;
            }
            duplicate = TRUE;
            break;
        }
    }

    if (duplicate) {
        WkdReleasePushLockExclusive(&g_NpmHashTable[bucket].Lock);
        return STATUS_SUCCESS;
    }

    entry = WkdNpmAllocateEntry();
    if (entry == NULL) {
        WkdReleasePushLockExclusive(&g_NpmHashTable[bucket].Lock);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    copyLen = NameLengthBytes;
    if (copyLen > (WKD_NPM_MAX_PIPE_NAME_CCH - 1) * sizeof(WCHAR)) {
        copyLen = (WKD_NPM_MAX_PIPE_NAME_CCH - 1) * sizeof(WCHAR);
    }
    RtlCopyMemory(entry->PipeName, PipeName, copyLen);
    entry->PipeName[copyLen / sizeof(WCHAR)] = L'\0';
    entry->PipeNameLength = copyLen;
    entry->CreatorProcessId = CreatorPid;
    RtlCopyMemory(entry->CreatorImageName, CreatorImageName, 16);
    entry->Classification = Classification;
    entry->ThreatLevel = WkdNpmClassToThreatLevel(Classification, ThreatScore);
    entry->ThreatScore = ThreatScore;
    entry->ConnectionCount = 0;
    entry->IsBlocked = (ThreatScore >= 90);
    entry->IsMonitored = (ThreatScore >= 25);
    KeQuerySystemTime(&entry->CreateTime);
    entry->LastAccessTime = entry->CreateTime;

    InsertTailList(&g_NpmHashTable[bucket].List, &entry->ListEntry);
    InterlockedIncrement(&g_NpmHashTable[bucket].Count);
    InterlockedIncrement(&g_NpmTotalEntries);

    WkdReleasePushLockExclusive(&g_NpmHashTable[bucket].Lock);

    WkdAcquirePushLockExclusive(&g_NpmLruLock);
    InsertTailList(&g_NpmLruList, &entry->LruEntry);
    WkdReleasePushLockExclusive(&g_NpmLruLock);

    return STATUS_SUCCESS;
}

/* LRU 淘汰（NpmEvictLruEntries：LRU 锁收集 → 桶锁移除）。死代码。 */
_IRQL_requires_(PASSIVE_LEVEL)
static VOID
WkdNpmEvictLruEntries(
    _In_ ULONG Count
    )
{
    ULONG collected = 0;
    PWKD_NPM_PIPE_ENTRY victims[64];

    if (Count > 64) {
        Count = 64;
    }

    WkdAcquirePushLockExclusive(&g_NpmLruLock);
    while (!IsListEmpty(&g_NpmLruList) && collected < Count) {
        PLIST_ENTRY lruEntry = RemoveHeadList(&g_NpmLruList);
        victims[collected] = CONTAINING_RECORD(lruEntry, WKD_NPM_PIPE_ENTRY, LruEntry);
        collected++;
    }
    WkdReleasePushLockExclusive(&g_NpmLruLock);

    for (ULONG i = 0; i < collected; i++) {
        PWKD_NPM_PIPE_ENTRY pipeEntry = victims[i];
        ULONG bucket = WkdNpmHashPipeName(pipeEntry->PipeName, pipeEntry->PipeNameLength);

        WkdAcquirePushLockExclusive(&g_NpmHashTable[bucket].Lock);
        RemoveEntryList(&pipeEntry->ListEntry);
        InterlockedDecrement(&g_NpmHashTable[bucket].Count);
        InterlockedDecrement(&g_NpmTotalEntries);
        WkdReleasePushLockExclusive(&g_NpmHashTable[bucket].Lock);

        ExFreePoolWithTag(pipeEntry, WKD_NPM_POOL_TAG);
    }
}

/* 连接计数入口（跨进程连接检测预留）。死代码：
 * wkd 未在连接路径（IRP_MJ_CREATE on \Device\NamedPipe\）追踪 ConnectorPid；
 * SS 亦未实现（ConnectorProcessId 恒 NULL）。 */
_IRQL_requires_(PASSIVE_LEVEL)
static NTSTATUS
WkdNpmOnPipeConnected(
    _In_ PCWSTR PipeName,
    _In_ USHORT NameLengthBytes,
    _In_ HANDLE ConnectorPid
    )
{
    UNREFERENCED_PARAMETER(ConnectorPid);
    InterlockedIncrement64(&g_NpmStats.TotalPipesConnected);
    return STATUS_NOT_IMPLEMENTED;
}

/* 周期清理常量（NPM_CLEANUP_INTERVAL_MS / NPM_PIPE_IDLE_TIMEOUT_100NS）。
 * SS 亦仅在 .h 预留，.c 未实现周期清理线程（LRU 仅容量超限驱逐）；wkd 同标死代码。 */
#define WKD_NPM_CLEANUP_INTERVAL_MS      120000
#define WKD_NPM_PIPE_IDLE_TIMEOUT_100NS  (-(LONGLONG)300 * 10000000LL)   /* 5 min */

/* 独立条目释放（NpmFreeEntry）。死代码：由 TrackCleanup / EvictLruEntries 消费。 */
_IRQL_requires_max_(DISPATCH_LEVEL)
static VOID
WkdNpmFreeEntry(
    _In_opt_ PWKD_NPM_PIPE_ENTRY Entry
    )
{
    if (Entry != NULL) {
        ExFreePoolWithTag(Entry, WKD_NPM_POOL_TAG);
    }
}

/* 跟踪表初始化（NpMonInitialize 的哈希表 + LRU 段）。死代码：
 * 接入前提——WkdNpmTrackPipe 激活时在 WkdNpmInitialize 调用。 */
_IRQL_requires_(PASSIVE_LEVEL)
static NTSTATUS
WkdNpmTrackInitialize(
    VOID
    )
{
    for (ULONG i = 0; i < WKD_NPM_HASH_TABLE_SIZE; i++) {
        InitializeListHead(&g_NpmHashTable[i].List);
        ExInitializePushLock(&g_NpmHashTable[i].Lock);
        g_NpmHashTable[i].Count = 0;
    }
    InitializeListHead(&g_NpmLruList);
    ExInitializePushLock(&g_NpmLruLock);
    InterlockedExchange(&g_NpmTotalEntries, 0);
    return STATUS_SUCCESS;
}

/* 跟踪表清理（NpMonShutdown 的哈希表排空 + LRU 释放）。死代码。 */
_IRQL_requires_(PASSIVE_LEVEL)
static VOID
WkdNpmTrackCleanup(
    VOID
    )
{
    for (ULONG i = 0; i < WKD_NPM_HASH_TABLE_SIZE; i++) {
        while (!IsListEmpty(&g_NpmHashTable[i].List)) {
            PLIST_ENTRY entry = RemoveHeadList(&g_NpmHashTable[i].List);
            PWKD_NPM_PIPE_ENTRY pipeEntry =
                CONTAINING_RECORD(entry, WKD_NPM_PIPE_ENTRY, ListEntry);
            WkdNpmFreeEntry(pipeEntry);
        }
        g_NpmHashTable[i].Count = 0;
    }
    InterlockedExchange(&g_NpmTotalEntries, 0);
}

#pragma warning(pop)
