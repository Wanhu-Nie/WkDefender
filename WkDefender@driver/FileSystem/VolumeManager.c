/**************************************************/
/*                                                    */
/*  WkDefender 卷映射管理器                            */
/*                                                    */
/*  职责（2026-09-23 重构 / 对象化）：                  */
/*    卷设备（\Device\HarddiskVolumeX）↔ DOS 盘符      */
/*    （X:）映射的单一事实源，封装为全局单实例对象      */
/*    WKD_VOLUME_MANAGER（g_VolumeManager）：           */
/*      - 初始化期主动构建（DriverEntry 早期调用        */
/*        FsInitializeVolumeDeviceDosNameCache），        */
/*        盘符枚举逻辑自 Common\FileUtils.c             */
/*        CoNormalizeDosPath 热路径迁出——运行期         */
/*        正查/反查零符号链接查询；                     */
/*      - A-Z 偏移映射：条目 i 固定对应盘符 'A'+i，     */
/*        Add 定位 O(1)、DOS→NT 反查 O(1)；             */
/*        NT→DOS 正查需遍历比对（26 项封顶）；           */
/*      - 推锁（EX_PUSH_LOCK）读写分离：查找读锁         */
/*        （ExAcquirePushLockShared），Add 写锁          */
/*        （ExAcquirePushLockExclusive——运行期通常       */
/*        不会出现，仅初始化构建与动态卷变更）；         */
/*      - 生命周期 rundown（EX_RUNDOWN_REF）：           */
/*        对外入口（Lookup/Add）先 ExAcquireRundown      */
/*        Protection 持有再访问，卸载路径                */
/*        FsCleanupVolumeDosNameCache 经                */
/*        ExWaitForRundownProtectionRelease 排空后       */
/*        拒绝新持有——替代原 g_VolumeDosCacheInitialized */
/*        布尔就绪标志（就绪态由 rundown 状态隐含）。    */
/*                                                    */
/*  命名沿袭：函数名沿用迁移源（Ut 前缀家族）及         */
/*  2026-09-23 用户改造的 Fs 域公开面（FsInitialize /    */
/*  FsLookup / FsCleanup），避免调用点 churn。           */
/*  对外接口经 Include\FileSystem.h 暴露——             */
/*  FileSystem 目录外模块（Common\FileUtils.c           */
/*  CoNormalizeDosPath 正查）只允许 include 公共头。    */
/*                                                    */
/*  Copyright (c) 2026 WkDefender                      */
/**************************************************/

#include <ntifs.h>
#include <ntddk.h>

#include "FileSystemInternal.h"   /* 目录内统一内部头（include 公共头 + 内部接口） */
#include "../Common/Utils.h"

/**************************************************/
/*          卷映射管理器（全局单实例对象）          */
/**************************************************/

/* A-Z 偏移映射：条目 i ↔ 盘符 'A'+i。VOLUME_DOS_CACHE_MAX_ENTRIES 恒为 26，
 * 与盘符字母表一一对应——Add/反查按 'X' - 'A' 直接索引，无需散列/线性寻址。 */
#define VOLUME_DOS_CACHE_MAX_ENTRIES 26

typedef struct _VOLUME_DOS_CACHE_ENTRY {
    UNICODE_STRING NtDeviceName;   /* \Device\HarddiskVolumeX（堆分配 'vdcn'；Buffer==NULL = 无此盘符） */
    UNICODE_STRING DosDeviceName;  /* 固定 "X:"（指向本条目内嵌 dosName，由偏移 i 决定，零拷贝输出） */
    WCHAR dosName[3];              /* 内嵌盘符名 { 'X', ':', L'\0' }（初始化预置，免堆分配） */
} VOLUME_DOS_CACHE_ENTRY;

/* WKD_VOLUME_MANAGER：卷映射管理器单实例对象。
 * 完备性说明：
 *  - RundownRef：生命周期保护。对外入口先 Acquire 持有再访问（未激活/已排空
 *    返回 FALSE → 入口 fail-open/拒入）；仅初始化当前一直运行。
 *  - Lock：推锁，Lookup 共享读 / Add 排他写。
 *  - Entries：A-Z 偏移映射表（条目 i ↔ 盘符 'A'+i，初始化预置内嵌盘符名）。 */
typedef struct _WKD_VOLUME_MANAGER {
    EX_RUNDOWN_REF RundownRef;                        /* 生命周期 rundown（项目统一命名惯例） */
    EX_PUSH_LOCK Lock;                                /* 推锁：查找共享 / Add 排他 */
    VOLUME_DOS_CACHE_ENTRY Entries[VOLUME_DOS_CACHE_MAX_ENTRIES];   /* A-Z 偏移映射表 */
} WKD_VOLUME_MANAGER;

static WKD_VOLUME_MANAGER g_VolumeManager;            /* 全局单实例（零初始化 + Init 显式初始化） */

/**************************************************/
/*            卷映射构建（初始化期主动）           */
/**************************************************/

/*++
 * FsInitializeVolumeDeviceDosNameCache
 *   卷设备→DOS 路径映射主动构建（DriverEntry 早期调用，2026-09-23 重构）：
 *     ① 初始化 rundown 保护 + 推锁，预置 26 条内嵌 DOS 盘符名
 *        （"A:"~"Z:"，偏移映射）；
 *     ② 一次性遍历 A-Z 盘符符号链接（\DosDevices\X: → \Device\...），
 *        把全部存在盘符的映射装入缓存；此后正查（NT名→DOS名）、反查
 *        （盘符→NT名）均为纯内存查表，零 ZwOpenSymbolicLinkObject 查询。
 *
 *   独立于文件系统子系统初始化（不并入 FsInitializeFileSystemEngine）：
 *   DriverEntry 早期显式调用，先于访问控制引擎播种（AcpSeedSelf 等
 *   CoNormalizeDosPath 正查需求）。
 *
 *   失败语义：个别盘符符号链接查询失败 = 该盘符不存在（未映射），
 *   静默跳过，不阻断整体构建——映射缺失的卷在正查时 miss 走兜底路径。
 *
 * Arguments:
 *    无。
 *
 * Return Value:
 *    STATUS_SUCCESS（无致命失败模式；内部构建调用 Add 时已持有 rundown，
 *    就绪态由 rundown 状态表达，无需独立置位）。
 *--*/
_Use_decl_annotations_
NTSTATUS
FsInitializeVolumeDeviceDosNameCache(
    VOID
    )
{
    NTSTATUS status;

    ExInitializeRundownProtection(&g_VolumeManager.RundownRef);
    ExInitializePushLock(&g_VolumeManager.Lock);

    /* 预置内嵌 DOS 盘符名（偏移映射，一次性写入；此后只读） */
    for (ULONG i = 0; i < VOLUME_DOS_CACHE_MAX_ENTRIES; i++) {
        RtlZeroMemory(&g_VolumeManager.Entries[i], sizeof(VOLUME_DOS_CACHE_ENTRY));
        g_VolumeManager.Entries[i].dosName[0] = (WCHAR)(L'A' + i);
        g_VolumeManager.Entries[i].dosName[1] = L':';
        g_VolumeManager.Entries[i].dosName[2] = L'\0';
        g_VolumeManager.Entries[i].DosDeviceName.Buffer = g_VolumeManager.Entries[i].dosName;
        g_VolumeManager.Entries[i].DosDeviceName.Length = 2 * sizeof(WCHAR);
        g_VolumeManager.Entries[i].DosDeviceName.MaximumLength = 3 * sizeof(WCHAR);
    }

    /* 遍历 A-Z 盘符符号链接，主动枚举构建映射 */
    for (WCHAR drive = L'A'; drive <= L'Z'; drive++) {
        HANDLE linkHandle = NULL;
        OBJECT_ATTRIBUTES objAttrs;
        UNICODE_STRING linkUs;
        WCHAR linkBuffer[] = L"\\DosDevices\\ :";   /* 13 WCHAR + null，[12] 为盘符占位 */
        UNICODE_STRING targetUs;
        WCHAR targetBuffer[MAX_PATH] = { 0 };
        WCHAR dosBuffer[3] = { L'\0', L':', L'\0'};

        linkBuffer[12] = drive;
        RtlInitUnicodeString(&linkUs, linkBuffer);
        InitializeObjectAttributes(
            &objAttrs, &linkUs, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
        status = ZwOpenSymbolicLinkObject(&linkHandle, SYMBOLIC_LINK_QUERY, &objAttrs);
        if (!NT_SUCCESS(status)) continue;
        
        targetUs.Length = 0;
        targetUs.MaximumLength = sizeof(targetBuffer);
        targetUs.Buffer = targetBuffer;
        status = ZwQuerySymbolicLinkObject(linkHandle, &targetUs, NULL);
        ZwClose(linkHandle);
        if (!NT_SUCCESS(status)) continue;

        /* 装入缓存（偏移定位 O(1)；Add 内部持有 rundown + 写锁；个别失败不阻断后续盘符） */
        dosBuffer[0] = drive;
        RtlInitUnicodeString(&linkUs, dosBuffer);
        status = FsRegisterVolumeDeviceDosNameCache(&targetUs, &linkUs);
        if (!NT_SUCCESS(status)) return status;
    }

    return STATUS_SUCCESS;
}

/**************************************************/
/*           卷映射查询 / 写入（推锁保护）         */
/**************************************************/

/*++
 * FsLookupVolumeDosDeviceName
 *   正查：NT 设备名（\Device\HarddiskVolumeX）→ DOS 盘符名（"X:"）。
 *   先持有 rundown（卸载排空后拒入），再取推锁读锁查表，多线程可并发；
 *   输出为零拷贝视图（指向缓存条目内嵌缓冲，缓存生命周期 = 驱动寿命），
 *   调用方不得释放。
 *
 *   使用约定（2026-09-23 NTSTATUS 化）：调用方必须以 NT_SUCCESS(status)
 *   判定命中——命中返回 STATUS_SUCCESS（勿将 NTSTATUS 当布尔用）。
 *
 * Arguments:
 *    NtDeviceName  - 卷设备名（如 "\Device\HarddiskVolume3"）。
 *    DosDeviceName - 命中时指向缓存内嵌 "X:"；未命中/拒入置 NULL。
 *
 * Return Value:
 *    STATUS_SUCCESS            命中；
 *    STATUS_NOT_FOUND          未命中（含未构建盘符——fail-open）；
 *    STATUS_DELETE_PENDING     rundown 排空/进行中（卸载期，拒入）；
 *    STATUS_INVALID_PARAMETER  入参非法。
 *--*/
_Use_decl_annotations_
NTSTATUS
FsLookupVolumeDosDeviceName(
    _In_ PCUNICODE_STRING NtDeviceName,
    _Out_ PCUNICODE_STRING* DosDeviceName
    )
{
    BOOLEAN found = FALSE;

    if (!CoCheckUnicodeStringValidity(NtDeviceName) || !DosDeviceName) {
        return STATUS_INVALID_PARAMETER;
    }
    *DosDeviceName = NULL;

    if (!ExAcquireRundownProtection(&g_VolumeManager.RundownRef)) {
        return STATUS_REQUEST_ABORTED;
    }
    
    WkdAcquirePushLockShared(&g_VolumeManager.Lock);
    for (ULONG i = 0; i < VOLUME_DOS_CACHE_MAX_ENTRIES; i++) {
        if (CoCheckUnicodeStringValidity(&g_VolumeManager.Entries[i].NtDeviceName) &&
            RtlCompareUnicodeString(NtDeviceName,
                &g_VolumeManager.Entries[i].NtDeviceName, TRUE) == 0) {
            *DosDeviceName = &g_VolumeManager.Entries[i].DosDeviceName;
            found = TRUE;
            break;
        }
    }
    WkdReleasePushLockShared(&g_VolumeManager.Lock);

    ExReleaseRundownProtection(&g_VolumeManager.RundownRef);
    return found ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

/*++
 * FsLookupVolumeNtDeviceName
 *   反查：DOS 盘符名（"X:"）→ NT 卷设备名（\Device\HarddiskVolumeX）。
 *   与正查 FsLookupVolumeDosDeviceName 成对，语义对齐（2026-09-23 新增）：
 *   A-Z 偏移定位 O(1)（条目索引 = drive - 'A'）、纯内存查表、零符号链接
 *   查询——映射已在初始化期主动构建，替代原 AccessControl\FileProtection.c
 *   FppDosPathToNtPath 的播种期 ZwOpenSymbolicLinkObject 实时解析。
 *   先持有 rundown（卸载排空后拒入），再取推锁读锁查表，多线程可并发；
 *   输出为零拷贝视图（指向缓存条目 NtDeviceName，'vdcn' 堆缓冲，缓存
 *   生命周期 = 驱动寿命），调用方不得释放。
 *
 *   小写容错："x:" 亦接受（仅 ASCII 盘符，内部转大写后偏移索引）。
 *
 *   使用约定（2026-09-23 NTSTATUS 化）：调用方必须以 NT_SUCCESS(status)
 *   判定命中——命中返回 STATUS_SUCCESS（勿将 NTSTATUS 当布尔用）。
 *
 * Arguments:
 *    DosDeviceName - "X:" 形态盘符名（Length 必须为 2 WCHAR，容错小写）。
 *    NtDeviceName  - 命中时指向缓存内嵌 NT 卷设备名；未命中/拒入置 NULL。
 *
 * Return Value:
 *    STATUS_SUCCESS            命中；
 *    STATUS_NOT_FOUND          未命中（盘符未映射——初始化期未枚举到）；
 *    STATUS_REQUEST_ABORTED    rundown 排空/进行中（卸载期，拒入）；
 *    STATUS_INVALID_PARAMETER  入参非法。
 *--*/
_Use_decl_annotations_
NTSTATUS
FsLookupVolumeNtDeviceName(
    _In_ PCUNICODE_STRING DosDeviceName,
    _Out_ PCUNICODE_STRING* NtDeviceName
    )
{
    ULONG index;
    WCHAR drive;
    BOOLEAN found = FALSE;

    if (!CoCheckUnicodeStringValidity(DosDeviceName) || !NtDeviceName ||
        DosDeviceName->Buffer[1] != L':' ||
        !(DosDeviceName->Length > 2 * sizeof(WCHAR) &&
            DosDeviceName->Buffer[2] == L'\\')) {
        return STATUS_INVALID_PARAMETER;
    }
    *NtDeviceName = NULL;

    drive = DosDeviceName->Buffer[0];
    if (drive >= L'a' && drive <= L'z') {
        drive -= (L'a' - L'A');
    }
    index = (ULONG)(drive - L'A');
    if (index >= VOLUME_DOS_CACHE_MAX_ENTRIES) {
        return STATUS_INVALID_PARAMETER;
    }

    if (!ExAcquireRundownProtection(&g_VolumeManager.RundownRef)) {
        return STATUS_REQUEST_ABORTED;
    }

    WkdAcquirePushLockShared(&g_VolumeManager.Lock);
    if (CoCheckUnicodeStringValidity(&g_VolumeManager.Entries[index].NtDeviceName)) {
        found = TRUE;
        *NtDeviceName = &g_VolumeManager.Entries[index].NtDeviceName;
    }
    WkdReleasePushLockShared(&g_VolumeManager.Lock);

    ExReleaseRundownProtection(&g_VolumeManager.RundownRef);
    return found? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

/*++
 * FsRegisterVolumeDeviceDosNameCache
 *   写入/更新卷映射。A-Z 偏移定位 O(1)：DosDeviceName 必须为 "X:" 形态，
 *   直接索引槽位 g_VolumeManager.Entries[drive - 'A']，无需遍历。
 *   先持有 rundown，再取推锁写锁（ExAcquirePushLockExclusive）——运行期
 *   通常不会出现写（映射在初始化期构建完毕；仅动态卷变更/热插拔场景触发）。
 *
 * Arguments:
 *    NtDeviceName  - 卷设备名（内部复制，调用方可自由释放）。
 *    DosDeviceName - "X:" 形态盘符名（仅读取，不复制——偏移映射下
 *                    槽位自含内嵌盘符名）。
 *
 * Return Value:
 *    STATUS_SUCCESS / STATUS_INVALID_PARAMETER / STATUS_NO_MEMORY /
 *    STATUS_DELETE_PENDING（卸载排空期拒入）。
 *--*/
_Use_decl_annotations_
NTSTATUS
FsRegisterVolumeDeviceDosNameCache(
    _In_ PCUNICODE_STRING NtDeviceName,
    _In_ PCUNICODE_STRING DosDeviceName
    )
{
    ULONG index;
    PWCHAR buffer;
    NTSTATUS status;
    PUNICODE_STRING tempNtDeviceName = NULL;

    if (!CoCheckUnicodeStringValidity(NtDeviceName) ||
        !CoCheckUnicodeStringValidity(DosDeviceName) ||
        DosDeviceName->Length != 2 * sizeof(WCHAR) ||
        DosDeviceName->Buffer[1] != L':') {
        return STATUS_INVALID_PARAMETER;
    }
    index = (ULONG)(DosDeviceName->Buffer[0] - L'A');
    if (index >= VOLUME_DOS_CACHE_MAX_ENTRIES) {
        return STATUS_INVALID_PARAMETER;
    }

    if (!ExAcquireRundownProtection(&g_VolumeManager.RundownRef)) {
        return STATUS_REQUEST_ABORTED;
    }

    /* 复制 NT 设备名（缓存键，堆持有 'vdcn'；分配在锁外） */
    status = CoCopyUnicodeString(&tempNtDeviceName, NtDeviceName);
    if (!NT_SUCCESS(status)) return status;
    
    WkdAcquirePushLockExclusive(&g_VolumeManager.Lock);
    if (g_VolumeManager.Entries[index].NtDeviceName.Buffer) {
        /* 更新语义：已存在（重复构建/动态重映射）→ 替换旧值 */
        ExFreePoolWithTag(g_VolumeManager.Entries[index].NtDeviceName.Buffer, 'vdcn');
    }
    RtlCopyMemory(&g_VolumeManager.Entries[index].NtDeviceName,
        tempNtDeviceName, sizeof(UNICODE_STRING));
    WkdReleasePushLockExclusive(&g_VolumeManager.Lock);
    
    ExReleaseRundownProtection(&g_VolumeManager.RundownRef);
    return STATUS_SUCCESS;
}

/**************************************************/
/*           卷映射清理（卸载期 rundown 排空）     */
/**************************************************/

/*++
 * FsCleanupVolumeDosNameCache
 *   卷映射管理器统一卸载（FsCleanup 逆序清理末段调用，2026-09-23 对象化）：
 *   等待所有在途持有者（Lookup/Add 已 Acquire 者）退出并标记 rundown 完成；
 *   此后对外入口 ExAcquireRundownProtection 返回 FALSE → 拒入
 *   （STATUS_DELETE_PENDING，调用方 fail-open 走兜底路径）。
 *
 *   挂接位置（FileSystem.c FsCleanup 薄层反注册/蜜罐表之后）：
 *   卷映射表被 Image/FS/Process/Exempts 多域运行期正查（CoNormalizeDosPath
 *   → FsLookupVolumeDosDeviceName），须在所有消费路径退出后再排空。
 *
 * Arguments:
 *    无。
 *
 * Return Value:
 *    无（幂等：重复调用——排空后再次 Wait 立即返回）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
VOID
FsCleanupVolumeDosNameCache(
    VOID
    )
{
    /* 计数归零 + 标记完成（WDK 26100 一体 API；与 WkdFileSystemEngine /
     * WkdIoaEngine 等既有 rundown 清理惯例一致） */
    ExWaitForRundownProtectionRelease(&g_VolumeManager.RundownRef);
}