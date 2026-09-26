/**************************************************/
/*  WkDefender 文件身份/卷信息统一查询              */
/*  FileUtils.c（Common 公共工具，Co 命名域）        */
/*                                                  */
/*  2026-10 收敛自四处重复实现（调用点全部迁移）：    */
/*    - PostCreate.c  FspQueryFileInformation       */
/*      （FileId/FileSize/LastWriteTime/CreationTime）*/
/*    - PostCreate.c  FspQueryVolumeSerialNumber    */
/*      （VolumeSerial；含原空标签缓冲截断修复）      */
/*    - PreWrite.c    FspQueryFileId（FileId）       */
/*    - PostWrite.c   WkdPwcpQueryFileIdentity      */
/*      （FileId/FileSize 兜底）                     */
/*    - Process\ProcessModuleTracker.c              */
/*      PspQueryModuleIdentity（FileId/LastWriteTime）*/
/*  逐项独立尽力查询：单项失败置 0 哨兵、不阻断       */
/*  其余项（对齐 FspQueryFileInformation 既有模式）。  */
/*  2026-10 参数打包重构：5 个散装 out 指针收编为      */
/*  WKD_FILE_IDENTITY 结果包（单 out 指针返回，    */
/*  Info 非 NULL 即全量清零——输出无条件已定义）。      */
/**************************************************/

#include <ntifs.h>
#include <ntddk.h>
#include <fltKernel.h>
#include <ntstrsafe.h>
#include "../Include/FileUtils.h"
#include "Utils.h"    /* CoCheckUnicodeStringValidity FORCEINLINE（2026-09-23 迁移 CoNormalizeDosPath 依赖） */
#include "../Include/FileSystem.h"   /* 卷映射服务：FsLookupVolumeDosDeviceName（2026-09-23 迁出 FileSystem\VolumeManager.c） */

_Use_decl_annotations_
NTSTATUS
CoQueryFileIdentity(
    _In_opt_ const PFLT_INSTANCE Instance,
    _In_ const PFILE_OBJECT FileObject,
    _Out_ PWKD_FILE_IDENTITY Information
    )
/*++
Routine Description:
    文件身份/卷信息统一查询（全项查询，结果打包 *Information 单 out 指针；
    首败即弃——任一项查询失败 → 全量清零并返回失败，不返回部分结果包）。

    查询通道（Instance 决定）：
      - Instance 有效：FltQueryInformationFile / FltQueryVolumeInformationFile；
      - Instance 空：IoQueryFileInformation（FileObject 直查——LoadImage/
        裸 FileObject 场景；VolumeSerial 无 Io 层单步 API，该项失败）。

    参数序对齐 FltMgr API 风格（FltQueryInformationFile(Instance,
    FileObject, ...)——Instance 主键在前）。

Arguments:
    Instance - FltMgr 实例（可选；决定查询通道与卷序号可用性）。
    FileObject - 文件对象（必需）。
    Information - 结果包（入口全量清零；任一项失败 → Cleanup 全量清零，
        调用方以非 NT_SUCCESS 判定不消费）。

Return Value:
    任一项成功 → STATUS_SUCCESS；FileObject/Info 空 →
    STATUS_INVALID_PARAMETER；全部项失败 → 首个失败 NTSTATUS。
--*/
{
    NTSTATUS status;
    ULONG bytesReturned;

    PAGED_CODE();

    /* 参数有效性校验 + Information 全量清零（失败路径 Cleanup 双保险） */
    if (!Information || !FileObject) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Information, sizeof(WKD_FILE_IDENTITY));

    /* FileId（FileInternalInformation → IndexNumber） */
    {
        FILE_INTERNAL_INFORMATION internalInfo;

        status = (Instance != NULL)
            ? FltQueryInformationFile(Instance, FileObject, &internalInfo,
                sizeof(internalInfo), FileInternalInformation, &bytesReturned)
            : IoQueryFileInformation(FileObject, FileInternalInformation,
                sizeof(internalInfo), &internalInfo, &bytesReturned);
        if (!NT_SUCCESS(status)) goto Cleanup;

        Information->FileId = internalInfo.IndexNumber.QuadPart;
    }

    /* LastWriteTime + CreationTime（FileBasicInformation，一次 IRP 双字段） */
    {
        FILE_BASIC_INFORMATION basicInfo;

        status = (Instance != NULL)
            ? FltQueryInformationFile(Instance, FileObject, &basicInfo,
                sizeof(basicInfo), FileBasicInformation, &bytesReturned)
            : IoQueryFileInformation(FileObject, FileBasicInformation,
                sizeof(basicInfo), &basicInfo, &bytesReturned);
        if (!NT_SUCCESS(status)) goto Cleanup;

        Information->LastWriteTime = basicInfo.LastWriteTime;
        Information->CreationTime = basicInfo.CreationTime;
    }

    /* FileSize（FileStandardInformation → EndOfFile） */
    {
        FILE_STANDARD_INFORMATION stdInfo;

        status = (Instance != NULL)
            ? FltQueryInformationFile(Instance, FileObject, &stdInfo,
                sizeof(stdInfo), FileStandardInformation, &bytesReturned)
            : IoQueryFileInformation(FileObject, FileStandardInformation,
                sizeof(stdInfo), &stdInfo, &bytesReturned);
        if (!NT_SUCCESS(status)) goto Cleanup;

        Information->FileSize = stdInfo.EndOfFile.QuadPart;
    }

    /* VolumeSerial（FileFsVolumeInformation，仅 Flt Instance 通道——
     * 裸 FileObject 无 Io 层单步卷查询 API；缓冲预留 64B 标签空间，
     * 修复原实现空标签缓冲对带卷标卷的 STATUS_BUFFER_OVERFLOW 截断） */
    {
        union {
            FILE_FS_VOLUME_INFORMATION info;
            UCHAR pad[sizeof(FILE_FS_VOLUME_INFORMATION) + 64]; /* Windows 卷标上限 32 字符 */
        } volumeBuffer;

        if (Instance != NULL) {
            status = FltQueryVolumeInformationFile(Instance, FileObject,
                &volumeBuffer.info, sizeof(volumeBuffer), FileFsVolumeInformation,
                &bytesReturned);
            /* 2026-09-22 修复：原 `if (NT_SUCCESS(status)) goto Cleanup;` 逻辑
             * 反置——成功时反而跳过 VolumeSerialNumber 赋值（该字段恒 0，
             * 依赖其做身份比对的 PspCheckModuleIdentity 判定失真）。 */
            if (!NT_SUCCESS(status)) goto Cleanup;

            Information->VolumeSerialNumber = volumeBuffer.info.VolumeSerialNumber;
        }
    }

    return STATUS_SUCCESS;

Cleanup:
    RtlZeroMemory(Information, sizeof(WKD_FILE_IDENTITY));
    return status;
}

/*++
 * CopCheckFileIntegrality
 *   文件身份仲裁（通用）：快照（消费者打包）与现场（本函数经 FltObjects
 *   调 CoQueryFileIdentity 现查——仲裁时点最新指纹）掩码式逐字段等值
 *   比对（设计契约见 Include\FileUtils.h 头部注释区）。
 *   现场查询首败即弃 → FALSE（消费者按各自语义走替换/重建路径）。
 *--*/
_Use_decl_annotations_
BOOLEAN
CopCheckFileIntegrality(
    _In_ const PCFLT_RELATED_OBJECTS FltObjects,
    _In_ const PWKD_FILE_IDENTITY SnapshotIdentity,
    _In_ WKD_FILE_IDENTITY_FLAGS Flags
    )
{
    NTSTATUS status;
    WKD_FILE_IDENTITY currentIdentity;

    if (!FltObjects || !SnapshotIdentity) return FALSE;

    /* 现场指纹（仲裁时点最新数据；CoQueryFileIdentity 首败即弃——
     * 查询失败整体失败，不返回部分结果包） */
    status = CoQueryFileIdentity(
        FltObjects->Instance, FltObjects->FileObject, &currentIdentity);
    if (!NT_SUCCESS(status)) return FALSE;

    /* 掩码外字段不比较——消费者按需裁剪（FBE 命中仲裁刻意排除
     * LastWriteTime/FileSize，见头注释「写文件 vs 换文件」语义）。 */

    if ((Flags & WkdFileIdentityVolumeSerial) &&
        SnapshotIdentity->VolumeSerialNumber != currentIdentity.VolumeSerialNumber) {
        return FALSE;
    }

    if ((Flags & WkdFileIdentityFileId) &&
        SnapshotIdentity->FileId != currentIdentity.FileId) {
        return FALSE;
    }

    if ((Flags & WkdFileIdentityFileSize) &&
        SnapshotIdentity->FileSize != currentIdentity.FileSize) {
        return FALSE;
    }

    if ((Flags & WkdFileIdentityLastWriteTime) &&
        SnapshotIdentity->LastWriteTime.QuadPart != currentIdentity.LastWriteTime.QuadPart) {
        return FALSE;
    }

    return TRUE;
}

/* ============================================================================
 * 路径归一化（2026-09-23 迁移：自 Common\Utils.c / AccessControl\FileProtection.c
 * 迁入本模块）。依赖封闭确认：
 *   - 卷设备→DOS 路径映射已迁出（2026-09-23：FileSystem\VolumeManager.c 主动
 *     构建+A-Z 偏移映射+推锁，正查改调 FsLookupVolumeDosDeviceName）；
 *   - CopGetSystemRootDosPath（\SystemRoot 符号链接解析 + BootDevice 别名内联
 *     二次解析）唯一使用者为 CoNormalizeDosPath 格式三分支，随迁本文件；
 *   - CoTrimTrailingSeparator 原为 FileProtection.c static（Utils.c 隐式调用
 *     C4013 隐患），去 static 迁入本文件，与 CoNormalizeDosPath 同文件使用。
 * ========================================================================== */

//
// 解析并缓存 \SystemRoot 符号链接的目标路径
// 原始目标（Win10/11）: \Device\BootDevice\Windows——BootDevice 别名在函数
//   内二次解析（ResolveBootDevice 循环，2026-09-24 替代独立 helper）为标准
//   设备名后缓存；缓存即最终标准形态，CoNormalizeDosPath 格式三直接命中。
//
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
static NTSTATUS
CopGetSystemRootDosPath(
    _Out_ PUNICODE_STRING* SystemRoot
    )
{
    NTSTATUS status;
    HANDLE linkHandle = NULL;
    OBJECT_ATTRIBUTES objAttr;
    ULONG returnLength = 64;
    UNICODE_STRING linkName;
    PUNICODE_STRING usBootDevice = NULL;
    static UNICODE_STRING SystemRootUs = { 0 };

    if (!SystemRoot) {
        return STATUS_INVALID_PARAMETER;
    }
    *SystemRoot = NULL;

    /* ---- Step 1: 快速路径 ---- */
    if (CoCheckUnicodeStringValidity(&SystemRootUs)) {
        *SystemRoot = &SystemRootUs;
        return STATUS_SUCCESS;
    }

    /* ---- Step 2: 慢速路径（最多两次查询）----
     * \SystemRoot 符号链接在 Win10/11 普遍指向 \Device\BootDevice\Windows
     * （BootDevice 为启动卷别名符号链接，非标准 NT 设备名——卷映射表未注册，
     * 格式一 FsLookupVolumeDosDeviceName 永不命中，跌落兜底产出伪 key）；
     * 首轮命中 BootDevice 前缀时记副本，改查 \Device\BootDevice 得标准设备
     * 名 \Device\HarddiskVolumeX，再把副本的后缀（\Windows）拼回后缓存标准
     * 形态（2026-09-24 修复，内联替代独立 helper）。 */
    RtlInitUnicodeString(&linkName, L"\\SystemRoot");

ResolveBootDevice:
    /* 二次循环先关旧句柄（首轮 linkHandle == NULL，纯防护） */
    if (linkHandle) {
        ZwClose(linkHandle);
        linkHandle = NULL;
    }
    InitializeObjectAttributes(&objAttr, &linkName,
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    status = ZwOpenSymbolicLinkObject(&linkHandle, SYMBOLIC_LINK_QUERY, &objAttr);
    if (!NT_SUCCESS(status)) goto Cleanup;

Retry:
    /* ResolveBootDevice 二次循环时不需要重复申请内存 */
    if (SystemRootUs.Buffer) {
        ExFreePoolWithTag(SystemRootUs.Buffer, 'usrT');
    }

    SystemRootUs.Length = 0;
    SystemRootUs.MaximumLength = (USHORT)returnLength;
    SystemRootUs.Buffer = (PWCHAR)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, SystemRootUs.MaximumLength, 'usrT');
    if (!SystemRootUs.Buffer) {
        status = STATUS_NO_MEMORY;
        goto Cleanup;
    }    

    status = ZwQuerySymbolicLinkObject(linkHandle, &SystemRootUs, &returnLength);
    if (status == STATUS_BUFFER_TOO_SMALL) {
        /* returnLength 已由内核改写为所需大小，重试分配 */
        goto Retry;
    }
    if (!NT_SUCCESS(status)) goto Cleanup;

    /*  returnLength不可靠，所返回字符串Length可靠(不包含“\”) */
    returnLength = SystemRootUs.Length;

    RtlInitUnicodeString(&linkName, L"\\Device\\BootDevice");
    if (RtlPrefixUnicodeString(&linkName, &SystemRootUs, TRUE) && !usBootDevice) {
        status = CoCopyUnicodeString(&usBootDevice, &SystemRootUs);
        if (!NT_SUCCESS(status)) goto Cleanup;
        goto ResolveBootDevice;
    }

    /* 判定：目标已非 \Device\BootDevice 前缀（标准设备形态）→ 解析完成 */
    RtlInitUnicodeString(&linkName, L"\\Device\\HarddiskVolume");
    if (RtlPrefixUnicodeString(&linkName, &SystemRootUs, TRUE)) {
        if (usBootDevice) {
            /* 若握有首轮副本（\Device\BootDevice\Windows），把副本 \BootDevice
             * 段之后的 "\Windows" 后缀拼到标准设备名尾部 */
            RtlInitUnicodeString(&linkName, L"\\Device\\BootDevice");
            USHORT tailBytes = (USHORT)(usBootDevice->Length - linkName.Length);
            USHORT stringBytes = SystemRootUs.Length + tailBytes;
            USHORT stringBufferLength = stringBytes + sizeof(WCHAR);

            if (stringBufferLength > SystemRootUs.MaximumLength) {
                PWCH temp = (PWCH)ExAllocatePool2(
                    POOL_FLAG_NON_PAGED, stringBufferLength, 'usrT');
                if (!temp) {
                    status = STATUS_NO_MEMORY;
                    goto Cleanup;
                }

                RtlCopyMemory((PUCHAR)temp, (PUCHAR)SystemRootUs.Buffer, SystemRootUs.Length);
                RtlCopyMemory((PUCHAR)temp + SystemRootUs.Length,
                    (PUCHAR)usBootDevice->Buffer + linkName.Length,
                    tailBytes);
                temp[stringBytes] = L'\0';
                ExFreePoolWithTag(SystemRootUs.Buffer, 'usrT');

                SystemRootUs.Buffer = temp;
                SystemRootUs.Length = stringBytes;
                SystemRootUs.MaximumLength = stringBufferLength;
                goto Cleanup;
            }

            RtlCopyMemory((PUCHAR)SystemRootUs.Buffer + SystemRootUs.Length,
                (PUCHAR)usBootDevice->Buffer + linkName.Length,
                tailBytes);
            SystemRootUs.Length = stringBytes;
        }

        *SystemRoot = &SystemRootUs;
        goto Cleanup;
    }

    status = STATUS_OBJECT_NAME_NOT_FOUND;
    goto Cleanup;

Cleanup:
    if (usBootDevice) CoFreeUnicodeStringSafe(usBootDevice);
    if (!NT_SUCCESS(status) && SystemRootUs.Buffer) {
        /* 半成品释放归零：下次调用重走慢速路径，绝不缓存残缺形态 */
        ExFreePoolWithTag(SystemRootUs.Buffer, 'usrT');
        RtlZeroMemory(&SystemRootUs, sizeof(UNICODE_STRING));
    }
    if (linkHandle) ZwClose(linkHandle);
    return status;
}

/*++
 * CoTrimTrailingSeparator
 *   去掉规范化 key 的尾部分隔符（"c:\wkdefender\" → "c:\wkdefender"），
 *   卷根 "X:\"（chars==3）与裸 "X:"（chars==2）保留，对齐查询上溯边界
 *   （最低层级为 "X:\"，不再上溯 "X:"）。
 *
 *   2026-09-23 迁移：原为 AccessControl\FileProtection.c static（Utils.c
 *   隐式调用 C4013 隐患），去 static 迁入本文件公共化。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
VOID
CoTrimTrailingSeparator(
    _Inout_ PUNICODE_STRING Path
    )
{
    USHORT chars;

    if (!CoCheckUnicodeStringValidity(Path)) return;

    chars = Path->Length / sizeof(WCHAR);
    while (chars > 3 && Path->Buffer[chars - 1] == L'\\') {
        chars--;
    }
    Path->Length = chars * sizeof(WCHAR);
}

/*++
 * CoGetDirectoryFromPath
 *   从完整路径提取目录部分（最后一个分隔符及其之前的内容，含尾 '\'，
 *   零拷贝视图——Directory.Buffer 指向 Path 原缓冲）。
 *
 *   2026-09-23 新增：自 AccessControl\FileProtection.c AcpSeedSelf 内联
 *   截取循环迁出公共化。迁入时修复原内联实现缺陷：
 *     ① `for (ULONG i = len - 1; i >= 0; i--)`：ULONG 下溢（i >= 0 恒真）
 *        → 归零回绕 0xFFFFFFFF 继续访问 Buffer → 死循环 + 越界读；
 *     ② 无 break + lastSep 持续覆盖 → 最终指向最靠前 '\'（盘符后首个
 *        分隔符），目录截取语义错误。
 *   现为自尾部向前首遇即停（i > 0 边界，杜绝下溢），返回语义见头注释。
 *--*/
_Use_decl_annotations_
NTSTATUS
CoGetDirectoryFromPath(
    _In_ PCUNICODE_STRING Path,
    _Out_ PUNICODE_STRING Directory
    )
{
    if (!CoCheckUnicodeStringValidity(Path) || !Directory) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Directory, sizeof(UNICODE_STRING));

    /* 自尾部向前找第一个 '\'（目录/文件名分界）；i > 0 边界杜绝下溢 */
    for (ULONG i = Path->Length / sizeof(WCHAR); i > 0; i--) {
        if (Path->Buffer[i - 1] == L'\\') {
            Directory->Buffer = Path->Buffer;
            Directory->Length = (USHORT)((i - 1) * sizeof(WCHAR));
            Directory->MaximumLength = (USHORT)(Directory->Length + sizeof(WCHAR));
            return STATUS_SUCCESS;
        }
    }

    /* 无分隔符（裸 basename，如 "file.exe"）→ 无目录可提 */
    return STATUS_NOT_FOUND;
}

/* basename/extension 提取（2026-09-23 自 Common\Utils.c 迁入） */

/*++
 * CoGetBasenameFromPath
 *   从完整路径提取 basename（最后一个分隔符之后的部分，零拷贝视图——
 *   Basename.Buffer 指向 Path 原缓冲内部）。与 CoGetDirectoryFromPath
 *   对称：本函数为 basename 侧。
 *
 *   2026-09-23 迁移：原 Common\Utils.c 实现，迁入时修复缺陷：
 *     `Path->Buffer[Path->Length - 1 == L'\\']`——L1382：比较运算优先级
 *     高于下标（实为 `(Path->Length - 1) == L'\\'` 恒假布尔转下标 0），
 *     目录形态尾 '\' 检测失效；下标+比较需显式括号。现.Owner 迁入修为
 *     `(Path->Buffer[chars - 1] == L'\\')` 正确索引。
 *
 *   Path = "C:\a\b\file.exe" → "file.exe"；"C:\file.exe" → "file.exe"；
 *   目录形态输入（尾 '\'）→ STATUS_NOT_FOUND；全路径为分隔符 → 空 basename
 *   STATUS_UNSUCCESSFUL。
 *--*/
_Use_decl_annotations_
NTSTATUS
CoGetBasenameFromPath(
    _In_ PCUNICODE_STRING Path,
    _Out_ PUNICODE_STRING Basename
    )
{
    USHORT lastSlash = 0;
    USHORT basenameLength;
    USHORT chars;

    if (!CoCheckUnicodeStringValidity(Path) || !Basename) {
        return STATUS_INVALID_PARAMETER;
    }
    chars = Path->Length / sizeof(WCHAR);
    /* 输入目录而非文件（尾分隔符）——有意括号（原实现 `Length - 1 == L'\\'`
     * 布尔转下标恒查 Buffer[0]，目录形态检测失效，2026-09-23 迁入修复） */
    if (Path->Buffer[chars - 1] == L'\\') {
        return STATUS_NOT_FOUND;
    }
    RtlZeroMemory(Basename, sizeof(UNICODE_STRING));

    for (USHORT i = 0; i < chars; i++) {
        if (Path->Buffer[i] == L'\\') {
            lastSlash = (USHORT)(i + 1);
        }
    }

    basenameLength = Path->Length - (USHORT)(lastSlash * sizeof(WCHAR));
    if (basenameLength > 0) {
        Basename->Buffer = &Path->Buffer[lastSlash];
        Basename->Length = basenameLength;
        Basename->MaximumLength = (USHORT)(basenameLength + sizeof(WCHAR));
        return STATUS_SUCCESS;
    }

    /* 全路径皆为分隔符（如 "C:\"）→ 空 basename */
    return STATUS_UNSUCCESSFUL;
}

/*++
 * CoGetExtensionFromPath
 *   从完整路径提取扩展名（basename 内最后一个 '.' 之后，零拷贝视图）。
 *   文件路径三件套之三（basename/dirname/extension 对称收编本文件）。
 *
 *   '.' 搜索范围仅限 basename（自尾部遇 '\' 即止——目录名中的 '.' 不参与，
 *   如 "C:\a.b\file" → 无扩展而非 ".b\file"）；无点/以点结尾/隐藏文件
 *   （".bashrc" 点在首位）均视为无扩展 → STATUS_NOT_FOUND。
 *
 *   Path = "C:\a\b\file.exe" → "exe"（不含点，对齐 FltParseFileNameInformation
 *   的 Extension 语义）；"C:\a.b\file" → STATUS_NOT_FOUND；
 *   "C:\file.tar.gz" → "gz"（末点优先）。
 *--*/
_Use_decl_annotations_
NTSTATUS
CoGetExtensionFromPath(
    _In_ PCUNICODE_STRING Path,
    _Out_ PUNICODE_STRING Extension
    )
{
    SHORT chars;
    SHORT dotIndex = -1;   /* 末点位置（WCHAR 索引，-1 = 未找到） */

    if (!CoCheckUnicodeStringValidity(Path) || !Extension) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Extension, sizeof(UNICODE_STRING));

    chars = Path->Length / sizeof(WCHAR);
    /* 自尾部向前：先遇 '.' 记末点位置，遇 '\' 即止（basename 边界） */
    for (SHORT i = chars - 1; i >= 0; i--) {
        WCHAR ch = Path->Buffer[i];
        if (ch == L'.') {
            dotIndex = i;
            break;
        }
        if (ch == L'\\') {
            break;   /* 进目录区仍无点 → 文件名无扩展 */
        }
    }

    /* 点为末字符（"file."）或点在 basename 首位（".hidden" 隐藏文件）
     * → 无有效扩展名段 */
    if (dotIndex <= 0 ||
        dotIndex == chars - 1 ||
        (dotIndex > 0 && Path->Buffer[dotIndex - 1] == L'\\')) {
        return STATUS_NOT_FOUND;
    }

    Extension->Buffer = &Path->Buffer[dotIndex + 1];
    Extension->Length = (USHORT)((chars - dotIndex - 1) * sizeof(WCHAR));
    Extension->MaximumLength = Extension->Length + sizeof(WCHAR);
    return STATUS_SUCCESS;
}

//
// 将 NT 路径转换为标准 DOS 路径
//
// 优化说明：
//   1. 优先检测 \Device\HarddiskVolumeX\... 格式，经卷映射服务查表换算。
//   2. 卷设备→DOS 映射于 DriverEntry 早期主动构建（FileSystem\VolumeManager.c
//      FsInitializeVolumeDeviceDosNameCache：A-Z 偏移映射 + 推锁读写分离），零符号链接查询。
//   3. 网络卷（\Device\Mup 等）无盘符映射 → 查表 miss 跌落兜底复制。
//   4. RawPath 和 NormalizedPath 均有调用者释放。
//
_Use_decl_annotations_
NTSTATUS
CoNormalizeDosPath(
    _Out_ PUNICODE_STRING* NormalizedPath,
    _In_ PCUNICODE_STRING RawPath
    )
{
    NTSTATUS status;
    UNICODE_STRING result = { 0 };
    PUNICODE_STRING trans = NULL;   /* 转小写 */
    USHORT remainingLen;

    if (!CoCheckUnicodeStringValidity(RawPath) ||
        !NormalizedPath) {
        return STATUS_INVALID_PARAMETER;
    }
    *NormalizedPath = NULL;

    //
    // 格式一: \Device\HarddiskVolume...\... → 转换为 DOS 路径
    //
    // 从路径中提取卷设备名（\Device\HarddiskVolumeX），查卷映射服务
    // （FsLookupVolumeDosDeviceName，初始化期主动构建）；
    // 未命中 = 无盘符映射（网络卷/无盘符设备）→ 跌落后续格式判定。
    //
    if (RawPath->Length >= (8 * sizeof(WCHAR)) &&
        RawPath->Buffer[0] == L'\\' &&
        RawPath->Buffer[1] == L'D' &&
        RawPath->Buffer[2] == L'e' &&
        RawPath->Buffer[3] == L'v' &&
        RawPath->Buffer[4] == L'i' &&
        RawPath->Buffer[5] == L'c' &&
        RawPath->Buffer[6] == L'e' &&
        RawPath->Buffer[7] == L'\\') {

        ULONG pathLen;          // WCHAR 索引
        ULONG ptr = 8;          // 卷设备名结束位置，跳过 /Device/
        UNICODE_STRING deviceNtName;
        PCUNICODE_STRING cachedDosName;   /* 命中时指向缓存内嵌 "X:"（零拷贝，勿释放；2026-09-23 对齐 FsLookupVolumeDosDeviceName 输出类型） */

        //
        // 找到 \Device\ 之后卷设备名的末尾（下一个 \ 的位置）
        //
        pathLen = RawPath->Length / sizeof(WCHAR);
        while (ptr < pathLen) {
            if (RawPath->Buffer[ptr] == L'\\') {
                break;
            }
            ptr++;
        }
        // 此时 ptr 指向卷名后的分隔符（或 pathLen）

        //
        // 构造 NT 设备名字符串（指向 RawPath 内部缓冲区，不复制）
        //
        deviceNtName.Buffer = RawPath->Buffer;
        deviceNtName.Length = (USHORT)(ptr * sizeof(WCHAR));
        deviceNtName.MaximumLength = deviceNtName.Length;

        //
        // 查缓存（卷映射已于 DriverEntry 早期主动构建，纯内存读锁查询）
        //
        if (NT_SUCCESS(FsLookupVolumeDosDeviceName(&deviceNtName, &cachedDosName))) {
            //
            // 缓存命中：DOS 前缀 + 剩余路径
            //
            remainingLen = RawPath->Length - deviceNtName.Length;
            USHORT totalLen = cachedDosName->Length + remainingLen;

            result.Buffer = (PWCHAR)ExAllocatePool2(
                POOL_FLAG_NON_PAGED, totalLen, 'upbp');
            if (!result.Buffer) {
                status = STATUS_NO_MEMORY;
                goto Cleanup;
            }

            RtlCopyMemory(result.Buffer,
                cachedDosName->Buffer, cachedDosName->Length);
            RtlCopyMemory((PUCHAR)result.Buffer + cachedDosName->Length,
                RawPath->Buffer + ptr, remainingLen);
            result.Length = totalLen;
            result.MaximumLength = totalLen;

            goto Convert;
        }
        /* 未命中：该 NT 设备无盘符映射（网络卷 \Device\Mup 等）→ 跌落后续格式判定 */
    }
    
    //
    // 格式二: \??\C:\...  → 直接去掉 \??\ 前缀
    //
    if (RawPath->Length >= (4 * sizeof(WCHAR)) &&
        RawPath->Buffer[0] == L'\\' &&
        RawPath->Buffer[1] == L'?' &&
        RawPath->Buffer[2] == L'?' &&
        RawPath->Buffer[3] == L'\\') {

        USHORT prefixLen = 4;

        result.Length = RawPath->Length - (USHORT)(prefixLen * sizeof(WCHAR));
        result.MaximumLength = result.Length;
        result.Buffer = (PWCHAR)ExAllocatePool2(
            POOL_FLAG_NON_PAGED, result.Length, 'upbp');
        if (!result.Buffer) {
            status = STATUS_NO_MEMORY;
            goto Cleanup;
        }
        RtlCopyMemory(result.Buffer, RawPath->Buffer + prefixLen, result.Length);

        goto Convert;
    }

    //
    // 格式三: \SystemRoot\System32\... → 解析符号链接后递归归一化
    //
    // \SystemRoot 是 NT 命名空间中的一个符号链接，指向 Windows 系统根目录
    // （如 \Device\HarddiskVolume2\Windows），需要先解析再走格式一的流程。
    //
    if (RawPath->Length >= (12 * sizeof(WCHAR)) &&
        RawPath->Buffer[0] == L'\\' &&
        RawPath->Buffer[1] == L'S' &&
        RawPath->Buffer[2] == L'y' &&
        RawPath->Buffer[3] == L's' &&
        RawPath->Buffer[4] == L't' &&
        RawPath->Buffer[5] == L'e' &&
        RawPath->Buffer[6] == L'm' &&
        RawPath->Buffer[7] == L'R' &&
        RawPath->Buffer[8] == L'o' &&
        RawPath->Buffer[9] == L'o' &&
        RawPath->Buffer[10] == L't' &&
        RawPath->Buffer[11] == L'\\') {

        PUNICODE_STRING usSystemRoot;

        // 解析 \SystemRoot 符号链接（有缓存，仅首次真实查询，不含末尾的"\"）
        status = CopGetSystemRootDosPath(&usSystemRoot);
        if (!NT_SUCCESS(status)) goto Cleanup;

        // 剩余路径部分（跳过 \SystemRoot，11 个 WCHAR）
        remainingLen = RawPath->Length - (11 * sizeof(WCHAR));

        // 分配新路径：目标路径 + 剩余部分
        result.Length = usSystemRoot->Length + remainingLen;
        result.MaximumLength = result.Length + sizeof(WCHAR);
        result.Buffer = (PWCHAR)ExAllocatePool2(
            POOL_FLAG_NON_PAGED, result.Length, 'upbp');
        if (!result.Buffer) goto Cleanup;

        RtlCopyMemory(result.Buffer,
            usSystemRoot->Buffer, usSystemRoot->Length);
        RtlCopyMemory((PUCHAR)result.Buffer + usSystemRoot->Length,
            RawPath->Buffer + 11, remainingLen);

        // 递归调用自身处理 \Device\HarddiskVolumeX\Windows\... 格式
        status = CoNormalizeDosPath(NormalizedPath, &result);

        /* 此时路径已经转小写，释放返回 */
        ExFreePoolWithTag(result.Buffer, 'upbp');
        return status;
    }
    
    //
    // [兜底] 无法识别的路径格式或者已经是Dos风格的路径，直接复制原文
    //
    result.Length = RawPath->Length;
    result.MaximumLength = RawPath->Length + sizeof(WCHAR);
    result.Buffer = (PWCHAR)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, result.Length, 'upbp');
    if (!result.Buffer) {
        status = STATUS_NO_MEMORY;
        goto Cleanup;
    }
    RtlCopyMemory(result.Buffer, RawPath->Buffer, RawPath->Length);
 
Convert:
    status = CoDowncaseUnicodeString(&trans, &result);
    if (NT_SUCCESS(status)) {
        // 释放result.buffer内存
        ExFreePoolWithTag(result.Buffer, 'upbp');

        *NormalizedPath = trans;
        return STATUS_SUCCESS;
    }

Cleanup:
    if (result.Buffer) ExFreePoolWithTag(result.Buffer, 'upbp');
    if (trans) CoFreeUnicodeStringSafe(trans);
    return status;
}
