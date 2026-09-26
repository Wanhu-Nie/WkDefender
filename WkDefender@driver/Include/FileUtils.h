#pragma once

#include <ntifs.h>
#include <fltKernel.h>

/* ============================================================================
 * FileUtils（Common 公共工具，Co 命名域）：文件身份/卷信息统一查询
 *   2026-10 收敛自四处重复实现：
 *     - PostCreate.c  FspQueryFileInformation（FileId/FileSize/时间戳）
 *     - PostCreate.c  FspQueryVolumeSerialNumber（卷序号）
 *     - PreWrite.c    FspQueryFileId（FileId）
 *     - PostWrite.c   WkdPwcpQueryFileIdentity（FileId/FileSize）
 *   逐项独立尽力查询：单项失败置 0 哨兵、不阻断其余项。
 * ========================================================================== */

/* WKD_FILE_IDENTITY：文件身份/卷信息查询结果包（CoQueryFileIdentity
 * 单 out 载体，2026-10 参数打包重构——原 5 个散列 out 指针收编为结构体字段）。
 * 契约：CoQueryFileIdentity 首败即弃——任一项查询失败 → *Information
 * 全量清零 + 返回失败 NTSTATUS（不返回部分结果包）；调用方以非 NT_SUCCESS
 * 判定不消费。全零包自身即调用方惯例的 0 哨兵（身份判定降级语义见
 * Process\ProcessModuleTracker.c WKD_MODULE.FileId 注释）。 */
typedef struct _WKD_FILE_IDENTITY {
    ULONG VolumeSerialNumber;    /* FileFsVolumeInformation（仅 Instance 通道；裸 FileObject 无 Io 层单步 API） */
    ULONG64 FileId;              /* FileInternalInformation.IndexNumber（64 位含 MFT 世代序号，卷内唯一） */
    ULONG64 FileSize;            /* FileStandardInformation.EndOfFile */
    LARGE_INTEGER CreationTime;  /* FileBasicInformation.CreationTime（与 LastWriteTime 同 IRP） */
    LARGE_INTEGER LastWriteTime; /* FileBasicInformation.LastWriteTime（in-place 覆写身份哨兵） */
} WKD_FILE_IDENTITY, *PWKD_FILE_IDENTITY;

/*++
 * CoQueryFileIdentity
 *   文件身份/卷信息统一查询（全项查询，结果打包进 *Information 单 out 指针）。
 *
 *   查询通道：
 *     - Instance 有效 → FltQueryInformationFile / FltQueryVolumeInformationFile
 *       （FltMgr 原生，卷序号可查）；
 *     - Instance 空 + FileObject 有效 → IoQueryFileInformation
 *       （LoadImage/裸 FileObject 路径；卷序号无 Io 层单步 API，该项失败）。
 *
 *   首败即弃：入口 RtlZeroMemory 全量置 0（调用方无需预清零）；任一项
 *   查询失败 → 全量清零 + 返回失败 NTSTATUS，不返回部分结果包。
 *
 *   返回值：全部项成功 → STATUS_SUCCESS；FileObject/Information 空 →
 *   STATUS_INVALID_PARAMETER；任一项失败 → 首个失败 NTSTATUS
 *   （*Information 已清零）。
 *
 *   IRQL：PASSIVE_LEVEL（Query 安全层；IoQueryFileInformation 内部
 *   IRP 构建同样要求 PASSIVE）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
CoQueryFileIdentity(
    _In_opt_ PFLT_INSTANCE Instance,       /* FltMgr 实例（决定查询通道；LoadImage 路径传 NULL） */
    _In_ PFILE_OBJECT FileObject,          /* 文件对象（四调用域均持有） */
    _Out_ PWKD_FILE_IDENTITY Information /* 结果包（全字段填充或全量清零） */
    );

/* ============================================================================
 * 文件完整性检测（身份仲裁，2026-09-22 通用化）
 *
 * 快照 vs 现场的字段等值仲裁——消费者按需选择比对字段掩码：
 *   - Process\ProcessModuleTracker.c PspCheckModuleIdentity：
 *     Volume | FileId | LastWriteTime（三哨兵，删除重建 + in-place 覆写）；
 *   - FileSystem\FileBackupEngine.c FBE 命中仲裁：
 *     Volume | FileId（LastWriteTime/FileSize 只留档不参与——同文件
 *     每次写入必然改变二者，若参与仲裁会触发备份条目替换、CoW 备份点
 *     后移失效——「写文件」是查重的触发信号不是「换文件」信号）。
 * ========================================================================== */

/* 比对字段掩码（CopCheckFileIntegrality.Flags） */
typedef enum _WKD_FILE_IDENTITY_FLAGS {
    WkdFileIdentityVolumeSerial  = 0x1,   /* 卷序列号（跨卷同路径防御） */
    WkdFileIdentityFileId        = 0x2,   /* MFT 序号（删除重建哨兵：同路径新文件 → 新实体） */
    WkdFileIdentityFileSize      = 0x4,   /* 文件大小（EndOfFile） */
    WkdFileIdentityLastWriteTime = 0x8    /* 末写时间（in-place 覆写哨兵） */
} WKD_FILE_IDENTITY_FLAGS;

/*++
 * CopCheckFileIntegrality
 *   文件身份仲裁（通用）：快照（消费者打包的上表/备份时刻
 *   WKD_FILE_IDENTITY）与现场（内部经 FltObjects 调 CoQueryFileIdentity
 *   现查——仲裁时点最新指纹）按 Flags 掩码逐字段等值比对。
 *
 *   现场查询收编：调用方不再自持 CoQueryFileIdentity——仲裁时点即
 *   查询时点（PreWrite 入口查询与查重之间的删除重建窗口不再失真）；
 *   查询首败即弃（CoQueryFileIdentity 契约）→ 仲裁失败返回 FALSE
 *   （消费者按各自语义走替换/重建路径，安全侧）。
 *
 *   字段语义（全零包 = 查询失败哨兵，字段值 0 参与正常比较）：
 *     - FileId：删除重建哨兵——同路径文件被删除重建后 IndexNumber 必变；
 *     - LastWriteTime：in-place 覆写哨兵——FILE_OVERWRITE 不换 MFT 记录，
 *       FileId 不变，靠末写时间识别内容变更；
 *     - VolumeSerial：跨卷同路径防御；
 *     - FileSize：内容域冗余哨兵（追加/截断即变化，消费者按需启用）。
 *
 *   消费者（掩码裁剪语义）：
 *     - Process\ProcessModuleTracker.c PspCheckModuleIdentity：
 *       Volume | FileId | LastWriteTime（三哨兵，删除重建 + in-place 覆写）；
 *     - FileSystem\FileBackupEngine.c FspCheckBackedupFileIntegrality：
 *       Volume | FileId（LastWriteTime/FileSize 只留档不参与——同文件
 *       每次写入必然改变二者，若参与仲裁会触发备份条目替换、CoW 备份点
 *       后移失效——「写文件」是查重的触发信号不是「换文件」信号）。
 *
 *   等值全部命中（掩码内字段逐一相等）返回 TRUE；现场查询失败、
 *   任一字段不等或参数无效返回 FALSE。
 *
 *   IRQL：PASSIVE_LEVEL（CoQueryFileIdentity 内部 Query 安全层要求）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
BOOLEAN
CopCheckFileIntegrality(
    _In_ const PCFLT_RELATED_OBJECTS FltObjects,
    _In_ const PWKD_FILE_IDENTITY SnapshotIdentity,
    _In_ WKD_FILE_IDENTITY_FLAGS Flags
    );

/* ============================================================================
 * 路径归一化（2026-09-23 迁移：自 Common\Utils.c CoNormalizeDosPath +
 * AccessControl\FileProtection.c CoTrimTrailingSeparator 迁入本模块——
 * 依赖封闭：卷设备→DOS 路径缓存家族 + CopGetSystemRootDosPath 一并迁入，
 * 消除 Utils.c 对 FileProtection.c static 函数的隐式调用（C4013 隐患）。
 * ========================================================================== */

/*++
 * CoTrimTrailingSeparator
 *   去掉规范化 key 的尾部分隔符（"c:\wkdefender\" → "c:\wkdefender"），
 *   卷根 "X:\"（chars==3）与裸 "X:"（chars==2）保留，对齐查询上溯边界
 *   （最低层级为 "X:\"，不再上溯 "X:"）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
VOID
CoTrimTrailingSeparator(
    _Inout_ PUNICODE_STRING Path
    );

/*++
 * CoNormalizeDosPath
 *   将 NT 路径转换为标准小写 DOS 路径（\Device\HarddiskVolumeX / \??\ /
 *   \SystemRoot / 已 DOS 形态兜底复制），带卷缓存与 SystemRoot 符号链接缓存。
 *   *NormalizedPath 由调用者负责释放（ExFreePoolWithTag 'usTs'）。
 *--*/
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
CoNormalizeDosPath(
    _Out_ PUNICODE_STRING* NormalizedPath,
    _In_ PCUNICODE_STRING RawPath
    );

/*++
 * CoGetDirectoryFromPath
 *   从完整路径提取目录部分（最后一个分隔符及其之前的内容，含尾 '\',
 *   零拷贝视图——Directory.Buffer 指向 Path 原缓冲内部）。
 *   与 CoGetBasenameFromPath（FileUtils.c）对称：本函数为 dirname 侧。
 *
 *   2026-09-23 新增：自 AccessControl\FileProtection.c AcpSeedSelf 内联
 *   截取循环迁出公共化（原循环 ULONG 下溢死循环 + lastSep 覆盖语义错误
 *   的修复随迁，见 FileUtils.c 实现注释）。
 *
 *   Path = "C:\a\b\file.exe" → "C:\a\b\"；"C:\file.exe" → "C:\"；
 *   目录形态输入（"C:\dir\"）返回自身；裸文件名（无 '\'）→ STATUS_NOT_FOUND。
 *--*/
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
NTSTATUS
CoGetDirectoryFromPath(
    _In_ PCUNICODE_STRING Path,
    _Out_ PUNICODE_STRING Directory
    );

/* ============================================================================
 * 路径成分提取三件套（basename / dirname / extension，零拷贝视图家族）
 *   2026-09-23：CoGetBasenameFromPath 自 Common\Utils.c 迁入（声明同步自
 *   Utils.h 迁本头）；2026-09-23 新增 CoGetExtensionFromPath（三件套收编
 *   完成——文件路径成分提取统一归 FileUtils 域）。
 * ========================================================================== */

/*++
 * CoGetBasenameFromPath
 *   从完整路径提取 basename（最后一个分隔符之后的部分，零拷贝视图——
 *   Basename.Buffer 指向 Path 原缓冲内部）。与 CoGetDirectoryFromPath
 *   对称：本函数为 basename 侧。
 *   Path = "C:\a\b\file.exe" → "file.exe"；目录形态输入（尾 '\'）→
 *   STATUS_NOT_FOUND；全路径皆分隔符 → STATUS_UNSUCCESSFUL。
 *--*/
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
NTSTATUS
CoGetBasenameFromPath(
    _In_ PCUNICODE_STRING Path,
    _Out_ PUNICODE_STRING Basename
    );

/*++
 * CoGetExtensionFromPath
 *   从完整路径提取扩展名（basename 内最后一个 '.' 之后，零拷贝视图）。
 *   文件路径三件套之三。'.' 搜索仅限 basename 区（遇 '\' 即止——目录
 *   名中的 '.' 不参与）；无点/点在末尾/隐藏文件（".bashrc"）→
 *   STATUS_NOT_FOUND。返回不含点（"C:\a\b\file.exe" → "exe"，对齐
 *   FltParseFileNameInformation.Extension 语义）。
 *--*/
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
NTSTATUS
CoGetExtensionFromPath(
    _In_ PCUNICODE_STRING Path,
    _Out_ PUNICODE_STRING Extension
    );