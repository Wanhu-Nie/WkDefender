/**************************************************/
/*  WkDefender — 扩展名注册表实现（ExemptExtension）  */
/*                                                   */
/*  2026-09-22 自 Exempts.c 扩展名注册表区独立：       */
/*  实现内部私有逻辑（WkdExtRegistry* 声明经私有头     */
/*  Exempts\ExemptsInternal.h），对外接口经唯一公共头  */
/*  Include\Exempts.h（WkdExt* / CoClassifyExtension），*/
/*  Exempts.c 仅保留编排门面（生命周期/判定/规则转发）。*/
/*                                                   */
/*  职责：扩展名 → 主分类 + 正交属性的单一权威         */
/*  注册表（静态种子/哈希查询/动态注册/卸载）。        */
/*  生命周期：ExtInitializeExemptionEngine → WkdExtRegistry-   */
/*  Initialize；ExemptsCleanup → WkdExtRegistryCleanup。*/
/*                                                   */
/*  Copyright (c) 2026 WkDefender                      */
/**************************************************/

#include "ExemptsInternal.h"

/* ============================================================================
 * 扩展名注册表（2026-10）
 *   单一权威"扩展名 → 主分类 + 正交属性"数据源。聚合迁移自：
 *     - PostCreate.c       g_WkdPocExtensionTable（10 类 POC 分类）
 *     - FileScanner.c      g_FsScannableExtensions（agent YARA 扫描白名单）
 *     - FileScanner.c      documentExts（双扩展诱饵合法隐藏扩展段）
 *     - FileBackupEngine.c g_FbeBackupExtensions（勒索备份白名单）
 *     - Callbacks\FileSystemNotification.c g_FsCodeBearingExtensions
 *       （代码承载四子集 41 项 → WkdExtAttrCodeBearing 位，2026-10 收编；
 *        bin 分类保持 Data、仅置位，ExtIsCodeBearingExtension 薄层转发）
 *   存储/查询：WKD_HASH_MAP 哈希表（2026-10 hashmap 化）——
 *     key = 小写扩展名不带前导点（字节序），value = 主分类+属性位编码；
 *     查询逐字符 ASCII 小写折叠后哈希，APC_LEVEL 安全（不触分页、不分配）。
 *     动态注册/卸载：WkdExtRegister / WkdExtUnregister（PASSIVE_LEVEL）。
 *   静态权威表 g_WkdExtRegistry 仅作初始化种子（保持升序约束），
 *   查询不再直接走二分，生命周期参与 Exempts 子系统
 *   （ExtInitializeExemptionEngine → ExtInitializeExtensionExemption；ExemptsCleanup → 释放）。
 * ========================================================================== */

/* 扩展名归一化后的字节上限（查询/动态注册/卸载统一门限）：
 * 覆盖表内最长项（cryptolocker 12 字符 = 24 字节），32 字符余量充足。 */
#define WKD_EXTENSION_MAX_BYTES    64

/* 查询走全局哈希。Value 为纯整数编码（非堆指针），无引用计数维护
 * （CoHashMapNoopReference/Dereference；用户 2026-10 决策：免引用计数）。 */
static WKD_HASH_MAP WkdExtensionMap;

/* Value 编码：低 16 位主分类，高 16 位正交属性
 * （WkdExtTypeUnknown=0 拒绝动态注册，保证 Value==0 恒为"未命中"）。 */
#define WKD_EXT_ENCODE_VALUE(Class, Attr) \
    ((ULONG64)((ULONG64)(USHORT)(Attr) << 16) | (ULONG64)(WKD_EXTENSION_TYPE)(Class))
#define WKD_EXTENSION_DECODE_CLASS(Value) \
    ((WKD_EXTENSION_TYPE)((Value) & 0xFFFF))
#define WKD_EXTENSION_DECODE_ATTRIBUTES(Value) \
    ((USHORT)(((Value) >> 16) & 0xFFFF))

/* 表项顺序约束：按 Extension 升序（词序），作为初始化种子禁止重排！ */
static const WKD_EXTENSION_ENTRY g_WkdExtRegistry[] = {
    { L"7z", 4, WkdExtTypeArchive, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrCodeBearing },
    { L"accdb", 10, WkdExtTypeDatabase, WkdExtAttrBackupTarget },
    { L"adobe", 10, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"ai", 4, WkdExtTypeDesign, WkdExtAttrBackupTarget },
    { L"apk", 6, WkdExtTypeExecutable, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"arena", 10, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"asp", 6, WkdExtTypeScript, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"aspx", 8, WkdExtTypeScript, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"avi", 6, WkdExtTypeMedia, WkdExtAttrBackupTarget },
    { L"backup", 12, WkdExtTypeBackup, WkdExtAttrNone },
    { L"bak", 6, WkdExtTypeBackup, WkdExtAttrBackupTarget },
    { L"bat", 6, WkdExtTypeScript, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"bin", 6, WkdExtTypeData, WkdExtAttrScannable | WkdExtAttrCodeBearing },   /* code-bearing：分类保持 Data，位语义独立（2026-10） */
    { L"blackcat", 16, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"bmp", 6, WkdExtTypeMedia, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrDisguiseHidden },
    { L"c", 2, WkdExtTypeSourceCode, WkdExtAttrBackupTarget },
    { L"cab", 6, WkdExtTypeArchive, WkdExtAttrNone },
    { L"cer", 6, WkdExtTypeCertificate, WkdExtAttrNone },
    { L"cerber", 12, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"cfg", 6, WkdExtTypeConfig, WkdExtAttrBackupTarget },
    { L"cmd", 6, WkdExtTypeScript, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"com", 6, WkdExtTypeExecutable, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"conf", 8, WkdExtTypeConfig, WkdExtAttrBackupTarget },
    { L"conti", 10, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"cpl", 6, WkdExtTypeExecutable, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"cpp", 6, WkdExtTypeSourceCode, WkdExtAttrBackupTarget },
    { L"crt", 6, WkdExtTypeCertificate, WkdExtAttrBackupTarget },
    { L"cryp1", 10, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"crypt", 10, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"crypted", 14, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"crypto", 12, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"cryptolocker", 24, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"crypz", 10, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"cs", 4, WkdExtTypeSourceCode, WkdExtAttrBackupTarget },
    { L"css", 6, WkdExtTypeSourceCode, WkdExtAttrBackupTarget },
    { L"csv", 6, WkdExtTypeDocument, WkdExtAttrScannable | WkdExtAttrBackupTarget },
    { L"cuba", 8, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"dat", 6, WkdExtTypeData, WkdExtAttrScannable },
    { L"db", 4, WkdExtTypeDatabase, WkdExtAttrScannable | WkdExtAttrBackupTarget },
    { L"dbf", 6, WkdExtTypeDatabase, WkdExtAttrBackupTarget },
    { L"dharma", 12, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"dll", 6, WkdExtTypeExecutable, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"doc", 6, WkdExtTypeDocument, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrDisguiseHidden | WkdExtAttrCodeBearing },
    { L"docm", 8, WkdExtTypeDocument, WkdExtAttrNone },
    { L"docx", 8, WkdExtTypeDocument, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrDisguiseHidden | WkdExtAttrCodeBearing },
    { L"dotmap", 12, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"drv", 6, WkdExtTypeExecutable, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"dwg", 6, WkdExtTypeDesign, WkdExtAttrBackupTarget },
    { L"dxf", 6, WkdExtTypeDesign, WkdExtAttrBackupTarget },
    { L"efi", 6, WkdExtTypeExecutable, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"eml", 6, WkdExtTypeDocument, WkdExtAttrScannable },
    { L"enc", 6, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"encrypted", 18, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"eth", 6, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"evt", 6, WkdExtTypeLog, WkdExtAttrNone },
    { L"evtx", 8, WkdExtTypeLog, WkdExtAttrNone },
    { L"exe", 6, WkdExtTypeExecutable, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"flac", 8, WkdExtTypeMedia, WkdExtAttrBackupTarget },
    { L"gif", 6, WkdExtTypeMedia, WkdExtAttrScannable | WkdExtAttrBackupTarget },
    { L"globe", 10, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"go", 4, WkdExtTypeSourceCode, WkdExtAttrBackupTarget },
    { L"gz", 4, WkdExtTypeArchive, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrCodeBearing },
    { L"h", 2, WkdExtTypeSourceCode, WkdExtAttrBackupTarget },
    { L"hive", 8, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"hpp", 6, WkdExtTypeSourceCode, WkdExtAttrBackupTarget },
    { L"hta", 6, WkdExtTypeScript, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"htm", 6, WkdExtTypeDocument, WkdExtAttrScannable | WkdExtAttrBackupTarget },
    { L"html", 8, WkdExtTypeDocument, WkdExtAttrScannable | WkdExtAttrBackupTarget },
    { L"ico", 6, WkdExtTypeMedia, WkdExtAttrScannable },
    { L"id", 4, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"ini", 6, WkdExtTypeConfig, WkdExtAttrBackupTarget },
    { L"iso", 6, WkdExtTypeArchive, WkdExtAttrBackupTarget },
    { L"jar", 6, WkdExtTypeExecutable, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"java", 8, WkdExtTypeSourceCode, WkdExtAttrBackupTarget },
    { L"jpeg", 8, WkdExtTypeMedia, WkdExtAttrScannable | WkdExtAttrBackupTarget },
    { L"jpg", 6, WkdExtTypeMedia, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrDisguiseHidden },
    { L"js", 4, WkdExtTypeScript, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrCodeBearing },
    { L"jse", 6, WkdExtTypeScript, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"json", 8, WkdExtTypeConfig, WkdExtAttrBackupTarget },
    { L"key", 6, WkdExtTypeCertificate, WkdExtAttrBackupTarget },
    { L"kt", 4, WkdExtTypeSourceCode, WkdExtAttrBackupTarget },
    { L"lockbit", 14, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"locked", 12, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"locky", 10, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"log", 6, WkdExtTypeLog, WkdExtAttrScannable | WkdExtAttrBackupTarget },
    { L"mdb", 6, WkdExtTypeDatabase, WkdExtAttrScannable | WkdExtAttrBackupTarget },
    { L"mht", 6, WkdExtTypeDocument, WkdExtAttrScannable },
    { L"micro", 10, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"mira", 8, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"mkv", 6, WkdExtTypeMedia, WkdExtAttrBackupTarget },
    { L"mp3", 6, WkdExtTypeMedia, WkdExtAttrBackupTarget | WkdExtAttrDisguiseHidden },
    { L"mp4", 6, WkdExtTypeMedia, WkdExtAttrBackupTarget | WkdExtAttrDisguiseHidden },
    { L"msg", 6, WkdExtTypeDocument, WkdExtAttrScannable },
    { L"msi", 6, WkdExtTypeExecutable, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"ocx", 6, WkdExtTypeExecutable, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"odp", 6, WkdExtTypeDocument, WkdExtAttrBackupTarget },
    { L"ods", 6, WkdExtTypeDocument, WkdExtAttrBackupTarget },
    { L"odt", 6, WkdExtTypeDocument, WkdExtAttrBackupTarget },
    { L"old", 6, WkdExtTypeBackup, WkdExtAttrNone },
    { L"onion", 10, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"p12", 6, WkdExtTypeCertificate, WkdExtAttrBackupTarget },
    { L"pdf", 6, WkdExtTypeDocument, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrDisguiseHidden | WkdExtAttrCodeBearing },
    { L"pem", 6, WkdExtTypeCertificate, WkdExtAttrBackupTarget },
    { L"petya", 10, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"pfx", 6, WkdExtTypeCertificate, WkdExtAttrBackupTarget },
    { L"php", 6, WkdExtTypeScript, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrCodeBearing },
    { L"pif", 6, WkdExtTypeExecutable, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"pl", 4, WkdExtTypeScript, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"png", 6, WkdExtTypeMedia, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrDisguiseHidden },
    { L"ppt", 6, WkdExtTypeDocument, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrCodeBearing },
    { L"pptx", 8, WkdExtTypeDocument, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrCodeBearing },
    { L"ps1", 6, WkdExtTypeScript, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"psd", 6, WkdExtTypeMedia, WkdExtAttrBackupTarget },
    { L"py", 4, WkdExtTypeScript, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrCodeBearing },
    { L"ransom", 12, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"rar", 6, WkdExtTypeArchive, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrDisguiseHidden | WkdExtAttrCodeBearing },
    { L"rb", 4, WkdExtTypeSourceCode, WkdExtAttrBackupTarget },
    { L"rs", 4, WkdExtTypeSourceCode, WkdExtAttrBackupTarget },
    { L"rtf", 6, WkdExtTypeDocument, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrCodeBearing },
    { L"scr", 6, WkdExtTypeExecutable, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"sh", 4, WkdExtTypeScript, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"sldasm", 12, WkdExtTypeDesign, WkdExtAttrBackupTarget },
    { L"sldprt", 12, WkdExtTypeDesign, WkdExtAttrBackupTarget },
    { L"sql", 6, WkdExtTypeDatabase, WkdExtAttrScannable | WkdExtAttrBackupTarget },
    { L"sqlite", 12, WkdExtTypeDatabase, WkdExtAttrBackupTarget },
    { L"step", 8, WkdExtTypeDesign, WkdExtAttrBackupTarget },
    { L"stl", 6, WkdExtTypeDesign, WkdExtAttrBackupTarget },
    { L"svg", 6, WkdExtTypeMedia, WkdExtAttrBackupTarget },
    { L"swift", 10, WkdExtTypeSourceCode, WkdExtAttrBackupTarget },
    { L"sys", 6, WkdExtTypeExecutable, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"tar", 6, WkdExtTypeArchive, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrCodeBearing },
    { L"temp", 8, WkdExtTypeTemporary, WkdExtAttrNone },
    { L"thor", 8, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"tif", 6, WkdExtTypeMedia, WkdExtAttrBackupTarget },
    { L"tiff", 8, WkdExtTypeMedia, WkdExtAttrBackupTarget },
    { L"tmp", 6, WkdExtTypeTemporary, WkdExtAttrNone },
    { L"ts", 4, WkdExtTypeSourceCode, WkdExtAttrBackupTarget },
    { L"txt", 6, WkdExtTypeDocument, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrDisguiseHidden },
    { L"vbs", 6, WkdExtTypeScript, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"vhd", 6, WkdExtTypeDiskImage, WkdExtAttrBackupTarget },
    { L"vhdx", 8, WkdExtTypeDiskImage, WkdExtAttrBackupTarget },
    { L"vmdk", 8, WkdExtTypeDiskImage, WkdExtAttrBackupTarget },
    { L"wallet", 12, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"wav", 6, WkdExtTypeMedia, WkdExtAttrBackupTarget },
    { L"wcry", 8, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"wncry", 10, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"wncryt", 12, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"wsf", 6, WkdExtTypeScript, WkdExtAttrScannable | WkdExtAttrCodeBearing },
    { L"xls", 6, WkdExtTypeDocument, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrDisguiseHidden | WkdExtAttrCodeBearing },
    { L"xlsm", 8, WkdExtTypeDocument, WkdExtAttrNone },
    { L"xlsx", 8, WkdExtTypeDocument, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrDisguiseHidden | WkdExtAttrCodeBearing },
    { L"xml", 6, WkdExtTypeConfig, WkdExtAttrScannable | WkdExtAttrBackupTarget },
    { L"yaml", 8, WkdExtTypeConfig, WkdExtAttrBackupTarget },
    { L"yml", 6, WkdExtTypeConfig, WkdExtAttrBackupTarget },
    { L"zepto", 10, WkdExtTypeUnknown, WkdExtAttrRansomware },
    { L"zip", 6, WkdExtTypeArchive, WkdExtAttrScannable | WkdExtAttrBackupTarget | WkdExtAttrDisguiseHidden | WkdExtAttrCodeBearing },
    { L"zzzzz", 10, WkdExtTypeUnknown, WkdExtAttrRansomware },
};

/* 哈希查找：归一化 + 小写折叠到栈缓冲 → CoLookupHashMapEntry → 解码回填。
 * Value 为整数编码（非堆指针），免引用计数维护，命中即返回；
 * Value==0 恒为未命中（WkdExtTypeUnknown 被拒绝动态注册兜底）。 */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
static NTSTATUS
ExtpLookupExtension(
    _In_ PCUNICODE_STRING Extension,
    _Out_opt_ PWKD_EXTENSION_TYPE Type,
    _Out_opt_ PULONG Attributes
    )
{
    NTSTATUS status;
    ULONG64 attrs;
    PCUNICODE_STRING lower = NULL;

    if (!CoCheckStringValidity(Extension)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Type) *Type = WkdExtTypeUnknown;
    if (Attributes) *Attributes = 0;

    status = CoDowncaseUnicodeString(&lower, Extension);
    if (!NT_SUCCESS(status)) return status;
    if (lower->Length > WKD_EXTENSION_MAX_BYTES) {
        goto Cleanup;
    }

    attrs = (ULONG64)(ULONG_PTR)CoLookupHashMapEntry(
        &WkdExtensionMap, lower->Buffer, (ULONG)lower->Length);
    if (attrs != 0) {
        if (Type) *Type = WKD_EXTENSION_DECODE_CLASS(attrs);
        if (Attributes) *Attributes = WKD_EXTENSION_DECODE_ATTRIBUTES(attrs);
        status = STATUS_SUCCESS;
    } else {
        status = STATUS_OBJECT_NAME_NOT_FOUND;
    }

Cleanup:
    CoFreeUnicodeStringSafe((PUNICODE_STRING)lower);
    return status;
}

_IRQL_requires_max_(APC_LEVEL)
WKD_EXTENSION_TYPE
CoClassifyExtension(
    _In_ PCUNICODE_STRING Extension
    )
/*++
Routine Description:
    主分类查询（PostCreate 消费）。未登记/入参非法返回 WkdExtTypeUnknown。

Arguments:
    Extension - 扩展名（可带或不带前导点）。

Return Value:
    主分类；0-12 对齐原 POC 分类语义（旧 WKD_POC_FILE_CLASS 已删除），
    13+ 为注册表增量类。
--*/
{
    WKD_EXTENSION_TYPE extClass = WkdExtTypeUnknown;

    if (!CoCheckUnicodeStringValidity(Extension) ||
        !ExAcquireRundownProtection(&WkdExempts.RundownRef)) {
        return WkdExtTypeUnknown;
    }

    ExtpLookupExtension(Extension, &extClass, NULL);

    ExReleaseRundownProtection(&WkdExempts.RundownRef);
    return extClass;
}

_Use_decl_annotations_
BOOLEAN
ExtIsScannableExtension(
    _In_ PCUNICODE_STRING Extension
    )
/*++
Routine Description:
    agent 侧 YARA 扫描范围判定（原 g_FsScannableExtensions 成员）。

Arguments:
    Extension - 扩展名（可带或不带前导点）。

Return Value:
    TRUE 命中 WkdExtAttrScannable。
--*/
{
    ULONG attributes = 0;
    BOOLEAN result = FALSE;

    if (!CoCheckUnicodeStringValidity(Extension)) {
        return FALSE;
    }

    if (!ExAcquireRundownProtection(&WkdExempts.RundownRef)) {
        return FALSE;
    }

    if (NT_SUCCESS(ExtpLookupExtension(Extension, NULL, &attributes))) {
        result = FlagOn(attributes, WkdExtAttrScannable);
    }

    ExReleaseRundownProtection(&WkdExempts.RundownRef);
    return result;
}

_Use_decl_annotations_
BOOLEAN
ExtIsCodeBearingExtension(
    _In_ PCUNICODE_STRING Extension
    )
/*++
Routine Description:
    代码承载扩展名判定（原 Callbacks\FileSystemNotification.c
    g_FsCodeBearingExtensions 成员，2026-10 收编：执行/脚本/文档/压缩
    四子集 41 项 → WkdExtAttrCodeBearing 位）。
    G2 扫描范围收敛消费：纯读 + 非 code-bearing 跳同步扫描
    （ExtIsCodeBearingExtension 薄层转发本函数）。

Arguments:
    Extension - 扩展名（可带或不带前导点）。

Return Value:
    TRUE 命中 WkdExtAttrCodeBearing。
--*/
{
    ULONG attributes = 0;
    BOOLEAN result = FALSE;

    if (!CoCheckUnicodeStringValidity(Extension)) {
        return STATUS_INVALID_PARAMETER;
    }

    /* Rundown 保护（对齐 CoClassifyExtension）：查询期间 ExemptsCleanup
     * 不得释放全局哈希；清理排空窗口内拒绝 = FALSE（fail-open 语义）。 */
    if (!ExAcquireRundownProtection(&WkdExempts.RundownRef)) {
        return FALSE;
    }

    if (NT_SUCCESS(ExtpLookupExtension(Extension, NULL, &attributes))) {
        result = FlagOn(attributes, WkdExtAttrCodeBearing);
    }

    ExReleaseRundownProtection(&WkdExempts.RundownRef);
    return result;
}

_Use_decl_annotations_
BOOLEAN
ExtShouldBackupFile(
    _In_ PCUNICODE_STRING Extension
    )
/*++
Routine Description:
    勒索防护备份白名单判定（原 g_FbeBackupExtensions 成员）。

Arguments:
    Extension - 扩展名（可带或不带前导点）。

Return Value:
    TRUE 命中 WkdExtAttrBackupTarget。
--*/
{
    USHORT attributes = 0;
    BOOLEAN result = FALSE;

    if (!ExAcquireRundownProtection(&WkdExempts.RundownRef)) {
        return FALSE;
    }

    if (NT_SUCCESS(ExtpLookupExtension(Extension, NULL, &attributes))) {
        result = FlagOn(attributes, WkdExtAttrBackupTarget);
    }

    ExReleaseRundownProtection(&WkdExempts.RundownRef);
    return result;
}

_IRQL_requires_max_(APC_LEVEL)
BOOLEAN
WkdExtIsDisguiseHidden(
    _In_ PCUNICODE_STRING Extension
    )
/*++
Routine Description:
    双扩展诱饵合法隐藏扩展段判定（原 documentExts 成员）。
    典型模式 invoice.pdf.exe：隐藏段 "pdf" 命中本判定。

Arguments:
    Extension - 隐藏扩展段（不带前导点调用亦可）。

Return Value:
    TRUE 命中 WkdExtAttrDisguiseHidden。
--*/
{
    USHORT attributes = 0;
    BOOLEAN result = FALSE;
    
    if (!ExAcquireRundownProtection(&WkdExempts.RundownRef)) {
        return FALSE;
    }

    if (!NT_SUCCESS(ExtpLookupExtension(Extension, NULL, &attributes))) {
        result = FlagOn(attributes, WkdExtAttrDisguiseHidden);
    }

    ExReleaseRundownProtection(&WkdExempts.RundownRef);
    return result;
}

_Use_decl_annotations_
BOOLEAN
ExtIsExecutableExtension(
    _In_ PCUNICODE_STRING Extension
    )
/*++
Routine Description:
    可执行/脚本载体判定：Class ∈ {Executable, Script}。
    对齐原 FileScanner g_FsExecutableExtensions 语义（含 bat/ps1 等脚本）；
    双扩展诱饵的最终扩展段判定消费。

Arguments:
    Extension - 扩展名（可带或不带前导点）。

Return Value:
    TRUE 主分类为 Executable 或 Script。
--*/
{
    WKD_EXTENSION_TYPE extType = WkdExtTypeUnknown;
    BOOLEAN result = FALSE;

    if (!CoCheckUnicodeStringValidity(Extension)) {
        return FALSE;
    }

    if (!ExAcquireRundownProtection(&WkdExempts.RundownRef)) {
        return FALSE;
    }

    if (!NT_SUCCESS(ExtpLookupExtension(Extension, &extType, NULL))) {
        result = (extType == WkdExtTypeExecutable ||
                  extType == WkdExtTypeScript);
    }

    ExReleaseRundownProtection(&WkdExempts.RundownRef);
    return result;
}

_Use_decl_annotations_
BOOLEAN
ExtIsRansomware(
    _In_ PCUNICODE_STRING Extension
    )
/*++
Routine Description:
    已知勒索加密后缀 IOC 判定（原 PostWrite.c g_WkdPwcRansomwareExtensions
    36 项收敛入注册表，2026-10；.java 与 SourceCode key 冲突且误报剔除，
    实为 35 项）。共享同一哈希查询路径，O(1) 取代原 36 次后缀线性扫描。

Arguments:
    Extension - 扩展名（可带或不带前导点；PostWrite 传自提取最终扩展）。

Return Value:
    TRUE 命中 WkdExtAttrRansomware。
--*/
{
    USHORT attributes = 0;
    BOOLEAN result = FALSE;

    if (!CoCheckUnicodeStringValidity(Extension) ||
        !ExAcquireRundownProtection(&WkdExempts.RundownRef)) {
        return FALSE;
    }

    if (!NT_SUCCESS(ExtpLookupExtension(Extension, NULL, &attributes))) {
        result = FlagOn(attributes, WkdExtAttrRansomware);
    }

    ExReleaseRundownProtection(&WkdExempts.RundownRef);
    return result;
}

/* ============================================================================
 * 生命周期：初始化 / 清理（2026-10 hashmap 化新增；static，随 Exempts 子系统）
 * ========================================================================== */

_Use_decl_annotations_
NTSTATUS
ExtInitializeExtensionExemption(
    VOID
    )
/*++
Routine Description:
    初始化扩展名寄存器：创建全局哈希（免引用计数 noop 模板）并把静态权威表
    g_WkdExtRegistry 作为种子逐项灌入。失败时释放已建哈希并返回状态。

Arguments:
    无。

Return Value:
    STATUS_SUCCESS / 内存不足等失败状态（已逆序释放）。
--*/
{
    NTSTATUS status;

    PAGED_CODE();

    status = CoInitializeHashMap(
        &WkdExtensionMap,
        64,
        FALSE,                        /* 全局推锁：查询临界极短，与 ExemptsManager 先例一致 */
        CoHashMapNoopReference,       /* Value=整数编码，免引用计数（用户 2026-10 决策） */
        NULL,                         /* ShouldRemove：无拒删裁决 */
        CoHashMapNoopDereference);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* 种子灌入：静态表为权威起点，项间不重复；出现冲突按表数据错误严格处理 */
    for (ULONG i = 0; i < ARRAYSIZE(g_WkdExtRegistry); i++) {
        status = CoInsertHashMap(
            &WkdExtensionMap,
            (PVOID)g_WkdExtRegistry[i].Extension,
            g_WkdExtRegistry[i].LengthInBytes,
            WKD_EXT_ENCODE_VALUE(g_WkdExtRegistry[i].Type,
                                 g_WkdExtRegistry[i].Attributes),
            NULL);
        if (!NT_SUCCESS(status)) {
            WkdExtRegistryCleanup();
            return status;
        }
    }

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
VOID
WkdExtRegistryCleanup(
    VOID
    )
/*++
Routine Description:
    释放全局扩展名哈希。仅可在 ExemptsCleanup 排空 Rundown 之后调用
    （无在途查询/注册调用）。

Arguments:
    无。

Return Value:
    无。
--*/
{
    PAGED_CODE();

    CoFreeHashMap(&WkdExtensionMap);
}

/* ============================================================================
 * 动态注册 / 卸载（2026-10 hashmap 化新增；PASSIVE_LEVEL）
 *   供 agent 威胁情报扩展名规则热更新。入参归一化：剥前导点 + ASCII 小写。
 *   注册重复 key → STATUS_OBJECT_NAME_COLLISION（不覆盖；先卸载再注册可更新）；
 *   卸载不存在 → STATUS_NOT_FOUND；子系统清理窗口 → STATUS_SHUTDOWN_IN_PROGRESS。
 * ========================================================================== */

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
WkdExtRegister(
    _In_ PCUNICODE_STRING Extension,
    _In_ WKD_EXTENSION_TYPE Class,
    _In_ USHORT Attributes
    )
/*++
Routine Description:
    动态注册扩展名条目（可带/不带前导点；内部归一化为小写 key 入哈希）。

Arguments:
    Extension   - 扩展名（长度 1..16 字符）。
    Class       - 主分类（拒绝 WkdExtTypeUnknown；保证 Value==0 恒为未命中）。
    Attributes  - WKD_EXT_ATTR 位或（不校验未知位，为未来扩展留余量）。

Return Value:
    STATUS_SUCCESS / STATUS_INVALID_PARAMETER / STATUS_OBJECT_NAME_COLLISION /
    STATUS_SHUTDOWN_IN_PROGRESS。
--*/
{
    PCUNICODE_STRING normalized = NULL;
    BOOLEAN exists = FALSE;
    NTSTATUS status;

    PAGED_CODE();

    if (Class == WkdExtTypeUnknown || (ULONG)Class >= (ULONG)WkdExtMax) {
        return STATUS_INVALID_PARAMETER;
    }

    if (!ExAcquireRundownProtection(&WkdExempts.RundownRef)) {
        return STATUS_SHUTDOWN_IN_PROGRESS;
    }

    status = STATUS_INVALID_PARAMETER;
    if (NT_SUCCESS(CoDowncaseUnicodeString(&normalized, Extension)) &&
        normalized->Length > 0 &&
        normalized->Length <= WKD_EXTENSION_MAX_BYTES) {

        status = CoInsertHashMap(
            &WkdExtensionMap,
            normalized->Buffer,
            (ULONG)(normalized->Length),
            WKD_EXT_ENCODE_VALUE(Class, Attributes),
            &exists);
    }

    CoFreeUnicodeStringSafe((PUNICODE_STRING)normalized);

    ExReleaseRundownProtection(&WkdExempts.RundownRef);

    if (NT_SUCCESS(status) && exists) {
        return STATUS_OBJECT_NAME_COLLISION;
    }
    return status;
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
WkdExtUnregister(
    _In_ PCUNICODE_STRING Extension
    )
/*++
Routine Description:
    动态卸载扩展名条目（含静态种子项；卸载后查询回落为 WkdExtTypeUnknown）。

Arguments:
    Extension - 扩展名（可带/不带前导点；内部归一化）。

Return Value:
    STATUS_SUCCESS / STATUS_NOT_FOUND / STATUS_INVALID_PARAMETER /
    STATUS_SHUTDOWN_IN_PROGRESS。
--*/
{
    PCUNICODE_STRING normalized = NULL;
    BOOLEAN removed = FALSE;

    PAGED_CODE();

    if (!ExAcquireRundownProtection(&WkdExempts.RundownRef)) {
        return STATUS_SHUTDOWN_IN_PROGRESS;
    }

    if (NT_SUCCESS(CoDowncaseUnicodeString(&normalized, Extension)) &&
        normalized->Length > 0 &&
        normalized->Length <= WKD_EXTENSION_MAX_BYTES) {

        removed = CoRemoveHashMapEntry(
            &WkdExtensionMap, normalized->Buffer, (SIZE_T)(normalized->Length));
    }

    CoFreeUnicodeStringSafe((PUNICODE_STRING)normalized);

    ExReleaseRundownProtection(&WkdExempts.RundownRef);

    return removed ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}
