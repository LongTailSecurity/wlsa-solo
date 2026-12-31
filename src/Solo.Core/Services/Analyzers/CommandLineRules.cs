using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace Solo.Core.Services.Analyzers;

/// <summary>What a suspicious command line is trying to do.</summary>
internal enum CommandLineThreat
{
    /// <summary>復元手段 (シャドウコピー・回復設定) の破壊。</summary>
    RecoveryInhibition,

    /// <summary>LSASS のメモリからの認証情報の取り出し。</summary>
    LsassDump,

    /// <summary>レジストリの SAM / SECURITY ハイブの書き出し。</summary>
    CredentialHiveDump,

    /// <summary>Windows 標準ツールによる外部からの取得・実行。</summary>
    LolbinDownload,
}

/// <summary>
/// Security 4688 と Sysmon 1 で同じ判定を使うための、コマンドラインの共通ルール。
/// 片方だけに条件を足すと、どちらの記録があるかで検出の有無が変わってしまう。
/// </summary>
internal static partial class CommandLineRules
{
    /// <summary>起動されたプロセスを判定する。</summary>
    /// <param name="process">プロセスのパス。Sysmon では元のファイル名も続けて渡す。</param>
    /// <param name="commandLine">コマンドライン全体。</param>
    public static IEnumerable<CommandLineThreat> Evaluate(string process, string commandLine)
    {
        if (string.IsNullOrEmpty(commandLine) || IsMentionOnly(process, commandLine))
        {
            yield break;
        }

        if (RecoveryInhibitionRegex().IsMatch(commandLine))
        {
            yield return CommandLineThreat.RecoveryInhibition;
        }

        if (((Has(process, "procdump") || Has(commandLine, "procdump")) && Has(commandLine, "lsass")) ||
            ComsvcsDumpRegex().IsMatch(commandLine))
        {
            yield return CommandLineThreat.LsassDump;
        }

        if (HiveDumpRegex().IsMatch(commandLine))
        {
            yield return CommandLineThreat.CredentialHiveDump;
        }

        if (IsLolbinDownload(process, commandLine))
        {
            yield return CommandLineThreat.LolbinDownload;
        }
    }

    /// <summary>
    /// コマンドラインの語が、実行する内容ではなく文章として入っているだけかを返す。
    /// <c>bash -c "..."</c> には、検索語や書き込むファイルの中身も丸ごと入る。本当に実行した場合は
    /// vssadmin.exe などが別のプロセスとして記録されるので、そちらで検出する。
    /// 検索ツールは名前をまねされやすいため、mimikatz の命令の書き方 (<c>::</c>) があれば文章とみなさない。
    /// </summary>
    public static bool IsMentionOnly(string process, string commandLine) =>
        (PosixShellRegex().IsMatch(process) && ShellScriptArgumentRegex().IsMatch(commandLine)) ||
        (TextSearchRegex().IsMatch(process) && !commandLine.Contains("::", StringComparison.Ordinal));

    /// <summary>
    /// PowerShell の <c>-EncodedCommand</c> とその省略形を、Base64 が続く場合だけ認める。
    /// <c>-e</c> だけで判定すると、<c>-Command "git commit -e"</c> のような無関係な引数に反応する。
    /// </summary>
    public static bool HasEncodedPowerShellPayload(string commandLine) =>
        PsEncodedRegex().IsMatch(commandLine);

    private static bool IsLolbinDownload(string process, string commandLine) =>
        (Has(process, "certutil") && (Has(commandLine, "-urlcache") || Has(commandLine, "/urlcache"))) ||
        (Has(process, "mshta") &&
            (Has(commandLine, "http") || Has(commandLine, "javascript:") || Has(commandLine, "vbscript:"))) ||
        (Has(process, "regsvr32") && (Has(commandLine, "/i:http") || Has(commandLine, "-i:http"))) ||
        (Has(process, "bitsadmin") && Has(commandLine, "/transfer"));

    private static bool Has(string text, string token) =>
        text.Contains(token, StringComparison.OrdinalIgnoreCase);

    // 元のファイル名は、Git の bin\bash.exe が "git.exe"、usr\bin\bash.exe が "-" (なし) になる。
    // それ以外の名前が続くもの (bash.exe に改名した PowerShell など) は対象にしない。
    [GeneratedRegex(
        @"(?:^|[\\/])(?:ba|da|z)?sh\.exe(?:\s+(?:(?:ba|da|z)?sh(?:\.exe)?|git\.exe|[-?]))?\s*$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex PosixShellRegex();

    [GeneratedRegex(@"\s-[a-z]*c\s", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 250)]
    private static partial Regex ShellScriptArgumentRegex();

    [GeneratedRegex(
        @"(?:^|[\\/])(?:[ef]?grep|rg|findstr)\.exe(?:\s+(?:[ef]?grep(?:\.exe)?|rg(?:\.exe)?|findstr\.exe(?:\.mui)?|[-?]))?\s*$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex TextSearchRegex();

    // 拡張子・引用符・余分な空白・途中の引数があっても同じ操作として扱う。
    // wbadmin delete backup は世代整理にも使われるため、すべて消す指定のときだけ対象にする。
    [GeneratedRegex(
        @"vssadmin(?:\.exe)?[""']?\s+delete\s+shadows" +
        @"|wmic(?:\.exe)?[""']?\s.{0,100}?shadowcopy\b.{0,200}?\bdelete\b" +
        @"|win32_shadowcopy\b.{0,200}?(?:\.delete\(|remove-(?:wmi|cim))" +
        @"|remove-(?:wmiobject|ciminstance)\b.{0,200}?win32_shadowcopy\b" +
        @"|bcdedit(?:\.exe)?[""']?\s.{0,100}?(?:recoveryenabled[""']?\s+[""']?no\b|bootstatuspolicy[""']?\s+[""']?ignoreallfailures)" +
        @"|wbadmin(?:\.exe)?[""']?\s+delete\s+(?:catalog|(?:systemstate)?backup\b.{0,200}?-keepversions:0\b)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex RecoveryInhibitionRegex();

    // rundll32 comsvcs.dll, MiniDump <pid> ... / 序数 #24 での呼び出し
    [GeneratedRegex(
        @"comsvcs(?:\.dll)?[""']?\s*,?\s*(?:minidump|#\+?0*24)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex ComsvcsDumpRegex();

    [GeneratedRegex(
        @"\breg(?:\.exe)?[""']?\s+(?:save|export)\s+[""']?(?:hklm|hkey_local_machine)\\(?:sam|security)\b(?!\\)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex HiveDumpRegex();

    [GeneratedRegex(
        @"(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+['""]?[A-Za-z0-9+/=]{16,}",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 250)]
    private static partial Regex PsEncodedRegex();
}
