using System;
using System.Collections.Generic;
using Solo.Core.Models;

namespace Solo.UI.Services;

/// <summary>
/// ローカル PC ワンクリック診断の実行結果。
/// </summary>
public sealed class LocalScanOutcome
{
    public EvtxAnalysisResult? Result { get; init; }
    public IReadOnlyList<string> ScannedLogs { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> SkippedForPermission { get; init; } = Array.Empty<string>();
    public string? ErrorMessage { get; init; }
}
