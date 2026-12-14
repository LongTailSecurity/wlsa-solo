using System;
using System.Threading;
using System.Threading.Tasks;
using Solo.Core.Models;

namespace Solo.UI.Services;

/// <summary>
/// Wraps <see cref="Solo.Core.Services.IEvtxAnalyzer"/> with progress
/// notifications so the Blazor UI can render live status while a long-
/// running analyze call executes on a background task.
/// </summary>
public interface IAnalysisJobRunner
{
    /// <summary>
    /// Fires whenever the runner advances to a new coarse stage. Subscribers
    /// must dispatch back to the UI thread (Blazor's
    /// <c>InvokeAsync(StateHasChanged)</c>) before re-rendering.
    /// </summary>
    event EventHandler<AnalysisProgressEvent>? ProgressChanged;

    /// <summary>
    /// Run a single analysis. Only one job may run at a time; calling this
    /// while <see cref="IsRunning"/> is <c>true</c> throws
    /// <see cref="InvalidOperationException"/>. Returns the result on success
    /// or <c>null</c> if the job failed (the failure stage will be reported
    /// via <see cref="ProgressChanged"/>).
    /// </summary>
    Task<EvtxAnalysisResult?> RunAsync(string filePath, bool enableMl, CancellationToken cancellationToken);

    /// <summary>
    /// この PC の Windows 標準イベントログ（Security / System / PowerShell / Defender / Sysmon）を
    /// 自動スナップショット取得し、1つの診断ジョブとしてまとめて解析する。
    /// </summary>
    Task<LocalScanOutcome> RunLocalPcScanAsync(bool enableMl, CancellationToken cancellationToken);

    /// <summary><c>true</c> while a job is in flight.</summary>
    bool IsRunning { get; }

    /// <summary>Last progress event, or <c>null</c> when no job has ever run.</summary>
    AnalysisProgressEvent? CurrentProgress { get; }
}
