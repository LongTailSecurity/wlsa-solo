using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using WLSA.UI.Shared.Services;

namespace Solo.UI.Services;

/// <summary>
/// DI registration helpers for the UI-layer services Solo.UI ships with.
/// Hosts (Solo.Hybrid) call <see cref="AddSoloUiServices"/> once during
/// startup. Hosts may then override individual services (notably
/// <see cref="IFilePickerService"/>) with platform-specific implementations
/// before <c>BuildServiceProvider</c>.
/// </summary>
public static class SoloUiServiceCollectionExtensions
{
    /// <summary>
    /// Register Solo.UI services with sane defaults. The default
    /// <see cref="IFilePickerService"/> is a no-op so the registration is
    /// safe in headless / test environments; the WPF host overrides it.
    /// </summary>
    public static IServiceCollection AddSoloUiServices(this IServiceCollection services)
    {
        // TryAdd so hosts can pre-register a different file picker.
        services.TryAddSingleton<IFilePickerService, NoOpFilePickerService>();
        services.TryAddSingleton<IElevationService, NoOpElevationService>();
        services.AddSingleton<IAnalysisJobRunner, AnalysisJobRunner>();
        services.AddSingleton<PdfReportService>();
        // 非専門家向けの検出説明プロバイダ (状態を持たない静的ルックアップ)。
        services.TryAddSingleton<AlertExplanationProvider>();
        return services;
    }
}
