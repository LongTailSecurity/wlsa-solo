using Microsoft.Extensions.DependencyInjection;
using Solo.Core.Ml;
using Solo.Core.Services.Analyzers;
using Solo.Core.Services.Analyzers.Sysmon;
using Solo.Core.Services.Context;

namespace Solo.Core.Services;

/// <summary>
/// 解析に使う部品の登録。アプリとテストが同じ登録を使うように、ここへまとめる。
/// アプリだけの登録にすると、アプリでだけ検出が動かない不具合にテストで気づけない。
/// </summary>
public static class SoloAnalysisServiceCollectionExtensions
{
    /// <summary>イベントログの解析と検出の部品を登録する。</summary>
    public static IServiceCollection AddSoloAnalysis(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddSingleton<EvtxParser>();

        // The analyzers are transient because they hold per-run state (sliding windows).
        services.AddTransient<ICriticalEventAnalyzer, LoginFailureAnalyzer>();
        services.AddTransient<ICriticalEventAnalyzer, AccountCreationAnalyzer>();
        services.AddTransient<ICriticalEventAnalyzer, PowerShellAnalyzer>();
        services.AddTransient<ICriticalEventAnalyzer, SysmonAnalyzer>();
        services.AddTransient<ICriticalEventAnalyzer, WindowsStandardThreatAnalyzer>();
        services.AddSingleton<IThreatContextProvider, ThreatContextProvider>();
        services.AddSingleton<ContextAwareEnricher>();

        // ONNX-backed ML inference. Both registrations are singletons because
        // InferenceSession is thread-safe and expensive to construct. If the
        // .onnx files are absent, OnnxThreatModelInference surfaces
        // IsAvailable=false and the analyzer skips ML enrichment gracefully.
        services.AddSingleton<IMlFeatureExtractor, MlFeatureExtractor>();
        services.AddSingleton<IThreatModelInference, OnnxThreatModelInference>();

        services.AddTransient<IEvtxAnalyzer, EvtxAnalyzer>();
        return services;
    }
}
