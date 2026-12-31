using System;
using System.IO;
using System.Windows;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using MudBlazor;
using MudBlazor.Services;
using Solo.Core.Live;
using Solo.Core.Live.Windows;
using Solo.Core.Ml;
using Solo.Core.Services;
using Solo.Core.Services.Analyzers;
using Solo.Core.Services.Analyzers.Sysmon;
using Solo.Core.Services.Context;
using Solo.Core.Services.Export;
using Solo.Core.Storage;
using Solo.Hybrid.Services;
using Solo.UI.Services;
using WLSA.UI.Shared.Themes;

namespace Solo.Hybrid;

/// <summary>
/// WPF application bootstrapper. Builds the DI container that the
/// BlazorWebView consumes via <see cref="ServiceProvider"/>.
/// </summary>
public partial class App : Application
{
    /// <summary>
    /// DI container shared with the BlazorWebView. Set during
    /// <see cref="OnStartup"/> so it is non-null before any window opens.
    /// </summary>
    public static IServiceProvider ServiceProvider { get; private set; } = default!;

    protected override void OnStartup(StartupEventArgs e)
    {
        WpfElevationService.WaitForPreviousInstance(e.Args);

        // QuestPDF Community License: Solo is free-distribution, so we
        // qualify under the open-source / small-business clause. This call
        // must run before any PDF generation; setting it once at startup
        // covers the entire process lifetime.
        QuestPDF.Settings.License = QuestPDF.Infrastructure.LicenseType.Community;

        var services = new ServiceCollection();

        // Blazor + WebView host services.
        services.AddWpfBlazorWebView();
#if DEBUG
        services.AddBlazorWebViewDeveloperTools();
#endif

        // MudBlazor: avoid duplicate-provider exceptions when the layout is
        // re-rendered.
        services.AddMudServices(config =>
        {
            config.PopoverOptions.ThrowOnDuplicateProvider = false;
        });

        // Shared theme palette.
        services.AddSingleton<WlsaTheme>();

        // Domain services. Phase C-2b registers the full analyzer set:
        // 4625 (login failure), 4720 (account creation), 4104 (PowerShell),
        // and the Sysmon analyzer (EIDs 1, 3, 7, 10, 11, 12, 13, 14, 22).
        // The analyzers are registered as transients because they hold
        // per-run state (sliding windows).
        services.AddSingleton<EvtxParser>();
        services.AddTransient<ICriticalEventAnalyzer, LoginFailureAnalyzer>();
        services.AddTransient<ICriticalEventAnalyzer, AccountCreationAnalyzer>();
        services.AddTransient<ICriticalEventAnalyzer, PowerShellAnalyzer>();
        services.AddTransient<ICriticalEventAnalyzer, SysmonAnalyzer>();
        services.AddTransient<ICriticalEventAnalyzer, WindowsStandardThreatAnalyzer>();
        services.AddSingleton<IThreatContextProvider, ThreatContextProvider>();
        services.AddSingleton<ContextAwareEnricher>();
        services.AddSingleton<ICsvExporter, CsvExporter>();

        // Phase C-3: ONNX-backed ML inference. Both registrations are
        // singletons because InferenceSession is thread-safe and expensive
        // to construct. If the .onnx files are absent, OnnxThreatModelInference
        // surfaces IsAvailable=false and the analyzer skips ML enrichment
        // gracefully — no DI failure path needed here.
        services.AddSingleton<IMlFeatureExtractor, MlFeatureExtractor>();
        services.AddSingleton<IThreatModelInference, OnnxThreatModelInference>();

        services.AddTransient<IEvtxAnalyzer, EvtxAnalyzer>();

        // SQLite persistence: solo.db lives under %LOCALAPPDATA%/WLSA/Solo/.
        services.AddSingleton<ISoloDatabase>(sp =>
        {
            var dbPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "WLSA", "Solo", "solo.db");
            Directory.CreateDirectory(Path.GetDirectoryName(dbPath)!);
            return new SoloDatabase(
                $"Data Source={dbPath}",
                sp.GetRequiredService<ILogger<SoloDatabase>>());
        });

        // 「現在の状態チェック」。LiveCheckService は直近 1 回分の生データを保持するため singleton。
        services.AddSingleton<ILiveStateReader, WindowsLiveStateReader>();
        services.AddSingleton<ILiveStateCollector>(sp => new LiveStateCollector(
            sp.GetRequiredService<ILiveStateReader>(),
            sp.GetRequiredService<ILogger<LiveStateCollector>>()));
        services.AddSingleton<ILiveCorrelator, LiveCorrelator>();
        services.AddSingleton<LiveCheckService>();

        // Solo.UI services (file picker, analysis runner, PDF report).
        // The host registers WpfFilePickerService BEFORE AddSoloUiServices
        // so the TryAdd inside the extension picks it up instead of the
        // default no-op fallback.
        services.AddSingleton<IFilePickerService, WpfFilePickerService>();
        services.AddSingleton<IElevationService, WpfElevationService>();
        services.AddSoloUiServices();

        services.AddLogging(logging =>
        {
            logging.AddConsole();
            logging.AddDebug();
            logging.SetMinimumLevel(LogLevel.Information);
        });

        ServiceProvider = services.BuildServiceProvider();

        base.OnStartup(e);

        var mainWindow = new MainWindow();
        MainWindow = mainWindow;
        mainWindow.Show();

        // 前回の診断中に終了していると、イベントログの写しが一時領域に残っている。
        _ = Task.Run(() => LocalEventLogScanner.DeleteLeftoverSnapshots());
    }
}
