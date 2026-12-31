using System;
using System.IO;
using System.Windows;
using Microsoft.AspNetCore.Components.WebView;
using Microsoft.Web.WebView2.Core;

namespace Solo.Hybrid;

/// <summary>
/// Hosts the BlazorWebView and injects the application-wide DI container.
/// The actual UI tree lives in Solo.UI (Razor Class Library).
/// </summary>
public partial class MainWindow : Window
{
    /// <summary>
    /// WebView2 が自分から行う通信（Edge の設定取得、部品の更新、利用状況の送信など）を止める引数。
    /// Solo の画面はすべてアプリに内蔵しており、WebView2 がネットワークに接続する必要はない。
    /// 最後の規則は、止め漏れや将来増える通信に備えて、名前解決をすべて失敗させる。
    /// </summary>
    private const string OfflineBrowserArguments =
        "--disable-background-networking --disable-component-update --disable-domain-reliability "
        + "--no-proxy-server --host-resolver-rules=\"MAP * ~NOTFOUND\"";

    public MainWindow()
    {
        InitializeComponent();

        // 単一ファイル版では、相対パスの HostPage は起動時の作業フォルダーから探される。
        // ショートカットやコマンドから起動しても画面が出るよう、Solo のある場所で指定する。
        BlazorView.HostPage = Path.Combine(AppContext.BaseDirectory, "wwwroot", "index.html");

        // BlazorWebView resolves all components and services through this
        // provider. We build it once in App.OnStartup and hand it over here.
        BlazorView.Services = App.ServiceProvider;
        BlazorView.UrlLoading += OnUrlLoading;
        BlazorView.BlazorWebViewInitializing += (_, e) =>
            e.EnvironmentOptions = new CoreWebView2EnvironmentOptions(OfflineBrowserArguments);

        // SmartScreen は開いた URL を Microsoft に問い合わせる。この画面は内蔵ページしか開かず、
        // 外部リンクは既定のブラウザ（そちらの SmartScreen が働く）で開くため、ここでは不要。
        BlazorView.BlazorWebViewInitialized += (_, e) =>
            e.WebView.CoreWebView2.Settings.IsReputationCheckingRequired = false;
    }

    private static void OnUrlLoading(object? sender, UrlLoadingEventArgs e)
    {
        // BlazorWebView 内部ナビゲーション (https://0.0.0.0/...) は WebView 内に留め、
        // 外部の http/https リンクのみ既定ブラウザで開く。
        if (!string.Equals(e.Url.Host, "0.0.0.0", StringComparison.OrdinalIgnoreCase)
            && (string.Equals(e.Url.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
                || string.Equals(e.Url.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
        {
            e.UrlLoadingStrategy = UrlLoadingStrategy.OpenExternally;
        }
    }
}
