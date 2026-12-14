using System;
using System.Windows;
using Microsoft.AspNetCore.Components.WebView;

namespace Solo.Hybrid;

/// <summary>
/// Hosts the BlazorWebView and injects the application-wide DI container.
/// The actual UI tree lives in Solo.UI (Razor Class Library).
/// </summary>
public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();

        // BlazorWebView resolves all components and services through this
        // provider. We build it once in App.OnStartup and hand it over here.
        BlazorView.Services = App.ServiceProvider;
        BlazorView.UrlLoading += OnUrlLoading;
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
