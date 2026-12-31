using System.Threading.Tasks;

namespace Solo.UI.Services;

/// <summary>
/// Fallback <see cref="IFilePickerService"/> used when Solo.UI is hosted in
/// an environment that cannot show a native dialog (unit tests, future
/// browser-mode preview). Always returns <c>null</c> so callers treat it as
/// "user cancelled" and gracefully fall through.
///
/// The WPF host (<c>Solo.Hybrid</c>) replaces this registration with
/// <c>WpfFilePickerService</c> at startup.
/// </summary>
public sealed class NoOpFilePickerService : IFilePickerService
{
    public Task<string?> PickEvtxAsync() => Task.FromResult<string?>(null);

    public Task<string?> PickSaveLocationAsync(string defaultFileName, string filter)
        => Task.FromResult<string?>(null);

    public Task<string?> PickFolderAsync(string title) => Task.FromResult<string?>(null);
}
