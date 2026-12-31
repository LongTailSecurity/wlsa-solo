using System.Threading.Tasks;

namespace Solo.UI.Services;

/// <summary>
/// Abstraction for native OS file pickers. Solo.UI lives in a Razor Class
/// Library that may be hosted in different shells (WPF Hybrid, future MAUI),
/// so the dialog implementation must come from the host project via DI.
///
/// Implementations should never throw on user-cancellation: a null result
/// is the canonical "cancel" signal.
/// </summary>
public interface IFilePickerService
{
    /// <summary>
    /// Show an "open file" dialog filtered to .evtx files.
    /// Returns the absolute path the user picked, or <c>null</c> on cancel.
    /// </summary>
    Task<string?> PickEvtxAsync();

    /// <summary>
    /// Show a "save as" dialog with the supplied default file name and
    /// filter (e.g. <c>"PDF (*.pdf)|*.pdf"</c>). Returns the absolute path
    /// the user chose, or <c>null</c> on cancel.
    /// </summary>
    Task<string?> PickSaveLocationAsync(string defaultFileName, string filter);

    /// <summary>フォルダを選ぶ画面を出す。選んだフォルダの絶対パス、取り消した場合は <c>null</c>。</summary>
    Task<string?> PickFolderAsync(string title);
}
