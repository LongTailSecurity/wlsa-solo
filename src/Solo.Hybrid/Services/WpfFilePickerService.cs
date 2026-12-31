using System.Threading.Tasks;
using Microsoft.Win32;
using Solo.UI.Services;

namespace Solo.Hybrid.Services;

/// <summary>
/// WPF implementation of <see cref="IFilePickerService"/>. Uses
/// <see cref="OpenFileDialog"/> / <see cref="SaveFileDialog"/> from
/// Microsoft.Win32 — no Windows Forms dependency required.
/// </summary>
public sealed class WpfFilePickerService : IFilePickerService
{
    public Task<string?> PickEvtxAsync()
    {
        var dialog = new OpenFileDialog
        {
            Title = "EVTX ファイルを選択",
            Filter = "Windows イベントログ (*.evtx)|*.evtx|すべてのファイル (*.*)|*.*",
            Multiselect = false,
            CheckFileExists = true,
            CheckPathExists = true,
        };

        // ShowDialog returns bool? — true means the user accepted.
        var picked = dialog.ShowDialog() == true ? dialog.FileName : null;
        return Task.FromResult(picked);
    }

    public Task<string?> PickFolderAsync(string title)
    {
        var dialog = new OpenFolderDialog { Title = title, Multiselect = false };
        var picked = dialog.ShowDialog() == true ? dialog.FolderName : null;
        return Task.FromResult(picked);
    }

    public Task<string?> PickSaveLocationAsync(string defaultFileName, string filter)
    {
        var dialog = new SaveFileDialog
        {
            FileName = defaultFileName,
            Filter = string.IsNullOrWhiteSpace(filter)
                ? "すべてのファイル (*.*)|*.*"
                : filter,
            OverwritePrompt = true,
            AddExtension = true,
        };

        var picked = dialog.ShowDialog() == true ? dialog.FileName : null;
        return Task.FromResult(picked);
    }
}
