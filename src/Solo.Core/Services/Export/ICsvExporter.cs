using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Solo.Core.Models;

namespace Solo.Core.Services.Export;

/// <summary>
/// Writes a sequence of <see cref="Detection"/> records to a CSV file.
/// Implementations are expected to be UTF-8 encoded with a BOM for Excel
/// compatibility, and to use a stable column ordering.
/// </summary>
public interface ICsvExporter
{
    /// <summary>Persist <paramref name="detections"/> to <paramref name="outputPath"/>.</summary>
    /// <param name="detections">Detections to write (any order).</param>
    /// <param name="outputPath">Absolute path of the CSV file to create or overwrite.</param>
    /// <param name="cancellationToken">Cooperative cancellation token.</param>
    /// <returns>Number of rows written.</returns>
    Task<int> ExportAsync(
        IEnumerable<Detection> detections,
        string outputPath,
        CancellationToken cancellationToken = default);
}
