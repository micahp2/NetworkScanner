using NetworkScanner.Models;

namespace NetworkScanner.Services;

public interface IScannerBackend
{
    string Name { get; }

    Task<IReadOnlyList<ScanResultRow>> ScanAsync(
        string ipRanges,
        string ports,
        ScanOptions settings,
        CancellationToken token,
        Action<ScanResultRow>? onHostFound = null,
        Action<string>? onStatus = null,
        Action<PortProgress>? onProgress = null);

    Task<IReadOnlyList<int>> ScanPortsForHostAsync(
        string ip,
        string ports,
        int portTimeoutMs,
        CancellationToken token,
        IProgress<int>? progress = null,
        IProgress<int>? openPortProgress = null);
}
