namespace NetworkScanner.Services;

using System.IO.Compression;

/// <summary>
/// Manufacturer names from the IEEE registry shipped with the app, so no MAC address leaves
/// this PC. Refresh the data with scripts/update_oui.py.
/// </summary>
public static class OuiTable
{
    public const string LocallyAssigned = "Locally assigned address";

    private static readonly Lazy<Dictionary<string, string>> Entries = new(Load);

    public static string? Lookup(string? mac)
    {
        var hex = new string((mac ?? string.Empty).Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
        if (hex.Length != 12) return null;

        // Smaller blocks (36 and 28 bits) sit inside 24 bit ones, so try the longest first.
        foreach (var length in new[] { 9, 7, 6 })
            if (Entries.Value.TryGetValue(hex[..length], out var name)) return name;

        // Randomized phone addresses and most virtual machines have no manufacturer.
        return (Convert.ToByte(hex[..2], 16) & 2) != 0 ? LocallyAssigned : null;
    }

    private static Dictionary<string, string> Load()
    {
        var entries = new Dictionary<string, string>(StringComparer.Ordinal);
        using var stream = typeof(OuiTable).Assembly.GetManifestResourceStream("oui.tsv.gz")
            ?? throw new InvalidOperationException("The manufacturer table is missing from this build.");
        using var reader = new StreamReader(new GZipStream(stream, CompressionMode.Decompress));

        while (reader.ReadLine() is string line)
        {
            var tab = line.IndexOf('\t');
            if (tab > 0) entries[line[..tab]] = line[(tab + 1)..];
        }

        return entries;
    }
}
