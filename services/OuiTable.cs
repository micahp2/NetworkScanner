namespace NetworkScanner.Services;

using System.IO.Compression;
using System.Net.Http;
using System.Text;

/// <summary>
/// Manufacturer names from the IEEE registry, looked up locally so no MAC address leaves this PC.
/// A copy ships with the app (rebuild it with scripts/update_oui.py) and <see cref="UpdateAsync"/>
/// keeps a newer one in the user's data folder.
/// </summary>
public static class OuiTable
{
    public const string LocallyAssigned = "Locally assigned address";

    private static readonly TimeSpan UpdateEvery = TimeSpan.FromDays(30);

    private static readonly string[] Sources =
    {
        "https://standards-oui.ieee.org/oui/oui.csv",
        "https://standards-oui.ieee.org/oui28/mam.csv",
        "https://standards-oui.ieee.org/oui36/oui36.csv"
    };

    // The registry holds far more than this. Less means a broken or partial download.
    private const int FewestExpected = 30_000;

    private static readonly SemaphoreSlim Updating = new(1, 1);
    private static volatile Dictionary<string, string>? _entries;

    /// <summary>Where the downloaded copy is kept.</summary>
    public static string DownloadedPath { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetworkScanner", "oui.tsv.gz");

    private static Dictionary<string, string> Entries => _entries ??= Load();

    public static string? Lookup(string? mac)
    {
        var hex = new string((mac ?? string.Empty).Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
        if (hex.Length != 12) return null;

        // Smaller blocks (36 and 28 bits) sit inside 24 bit ones, so try the longest first.
        foreach (var length in new[] { 9, 7, 6 })
            if (Entries.TryGetValue(hex[..length], out var name)) return name;

        // Randomized phone addresses and most virtual machines have no manufacturer.
        return (Convert.ToByte(hex[..2], 16) & 2) != 0 ? LocallyAssigned : null;
    }

    /// <summary>
    /// Downloads the registry if the saved copy is missing or a month old. Returns true if it
    /// was replaced. Any failure leaves the current table in use and is retried next time.
    /// </summary>
    public static async Task<bool> UpdateAsync(HttpClient? client = null, CancellationToken token = default)
    {
        if (!await Updating.WaitAsync(0, token)) return false;
        HttpClient? own = null;
        try
        {
            var path = DownloadedPath;
            if (File.Exists(path) && DateTime.UtcNow - File.GetLastWriteTimeUtc(path) < UpdateEvery) return false;

            if (client is null)
            {
                client = own = new HttpClient { Timeout = TimeSpan.FromMinutes(2) };
                // The IEEE server turns away requests without a browser-like agent.
                client.DefaultRequestHeaders.Add("User-Agent", "Mozilla/5.0 (compatible; NetworkScanner)");
            }

            var entries = new SortedDictionary<string, string>(StringComparer.Ordinal);
            foreach (var source in Sources)
                AddRegistry(entries, await client.GetStringAsync(source, token));
            if (entries.Count < FewestExpected) return false;

            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var temporary = path + ".tmp";
            using (var writer = new StreamWriter(new GZipStream(File.Create(temporary), CompressionLevel.SmallestSize)))
            {
                foreach (var entry in entries) writer.Write($"{entry.Key}\t{entry.Value}\n");
            }

            File.Move(temporary, path, overwrite: true);
            _entries = null;
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            own?.Dispose();
            Updating.Release();
        }
    }

    /// <summary>Reads an IEEE CSV: Registry, Assignment, Organization Name, Organization Address.</summary>
    private static void AddRegistry(IDictionary<string, string> entries, string csv)
    {
        var fields = new List<string>();
        var field = new StringBuilder();
        var quoted = false;

        for (var i = 0; i <= csv.Length; i++)
        {
            var c = i < csv.Length ? csv[i] : '\n';
            if (quoted)
            {
                if (c != '"') field.Append(c);
                else if (i + 1 < csv.Length && csv[i + 1] == '"') { field.Append('"'); i++; }
                else quoted = false;
            }
            else if (c == '"') quoted = true;
            else if (c == ',' || c == '\n')
            {
                fields.Add(field.ToString());
                field.Clear();
                if (c != '\n') continue;

                if (fields.Count >= 3 && fields[0].StartsWith("MA-", StringComparison.Ordinal))
                {
                    var name = string.Join(' ', fields[2].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
                    // "IEEE Registration Authority" marks a block that is split up into smaller ones.
                    if (name.Length > 0 && name != "IEEE Registration Authority")
                        entries[fields[1].Trim().ToUpperInvariant()] = name;
                }

                fields.Clear();
            }
            else if (c != '\r') field.Append(c);
        }
    }

    private static Dictionary<string, string> Load()
    {
        var entries = new Dictionary<string, string>(StringComparer.Ordinal);
        using (var bundled = typeof(OuiTable).Assembly.GetManifestResourceStream("oui.tsv.gz")
            ?? throw new InvalidOperationException("The manufacturer table is missing from this build."))
        {
            Read(entries, bundled);
        }

        try
        {
            if (File.Exists(DownloadedPath))
            {
                using var downloaded = File.OpenRead(DownloadedPath);
                Read(entries, downloaded);
            }
        }
        catch
        {
            // A damaged download: the bundled table still works.
        }

        return entries;
    }

    private static void Read(Dictionary<string, string> entries, Stream compressed)
    {
        using var reader = new StreamReader(new GZipStream(compressed, CompressionMode.Decompress));
        while (reader.ReadLine() is string line)
        {
            var tab = line.IndexOf('\t');
            if (tab > 0) entries[line[..tab]] = line[(tab + 1)..];
        }
    }
}
