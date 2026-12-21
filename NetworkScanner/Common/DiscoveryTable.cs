using System.Text.Json;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Data;
using WinUI.TableView;

namespace NetworkScanner.Common;

/// <summary>
/// Sets up a read-only WinUI.TableView whose sorting is done by the caller and whose
/// column order and widths persist between launches.
/// </summary>
public sealed class DiscoveryTable
{
    public sealed record Column(string Key, string Header, string BindingPath, double Width, double MinWidth = 50);

    private sealed class SavedColumn
    {
        public string Key { get; set; } = "";
        public double Width { get; set; }
    }

    private readonly string _layoutPath;
    private readonly DispatcherTimer _saveTimer = new() { Interval = TimeSpan.FromMilliseconds(500) };

    public DiscoveryTable(IReadOnlyList<Column> columns, string layoutFileName, object itemsSource)
    {
        _layoutPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NetworkScanner",
            layoutFileName);

        View = new TableView
        {
            AutoGenerateColumns = false,
            IsReadOnly = true,
            CanFilterColumns = false,
            CanSortColumns = true,
            CanResizeColumns = true,
            CanReorderColumns = true,
            CornerButtonMode = TableViewCornerButtonMode.None,
            SelectionMode = ListViewSelectionMode.Extended
        };

        var saved = Load();
        var order = saved.Select(s => s.Key).ToList();
        foreach (var spec in columns.OrderBy(c => order.IndexOf(c.Key) is var i && i >= 0 ? i : int.MaxValue))
        {
            var width = saved.FirstOrDefault(s => s.Key == spec.Key)?.Width ?? spec.Width;
            var column = new TableViewTextColumn
            {
                Header = spec.Header,
                Binding = new Binding { Path = new PropertyPath(spec.BindingPath) },
                Width = new GridLength(Math.Max(spec.MinWidth, width)),
                MinWidth = spec.MinWidth,
                Tag = spec.Key
            };
            column.RegisterPropertyChangedCallback(TableViewColumn.WidthProperty, (_, _) => QueueSave());
            View.Columns.Add(column);
        }

        View.ItemsSource = itemsSource;
        View.ColumnReordered += (_, _) => QueueSave();
        View.Sorting += (_, e) =>
        {
            e.Handled = true;
            if (e.Column.Tag is string key)
                SortRequested?.Invoke(key);
        };

        _saveTimer.Tick += (_, _) =>
        {
            _saveTimer.Stop();
            Save();
        };
    }

    public TableView View { get; }

    public event Action<string>? SortRequested;

    public void SetSortState(string key, bool ascending)
    {
        foreach (var column in View.Columns)
        {
            column.SortDirection = column.Tag as string == key
                ? ascending ? SortDirection.Ascending : SortDirection.Descending
                : null;
        }
    }

    private void QueueSave()
    {
        _saveTimer.Stop();
        _saveTimer.Start();
    }

    // Same file format as the previous table, so saved layouts carry over.
    private List<SavedColumn> Load()
    {
        try
        {
            if (File.Exists(_layoutPath))
                return JsonSerializer.Deserialize<List<SavedColumn>>(File.ReadAllText(_layoutPath)) ?? new();
        }
        catch
        {
            // fall back to the default layout
        }

        return new();
    }

    private void Save()
    {
        try
        {
            var items = View.Columns
                .Select(c => new SavedColumn
                {
                    Key = c.Tag as string ?? "",
                    Width = c.Width.IsAbsolute ? c.Width.Value : c.ActualWidth
                })
                .ToList();

            Directory.CreateDirectory(Path.GetDirectoryName(_layoutPath)!);
            File.WriteAllText(_layoutPath, JsonSerializer.Serialize(items, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch
        {
            // non-fatal
        }
    }
}
