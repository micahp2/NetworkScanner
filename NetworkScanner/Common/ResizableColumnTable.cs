using System.Text;
using System.Text.Json;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.Foundation;
using Windows.UI;

namespace NetworkScanner.Common;

/// <summary>
/// ListView table with resizable / reorderable / sortable columns and horizontal scroll.
/// Used by Live Scan and Discovery; <see cref="Look"/> holds what differs between them.
/// </summary>
public sealed class ResizableColumnTable
{
    private readonly List<ColumnDef> _columns;
    private readonly List<string> _columnOrder;
    private readonly double[] _columnWidths;
    private readonly double[] _minWidths;
    private readonly Dictionary<string, Border> _headerCells = new(StringComparer.Ordinal);
    private readonly Dictionary<string, FontIcon> _sortIcons = new(StringComparer.Ordinal);
    private readonly List<ColumnDefinition> _headerColumns = new();
    private readonly string _layoutPath;
    private readonly Grid _tableGrid;
    private readonly Grid _headerGrid;
    private readonly TranslateTransform _dragTranslation = new();
    private readonly bool _bindSearchHighlight;
    private readonly Look _look;

    private double _viewportWidth;
    private int _dropIndex = -1;
    private Border? _dropMarker;
    private bool _isResizingColumn;
    private int _resizingColumnIndex = -1;
    private double _resizeStartX;
    private double _resizeStartWidth;
    private bool _isDraggingColumn;
    private string? _draggingColumnKey;
    private Point _pointerPressStartPos;
    private string? _sortColumn;
    private bool _sortAscending = true;

    public ResizableColumnTable(
        IReadOnlyList<ColumnDef> columns,
        string layoutFileName,
        object itemsSource,
        bool bindSearchHighlight = false,
        Look? look = null)
    {
        _look = look ?? new Look();
        if (columns.Count == 0)
            throw new ArgumentException("At least one column is required.", nameof(columns));

        _columns = columns.ToList();
        _columnOrder = columns.Select(c => c.Key).ToList();
        _columnWidths = columns.Select(c => c.DefaultWidth).ToArray();
        _minWidths = columns.Select(c => c.MinWidth).ToArray();
        _bindSearchHighlight = bindSearchHighlight;
        _layoutPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NetworkScanner",
            layoutFileName);

        LoadLayoutOrDefault();

        // Left aligned: a centered table moves under the pointer while a column is resized.
        _tableGrid = new Grid { Width = TotalWidth, HorizontalAlignment = HorizontalAlignment.Left };
        _tableGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        _tableGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

        var headerBorder = new Border
        {
            Background = Brush(0xFF, 0x1D, 0x1F, 0x23),
            BorderBrush = Brush(0xFF, 0x33, 0x36, 0x3D),
            BorderThickness = new Thickness(0, 0, 0, 1),
            CornerRadius = new CornerRadius(_look.HeaderCornerRadius),
            Padding = new Thickness(0),
            Margin = new Thickness(_look.SideMargin, 0, _look.SideMargin, 0)
        };

        _headerGrid = new Grid();
        RebuildHeader();
        headerBorder.Child = _headerGrid;
        Grid.SetRow(headerBorder, 0);
        _tableGrid.Children.Add(headerBorder);

        ListView = new ListView
        {
            ItemsSource = itemsSource,
            SelectionMode = _look.SelectionMode,
            IsItemClickEnabled = false,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            ItemContainerTransitions = new Microsoft.UI.Xaml.Media.Animation.TransitionCollection(),
            ItemContainerStyle = BuildItemContainerStyle(),
            ItemTemplate = BuildRowTemplate(),
            Margin = new Thickness(_look.SideMargin, 0, _look.SideMargin, 0)
        };
        if (_look.ListBackground is { } listBackground)
            ListView.Background = new SolidColorBrush(listBackground);
        // New and recycled rows still carry the layout the template was built with.
        ListView.ContainerContentChanging += (_, args) =>
        {
            if (args.ItemContainer is ListViewItem container)
                ApplyLayoutToRow(container);
        };
        ScrollViewer.SetHorizontalScrollBarVisibility(ListView, ScrollBarVisibility.Disabled);
        ScrollViewer.SetHorizontalScrollMode(ListView, ScrollMode.Disabled);

        Grid.SetRow(ListView, 1);
        _tableGrid.Children.Add(ListView);

        var scroll = new ScrollViewer
        {
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollMode = ScrollMode.Enabled,
            VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
            VerticalScrollMode = ScrollMode.Disabled,
            Content = _tableGrid
        };
        scroll.SizeChanged += (_, e) =>
        {
            _viewportWidth = e.NewSize.Width;
            ApplyTableWidth();
            if (scroll.ActualHeight > 0)
                _tableGrid.MinHeight = scroll.ActualHeight;
        };

        PinnedScrollBar.Attach(scroll, ListView, _tableGrid);

        Root = scroll;
    }

    public ScrollViewer Root { get; }
    public ListView ListView { get; }
    public event Action<string>? ColumnSortRequested;

    public string? SortColumn => _sortColumn;
    public bool SortAscending => _sortAscending;

    public void SetSortState(string? columnKey, bool ascending)
    {
        _sortColumn = columnKey;
        _sortAscending = ascending;
        UpdateSortIndicators();
    }

    private double TotalWidth => _columnWidths.Sum() + 12;

    // Fill the view when the columns are narrower than it, scroll when they are wider.
    private void ApplyTableWidth() => _tableGrid.Width = Math.Max(TotalWidth, _viewportWidth);

    private void RebuildHeader()
    {
        _headerGrid.Children.Clear();
        _dropMarker = null;
        _headerGrid.ColumnDefinitions.Clear();
        _headerColumns.Clear();
        _headerCells.Clear();
        _sortIcons.Clear();

        for (var i = 0; i < _columnOrder.Count; i++)
        {
            var colDef = new ColumnDefinition { Width = new GridLength(_columnWidths[i]) };
            _headerGrid.ColumnDefinitions.Add(colDef);
            _headerColumns.Add(colDef);
        }

        for (var i = 0; i < _columnOrder.Count; i++)
        {
            var key = _columnOrder[i];
            var def = GetDef(key);
            AddHeaderCell(def, i);
        }

        for (var i = 0; i < _columnOrder.Count; i++)
            AddColumnResizeGrip(i);

        UpdateSortIndicators();
    }

    private void AddHeaderCell(ColumnDef def, int col)
    {
        var icon = new FontIcon
        {
            Glyph = "\uE70D",
            FontSize = _look.SortIconSize,
            Foreground = Brush(0xFF, 0x8C, 0x90, 0x98),
            Margin = new Thickness(4, 0, 0, 0),
            VerticalAlignment = VerticalAlignment.Center
        };

        var label = new TextBlock
        {
            Text = def.Header,
            Opacity = 0.9,
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        if (_look.CompactHeader)
        {
            label.FontSize = 11;
            label.FontWeight = FontWeights.SemiBold;
        }

        var stack = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center
        };
        stack.Children.Add(label);
        stack.Children.Add(icon);

        var highlight = new Border
        {
            CornerRadius = new CornerRadius(3),
            Padding = _look.CompactHeader ? new Thickness(8, 6, 8, 6) : new Thickness(2, 0, 10, 0),
            MinHeight = _look.CompactHeader ? 0 : 32,
            Child = stack,
            Background = Brush(0x00, 0x00, 0x00, 0x00),
            BorderBrush = Brush(0x00, 0x00, 0x00, 0x00),
            BorderThickness = new Thickness(1),
            Margin = new Thickness(0)
        };

        highlight.AddHandler(UIElement.PointerPressedEvent, new PointerEventHandler(Header_PointerPressed), true);
        highlight.AddHandler(UIElement.PointerMovedEvent, new PointerEventHandler(Header_PointerMoved), true);
        highlight.AddHandler(UIElement.PointerReleasedEvent, new PointerEventHandler(Header_PointerReleased), true);
        highlight.AddHandler(UIElement.PointerCaptureLostEvent, new PointerEventHandler(Header_PointerCaptureLost), true);

        _headerCells[def.Key] = highlight;
        _sortIcons[def.Key] = icon;
        Grid.SetColumn(highlight, col);
        _headerGrid.Children.Add(highlight);
    }

    private void UpdateSortIndicators()
    {
        foreach (var (key, icon) in _sortIcons)
        {
            var cell = _headerCells[key];
            var isActive = string.Equals(key, _sortColumn, StringComparison.OrdinalIgnoreCase);
            if (isActive)
            {
                icon.Glyph = _sortAscending ? "\uE70E" : "\uE70D";
                icon.Foreground = Brush(0xFF, 0x4A, 0x8D, 0xF7);
                cell.Background = Brush(0x33, 0x4A, 0x8D, 0xF7);
                cell.BorderBrush = Brush(0x66, 0x4A, 0x8D, 0xF7);
            }
            else
            {
                icon.Glyph = "\uE70D";
                icon.Foreground = Brush(0xFF, 0x8C, 0x90, 0x98);
                if (!_isDraggingColumn || !string.Equals(key, _draggingColumnKey, StringComparison.Ordinal))
                {
                    cell.Background = Brush(0x00, 0x00, 0x00, 0x00);
                    cell.BorderBrush = Brush(0x00, 0x00, 0x00, 0x00);
                }
            }
        }
    }

    private void AddColumnResizeGrip(int leftColumnIndex)
    {
        var lastColumn = _headerGrid.ColumnDefinitions.Count - 1;
        var isLastEdge = leftColumnIndex >= lastColumn;
        var hostColumn = isLastEdge ? lastColumn : Math.Min(leftColumnIndex + 1, lastColumn);

        var line = new Border
        {
            Width = 1,
            VerticalAlignment = VerticalAlignment.Stretch,
            HorizontalAlignment = isLastEdge ? HorizontalAlignment.Right : HorizontalAlignment.Left,
            Margin = isLastEdge ? new Thickness(0, 0, -1, 0) : new Thickness(-1, 0, 0, 0),
            Background = Brush(0x88, 0x8D, 0x96, 0xA4),
            IsHitTestVisible = false
        };

        var grip = new ResizeGrip
        {
            Width = 14,
            VerticalAlignment = VerticalAlignment.Stretch,
            HorizontalAlignment = isLastEdge ? HorizontalAlignment.Right : HorizontalAlignment.Left,
            Margin = isLastEdge ? new Thickness(7, -2, -7, -2) : new Thickness(-7, -2, -7, -2),
            Background = Brush(0x00, 0x00, 0x00, 0x00),
            IsHitTestVisible = true
        };

        grip.Children.Add(line);
        Grid.SetColumn(grip, hostColumn);
        _headerGrid.Children.Add(grip);

        grip.PointerEntered += (_, _) =>
        {
            if (!_isResizingColumn)
                line.Background = Brush(0xDD, 0xA6, 0xB4, 0xFF);
        };
        grip.PointerExited += (_, _) =>
        {
            if (!_isResizingColumn)
                line.Background = Brush(0x88, 0x8D, 0x96, 0xA4);
        };

        grip.PointerPressed += (sender, e) =>
        {
            var g = (ResizeGrip)sender;
            var isLast = g.HorizontalAlignment == HorizontalAlignment.Right;
            var colIndex = isLast ? Grid.GetColumn(g) : Grid.GetColumn(g) - 1;

            _isResizingColumn = true;
            _resizingColumnIndex = colIndex;
            _resizeStartX = e.GetCurrentPoint(_headerGrid).Position.X;
            _resizeStartWidth = _columnWidths[colIndex];
            line.Background = Brush(0xFF, 0xB8, 0xC4, 0xFF);
            g.CapturePointer(e.Pointer);
            e.Handled = true;
        };

        grip.PointerMoved += (sender, e) =>
        {
            if (!_isResizingColumn) return;
            var g = (ResizeGrip)sender;
            var isLast = g.HorizontalAlignment == HorizontalAlignment.Right;
            var colIndex = isLast ? Grid.GetColumn(g) : Grid.GetColumn(g) - 1;
            if (_resizingColumnIndex != colIndex) return;

            var currentX = e.GetCurrentPoint(_headerGrid).Position.X;
            var delta = currentX - _resizeStartX;
            var min = colIndex < _minWidths.Length ? _minWidths[colIndex] : 50;
            var newWidth = Math.Max(min, _resizeStartWidth + delta);
            _columnWidths[colIndex] = newWidth;

            if (colIndex < _headerColumns.Count)
                _headerColumns[colIndex].Width = new GridLength(newWidth);

            ApplyWidthsToVisibleRows();
            e.Handled = true;
        };

        void EndResize()
        {
            if (!_isResizingColumn) return;
            _isResizingColumn = false;
            _resizingColumnIndex = -1;
            line.Background = Brush(0x88, 0x8D, 0x96, 0xA4);
            SaveLayout();
        }

        grip.PointerReleased += (sender, e) =>
        {
            EndResize();
            ((UIElement)sender).ReleasePointerCapture(e.Pointer);
            e.Handled = true;
        };
        grip.PointerCaptureLost += (_, _) => EndResize();
    }

    private void Header_PointerPressed(object sender, PointerRoutedEventArgs e)
    {
        if (_isResizingColumn) return;

        var highlight = (Border)sender;
        if (!e.GetCurrentPoint(highlight).Properties.IsLeftButtonPressed) return;
        var key = _headerCells.FirstOrDefault(x => ReferenceEquals(x.Value, highlight)).Key;
        if (string.IsNullOrEmpty(key)) return;

        _pointerPressStartPos = e.GetCurrentPoint(_headerGrid).Position;
        _draggingColumnKey = key;
        _isDraggingColumn = false;
    }

    private void Header_PointerMoved(object sender, PointerRoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(_draggingColumnKey) || _isResizingColumn) return;

        var highlight = (Border)sender;
        if (!e.GetCurrentPoint(highlight).Properties.IsLeftButtonPressed)
        {
            // Released somewhere else before a drag started: forget the press.
            if (!_isDraggingColumn) _draggingColumnKey = null;
            return;
        }

        var currentPoint = e.GetCurrentPoint(_headerGrid);
        var currentX = currentPoint.Position.X;

        if (!_isDraggingColumn)
        {
            var deltaX = Math.Abs(currentPoint.Position.X - _pointerPressStartPos.X);
            if (deltaX <= 8) return;

            _isDraggingColumn = true;
            highlight.CapturePointer(e.Pointer);
            _dragTranslation.X = 0;
            highlight.RenderTransform = _dragTranslation;
            Canvas.SetZIndex(highlight, 99);
            highlight.Background = Brush(0x80, 0x4A, 0x8D, 0xF7);
            highlight.BorderBrush = Brush(0xFF, 0x4A, 0x8D, 0xF7);
        }
        else
        {
            _dragTranslation.X = currentX - _pointerPressStartPos.X;

            var from = _columnOrder.IndexOf(_draggingColumnKey);
            if (from < 0) return;

            _dropIndex = ColumnDrop.TargetIndex(_columnWidths, from, currentX);
            ShowDropMarker(from, _dropIndex);
            e.Handled = true;
        }
    }

    private void Header_PointerReleased(object sender, PointerRoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(_draggingColumnKey)) return;

        var highlight = (Border)sender;
        var clickedKey = _draggingColumnKey;
        if (_isDraggingColumn)
        {
            var from = _columnOrder.IndexOf(clickedKey);
            var to = _dropIndex;
            EndDrag(highlight);
            highlight.ReleasePointerCapture(e.Pointer);
            if (from >= 0 && to >= 0 && from != to)
            {
                MoveColumn(from, to);
                ApplyOrderAndWidths();
                SaveLayout();
            }

            e.Handled = true;
        }
        else
        {
            _draggingColumnKey = null;
            if (!_isResizingColumn && !string.IsNullOrEmpty(clickedKey))
                ColumnSortRequested?.Invoke(clickedKey);
        }
    }

    private void Header_PointerCaptureLost(object sender, PointerRoutedEventArgs e) => EndDrag((Border)sender);

    private void EndDrag(Border highlight)
    {
        _isDraggingColumn = false;
        _draggingColumnKey = null;
        _dropIndex = -1;
        if (_dropMarker is not null)
            _dropMarker.Visibility = Visibility.Collapsed;
        highlight.RenderTransform = null;
        Canvas.SetZIndex(highlight, 0);
        UpdateSortIndicators();
    }

    private void MoveColumn(int from, int to)
    {
        var key = _columnOrder[from];
        _columnOrder.RemoveAt(from);
        _columnOrder.Insert(to, key);
        Move(_columnWidths, from, to);
        Move(_minWidths, from, to);

        static void Move(double[] values, int from, int to)
        {
            var list = values.ToList();
            list.RemoveAt(from);
            list.Insert(to, values[from]);
            list.CopyTo(values);
        }
    }

    private void ShowDropMarker(int from, int to)
    {
        if (_dropMarker is null)
        {
            _dropMarker = new Border
            {
                Width = 3,
                HorizontalAlignment = HorizontalAlignment.Left,
                Background = Brush(0xFF, 0x4A, 0x8D, 0xF7),
                IsHitTestVisible = false
            };
            Grid.SetColumnSpan(_dropMarker, _columnOrder.Count);
            _headerGrid.Children.Add(_dropMarker);
        }

        // Edge of the target slot, counted with the dragged column still in place.
        var slot = to > from ? to + 1 : to;
        var x = _columnWidths.Take(slot).Sum();
        _dropMarker.Margin = new Thickness(Math.Max(0, x - 2), 0, 0, 0);
        _dropMarker.Visibility = from == to ? Visibility.Collapsed : Visibility.Visible;
    }

    private void ApplyOrderAndWidths()
    {
        for (var i = 0; i < _columnWidths.Length; i++)
        {
            if (i < _headerColumns.Count)
                _headerColumns[i].Width = new GridLength(_columnWidths[i]);
        }

        ApplyTableWidth();

        for (var i = 0; i < _columnOrder.Count; i++)
        {
            if (_headerCells.TryGetValue(_columnOrder[i], out var cell))
                Grid.SetColumn(cell, i);
        }

        // No ItemTemplate swap: it rebuilds every row and flashes the table.
        ApplyWidthsToVisibleRows();
    }

    private void ApplyWidthsToVisibleRows()
    {
        ApplyTableWidth();

        foreach (var item in ListView.Items)
        {
            if (ListView.ContainerFromItem(item) is ListViewItem container)
                ApplyLayoutToRow(container);
        }
    }

    private void ApplyLayoutToRow(ListViewItem container)
    {
        if (container.ContentTemplateRoot is not FrameworkElement root) return;

        var rowGrid = FindRowGrid(root);
        if (rowGrid is null || rowGrid.ColumnDefinitions.Count < _columnWidths.Length) return;

        rowGrid.MinWidth = _columnWidths.Sum();
        for (var i = 0; i < _columnWidths.Length; i++)
            rowGrid.ColumnDefinitions[i].Width = new GridLength(_columnWidths[i]);

        foreach (var child in rowGrid.Children)
        {
            if (child is not Border cellBorder || cellBorder.Tag is not string cellTag) continue;
            var newIndex = _columnOrder.IndexOf(cellTag);
            if (newIndex < 0) continue;

            Grid.SetColumn(cellBorder, newIndex);
            var isLast = newIndex == _columnOrder.Count - 1;
            cellBorder.BorderThickness = isLast ? new Thickness(0) : new Thickness(0, 0, 1, 0);
            cellBorder.BorderBrush = isLast
                ? Brush(0x00, 0x00, 0x00, 0x00)
                : Brush(0x1E, 0x2A, 0x2F, 0x36);
        }
    }

    private DataTemplate BuildRowTemplate()
    {
        var sb = new StringBuilder();
        sb.AppendLine("<DataTemplate xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'>");
        if (_bindSearchHighlight)
        {
            sb.AppendLine(
                "  <Border Background='{Binding SearchRowBackground}' BorderBrush='{Binding SearchRowBorderBrush}' " +
                $"BorderThickness='{_look.RowBorderThickness}' Padding='0' Margin='0'>");
        }

        sb.AppendLine($"    <Grid MinWidth='{TotalWidth:F0}' Padding='0' Margin='0' Background='Transparent'>");
        sb.AppendLine("      <Grid.ColumnDefinitions>");
        for (var i = 0; i < _columnOrder.Count; i++)
            sb.AppendLine($"        <ColumnDefinition Width='{_columnWidths[i]:F0}'/>");
        sb.AppendLine("      </Grid.ColumnDefinitions>");

        for (var i = 0; i < _columnOrder.Count; i++)
        {
            var key = _columnOrder[i];
            var def = GetDef(key);
            var isLast = i == _columnOrder.Count - 1;
            var thickness = isLast ? "0" : "0,0,1,0";
            var borderBrush = isLast ? "#00000000" : "#1E2A2F36";
            var opacity = def.Opacity.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture);
            var background = def.BackgroundPath is null ? "" : $" Background='{{Binding {Escape(def.BackgroundPath)}}}'";
            var path = Escape(def.BindingPath);

            sb.AppendLine(
                $"      <Border Grid.Column='{i}' Tag='{Escape(key)}'{background} BorderBrush='{borderBrush}' " +
                $"BorderThickness='{thickness}' Padding='{_look.CellPadding}' Margin='0'>");

            if (def.DotBrushPath is not null)
            {
                sb.AppendLine(
                    $"        <Border Width='12' Height='12' CornerRadius='6' Background='{{Binding {Escape(def.DotBrushPath)}}}' " +
                    $"VerticalAlignment='Center' HorizontalAlignment='Left' ToolTipService.ToolTip='{{Binding {path}}}'/>");
            }
            else
            {
                // With TextSetByOwner the page writes the text itself, to highlight search matches.
                var text = def.TextSetByOwner
                    ? $"Tag='{Escape(key)}'"
                    : $"Text='{{Binding {path}}}' FontSize='12' ToolTipService.ToolTip='{{Binding {path}}}'";
                var weight = def.SemiBold ? " FontWeight='SemiBold'" : "";
                sb.AppendLine(
                    $"        <TextBlock {text}{weight} Opacity='{opacity}' TextTrimming='CharacterEllipsis' VerticalAlignment='Center'/>");
            }

            sb.AppendLine("      </Border>");
        }

        sb.AppendLine("    </Grid>");
        if (_bindSearchHighlight)
            sb.AppendLine("  </Border>");
        sb.AppendLine("</DataTemplate>");
        return (DataTemplate)Microsoft.UI.Xaml.Markup.XamlReader.Load(sb.ToString());
    }

    private ColumnDef GetDef(string key) =>
        _columns.First(c => string.Equals(c.Key, key, StringComparison.Ordinal));

    private void SaveLayout()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_layoutPath)!);
            var items = new List<LayoutItem>();
            for (var i = 0; i < _columnOrder.Count; i++)
                items.Add(new LayoutItem { Key = _columnOrder[i], Width = _columnWidths[i] });

            File.WriteAllText(
                _layoutPath,
                JsonSerializer.Serialize(items, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch
        {
            // non-fatal
        }
    }

    private void LoadLayoutOrDefault()
    {
        try
        {
            if (!File.Exists(_layoutPath)) return;
            var items = JsonSerializer.Deserialize<List<LayoutItem>>(File.ReadAllText(_layoutPath));
            if (items is null || items.Count != _columnOrder.Count) return;
            if (!items.All(i => _columnOrder.Contains(i.Key))) return;

            _columnOrder.Clear();
            for (var i = 0; i < items.Count; i++)
            {
                _columnOrder.Add(items[i].Key);
                _columnWidths[i] = Math.Max(GetDef(items[i].Key).MinWidth, items[i].Width);
                _minWidths[i] = GetDef(items[i].Key).MinWidth;
            }
        }
        catch
        {
            // fallback to defaults already set
        }
    }

    private Style BuildItemContainerStyle()
    {
        var style = new Style(typeof(ListViewItem));
        style.Setters.Add(new Setter(Control.BackgroundProperty, Brush(0x00, 0x00, 0x00, 0x00)));
        style.Setters.Add(new Setter(Control.BorderBrushProperty, Brush(0x00, 0x00, 0x00, 0x00)));
        style.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(0)));
        style.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(0)));
        style.Setters.Add(new Setter(FrameworkElement.MarginProperty, new Thickness(0)));
        style.Setters.Add(new Setter(Control.HorizontalContentAlignmentProperty, HorizontalAlignment.Stretch));
        if (_look.CompactRows)
            style.Setters.Add(new Setter(Control.MinHeightProperty, 0.0));
        else
            style.Setters.Add(new Setter(Control.VerticalContentAlignmentProperty, VerticalAlignment.Stretch));
        return style;
    }

    private static Grid? FindRowGrid(DependencyObject root)
    {
        if (root is Grid g && g.ColumnDefinitions.Count > 0)
            return g;

        var count = VisualTreeHelper.GetChildrenCount(root);
        for (var i = 0; i < count; i++)
        {
            var found = FindRowGrid(VisualTreeHelper.GetChild(root, i));
            if (found is not null) return found;
        }

        return null;
    }

    private static string Escape(string value) =>
        value.Replace("'", "&apos;", StringComparison.Ordinal);

    private static SolidColorBrush Brush(byte a, byte r, byte g, byte b) =>
        new(Color.FromArgb(a, r, g, b));

    public sealed record ColumnDef(
        string Key,
        string Header,
        string BindingPath,
        double DefaultWidth,
        double MinWidth = 50,
        double Opacity = 1.0,
        bool SemiBold = false,
        string? BackgroundPath = null,
        string? DotBrushPath = null,
        bool TextSetByOwner = false);

    /// <summary>Appearance and selection behavior. The defaults are the compact Discovery look.</summary>
    public sealed record Look
    {
        public ListViewSelectionMode SelectionMode { get; init; } = ListViewSelectionMode.Extended;
        public Color? ListBackground { get; init; } = Color.FromArgb(0xFF, 0x11, 0x12, 0x14);
        public bool CompactHeader { get; init; } = true;
        public bool CompactRows { get; init; } = true;
        public double HeaderCornerRadius { get; init; }
        public double SortIconSize { get; init; } = 11;
        public double SideMargin { get; init; } = 4;
        public string CellPadding { get; init; } = "8,5";
        public int RowBorderThickness { get; init; } = 1;
    }

    private sealed class LayoutItem
    {
        public string Key { get; set; } = "";
        public double Width { get; set; }
    }
}
