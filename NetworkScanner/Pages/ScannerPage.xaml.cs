using System.ComponentModel;
using System.Threading.Tasks;
using System.IO;
using System.Linq;
using Microsoft.UI;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Data;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Documents;
using Microsoft.UI.Xaml.Input;
using Windows.Foundation;
using NetworkScanner.ViewModels;
using NetworkScanner.Models;
using NetworkScanner.Common;

namespace NetworkScanner.Pages;

public sealed partial class ScannerPage : Page
{
    public ScannerViewModel ViewModel { get; }

    private readonly StackPanel _searchInfoStrip;
    private readonly Style _darkTextBoxStyle;
    private readonly SymbolIcon _scanActionSymbol = null!;
    private ListView _resultsList = null!;
    private TextBlock _scopeSummary = null!;
    private ResizableColumnTable _table = null!;
    private ScrollViewer _tableScrollViewer = null!;
    private Border _tableCard = null!;
    private ScrollViewer? _verticalScrollViewer;
    private Canvas _scrollAnchorCanvas = null!;
    private bool _isMiddleScrolling;
    private Point _middleScrollStartPoint;
    private DispatcherTimer? _middleScrollTimer;
    private ProgressBar _scanProgressBar = null!;
    private TextBlock _portsValue = null!;
    private TextBlock _percentValue = null!;
    private TextBlock _hostsValue = null!;
    private TextBlock _openValue = null!;
    private TextBlock _timeLeftValue = null!;
    private double _middleScrollVelocityX;
    private double _middleScrollVelocityY;

    public ScannerPage()
    {
        ViewModel = ((App)Application.Current).ScannerViewModel;
        DataContext = ViewModel;

        _darkTextBoxStyle = BuildDarkTextBoxStyle();

        // Root with fixed bottom status bar
        var root = new Grid();
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // content
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // bottom status

        var content = new Grid();
        content.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });   // view title
        content.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });   // controls row
        content.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // table

        // View title at top (below app search bar)
        var viewTitleCard = Card(new Thickness(0, 0, 0, 8));
        viewTitleCard.Background = Brush(0xFF, 0x16, 0x16, 0x18);
        var titleGrid = new Grid();
        titleGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        titleGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // scope button (combined)
        titleGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // scan button
        titleGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto }); // export button

        titleGrid.Children.Add(new TextBlock
        {
            Text = "Live Scan",
            FontSize = 20,
            FontWeight = FontWeights.SemiBold,
            VerticalAlignment = VerticalAlignment.Center
        });

        _scopeSummary = new TextBlock
        {
            Opacity = 0.86,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0),
            TextTrimming = TextTrimming.CharacterEllipsis,
            MaxWidth = 260,
            Foreground = Brush(0xFF, 0xC4, 0xC8, 0xD0)
        };

        var scopeBtn = new Button
        {
            UseSystemFocusVisuals = false,
            Padding = new Thickness(10, 4, 10, 4),
            Margin = new Thickness(0, 0, 12, 0),
            VerticalAlignment = VerticalAlignment.Center,
            Content = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                Spacing = 6,
                Children =
                {
                    new SymbolIcon(Symbol.World),
                    _scopeSummary
                }
            }
        };
        scopeBtn.Resources["ButtonBackground"] = Brush(0x33, 0x3B, 0x3F, 0x47);
        scopeBtn.Resources["ButtonBackgroundPointerOver"] = Brush(0x55, 0x4E, 0x54, 0x61);
        scopeBtn.Resources["ButtonBackgroundPressed"] = Brush(0x77, 0x4E, 0x54, 0x61);
        scopeBtn.Resources["ButtonBorderBrush"] = Brush(0xFF, 0x4A, 0x4F, 0x58);
        scopeBtn.Resources["ButtonBorderBrushPointerOver"] = Brush(0xFF, 0x88, 0x90, 0x9E);
        scopeBtn.Resources["ButtonBorderBrushPressed"] = Brush(0xFF, 0x88, 0x90, 0x9E);
        scopeBtn.Resources["ButtonBorderBrushFocused"] = Brush(0x88, 0x4A, 0x8D, 0xF7);
        scopeBtn.Resources["ButtonBackgroundFocused"] = Brush(0x33, 0x4A, 0x8D, 0xF7);

        RefreshScopeSummaryText();

        var scopeFlyoutPanel = new StackPanel { Spacing = 8, Width = 360 };

        var scopeRangeLabel = new TextBlock { Text = "IP Address Range", Opacity = 0.85 };
        var scopeRangeBox = new ComboBox
        {
            HorizontalAlignment = HorizontalAlignment.Stretch,
            IsEditable = true,
            Background = Brush(0xFF, 0x11, 0x12, 0x14),
            Foreground = Brush(0xFF, 0xF2, 0xF2, 0xF4),
            RequestedTheme = ElementTheme.Dark
        };
        scopeRangeBox.Resources["ComboBoxBackground"] = Brush(0xFF, 0x11, 0x12, 0x14);
        scopeRangeBox.Resources["ComboBoxBackgroundPointerOver"] = Brush(0xFF, 0x16, 0x18, 0x1D);
        scopeRangeBox.Resources["ComboBoxBackgroundFocused"] = Brush(0xFF, 0x16, 0x18, 0x1D);
        scopeRangeBox.Resources["ComboBoxForeground"] = Brush(0xFF, 0xF2, 0xF2, 0xF4);
        scopeRangeBox.Resources["ComboBoxForegroundFocused"] = Brush(0xFF, 0xF2, 0xF2, 0xF4);
        scopeRangeBox.Resources["ComboBoxBorderBrush"] = Brush(0xFF, 0x2A, 0x2A, 0x2F);
        scopeRangeBox.Resources["ComboBoxBorderBrushFocused"] = Brush(0xFF, 0x4A, 0x8D, 0xF7);

        scopeRangeBox.ItemsSource = ViewModel.DetectedRanges;
        scopeRangeBox.SetBinding(ComboBox.TextProperty, new Binding { Path = new PropertyPath("IPRanges"), Mode = BindingMode.TwoWay, UpdateSourceTrigger = UpdateSourceTrigger.PropertyChanged });

        var scopeSubnetLabel = new TextBlock { Text = "Subnet Mask", Opacity = 0.85 };
        var scopeSubnetBox = new TextBox { Text = "255.255.255.0", Style = _darkTextBoxStyle };
        ConfigureDarkTextBox(scopeSubnetBox);

        var scopePortsLabel = new TextBlock { Text = "Ports", Opacity = 0.85 };
        var scopePortsBox = new TextBox { Style = _darkTextBoxStyle };
        ConfigureDarkTextBox(scopePortsBox);
        scopePortsBox.SetBinding(TextBox.TextProperty, new Binding { Path = new PropertyPath("Ports"), Mode = BindingMode.TwoWay, UpdateSourceTrigger = UpdateSourceTrigger.PropertyChanged });

        var scanIPv6Switch = new ToggleSwitch
        {
            Header = "Scan IPv6 Addresses",
            Margin = new Thickness(0, 4, 0, 0),
            Foreground = Brush(0xFF, 0xF2, 0xF2, 0xF4)
        };
        scanIPv6Switch.SetBinding(ToggleSwitch.IsOnProperty, new Binding { Path = new PropertyPath("ScanIPv6"), Mode = BindingMode.TwoWay });

        var showOfflineSwitch = new ToggleSwitch
        {
            Header = "Show Offline Devices",
            Margin = new Thickness(0, 4, 0, 0),
            Foreground = Brush(0xFF, 0xF2, 0xF2, 0xF4)
        };
        showOfflineSwitch.SetBinding(ToggleSwitch.IsOnProperty, new Binding { Path = new PropertyPath("ShowOffline"), Mode = BindingMode.TwoWay });

        var showCachedSwitch = new ToggleSwitch
        {
            Header = "Show Cached Devices",
            Margin = new Thickness(0, 4, 0, 4),
            Foreground = Brush(0xFF, 0xF2, 0xF2, 0xF4)
        };
        showCachedSwitch.SetBinding(ToggleSwitch.IsOnProperty, new Binding { Path = new PropertyPath("ShowCached"), Mode = BindingMode.TwoWay });

        var periodicScanSwitch = new ToggleSwitch
        {
            Header = "Periodic Rescan",
            Margin = new Thickness(0, 4, 0, 0),
            Foreground = Brush(0xFF, 0xF2, 0xF2, 0xF4)
        };
        periodicScanSwitch.SetBinding(ToggleSwitch.IsOnProperty, new Binding { Path = new PropertyPath("PeriodicScanEnabled"), Mode = BindingMode.TwoWay });

        var periodicIntervalLabel = new TextBlock { Text = "Interval", Opacity = 0.85, Margin = new Thickness(0, 4, 0, 2) };
        var periodicIntervalBox = new ComboBox
        {
            HorizontalAlignment = HorizontalAlignment.Stretch,
            Background = Brush(0xFF, 0x11, 0x12, 0x14),
            Foreground = Brush(0xFF, 0xF2, 0xF2, 0xF4),
            RequestedTheme = ElementTheme.Dark,
            Margin = new Thickness(0, 0, 0, 4)
        };
        periodicIntervalBox.Resources["ComboBoxBackground"] = Brush(0xFF, 0x11, 0x12, 0x14);
        periodicIntervalBox.Resources["ComboBoxBackgroundPointerOver"] = Brush(0xFF, 0x16, 0x18, 0x1D);
        periodicIntervalBox.Resources["ComboBoxBackgroundFocused"] = Brush(0xFF, 0x16, 0x18, 0x1D);
        periodicIntervalBox.Resources["ComboBoxForeground"] = Brush(0xFF, 0xF2, 0xF2, 0xF4);
        periodicIntervalBox.Resources["ComboBoxForegroundFocused"] = Brush(0xFF, 0xF2, 0xF2, 0xF4);
        periodicIntervalBox.Resources["ComboBoxBorderBrush"] = Brush(0xFF, 0x2A, 0x2A, 0x2F);
        periodicIntervalBox.Resources["ComboBoxBorderBrushFocused"] = Brush(0xFF, 0x4A, 0x8D, 0xF7);

        periodicIntervalBox.Items.Add(new ComboBoxItem { Content = "1 min", Tag = 1 });
        periodicIntervalBox.Items.Add(new ComboBoxItem { Content = "5 min", Tag = 5 });
        periodicIntervalBox.Items.Add(new ComboBoxItem { Content = "10 min", Tag = 10 });
        periodicIntervalBox.Items.Add(new ComboBoxItem { Content = "30 min", Tag = 30 });
        periodicIntervalBox.Items.Add(new ComboBoxItem { Content = "60 min", Tag = 60 });
        
        periodicIntervalBox.SelectedIndex = 1;
        periodicIntervalBox.SetBinding(Control.IsEnabledProperty, new Binding { Path = new PropertyPath("PeriodicScanEnabled") });
        periodicIntervalBox.SelectionChanged += (s, e) =>
        {
            if (periodicIntervalBox.SelectedItem is ComboBoxItem item && item.Tag is int mins)
            {
                ViewModel.PeriodicScanIntervalMinutes = mins;
            }
        };

        var scopeHint = new TextBlock
        {
            Text = "Tip: Scope values (IP range, ports) control what the next scan covers.",
            Opacity = 0.7,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 4, 0, 0)
        };

        var scopeActions = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Spacing = 8,
            Margin = new Thickness(0, 6, 0, 0)
        };

        var resetScopeBtn = new Button { Content = "Reset", MinWidth = 80 };
        resetScopeBtn.Click += (_, _) =>
        {
            scopeRangeBox.Text = "192.168.1.0/24";
            scopeSubnetBox.Text = "255.255.255.0";
            scopePortsBox.Text = "80";
            scanIPv6Switch.IsOn = false;
            showOfflineSwitch.IsOn = true;
            showCachedSwitch.IsOn = true;
            periodicScanSwitch.IsOn = false;
            periodicIntervalBox.SelectedIndex = 1;
            RefreshScopeSummaryText();
            ViewModel.RefreshScopeFilters();
        };

        var applyScopeBtn = new Button { Content = "Apply", MinWidth = 80 };
        applyScopeBtn.Click += (_, _) =>
        {
            RefreshScopeSummaryText();
            ViewModel.RefreshScopeFilters();
            if (scopeBtn.Flyout is Flyout f)
            {
                f.Hide();
            }

            if (ViewModel.PeriodicScanEnabled && !ViewModel.IsScanning && ViewModel.ScanState == ScanLifecycleState.Idle)
            {
                ViewModel.StartStopScanCommand.Execute(null);
            }
        };

        scopeActions.Children.Add(resetScopeBtn);
        scopeActions.Children.Add(applyScopeBtn);

        scopeFlyoutPanel.Children.Add(scopeRangeLabel);
        scopeFlyoutPanel.Children.Add(scopeRangeBox);
        scopeFlyoutPanel.Children.Add(scopeSubnetLabel);
        scopeFlyoutPanel.Children.Add(scopeSubnetBox);
        scopeFlyoutPanel.Children.Add(scopePortsLabel);
        scopeFlyoutPanel.Children.Add(scopePortsBox);
        scopeFlyoutPanel.Children.Add(scanIPv6Switch);
        scopeFlyoutPanel.Children.Add(showOfflineSwitch);
        scopeFlyoutPanel.Children.Add(showCachedSwitch);
        scopeFlyoutPanel.Children.Add(periodicScanSwitch);
        scopeFlyoutPanel.Children.Add(periodicIntervalLabel);
        scopeFlyoutPanel.Children.Add(periodicIntervalBox);
        scopeFlyoutPanel.Children.Add(scopeHint);
        scopeFlyoutPanel.Children.Add(scopeActions);

        scopeBtn.Flyout = new Flyout
        {
            Content = new Border
            {
                Padding = new Thickness(10),
                Background = Brush(0xFF, 0x15, 0x15, 0x17),
                BorderBrush = Brush(0xFF, 0x2A, 0x2A, 0x2F),
                BorderThickness = new Thickness(1),
                DataContext = ViewModel,
                RequestedTheme = ElementTheme.Dark,
                Child = scopeFlyoutPanel
            }
        };
        Grid.SetColumn(scopeBtn, 1);
        titleGrid.Children.Add(scopeBtn);

        _scanActionSymbol = new SymbolIcon(Symbol.Play) { Margin = new Thickness(0, 0, 6, 0) };
        var scanBtnLabel = new TextBlock { VerticalAlignment = VerticalAlignment.Center };
        scanBtnLabel.SetBinding(TextBlock.TextProperty, new Binding { Path = new PropertyPath("ScanButtonText") });
        var scanBtnContent = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 0,
            Children = { _scanActionSymbol, scanBtnLabel }
        };

        var scanBtnTop = new Button
        {
            MinWidth = 100,
            Content = scanBtnContent,
            Margin = new Thickness(0, 0, 8, 0),
            UseSystemFocusVisuals = false
        };
        scanBtnTop.Resources["ButtonBorderBrushFocused"] = Brush(0x88, 0x4A, 0x8D, 0xF7);
        scanBtnTop.Resources["ButtonBackgroundFocused"] = Brush(0x33, 0x4A, 0x8D, 0xF7);
        scanBtnTop.SetBinding(Button.CommandProperty, new Binding { Path = new PropertyPath("StartStopScanCommand") });
        Grid.SetColumn(scanBtnTop, 2);
        titleGrid.Children.Add(scanBtnTop);

        var exportBtnContent = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 0,
            Children =
            {
                new SymbolIcon(Symbol.Save) { Margin = new Thickness(0, 0, 6, 0) },
                new TextBlock { Text = "Export", VerticalAlignment = VerticalAlignment.Center }
            }
        };

        var exportBtn = new Button
        {
            MinWidth = 90,
            Content = exportBtnContent,
            UseSystemFocusVisuals = false
        };
        exportBtn.Resources["ButtonBorderBrushFocused"] = Brush(0x88, 0x4A, 0x8D, 0xF7);
        exportBtn.Resources["ButtonBackgroundFocused"] = Brush(0x33, 0x4A, 0x8D, 0xF7);
        exportBtn.SetBinding(Button.CommandProperty, new Binding { Path = new PropertyPath("ExportCommand") });
        Grid.SetColumn(exportBtn, 3);
        titleGrid.Children.Add(exportBtn);

        viewTitleCard.Child = titleGrid;
        Grid.SetRow(viewTitleCard, 0);
        content.Children.Add(viewTitleCard);

        // Controls row kept for rollback/testing (hidden for scope-flyout experiment)
        var controlsCard = Card(new Thickness(0, 0, 0, 8));
        controlsCard.Background = Brush(0xFF, 0x16, 0x16, 0x18);
        controlsCard.Visibility = Visibility.Collapsed;
        var controlsGrid = new Grid();
        controlsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        controlsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
        controlsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(220) });
        controlsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
        controlsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(220) });
        controlsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
        controlsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var ipRangeStack = new StackPanel { Spacing = 4 };
        ipRangeStack.Children.Add(new TextBlock { Text = "IP Address Range", Opacity = 0.85 });
        var ipRangeBox = new TextBox { Style = _darkTextBoxStyle };
        ConfigureDarkTextBox(ipRangeBox);
        ipRangeBox.SetBinding(TextBox.TextProperty, new Binding { Path = new PropertyPath("IPRanges"), Mode = BindingMode.TwoWay });
        ipRangeStack.Children.Add(ipRangeBox);
        Grid.SetColumn(ipRangeStack, 0);
        controlsGrid.Children.Add(ipRangeStack);

        var subnetStack = new StackPanel { Spacing = 4 };
        subnetStack.Children.Add(new TextBlock { Text = "Subnet Mask", Opacity = 0.85 });
        var subnetMaskBox = new TextBox { Text = "255.255.255.0", Style = _darkTextBoxStyle };
        ConfigureDarkTextBox(subnetMaskBox);
        subnetStack.Children.Add(subnetMaskBox);
        Grid.SetColumn(subnetStack, 2);
        controlsGrid.Children.Add(subnetStack);

        var portsStack = new StackPanel { Spacing = 4 };
        portsStack.Children.Add(new TextBlock { Text = "Ports", Opacity = 0.85 });
        var portsBox = new TextBox { Style = _darkTextBoxStyle };
        ConfigureDarkTextBox(portsBox);
        portsBox.SetBinding(TextBox.TextProperty, new Binding { Path = new PropertyPath("Ports"), Mode = BindingMode.TwoWay, UpdateSourceTrigger = UpdateSourceTrigger.PropertyChanged });
        portsStack.Children.Add(portsBox);
        Grid.SetColumn(portsStack, 4);
        controlsGrid.Children.Add(portsStack);

        var scanBtn = new Button { MinWidth = 90, VerticalAlignment = VerticalAlignment.Bottom };
        scanBtn.SetBinding(Button.ContentProperty, new Binding { Path = new PropertyPath("ScanButtonText") });
        scanBtn.SetBinding(Button.CommandProperty, new Binding { Path = new PropertyPath("StartStopScanCommand") });
        Grid.SetColumn(scanBtn, 6);
        controlsGrid.Children.Add(scanBtn);

        controlsCard.Child = controlsGrid;
        Grid.SetRow(controlsCard, 1);
        content.Children.Add(controlsCard);

        // Search info strip row (status + next/prev) shown only when searching
        _searchInfoStrip = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            Visibility = Visibility.Collapsed,
            Margin = new Thickness(0, 0, 0, 8)
        };

        var prev = new Button { Content = "Prev" };
        prev.SetBinding(Button.CommandProperty, new Binding { Path = new PropertyPath("FindPreviousCommand") });
        _searchInfoStrip.Children.Add(prev);

        var next = new Button { Content = "Next" };
        next.SetBinding(Button.CommandProperty, new Binding { Path = new PropertyPath("FindNextCommand") });
        _searchInfoStrip.Children.Add(next);

        var searchStatus = new TextBlock
        {
            Opacity = 0.85,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(8, 0, 0, 0)
        };
        searchStatus.SetBinding(TextBlock.TextProperty, new Binding { Path = new PropertyPath("SearchStatusText") });
        _searchInfoStrip.Children.Add(searchStatus);

        // Inline search info now lives in the global top bar; no separate strip in this view.

        // Guaranteed table-like view with header row + columns (no third-party dependency)
        _tableCard = Card(new Thickness(0, 0, 0, 0));
        _tableCard.Background = Brush(0xFF, 0x13, 0x14, 0x17);
        _table = new ResizableColumnTable(
            LiveScanColumns(),
            "column-layout-winui.json",
            ViewModel.Results,
            bindSearchHighlight: true,
            look: new ResizableColumnTable.Look
            {
                SelectionMode = ListViewSelectionMode.Single,
                ListBackground = null,
                CompactHeader = false,
                CompactRows = false,
                HeaderCornerRadius = 6,
                SortIconSize = 12,
                SideMargin = 6,
                CellPadding = "6,0",
                RowBorderThickness = 0
            });
        _table.ColumnSortRequested += key =>
        {
            ViewModel.SortBy(key);
            UpdateSortHeaderIndicators();
        };
        _resultsList = _table.ListView;
        _resultsList.IsTabStop = true;
        _resultsList.ContainerContentChanging += OnResultContainerContentChanging;
        _resultsList.SetBinding(ListView.SelectedItemProperty, new Binding { Path = new PropertyPath("SelectedResult"), Mode = BindingMode.TwoWay });
        _tableScrollViewer = _table.Root;
        _tableCard.Child = _tableScrollViewer;

        // Setup middle-click scrolling
        _tableCard.AddHandler(UIElement.PointerPressedEvent, new PointerEventHandler(OnTablePointerPressed), true);
        _tableCard.AddHandler(UIElement.PointerMovedEvent, new PointerEventHandler(OnTablePointerMoved), true);
        _tableCard.AddHandler(UIElement.PointerReleasedEvent, new PointerEventHandler(OnTablePointerReleased), true);

        // Table must be in the star-sized row so ListView gets constrained height and can scroll.
        Grid.SetRow(_tableCard, 2);
        content.Children.Add(_tableCard);

        Grid.SetRow(content, 0);
        root.Children.Add(content);

        // Scroll anchor overlay Canvas
        _scrollAnchorCanvas = new Canvas
        {
            HorizontalAlignment = HorizontalAlignment.Left,
            VerticalAlignment = VerticalAlignment.Top,
            Width = 32,
            Height = 32,
            Visibility = Visibility.Collapsed,
            IsHitTestVisible = false
        };
        var outerCircle = new Microsoft.UI.Xaml.Shapes.Ellipse
        {
            Width = 32,
            Height = 32,
            Fill = Brush(0xCC, 0x1E, 0x20, 0x24),
            Stroke = Brush(0xFF, 0x4A, 0x8D, 0xF7),
            StrokeThickness = 2
        };
        var innerCircle = new Microsoft.UI.Xaml.Shapes.Ellipse
        {
            Width = 8,
            Height = 8,
            Margin = new Thickness(12),
            Fill = Brush(0xFF, 0x4A, 0x8D, 0xF7)
        };
        _scrollAnchorCanvas.Children.Add(outerCircle);
        _scrollAnchorCanvas.Children.Add(innerCircle);
        Grid.SetRowSpan(_scrollAnchorCanvas, 2);
        root.Children.Add(_scrollAnchorCanvas);

        // Bottom-anchored status bar
        var footer = Card(new Thickness(0, 8, 0, 0));
        footer.Background = Brush(0xFF, 0x12, 0x13, 0x16);
        var footerGrid = new Grid();
        footerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        footerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var statusText = new TextBlock { VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
        statusText.SetBinding(TextBlock.TextProperty, new Binding { Path = new PropertyPath("StatusText") });
        Typography.SetNumeralAlignment(statusText, FontNumeralAlignment.Tabular);
        Grid.SetColumn(statusText, 0);
        footerGrid.Children.Add(statusText);

        if (!IsRunningAsAdmin())
        {
            var adminStack = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, VerticalAlignment = VerticalAlignment.Center };
            
            var warningText = new TextBlock 
            { 
                Text = "⚠️ Standard User (Limited performance)", 
                Foreground = new SolidColorBrush(Windows.UI.Color.FromArgb(0xFF, 0xFF, 0xB3, 0x00)),
                FontSize = 12,
                VerticalAlignment = VerticalAlignment.Center
            };
            adminStack.Children.Add(warningText);

            var restartBtn = new Button 
            { 
                Content = "Restart as Admin", 
                FontSize = 11,
                Padding = new Thickness(8, 2, 8, 2),
                Background = new SolidColorBrush(Windows.UI.Color.FromArgb(0, 0, 0, 0)),
                BorderBrush = Brush(0xFF, 0x2A, 0x2A, 0x2F),
                BorderThickness = new Thickness(1),
                VerticalAlignment = VerticalAlignment.Center
            };
            restartBtn.Click += (s, e) => RestartAsAdmin();
            adminStack.Children.Add(restartBtn);

            Grid.SetColumn(adminStack, 1);
            footerGrid.Children.Add(adminStack);
        }

        // Moves while a scan runs: a marquee until the port count is known, then the share done.
        _scanProgressBar = new ProgressBar { Maximum = 100, Margin = new Thickness(0, 0, 0, 8) };
        var footerStack = new StackPanel();
        footerStack.Children.Add(_scanProgressBar);
        footerStack.Children.Add(footerGrid);
        footerStack.Children.Add(BuildStatusColumns());
        UpdateScanProgressBar();

        footer.Child = footerStack;
        Grid.SetRow(footer, 1);
        root.Children.Add(footer);

        Content = root;

        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private void RefreshScopeSummaryText()
    {
        var range = string.IsNullOrWhiteSpace(ViewModel.IPRanges) ? "-" : ViewModel.IPRanges.Trim();
        var ports = string.IsNullOrWhiteSpace(ViewModel.Ports) ? "-" : ViewModel.Ports.Trim();
        _scopeSummary.Text = $"Scope: {range} • {ports}";
    }

    private void UpdateScanProgressBar()
    {
        _scanProgressBar.Visibility = ViewModel.IsScanning ? Visibility.Visible : Visibility.Collapsed;
        var progress = ViewModel.ScanProgress;
        _scanProgressBar.IsIndeterminate = ViewModel.IsScanning && progress?.Percent is null or >= 100;
        _scanProgressBar.Value = progress?.Percent ?? 0;

        _portsValue.Text = progress?.PortsText ?? "-";
        _percentValue.Text = progress?.PercentText ?? "-";
        _hostsValue.Text = progress?.HostsText ?? "-";
        _openValue.Text = progress?.OpenPorts.ToString() ?? "-";
        _timeLeftValue.Text = progress?.TimeLeftText ?? "-";
    }

    /// <summary>
    /// The status figures, each in a column of fixed width so that nothing shifts as they change.
    /// </summary>
    private Grid BuildStatusColumns()
    {
        var grid = new Grid { Margin = new Thickness(0, 8, 0, 0), ColumnSpacing = 16 };

        TextBlock Column(string header, double width)
        {
            var value = new TextBlock { Text = "-", TextTrimming = TextTrimming.CharacterEllipsis };
            Typography.SetNumeralAlignment(value, FontNumeralAlignment.Tabular);

            var cell = new StackPanel();
            cell.Children.Add(new TextBlock { Text = header, FontSize = 11, Foreground = Brush(0xFF, 0x8B, 0x8F, 0x98) });
            cell.Children.Add(value);
            Grid.SetColumn(cell, grid.ColumnDefinitions.Count);
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(width) });
            grid.Children.Add(cell);
            return value;
        }

        TextBlock Count(string header, string property)
        {
            var value = Column(header, 56);
            value.SetBinding(TextBlock.TextProperty, new Binding { Path = new PropertyPath(property) });
            return value;
        }

        Count("Live", nameof(ScannerViewModel.LiveCount));
        Count("Cached", nameof(ScannerViewModel.CachedCount));
        Count("Total", nameof(ScannerViewModel.TotalCount));
        _portsValue = Column("Ports tried", 170);
        _percentValue = Column("Done", 56);
        _hostsValue = Column("Hosts done", 80);
        _openValue = Column("Open ports", 76);
        _timeLeftValue = Column("Time left", 100);
        return grid;
    }

    private static Border Card(Thickness margin)
    {
        return new Border
        {
            Padding = new Thickness(10),
            Margin = margin,
            CornerRadius = new CornerRadius(10),
            BorderThickness = new Thickness(1),
            BorderBrush = Brush(0xFF, 0x2A, 0x2A, 0x2F),
            Background = Brush(0xFF, 0x15, 0x15, 0x17)
        };
    }

    private static Style BuildDarkTextBoxStyle()
    {
        var style = new Style(typeof(TextBox));
        style.Setters.Add(new Setter(Control.BackgroundProperty, Brush(0xFF, 0x11, 0x12, 0x14)));
        style.Setters.Add(new Setter(Control.BorderBrushProperty, Brush(0xFF, 0x2A, 0x2A, 0x2F)));
        style.Setters.Add(new Setter(Control.ForegroundProperty, Brush(0xFF, 0xF2, 0xF2, 0xF4)));
        style.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(0)));
        style.Setters.Add(new Setter(Control.BorderBrushProperty, Brush(0x00, 0x00, 0x00, 0x00)));
        style.Setters.Add(new Setter(FrameworkElement.MarginProperty, new Thickness(0)));
        style.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(0)));
        return style;
    }

    private static void ConfigureDarkTextBox(TextBox tb)
    {
        var bgNormal = Brush(0xFF, 0x11, 0x12, 0x14);
        var bgFocus = Brush(0xFF, 0x16, 0x18, 0x1D);
        var borderNormal = Brush(0xFF, 0x2A, 0x2A, 0x2F);
        var borderFocus = Brush(0xFF, 0x4A, 0x8D, 0xF7);
        var fg = Brush(0xFF, 0xF2, 0xF2, 0xF4);
        var sel = Brush(0x66, 0x4A, 0x8D, 0xF7);

        tb.RequestedTheme = ElementTheme.Dark;

        // Force TextBox template state brushes to dark to avoid white edit-state regressions.
        tb.Resources["TextControlBackground"] = bgNormal;
        tb.Resources["TextControlBackgroundPointerOver"] = bgFocus;
        tb.Resources["TextControlBackgroundFocused"] = bgFocus;
        tb.Resources["TextControlForeground"] = fg;
        tb.Resources["TextControlForegroundFocused"] = fg;
        tb.Resources["TextControlBorderBrush"] = borderNormal;
        tb.Resources["TextControlBorderBrushFocused"] = borderFocus;
        tb.Resources["TextControlPlaceholderForeground"] = Brush(0xFF, 0x9A, 0x9B, 0xA0);

        tb.Background = bgNormal;
        tb.BorderBrush = borderNormal;
        tb.Foreground = fg;
        tb.SelectionHighlightColor = sel;

        tb.GotFocus += (_, _) =>
        {
            tb.Background = bgFocus;
            tb.BorderBrush = borderFocus;
            tb.Foreground = fg;
        };

        tb.LostFocus += (_, _) =>
        {
            tb.Background = bgNormal;
            tb.BorderBrush = borderNormal;
            tb.Foreground = fg;
        };

        // Re-apply after text updates to avoid platform default edit brush flashes.
        tb.TextChanging += (_, _) =>
        {
            tb.Foreground = fg;
            tb.Background = tb.FocusState == FocusState.Unfocused ? bgNormal : bgFocus;
            tb.BorderBrush = tb.FocusState == FocusState.Unfocused ? borderNormal : borderFocus;
        };
    }

    private static SolidColorBrush Brush(byte a, byte r, byte g, byte b)
        => new(ColorHelper.FromArgb(a, r, g, b));

    private static ResizableColumnTable.ColumnDef[] LiveScanColumns()
    {
        static ResizableColumnTable.ColumnDef Text(string key, string header, string path, double width, double opacity = 0.94) =>
            new(key, header, path, width, 80, opacity,
                BackgroundPath: key + "CellBrush", TextSetByOwner: true);

        return new[]
        {
            Text("Hostname", "Device", "Hostname", 170, 0.96),
            Text("IPAddress", "IP Address", "IPAddress", 130),
            Text("MACAddress", "MAC Address", "MACAddress", 170),
            new ResizableColumnTable.ColumnDef("StateLabel", "Status", "StateLabel", 90, 80,
                BackgroundPath: "StatusCellBrush", DotBrushPath: "StateBrush"),
            Text("FirstSeen", "First Seen", "FirstSeenText", 150),
            Text("LastSeen", "Last Seen", "LastSeenText", 150),
            Text("Vendor", "Manufacturer", "Vendor", 170),
            Text("OpenPorts", "Open Ports", "OpenPorts", 130),
            Text("CustomName", "Custom Name", "CustomName", 150),
            Text("IPv6Address", "IPv6 Address", "IPv6Address", 220)
        };
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        ViewModel.PropertyChanged += ViewModel_PropertyChanged;
        // The cell text is written by code, not bound, so rewrite it when row values change.
        ViewModel.RowsRefreshed += RefreshRealizedSearchHighlights;
        ViewModel.SaveFileRequested += ViewModel_SaveFileRequested;
        SyncFindPanel();
        UpdateSortHeaderIndicators();
        UpdateScanActionVisual();

        // Prevent bright initial focus ring on toolbar actions in dark mode.
        Focus(FocusState.Programmatic);
    }

    private void OnResultContainerContentChanging(ListViewBase sender, ContainerContentChangingEventArgs args)
    {
        if (args.Item is not ScanResultRow row) return;
        if (args.ItemContainer is not ListViewItem container) return;

        var rootBorder = container.ContentTemplateRoot as Border
            ?? FindDescendant<Border>(container);
        if (rootBorder is not null)
        {
            ApplyTextMatchHighlight(rootBorder, row);
        }

        if (container.ContextFlyout == null)
        {
            var menu = new MenuFlyout();
            menu.Opening += (s, e) =>
            {
                if (s is MenuFlyout menuFlyout)
                {
                    if (container.Content is ScanResultRow clickedRow)
                    {
                        BuildDynamicMenu(menuFlyout, clickedRow);
                    }
                    else if (container.DataContext is ScanResultRow dcRow)
                    {
                        BuildDynamicMenu(menuFlyout, dcRow);
                    }
                }
            };
            container.ContextFlyout = menu;
            container.DoubleTapped += (_, _) =>
            {
                if (container.DataContext is ScanResultRow r)
                    ((MainWindow)((App)Application.Current).MainWindow!).NavigateToDeepInfo(r);
            };
        }
    }

    private void RefreshRealizedSearchHighlights()
    {
        if (_resultsList is null) return;

        foreach (var item in _resultsList.Items)
        {
            if (item is not ScanResultRow row) continue;
            if (_resultsList.ContainerFromItem(item) is not ListViewItem container) continue;

            var rootBorder = container.ContentTemplateRoot as Border
                ?? FindDescendant<Border>(container);
            if (rootBorder is null) continue;

            ApplyTextMatchHighlight(rootBorder, row);
        }
    }

    private void ApplyTextMatchHighlight(FrameworkElement root, ScanResultRow row)
    {
        var query = row.IsSearchMatch ? row.SearchQuery : null;
        var strong = row.IsCurrentSearchHit;

        HighlightTextByTag(root, "Hostname", row.Hostname, query, strong);
        HighlightTextByTag(root, "IPAddress", row.IPAddress, query, strong);
        HighlightTextByTag(root, "MACAddress", row.MACAddress, query, strong);
        HighlightTextByTag(root, "FirstSeen", row.FirstSeenText, query, strong);
        HighlightTextByTag(root, "LastSeen", row.LastSeenText, query, strong);
        HighlightTextByTag(root, "Vendor", row.Vendor, query, strong);
        HighlightTextByTag(root, "OpenPorts", row.OpenPorts ?? string.Empty, query, strong);
        HighlightTextByTag(root, "CustomName", row.CustomName ?? string.Empty, query, strong);
        HighlightTextByTag(root, "IPv6Address", row.IPv6Address ?? string.Empty, query, strong);
    }

    private static void HighlightTextByTag(FrameworkElement root, string tag, string fullText, string? query, bool strong)
    {
        var tb = FindTaggedTextBlock(root, tag);
        if (tb is null) return;

        HighlightTextBlock.ApplyHighlight(tb, fullText, query, strong);
    }

    private static TextBlock? FindTaggedTextBlock(DependencyObject root, string tag)
    {
        if (root is TextBlock tb && string.Equals(tb.Tag as string, tag, StringComparison.Ordinal))
        {
            return tb;
        }

        var count = VisualTreeHelper.GetChildrenCount(root);
        for (var i = 0; i < count; i++)
        {
            var result = FindTaggedTextBlock(VisualTreeHelper.GetChild(root, i), tag);
            if (result is not null)
            {
                return result;
            }
        }

        return null;
    }

    private void ScrollToSelectedResult()
    {
        if (_resultsList is null || ViewModel.SelectedResult is null) return;

        var target = ViewModel.SelectedResult;
        var targetIndex = ViewModel.Results.IndexOf(target);
        if (targetIndex < 0) return;

        // Keep Enter key behavior stable: do not steal focus from the search box.
        _resultsList.SelectedIndex = targetIndex;
        _resultsList.SelectedItem = target;

        // Single deferred pass with Default alignment: only scroll when needed.
        _resultsList.DispatcherQueue.TryEnqueue(() =>
        {
            _resultsList.UpdateLayout();
            _resultsList.ScrollIntoView(_resultsList.Items[targetIndex], ScrollIntoViewAlignment.Default);
        });
    }

    private static T? FindDescendant<T>(DependencyObject root) where T : DependencyObject
    {
        if (root is T match)
        {
            return match;
        }

        var count = VisualTreeHelper.GetChildrenCount(root);
        for (var i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            var hit = FindDescendant<T>(child);
            if (hit is not null)
            {
                return hit;
            }
        }

        return null;
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        ViewModel.PropertyChanged -= ViewModel_PropertyChanged;
        ViewModel.RowsRefreshed -= RefreshRealizedSearchHighlights;
        ViewModel.SaveFileRequested -= ViewModel_SaveFileRequested;
        if (_middleScrollTimer != null)
        {
            _middleScrollTimer.Stop();
            _middleScrollTimer = null;
        }
    }

    private void ViewModel_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(ScannerViewModel.ShowFindPanel) or nameof(ScannerViewModel.IsSearching) or nameof(ScannerViewModel.SearchText))
        {
            SyncFindPanel();
        }

        // Scope summary is composed from range + ports
        if (e.PropertyName is nameof(ScannerViewModel.IPRanges) or nameof(ScannerViewModel.Ports))
        {
            RefreshScopeSummaryText();
        }

        if (e.PropertyName is nameof(ScannerViewModel.CurrentSortColumn) or nameof(ScannerViewModel.IsSortAscending))
        {
            UpdateSortHeaderIndicators();
        }

        if (e.PropertyName is nameof(ScannerViewModel.ScanButtonText) or nameof(ScannerViewModel.IsScanning))
        {
            UpdateScanActionVisual();
        }

        if (e.PropertyName is nameof(ScannerViewModel.IsScanning) or nameof(ScannerViewModel.ScanProgress))
        {
            UpdateScanProgressBar();
        }

        if (e.PropertyName == nameof(ScannerViewModel.SearchHighlightVersion))
        {
            RefreshRealizedSearchHighlights();
        }

        if (e.PropertyName == nameof(ScannerViewModel.SearchNavigationVersion))
        {
            ScrollToSelectedResult();
            RefreshRealizedSearchHighlights();
        }
    }

    private void SyncFindPanel()
    {
        var show = ViewModel.IsSearching || !string.IsNullOrWhiteSpace(ViewModel.SearchText);
        _searchInfoStrip.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
    }

    private void UpdateScanActionVisual()
    {
        if (_scanActionSymbol is null) return;

        if (ViewModel.IsScanning || string.Equals(ViewModel.ScanButtonText, "Stop", StringComparison.OrdinalIgnoreCase))
        {
            _scanActionSymbol.Symbol = Symbol.Stop;
        }
        else
        {
            _scanActionSymbol.Symbol = Symbol.Play;
        }
    }

    private void UpdateSortHeaderIndicators() =>
        _table.SetSortState(ViewModel.CurrentSortColumn, ViewModel.IsSortAscending);

    private static bool IsRunningAsAdmin()
    {
        try
        {
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            var principal = new System.Security.Principal.WindowsPrincipal(identity);
            return principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    private static void RestartAsAdmin()
    {
        var exePath = System.Diagnostics.Process.GetCurrentProcess().MainModule?.FileName;
        if (string.IsNullOrEmpty(exePath)) return;

        var psi = new System.Diagnostics.ProcessStartInfo
        {
            FileName = exePath,
            UseShellExecute = true,
            Verb = "runas"
        };

        try
        {
            System.Diagnostics.Process.Start(psi);
            Microsoft.UI.Xaml.Application.Current.Exit();
        }
        catch {}
    }

    private static void OpenUrl(string url)
    {
        try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url) { UseShellExecute = true }); }
        catch { }
    }

    private static void OpenRdp(string ip)
    {
        try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("mstsc", $"/v:{ip}") { UseShellExecute = true }); }
        catch { }
    }

    private static void OpenShell(string? protocol, string ip, int port)
    {
        try
        {
            string cmd = protocol switch
            {
                "ssh" => $"ssh {ip}",
                _     => port > 0 ? $"# {ip}:{port}" : $"# {ip}",
            };

            if (TryLaunch("wt.exe", $"new-tab -- powershell -NoExit -Command \"{cmd}\"")) return;
            if (TryLaunch("powershell.exe", $"-NoExit -Command \"{cmd}\"")) return;
            TryLaunch("cmd.exe", $"/k echo {cmd}");
        }
        catch { }
    }

    private static bool TryLaunch(string exe, string args)
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(exe, args) { UseShellExecute = true });
            return true;
        }
        catch { return false; }
    }

    private static void AddCopyItem(MenuFlyoutSubItem parent, string label, string? value)
    {
        var item = new MenuFlyoutItem
        {
            Text = label,
            IsEnabled = !string.IsNullOrEmpty(value)
        };
        item.Click += (_, _) =>
        {
            try
            {
                var package = new Windows.ApplicationModel.DataTransfer.DataPackage();
                package.SetText(value ?? "");
                Windows.ApplicationModel.DataTransfer.Clipboard.SetContent(package);
                Windows.ApplicationModel.DataTransfer.Clipboard.Flush();
            }
            catch { }
        };
        parent.Items.Add(item);
    }

    private static List<int> ParseOpenPorts(string portsText)
    {
        if (string.IsNullOrWhiteSpace(portsText))
            return new List<int>();

        return portsText
            .Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(x => int.TryParse(x.Trim(), out var p) ? p : -1)
            .Where(p => p is >= 1 and <= 65535)
            .Distinct()
            .OrderBy(p => p)
            .ToList();
    }

    private void BuildDynamicMenu(MenuFlyout menu, ScanResultRow row)
    {
        menu.Items.Clear();

        var deepInfo = new MenuFlyoutItem { Text = "Open Deep Info" };
        deepInfo.Click += (_, _) =>
            ((MainWindow)((App)Application.Current).MainWindow!).NavigateToDeepInfo(row);
        menu.Items.Add(deepInfo);
        menu.Items.Add(new MenuFlyoutSeparator());

        // 1. Copy submenu
        var copy = new MenuFlyoutSubItem { Text = "Copy" };
        AddCopyItem(copy, "IP Address", row.IPAddress);
        AddCopyItem(copy, "Hostname", row.Hostname);
        AddCopyItem(copy, "MAC Address", row.MACAddress);
        AddCopyItem(copy, "Vendor", row.Vendor);
        AddCopyItem(copy, "Open Ports", row.OpenPorts);
        AddCopyItem(copy, "IPv6 Address", row.IPv6Address);
        menu.Items.Add(copy);

        // Parse open ports
        var ports = ParseOpenPorts(row.OpenPorts);

        // 2. Browse submenu
        if (ports.Count > 0)
        {
            var browse = new MenuFlyoutSubItem { Text = "Browse" };
            foreach (var port in ports)
            {
                var scheme = port is 443 or 8443 or 9443 ? "https" : "http";
                var url = $"{scheme}://{row.IPAddress}:{port}";
                var item = new MenuFlyoutItem { Text = $":{port}  ({scheme})", Tag = url };
                item.Click += (s, e) =>
                {
                    if (s is MenuFlyoutItem mfi && mfi.Tag is string destUrl)
                    {
                        OpenUrl(destUrl);
                    }
                };
                browse.Items.Add(item);
            }
            menu.Items.Add(browse);
        }

        // 3. Shell submenu
        if (ports.Count > 0 || !string.IsNullOrEmpty(row.IPAddress))
        {
            var shell = new MenuFlyoutSubItem { Text = "Shell" };

            // SSH (port 22)
            if (ports.Contains(22))
            {
                var ssh = new MenuFlyoutItem { Text = $"SSH  ({row.IPAddress}:22)" };
                ssh.Click += (_, _) => PromptSshUsernameAndLaunch(row.IPAddress);
                shell.Items.Add(ssh);
            }

            // RDP (port 3389)
            if (ports.Contains(3389))
            {
                var rdp = new MenuFlyoutItem { Text = $"RDP  ({row.IPAddress}:3389)" };
                rdp.Click += (_, _) => OpenRdp(row.IPAddress);
                shell.Items.Add(rdp);
            }

            // Other ports
            var otherPorts = ports.Where(p => p is not 22 and not 3389).ToList();
            if (otherPorts.Count > 0 && shell.Items.Count > 0)
            {
                shell.Items.Add(new MenuFlyoutSeparator());
            }

            foreach (var port in otherPorts)
            {
                var p = port;
                var item = new MenuFlyoutItem { Text = $":{p}  ({row.IPAddress}:{p})" };
                item.Click += (_, _) => OpenShell(null, row.IPAddress, p);
                shell.Items.Add(item);
            }

            // Bare terminal if no entries
            if (shell.Items.Count == 0)
            {
                var bare = new MenuFlyoutItem { Text = $"Terminal → {row.IPAddress}" };
                bare.Click += (_, _) => OpenShell(null, row.IPAddress, 0);
                shell.Items.Add(bare);
            }

            menu.Items.Add(shell);
        }
    }

    private async Task ViewModel_SaveFileRequested(object sender, SaveFileEventArgs e)
    {
        try
        {
            var savePicker = new Windows.Storage.Pickers.FileSavePicker();

            var app = (App)Application.Current;
            var mainWindow = app.MainWindow;
            if (mainWindow != null)
            {
                var hWnd = WinRT.Interop.WindowNative.GetWindowHandle(mainWindow);
                WinRT.Interop.InitializeWithWindow.Initialize(savePicker, hWnd);
            }

            savePicker.SuggestedStartLocation = Windows.Storage.Pickers.PickerLocationId.DocumentsLibrary;
            savePicker.FileTypeChoices.Add("CSV Files", new List<string>() { ".csv" });
            savePicker.SuggestedFileName = e.DefaultFileName;

            var file = await savePicker.PickSaveFileAsync();
            if (file != null)
            {
                await Windows.Storage.FileIO.WriteTextAsync(file, e.Content);
                e.ResultFilePath = file.Path;
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Error exporting file: {ex.Message}");
        }
    }

    private async void PromptSshUsernameAndLaunch(string ip)
    {
        try
        {
            var textBox = new TextBox
            {
                PlaceholderText = "e.g. root or admin",
                Width = 240,
                HorizontalAlignment = HorizontalAlignment.Stretch
            };

            var dialog = new ContentDialog
            {
                Title = "Enter SSH Username",
                Content = new StackPanel
                {
                    Spacing = 8,
                    Children =
                    {
                        new TextBlock { Text = $"Connect to {ip} via SSH. Please enter the SSH username:" },
                        textBox
                    }
                },
                PrimaryButtonText = "Connect",
                CloseButtonText = "Cancel",
                DefaultButton = ContentDialogButton.Primary,
                XamlRoot = this.XamlRoot
            };

            dialog.Resources["ContentDialogBackground"] = Brush(0xFF, 0x1A, 0x1B, 0x1E);
            dialog.Resources["ContentDialogBorderBrush"] = Brush(0xFF, 0x2A, 0x2A, 0x2F);

            var result = await dialog.ShowAsync();
            if (result == ContentDialogResult.Primary)
            {
                var username = textBox.Text.Trim();
                var cmd = string.IsNullOrEmpty(username) ? $"ssh {ip}" : $"ssh {username}@{ip}";
                
                if (TryLaunch("wt.exe", $"new-tab -- powershell -NoExit -Command \"{cmd}\"")) return;
                if (TryLaunch("powershell.exe", $"-NoExit -Command \"{cmd}\"")) return;
                TryLaunch("cmd.exe", $"/k echo {cmd}");
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Error showing SSH dialog: {ex.Message}");
            OpenShell("ssh", ip, 22);
        }
    }

    private ScrollViewer? FindScrollViewer(DependencyObject parent)
    {
        if (parent is ScrollViewer sv) return sv;
        int count = VisualTreeHelper.GetChildrenCount(parent);
        for (int i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(parent, i);
            var result = FindScrollViewer(child);
            if (result != null) return result;
        }
        return null;
    }

    private void OnTablePointerPressed(object sender, PointerRoutedEventArgs e)
    {
        var ptrPoint = e.GetCurrentPoint(_tableCard);
        if (ptrPoint.Properties.IsMiddleButtonPressed)
        {
            _isMiddleScrolling = true;
            _middleScrollStartPoint = ptrPoint.Position;
            _middleScrollVelocityX = 0;
            _middleScrollVelocityY = 0;

            // Show visual anchor under cursor
            var rootPos = e.GetCurrentPoint(Content as UIElement).Position;
            Canvas.SetLeft(_scrollAnchorCanvas, rootPos.X - 16);
            Canvas.SetTop(_scrollAnchorCanvas, rootPos.Y - 16);
            _scrollAnchorCanvas.Visibility = Visibility.Visible;

            // Capture pointer so we get moved/released events anywhere
            _tableCard.CapturePointer(e.Pointer);

            if (_middleScrollTimer == null)
            {
                _middleScrollTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(16) };
                _middleScrollTimer.Tick += (s, ev) =>
                {
                    if (!_isMiddleScrolling) return;

                    // Scroll horizontally (outer ScrollViewer)
                    if (_tableScrollViewer != null && _middleScrollVelocityX != 0)
                    {
                        double nextX = _tableScrollViewer.HorizontalOffset + _middleScrollVelocityX;
                        _tableScrollViewer.ChangeView(nextX, null, null, true);
                    }

                    // Find and scroll vertically (inner ListView ScrollViewer)
                    if (_verticalScrollViewer == null)
                    {
                        _verticalScrollViewer = FindScrollViewer(_resultsList);
                    }

                    if (_verticalScrollViewer != null && _middleScrollVelocityY != 0)
                    {
                        double nextY = _verticalScrollViewer.VerticalOffset + _middleScrollVelocityY;
                        _verticalScrollViewer.ChangeView(null, nextY, null, true);
                    }
                };
            }
            _middleScrollTimer.Start();
            e.Handled = true;
        }
    }

    private void OnTablePointerMoved(object sender, PointerRoutedEventArgs e)
    {
        if (_isMiddleScrolling)
        {
            var currentPos = e.GetCurrentPoint(_tableCard).Position;
            double dx = currentPos.X - _middleScrollStartPoint.X;
            double dy = currentPos.Y - _middleScrollStartPoint.Y;

            double deadzone = 8;

            if (Math.Abs(dx) > deadzone)
            {
                _middleScrollVelocityX = (dx - Math.Sign(dx) * deadzone) * 0.15;
            }
            else
            {
                _middleScrollVelocityX = 0;
            }

            if (Math.Abs(dy) > deadzone)
            {
                _middleScrollVelocityY = (dy - Math.Sign(dy) * deadzone) * 0.15;
            }
            else
            {
                _middleScrollVelocityY = 0;
            }
            e.Handled = true;
        }
    }

    private void OnTablePointerReleased(object sender, PointerRoutedEventArgs e)
    {
        if (_isMiddleScrolling)
        {
            var ptrPoint = e.GetCurrentPoint(_tableCard);
            if (e.Pointer.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Mouse && 
                !ptrPoint.Properties.IsMiddleButtonPressed)
            {
                _isMiddleScrolling = false;
                _scrollAnchorCanvas.Visibility = Visibility.Collapsed;
                _tableCard.ReleasePointerCapture(e.Pointer);
                _middleScrollTimer?.Stop();
                e.Handled = true;
            }
        }
    }
}










