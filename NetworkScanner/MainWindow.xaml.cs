using System.ComponentModel;
using System.IO;
using System.Text.Json;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using NetworkScanner.Models;
using NetworkScanner.Pages;
using NetworkScanner.ViewModels;
using Windows.Graphics;

namespace NetworkScanner;

public sealed partial class MainWindow : Window
{
    private readonly AppWindow _appWindow;
    private bool _windowPlacementRestored;

    private sealed class SavedWindowPlacement
    {
        public int X { get; set; }
        public int Y { get; set; }
        public int Width { get; set; }
        public int Height { get; set; }
        public bool IsMaximized { get; set; }
    }

    private static string WindowPlacementFilePath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetworkScanner", "window-state.json");

    private readonly ScannerViewModel _vm;
    private MDnsPage? _mdnsPage;
    private string _currentView = "live";
    private string? _discoverySearchStatus;
    private bool _discoveryCanNavigate;

    public MainWindow()
    {
        InitializeComponent();

        _vm = ((App)Application.Current).ScannerViewModel;
        _vm.PropertyChanged += Vm_PropertyChanged;

        Title = "Network Scanner";
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);

        _appWindow = AppWindow;
        _appWindow.TitleBar.PreferredHeightOption = TitleBarHeightOption.Tall;
        var iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "app_icon.ico");
        if (File.Exists(iconPath))
            _appWindow.SetIcon(iconPath);

        Activated += MainWindow_Activated;
        Closed += MainWindow_Closed;

        // Raises SelectionChanged, which shows the first page.
        Nav.SelectedItem = Nav.MenuItems[0];
        if (ContentHost.Content is null)
            ShowView("live");
        UpdateSearchVisual();
    }

    private void Nav_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.IsSettingsSelected)
            ShowView("settings");
        else if (args.SelectedItem is NavigationViewItem { Tag: string view })
            ShowView(view);
    }

    private void ShowView(string view)
    {
        _currentView = view;
        ContentHost.Content = view switch
        {
            "deep" => new DetailsPage(),
            "mdns" => _mdnsPage ??= new MDnsPage(),
            "history" => new FeatureMapPage(),
            "about" => new AboutPage(),
            "settings" => new SettingsPage(),
            _ => new ScannerPage()
        };

        if (view != "mdns")
            ClearDiscoverySearchOverride();
        else
            UpdateSearchVisual();
    }

    public void NavigateToDeepInfo(ScanResultRow? row = null)
    {
        if (row is not null)
            _vm.SelectedResult = row;

        var deepInfo = Nav.MenuItems[1];
        if (ReferenceEquals(Nav.SelectedItem, deepInfo))
            ShowView("deep");
        else
            Nav.SelectedItem = deepInfo;
    }

    private void SearchBox_TextChanged(AutoSuggestBox sender, AutoSuggestBoxTextChangedEventArgs args)
    {
        if (sender.Text == _vm.SearchText) return;

        _vm.SearchText = sender.Text;
        _vm.IsSearching = !string.IsNullOrWhiteSpace(sender.Text);
        if (!_vm.IsSearching)
            _vm.ShowFindPanel = false;
    }

    private void SearchBox_QuerySubmitted(AutoSuggestBox sender, AutoSuggestBoxQuerySubmittedEventArgs args) => FindNext();

    private void SearchBox_PreviewKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key != Windows.System.VirtualKey.Escape) return;

        SearchBox.Text = string.Empty;
        _vm.SearchText = string.Empty;
        _vm.IsSearching = false;
        _vm.ShowFindPanel = false;
        e.Handled = true;
    }

    private void NextButton_Click(object sender, RoutedEventArgs e) => FindNext();

    private void PreviousButton_Click(object sender, RoutedEventArgs e)
    {
        if (_currentView == "mdns" && _mdnsPage is not null)
            _mdnsPage.FindPreviousMatch();
        else
            _vm.FindPreviousCommand.Execute(null);
    }

    private void FindNext()
    {
        if (_currentView == "mdns" && _mdnsPage is not null)
            _mdnsPage.FindNextMatch();
        else
            _vm.FindNextCommand.Execute(null);
    }

    private void Vm_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(ScannerViewModel.SearchText)
            or nameof(ScannerViewModel.IsSearching)
            or nameof(ScannerViewModel.SearchStatusText)
            or nameof(ScannerViewModel.SearchMatchCount)
            or nameof(ScannerViewModel.CanNavigateSearch))
        {
            UpdateSearchVisual();
        }
    }

    private void UpdateSearchVisual()
    {
        var text = _vm.SearchText ?? string.Empty;
        if (SearchBox.Text != text)
            SearchBox.Text = text;

        var hasText = !string.IsNullOrWhiteSpace(text);
        var onDiscovery = _currentView == "mdns";
        var canNavigate = hasText && (onDiscovery
            ? _discoveryCanNavigate || (_mdnsPage?.CanNavigateDiscoverySearch ?? false)
            : _vm.CanNavigateSearch);

        PreviousButton.IsEnabled = canNavigate;
        NextButton.IsEnabled = canNavigate;
        SearchStatus.Text = !hasText ? string.Empty
            : onDiscovery ? _discoverySearchStatus ?? "…"
            : _vm.SearchStatusText;
    }

    public void SetDiscoverySearchOverride(string status, bool canNavigate)
    {
        _discoverySearchStatus = status;
        _discoveryCanNavigate = canNavigate;
        UpdateSearchVisual();
    }

    public void ClearDiscoverySearchOverride()
    {
        _discoverySearchStatus = null;
        _discoveryCanNavigate = false;
        UpdateSearchVisual();
    }

    private void MainWindow_Activated(object sender, WindowActivatedEventArgs args)
    {
        if (_windowPlacementRestored) return;
        _windowPlacementRestored = true;
        TryRestoreWindowPlacement();
    }

    private void MainWindow_Closed(object sender, WindowEventArgs args)
    {
        TrySaveWindowPlacement();
        if (_mdnsPage is not null)
            _ = _mdnsPage.StopIfRunningAsync();
    }

    private void TryRestoreWindowPlacement()
    {
        try
        {
            if (_appWindow is null) return;
            if (!File.Exists(WindowPlacementFilePath)) return;

            var json = File.ReadAllText(WindowPlacementFilePath);
            var state = JsonSerializer.Deserialize<SavedWindowPlacement>(json);
            if (state is null) return;

            var width = Math.Max(800, state.Width);
            var height = Math.Max(600, state.Height);

            _appWindow.MoveAndResize(new RectInt32(state.X, state.Y, width, height));

            if (state.IsMaximized && _appWindow.Presenter is OverlappedPresenter presenter)
            {
                presenter.Maximize();
            }
        }
        catch
        {
            // non-fatal
        }
    }

    private void TrySaveWindowPlacement()
    {
        try
        {
            if (_appWindow is null) return;

            var state = new SavedWindowPlacement
            {
                X = _appWindow.Position.X,
                Y = _appWindow.Position.Y,
                Width = _appWindow.Size.Width,
                Height = _appWindow.Size.Height,
                IsMaximized = _appWindow.Presenter is OverlappedPresenter p && p.State == OverlappedPresenterState.Maximized
            };

            var dir = Path.GetDirectoryName(WindowPlacementFilePath);
            if (!string.IsNullOrWhiteSpace(dir))
                Directory.CreateDirectory(dir);

            var json = JsonSerializer.Serialize(state, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(WindowPlacementFilePath, json);
        }
        catch
        {
            // non-fatal
        }
    }
}
