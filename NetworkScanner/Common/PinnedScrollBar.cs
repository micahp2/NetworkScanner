using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Media;

namespace NetworkScanner.Common;

/// <summary>
/// A table's list is as wide as its columns, inside a sideways ScrollViewer, so the list's vertical
/// scrollbar sits at the far right of the columns. This keeps it at the visible right edge instead.
/// </summary>
public static class PinnedScrollBar
{
    public static void Attach(ScrollViewer sideways, ListView list, FrameworkElement table)
    {
        ScrollBar? bar = null;
        var shift = new TranslateTransform();

        void Update()
        {
            // The template creates the bar only once it is needed, so keep looking until then.
            if (bar is null)
            {
                bar = FindVerticalBar(list);
                if (bar is null) return;
                bar.RenderTransform = shift;
            }

            var x = Math.Min(0, sideways.HorizontalOffset + sideways.ViewportWidth - table.ActualWidth);
            if (shift.X != x)
                shift.X = x;
        }

        sideways.ViewChanging += (_, e) =>
        {
            shift.X = Math.Min(0, e.NextView.HorizontalOffset + sideways.ViewportWidth - table.ActualWidth);
        };
        sideways.ViewChanged += (_, _) => Update();
        sideways.SizeChanged += (_, _) => Update();
        table.SizeChanged += (_, _) => Update();
        list.LayoutUpdated += (_, _) => Update();
    }

    private static ScrollBar? FindVerticalBar(DependencyObject root)
    {
        var count = VisualTreeHelper.GetChildrenCount(root);
        for (var i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is ScrollBar { Name: "VerticalScrollBar" } bar)
                return bar;

            // The rows live under the content presenter; no need to walk them.
            if (child is ScrollContentPresenter)
                continue;

            if (FindVerticalBar(child) is { } found)
                return found;
        }

        return null;
    }
}
