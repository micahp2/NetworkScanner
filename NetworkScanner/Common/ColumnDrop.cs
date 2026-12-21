namespace NetworkScanner.Common;

public static class ColumnDrop
{
    /// <summary>
    /// Index the dragged column should end up at: the number of other columns
    /// whose midpoint is left of the pointer.
    /// </summary>
    public static int TargetIndex(IReadOnlyList<double> widths, int from, double pointerX)
    {
        var left = 0.0;
        var target = 0;
        for (var i = 0; i < widths.Count; i++)
        {
            if (i != from && pointerX > left + widths[i] / 2)
                target++;
            left += widths[i];
        }

        return target;
    }
}
