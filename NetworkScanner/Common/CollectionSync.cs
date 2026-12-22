using System.Collections.ObjectModel;

namespace NetworkScanner.Common;

public static class CollectionSync
{
    /// <summary>
    /// Makes <paramref name="target"/> match <paramref name="desired"/> by removing and inserting
    /// only the rows that differ, so a bound list does not redraw everything.
    /// Items must be distinct.
    /// </summary>
    public static void Apply<T>(ObservableCollection<T> target, IReadOnlyList<T> desired) where T : class
    {
        var keep = new HashSet<T>(desired, ReferenceEqualityComparer.Instance);
        for (var i = target.Count - 1; i >= 0; i--)
        {
            if (!keep.Contains(target[i]))
                target.RemoveAt(i);
        }

        for (var i = 0; i < desired.Count; i++)
        {
            if (i < target.Count && ReferenceEquals(target[i], desired[i]))
                continue;

            var existing = target.IndexOf(desired[i]);
            if (existing >= 0)
                target.RemoveAt(existing);
            target.Insert(i, desired[i]);
        }
    }
}
