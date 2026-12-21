using System.Collections.ObjectModel;
using System.Collections.Specialized;
using FluentAssertions;
using NetworkScanner.Common;
using Xunit;

namespace NetworkScanner.Tests;

public class CollectionSyncTests
{
    private static readonly string A = "a", B = "b", C = "c", D = "d";

    private static List<NotifyCollectionChangedAction> Sync(ObservableCollection<string> target, params string[] desired)
    {
        var actions = new List<NotifyCollectionChangedAction>();
        target.CollectionChanged += (_, e) => actions.Add(e.Action);
        CollectionSync.Apply(target, desired);
        target.Should().Equal(desired);
        return actions;
    }

    [Fact]
    public void UnchangedListRaisesNothing() =>
        Sync(new() { A, B, C }, A, B, C).Should().BeEmpty();

    [Fact]
    public void AppendedItemIsTheOnlyChange() =>
        Sync(new() { A, B }, A, B, C).Should().Equal(NotifyCollectionChangedAction.Add);

    [Fact]
    public void TrimmedAndAppendedNeverResets() =>
        Sync(new() { A, B, C }, B, C, D).Should().Equal(
            NotifyCollectionChangedAction.Remove, NotifyCollectionChangedAction.Add);

    [Fact]
    public void ReordersToMatch() =>
        Sync(new() { A, B, C }, C, A, B).Should().NotContain(NotifyCollectionChangedAction.Reset);
}
