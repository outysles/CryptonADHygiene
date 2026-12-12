using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows.Data;
using System.Windows.Input;
using Crypton.AD.Core.Analysis;
using Crypton.AD.Core.Export;
using Crypton.App.Mvvm;
using Crypton.App.Services;

namespace Crypton.App.ViewModels;

/// <summary>Bir bulgu kategorisinin sekmesi: arama, önem filtresi, sıralama (DataGrid), CSV dışa aktarma.</summary>
public sealed class FindingsTabViewModel : ObservableObject
{
    public const string AllSeverities = "Tümü";
    private readonly ObservableCollection<Finding> _items = [];
    private string _search = "";
    private string _severity = AllSeverities;

    public FindingsTabViewModel(Category category, string description)
    {
        Category = category;
        Description = description;
        View = CollectionViewSource.GetDefaultView(_items);
        View.Filter = o => o is Finding f && Matches(f);
        ExportCsvCommand = new RelayCommand(() => Exporter.SaveText(
            $"{Title} CSV olarak dışa aktar", Title.Replace(' ', '-').ToLowerInvariant() + ".csv", "CSV (*.csv)|*.csv",
            () => Csv.Findings(View.Cast<Finding>())), () => _items.Count > 0);
    }

    public Category Category { get; }
    public string Title => CategoryNames.Name(Category);
    public string Description { get; }
    public ICollectionView View { get; }
    public ICommand ExportCsvCommand { get; }
    public IReadOnlyList<string> SeverityOptions { get; } =
        [AllSeverities, .. Enum.GetValues<Severity>().Reverse().Select(s => s.ToString())];

    public string SearchText
    {
        get => _search;
        set { if (Set(ref _search, value)) Refresh(); }
    }

    public string SelectedSeverity
    {
        get => _severity;
        set { if (Set(ref _severity, value)) Refresh(); }
    }

    public int Total => _items.Count;
    public string CountText => $"{View.Cast<object>().Count()} / {_items.Count} bulgu";
    public string Header => _items.Count == 0 ? Title : $"{Title} ({_items.Count})";

    internal bool Matches(Finding f)
    {
        if (_severity != AllSeverities && f.Severity.ToString() != _severity) return false;
        if (string.IsNullOrWhiteSpace(_search)) return true;
        var q = _search.Trim();
        return Contains(f.Account, q) || Contains(f.DisplayName, q) || Contains(f.Issue, q) || Contains(f.Detail, q) || Contains(f.DistinguishedName, q);
    }

    private static bool Contains(string? s, string q) => s != null && s.Contains(q, StringComparison.CurrentCultureIgnoreCase);

    public void Load(IEnumerable<Finding> findings)
    {
        _items.Clear();
        foreach (var f in findings) _items.Add(f);
        Refresh();
        Raise(nameof(Total));
        Raise(nameof(Header));
    }

    private void Refresh()
    {
        View.Refresh();
        Raise(nameof(CountText));
    }
}
