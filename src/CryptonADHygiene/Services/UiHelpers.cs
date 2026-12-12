using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;

namespace Crypton.App.Services;

public sealed class InverseBoolToVisConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c) => value is true ? Visibility.Collapsed : Visibility.Visible;
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}

public sealed class InverseBoolConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c) => value is not true;
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => value is not true;
}

public sealed class NullToVisConverter : IValueConverter
{
    public bool Invert { get; set; }
    public object Convert(object? value, Type t, object p, CultureInfo c) => (value == null) ^ Invert ? Visibility.Collapsed : Visibility.Visible;
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}

public sealed class EnumEqualsConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c) => value?.ToString() == p?.ToString();
    public object ConvertBack(object value, Type t, object p, CultureInfo c) =>
        value is true ? Enum.Parse(t, p.ToString()!) : Binding.DoNothing;
}

/// <summary>Önem / krbtgt durumunu renge çevirir. Parametre "soft" ise saydam arka plan tonu döner. Risk için asla yeşil kullanılmaz.</summary>
public sealed class SeverityBrushConverter : IValueConverter
{
    private static readonly Dictionary<string, Color> Colors = new()
    {
        ["Kritik"] = Color.FromRgb(0xFF, 0x4D, 0x4D),
        ["Yüksek"] = Color.FromRgb(0xFF, 0x8A, 0x3D),
        ["Orta"] = Color.FromRgb(0xFF, 0xC0, 0x4D),
        ["Düşük"] = Color.FromRgb(0x8A, 0x90, 0x9A),
        ["Bilgi"] = Color.FromRgb(0x8A, 0x90, 0x9A),
        ["Ok"] = Color.FromRgb(0xA6, 0xFF, 0x00),
        ["Warn"] = Color.FromRgb(0xFF, 0xC0, 0x4D),
        ["Critical"] = Color.FromRgb(0xFF, 0x4D, 0x4D),
    };
    private static readonly Color None = Color.FromRgb(0x4A, 0x4E, 0x56);

    public object Convert(object? value, Type t, object p, CultureInfo c)
    {
        var color = value != null && Colors.TryGetValue(value.ToString()!, out var k) ? k : None;
        if (p?.ToString() == "soft") color.A = 0x26;
        var b = new SolidColorBrush(color);
        b.Freeze();
        return b;
    }

    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}

/// <summary>PasswordBox içeriğini görünüm modeline bağlar (yalnızca kayıt şifresi düzenleme alanında; ana parola için kullanılmaz).</summary>
public static class PasswordBoxHelper
{
    public static readonly DependencyProperty BoundPasswordProperty = DependencyProperty.RegisterAttached(
        "BoundPassword", typeof(string), typeof(PasswordBoxHelper),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.BindsTwoWayByDefault, OnChanged));

    private static readonly DependencyProperty UpdatingProperty = DependencyProperty.RegisterAttached("Updating", typeof(bool), typeof(PasswordBoxHelper));

    public static string? GetBoundPassword(DependencyObject d) => (string?)d.GetValue(BoundPasswordProperty);
    public static void SetBoundPassword(DependencyObject d, string v) => d.SetValue(BoundPasswordProperty, v);

    private static void OnChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not PasswordBox pb) return;
        pb.PasswordChanged -= PasswordChanged;
        if (!(bool)pb.GetValue(UpdatingProperty)) pb.Password = (string?)e.NewValue ?? "";
        pb.PasswordChanged += PasswordChanged;
    }

    private static void PasswordChanged(object sender, RoutedEventArgs e)
    {
        var pb = (PasswordBox)sender;
        pb.SetValue(UpdatingProperty, true);
        SetBoundPassword(pb, pb.Password);
        pb.SetValue(UpdatingProperty, false);
    }
}
