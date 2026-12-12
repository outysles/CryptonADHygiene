using System.Security;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Crypton.App.Services;

/// <summary>Tema ile uyumlu, kodla oluşturulan basit diyaloglar.</summary>
public static class Dialogs
{
    private static Window NewWindow(string title, double width = 460)
    {
        var w = new Window
        {
            Title = title,
            Width = width,
            SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            ShowInTaskbar = false,
            Style = (Style)Application.Current.FindResource("CryptonWindow"),
        };
        var owner = Application.Current.MainWindow;
        if (owner != null && owner.IsVisible && owner != w) w.Owner = owner;
        else w.WindowStartupLocation = WindowStartupLocation.CenterScreen;
        return w;
    }

    private static TextBlock Text(string s, string? style = null)
    {
        var t = new TextBlock { Text = s, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) };
        if (style != null) t.Style = (Style)Application.Current.FindResource(style);
        return t;
    }

    private static TextBlock FieldError() => new()
    {
        Style = (Style)Application.Current.FindResource("FieldError"),
        Visibility = Visibility.Collapsed,
    };

    private static StackPanel Buttons(params Button[] buttons)
    {
        var p = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 14, 0, 0) };
        foreach (var b in buttons) p.Children.Add(b);
        return p;
    }

    private static Button Btn(string text, bool accent = false, bool danger = false)
    {
        var b = new Button { Content = text, MinWidth = 90 };
        if (accent) b.Style = (Style)Application.Current.FindResource("AccentButton");
        if (danger) b.Style = (Style)Application.Current.FindResource("DangerButton");
        return b;
    }

    public static string? Input(string title, string prompt, string initial = "")
    {
        var w = NewWindow(title);
        var box = new TextBox { Text = initial, MaxLength = 256 };
        var ok = Btn("Tamam", accent: true);
        ok.IsDefault = true;
        var cancel = Btn("İptal");
        cancel.IsCancel = true;
        string? result = null;
        var err = FieldError();
        ok.Click += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(box.Text))
            {
                err.Text = "Bu alan zorunludur.";
                err.Visibility = Visibility.Visible;
                Shake.Flag(box);
                return;
            }
            result = box.Text;
            w.DialogResult = true;
        };
        box.TextChanged += (_, _) => { err.Visibility = Visibility.Collapsed; Shake.Clear(box); };
        var root = new StackPanel { Margin = new Thickness(20) };
        root.Children.Add(Text(prompt));
        root.Children.Add(box);
        root.Children.Add(err);
        root.Children.Add(Buttons(ok, cancel));
        w.Content = root;
        w.Loaded += (_, _) => { box.Focus(); box.SelectAll(); };
        return w.ShowDialog() == true ? result : null;
    }

    /// <summary>Onay. <paramref name="requireCheck"/> verilirse onay kutusu işaretlenmeden düğme etkinleşmez.</summary>
    public static bool Confirm(string title, string message, string confirmText = "Evet", bool danger = false, string? requireCheck = null)
    {
        var w = NewWindow(title);
        var ok = Btn(confirmText, accent: !danger, danger: danger);
        var cancel = Btn("Vazgeç");
        cancel.IsCancel = true;
        cancel.IsDefault = true;
        ok.Click += (_, _) => w.DialogResult = true;
        var root = new StackPanel { Margin = new Thickness(20) };
        root.Children.Add(Text(message));
        if (requireCheck != null)
        {
            var cb = new CheckBox { Content = new TextBlock { Text = requireCheck, TextWrapping = TextWrapping.Wrap } };
            ok.IsEnabled = false;
            cb.Checked += (_, _) => ok.IsEnabled = true;
            cb.Unchecked += (_, _) => ok.IsEnabled = false;
            root.Children.Add(cb);
        }
        root.Children.Add(Buttons(ok, cancel));
        w.Content = root;
        return w.ShowDialog() == true;
    }

    public static void Info(string title, string message, bool error = false)
    {
        var w = NewWindow(title);
        var ok = Btn("Tamam", accent: true);
        ok.IsDefault = true;
        ok.IsCancel = true;
        ok.Click += (_, _) => w.DialogResult = true;
        var root = new StackPanel { Margin = new Thickness(20) };
        var t = Text(message);
        if (error) t.Foreground = (Brush)Application.Current.FindResource("Danger");
        root.Children.Add(t);
        root.Children.Add(Buttons(ok));
        w.Content = root;
        w.ShowDialog();
    }

    public enum CredentialAction { Cancel, Save, Delete }

    /// <summary>
    /// Farklı kimlik bilgisi penceresi. Save döndüğünde <paramref name="password"/> null ise mevcut kayıtlı parola korunur;
    /// null değilse çağıran Dispose etmelidir.
    /// </summary>
    public static CredentialAction EditCredential(string? savedUser, bool hasSaved, out string userName, out SecureString? password)
    {
        var w = NewWindow("Farklı kimlik bilgisi", 480);
        var res = Application.Current;
        var user = new TextBox { Text = savedUser ?? "", MaxLength = 256, ToolTip = "ETKİALANI\\kullanici veya kullanici@ornek.local" };
        var userErr = FieldError();
        var pb = new PasswordBox { Padding = new Thickness(8, 6, 38, 6) };
        var plain = new TextBox { Visibility = Visibility.Collapsed, Padding = new Thickness(8, 6, 38, 6) };
        var placeholder = new TextBlock
        {
            Text = "Kayıtlı parola var — boş bırakırsanız korunur",
            Foreground = (Brush)res.FindResource("TextFaint"),
            Margin = new Thickness(11, 0, 40, 0),
            VerticalAlignment = VerticalAlignment.Center,
            IsHitTestVisible = false,
            Visibility = hasSaved ? Visibility.Visible : Visibility.Collapsed,
        };
        var show = new System.Windows.Controls.Primitives.ToggleButton
        {
            Content = "\uE890",
            FontFamily = (FontFamily)res.FindResource("Icons"),
            FontSize = 13,
            Width = 30,
            Height = 26,
            Margin = new Thickness(0, 0, 4, 0),
            HorizontalAlignment = HorizontalAlignment.Right,
            ToolTip = "Göster/gizle",
            Focusable = false,
        };
        var pwdGrid = new Grid();
        pwdGrid.Children.Add(pb);
        pwdGrid.Children.Add(plain);
        pwdGrid.Children.Add(placeholder);
        pwdGrid.Children.Add(show);
        var pwdErr = FieldError();

        bool Empty() => show.IsChecked == true ? plain.Text.Length == 0 : pb.SecurePassword.Length == 0;
        void Refresh()
        {
            placeholder.Visibility = hasSaved && Empty() ? Visibility.Visible : Visibility.Collapsed;
            pwdErr.Visibility = Visibility.Collapsed;
            Shake.Clear(pb, plain);
        }
        show.Checked += (_, _) => { plain.Text = pb.Password; pb.Visibility = Visibility.Collapsed; plain.Visibility = Visibility.Visible; plain.Focus(); };
        show.Unchecked += (_, _) => { pb.Password = plain.Text; plain.Clear(); plain.Visibility = Visibility.Collapsed; pb.Visibility = Visibility.Visible; pb.Focus(); };
        pb.PasswordChanged += (_, _) => Refresh();
        plain.TextChanged += (_, _) => Refresh();
        user.TextChanged += (_, _) => { userErr.Visibility = Visibility.Collapsed; Shake.Clear(user); };

        var save = Btn("Kaydet", accent: true);
        save.IsDefault = true;
        var cancel = Btn("İptal");
        cancel.IsCancel = true;
        cancel.Margin = new Thickness(8, 0, 0, 0);
        var delete = new Button { Content = "Kayıtlı kimlik bilgisini sil", Style = (Style)res.FindResource("LinkButton"), Visibility = hasSaved ? Visibility.Visible : Visibility.Collapsed, VerticalAlignment = VerticalAlignment.Center };

        var action = CredentialAction.Cancel;
        string resultUser = "";
        SecureString? resultPwd = null;
        save.Click += (_, _) =>
        {
            if (show.IsChecked == true) pb.Password = plain.Text;
            var ok = true;
            if (string.IsNullOrWhiteSpace(user.Text))
            {
                userErr.Text = "Kullanıcı adı zorunludur (ETKİALANI\\kullanici veya UPN).";
                userErr.Visibility = Visibility.Visible;
                Shake.Flag(user);
                ok = false;
            }
            if (!hasSaved && pb.SecurePassword.Length == 0)
            {
                pwdErr.Text = "Parola zorunludur.";
                pwdErr.Visibility = Visibility.Visible;
                if (ok) Shake.Flag(show.IsChecked == true ? plain : pb); else Shake.SetHasError(show.IsChecked == true ? plain : pb, true);
                ok = false;
            }
            if (!ok) return;
            resultUser = user.Text.Trim();
            resultPwd = pb.SecurePassword.Length > 0 ? pb.SecurePassword.Copy() : null;
            action = CredentialAction.Save;
            w.DialogResult = true;
        };
        delete.Click += (_, _) =>
        {
            if (!Confirm("Kimlik bilgisini sil", "Kayıtlı kullanıcı adı ve parola bu bilgisayardan silinsin mi?", "Sil", danger: true)) return;
            action = CredentialAction.Delete;
            w.DialogResult = true;
        };

        var root = new StackPanel { Margin = new Thickness(20) };
        root.Children.Add(Text("Tarama bu hesapla yapılır. Bilgiler Windows DPAPI ile şifrelenip yalnızca bu Windows kullanıcısı için saklanır.", "Hint"));
        root.Children.Add(new TextBlock { Text = "Kullanıcı adı", Style = (Style)res.FindResource("Label"), Margin = new Thickness(0, 0, 0, 4) });
        root.Children.Add(user);
        root.Children.Add(userErr);
        root.Children.Add(new TextBlock { Text = "Parola", Style = (Style)res.FindResource("Label"), Margin = new Thickness(0, 10, 0, 4) });
        root.Children.Add(pwdGrid);
        root.Children.Add(pwdErr);
        var bar = new DockPanel { Margin = new Thickness(0, 16, 0, 0), LastChildFill = false };
        DockPanel.SetDock(delete, Dock.Left);
        bar.Children.Add(delete);
        var right = new StackPanel { Orientation = Orientation.Horizontal };
        right.Children.Add(save);
        right.Children.Add(cancel);
        DockPanel.SetDock(right, Dock.Right);
        bar.Children.Add(right);
        root.Children.Add(bar);
        w.Content = root;
        w.Loaded += (_, _) => { if (user.Text.Length == 0) user.Focus(); else pb.Focus(); };
        w.ShowDialog();
        pb.Clear();
        plain.Clear();
        userName = resultUser;
        password = resultPwd;
        return action;
    }

    /// <summary>Parola ister. Dönen SecureString'i çağıran Dispose etmelidir.</summary>
    public static SecureString? AskPassword(string title, string prompt)
    {
        var w = NewWindow(title);
        var pb = new PasswordBox();
        var ok = Btn("Tamam", accent: true);
        ok.IsDefault = true;
        var cancel = Btn("İptal");
        cancel.IsCancel = true;
        SecureString? result = null;
        var err = FieldError();
        ok.Click += (_, _) =>
        {
            if (pb.SecurePassword.Length == 0)
            {
                err.Text = "Parola zorunludur.";
                err.Visibility = Visibility.Visible;
                Shake.Flag(pb);
                return;
            }
            result = pb.SecurePassword.Copy();
            w.DialogResult = true;
        };
        pb.PasswordChanged += (_, _) => { err.Visibility = Visibility.Collapsed; Shake.Clear(pb); };
        var root = new StackPanel { Margin = new Thickness(20) };
        root.Children.Add(Text(prompt));
        root.Children.Add(pb);
        root.Children.Add(err);
        root.Children.Add(Buttons(ok, cancel));
        w.Content = root;
        w.Loaded += (_, _) => pb.Focus();
        var shown = w.ShowDialog() == true;
        pb.Clear();
        return shown ? result : null;
    }
}
