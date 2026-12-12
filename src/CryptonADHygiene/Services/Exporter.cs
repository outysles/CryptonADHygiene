using System.Text;
using Crypton.AD.Core.Export;
using Microsoft.Win32;

namespace Crypton.App.Services;

/// <summary>Dışa aktarmadan önce hassasiyet uyarısı gösterir, sonra kullanıcının seçtiği dosyaya yazar.</summary>
public static class Exporter
{
    public static void SaveText(string title, string fileName, string filter, Func<string> content)
    {
        if (!Dialogs.Confirm("Hassas veri uyarısı",
                ReportWriter.SensitivityNote + "\n\nDosyayı şifreli/erişimi kısıtlı bir konuma kaydedin ve işiniz bitince silin.",
                "Devam et", requireCheck: "Dosyanın hassas hesap bilgileri içerdiğini anlıyorum."))
            return;
        var dlg = new SaveFileDialog { Title = title, FileName = fileName, Filter = filter, AddExtension = true, OverwritePrompt = true };
        if (dlg.ShowDialog() != true) return;
        File.WriteAllText(dlg.FileName, content(), new UTF8Encoding(true));
        Dialogs.Info("Dışa aktarıldı", "Kaydedildi: " + dlg.FileName);
    }
}
