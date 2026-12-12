using System.Windows;
using Crypton.AD.Core.Ldap;
using Crypton.AD.Core.Storage;
using Crypton.App.Mvvm;
using Crypton.App.Services;
using Crypton.App.ViewModels;

namespace Crypton.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        // Hata ayrıntıları diske veya ağa yazılmaz; kullanıcıya yalnızca Türkçe özet gösterilir.
        DispatcherUnhandledException += (_, args) =>
        {
            args.Handled = true;
            Dialogs.Info("Hata", AdErrors.ToTurkish(args.Exception), error: true);
        };
        AsyncCommand.ErrorHandler = ex => Dialogs.Info("Hata", AdErrors.ToTurkish(ex), error: true);

        var vm = new MainViewModel(AppPaths.Default());
        var window = new MainWindow { DataContext = vm };
        MainWindow = window;
        window.Show();
#if DEBUG
        // Yalnızca geliştirme ekran görüntüleri için; yayın derlemesinde yoktur.
        if (Environment.GetEnvironmentVariable("CRYPTON_AD_DEMO") == "1") vm.DemoCommand.Execute(null);
#endif
    }

    protected override void OnExit(ExitEventArgs e)
    {
        base.OnExit(e);
        // Arka planda süren LDAP araması varsa süreç kalmasın.
        Environment.Exit(e.ApplicationExitCode);
    }
}
