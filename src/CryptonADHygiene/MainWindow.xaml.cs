using System.Windows;

namespace Crypton.App;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        Closed += (_, _) => Pwd.Clear();
    }
}
