using Microsoft.UI.Xaml;

namespace NetworkScanner;

public sealed partial class XamlProbeWindow : Window
{
    public XamlProbeWindow()
    {
        InitializeComponent();
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(ProbeTitleBar);
    }
}
