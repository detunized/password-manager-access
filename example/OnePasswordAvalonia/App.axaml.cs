// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System.Collections.Generic;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using PasswordManagerAccess.Example.Common;

namespace OnePasswordAvalonia;

public partial class App : Application
{
    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            desktop.MainWindow = new MainWindow { DataContext = new MainWindowViewModel(LoadConfig()) };
        }

        base.OnFrameworkInitializationCompleted();
    }

    private static Dictionary<string, string> LoadConfig()
    {
        try
        {
            return Util.ReadConfig();
        }
        catch
        {
            // config.yaml is optional — fall back to empty fields if absent or unreadable.
            return new Dictionary<string, string>();
        }
    }
}
