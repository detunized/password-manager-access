// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;
using PasswordManagerAccess.Example.Common;
using PasswordManagerAccess.ZohoVault;
using PasswordManagerAccess.ZohoVault.Ui;

namespace ZohoVaultAvalonia;

public partial class MainWindow : Window, IUi
{
    public MainWindow()
    {
        InitializeComponent();

        RegionBox.ItemsSource = Enum.GetValues<Region>();
        RegionBox.SelectedIndex = 0;

        try
        {
            var config = Util.ReadConfig();
            if (config.TryGetValue("region", out var region) && !string.IsNullOrWhiteSpace(region))
                RegionBox.SelectedItem = ParseRegion(region);
            if (config.TryGetValue("passphrase", out var passphrase))
                PassphraseBox.Text = passphrase ?? "";
        }
        catch
        {
            // No config file found, user can type in the fields
        }
    }

    private async void Login_Click(object? sender, RoutedEventArgs e)
    {
        LoginButton.IsEnabled = false;
        StatusText.Text = "Logging in...";

        var region = (Region)RegionBox.SelectedItem!;
        var passphrase = PassphraseBox.Text ?? "";
        var storage = new PlainStorage();

        try
        {
            // Client.LogIn is synchronous and will call back into AuthorizeOAuth on this
            // worker thread. The UI is updated via Dispatcher.UIThread from there.
            var vault = await Task.Run(() =>
            {
                using var session = Client.LogIn(new OAuthCredentials { Region = region, Passphrase = passphrase }, this, storage);
                return Client.DownloadVault(session);
            });

            StatusText.Text = $"Got {vault.Accounts.Length} accounts";
        }
        catch (Exception ex)
        {
            StatusText.Text = $"{ex.GetType().Name}: {ex.Message}";
        }
        finally
        {
            LoginButton.IsEnabled = true;
        }
    }

    //
    // IUi
    //

    public void AuthorizeOAuth(string verificationUrl, CancellationToken libraryDone)
    {
        Dispatcher.UIThread.Post(() =>
        {
            AuthWebView.IsVisible = true;
            AuthWebView.Url = new Uri(verificationUrl);
        });

        // Block the worker thread until the library's background poller finishes.
        // Returning early would be interpreted as a user-initiated cancel.
        libraryDone.WaitHandle.WaitOne();

        Dispatcher.UIThread.Post(() =>
        {
            AuthWebView.Url = new Uri("about:blank");
            AuthWebView.IsVisible = false;
        });
    }

    // Not used. We only demonstrate OAuth2 path in this example.
    public Passcode ProvideGoogleAuthPasscode() => Passcode.Cancel;

    //
    // Helpers
    //

    // Accepts either the domain ("zoho.eu") or the enum name ("Eu"), case-insensitive.
    private static Region ParseRegion(string value) =>
        value switch
        {
            "zoho.com" => Region.Us,
            "zoho.eu" => Region.Eu,
            "zoho.com.au" => Region.Au,
            "zoho.sg" => Region.Sg,
            "zoho.in" => Region.In,
            "zohohq.in" => Region.InEc,
            "zoho.jp" => Region.Jp,
            "zoho.uk" => Region.Uk,
            "zohocloud.ca" => Region.Ca,
            "zoho.sa" => Region.Sa,
            _ => Enum.Parse<Region>(value, ignoreCase: true),
        };
}
