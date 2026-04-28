// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using OneOf;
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

        var config = Util.ReadConfig();

        // Username is required -- not for the login itself (OAuth and Self Client ignore it)
        // but to namespace the storage file so multiple users can share one storage.yaml.
        UsernameBox.Text = config["username"];

        if (config.TryGetValue("region", out var region) && !string.IsNullOrWhiteSpace(region))
            RegionBox.SelectedItem = ParseRegion(region);
        if (config.TryGetValue("passphrase", out var passphrase))
            PassphraseBox.Text = passphrase ?? "";
        if (config.TryGetValue("client-id", out var clientId))
            ClientIdBox.Text = clientId ?? "";
        if (config.TryGetValue("client-secret", out var clientSecret))
            ClientSecretBox.Text = clientSecret ?? "";
        if (config.TryGetValue("password", out var password))
            PasswordBox.Text = password ?? "";
        if (config.TryGetValue("auth", out var authMode))
        {
            switch (authMode)
            {
                case "self-client":
                    SelfClientModeRadio.IsChecked = true;
                    break;
                case "user-pass":
                    UserPassModeRadio.IsChecked = true;
                    break;
            }
        }
    }

    private void LoginMode_Changed(object? sender, RoutedEventArgs e)
    {
        // Toggle visibility of mode-specific fields. Fires on both selection and deselection.
        if (SelfClientPanel != null)
            SelfClientPanel.IsVisible = SelfClientModeRadio.IsChecked == true;
        if (UserPassPanel != null)
            UserPassPanel.IsVisible = UserPassModeRadio.IsChecked == true;
    }

    private async void Login_Click(object? sender, RoutedEventArgs e)
    {
        LoginButton.IsEnabled = false;
        StatusText.Text = "Logging in...";

        var username = UsernameBox.Text ?? "";
        var region = (Region)RegionBox.SelectedItem!;
        var passphrase = PassphraseBox.Text ?? "";
        var storage = new MultiUserPlainStorage(username);
        var isSelfClient = SelfClientModeRadio.IsChecked == true;
        var isUserPass = UserPassModeRadio.IsChecked == true;
        var password = PasswordBox.Text ?? "";
        var clientId = ClientIdBox.Text ?? "";
        var clientSecret = ClientSecretBox.Text ?? "";

        try
        {
            // Client.LogIn is synchronous and will call back into AuthorizeOAuth/SolveCaptcha on
            // this worker thread. The UI is updated via Dispatcher.UIThread from there.
            var vault = await Task.Run(() =>
            {
                Session session;
                if (isSelfClient)
                    session = Client.LogIn(
                        new SelfClientCredentials
                        {
                            ClientId = clientId,
                            ClientSecret = clientSecret,
                            Region = region,
                            Passphrase = passphrase,
                        },
                        storage
                    );
                else if (isUserPass)
                    session = Client.LogIn(
                        new Credentials
                        {
                            Username = username,
                            Password = password,
                            Passphrase = passphrase,
                            Region = region,
                        },
                        this,
                        storage
                    );
                else
                    session = Client.LogIn(new OAuthCredentials { Region = region, Passphrase = passphrase }, this, storage);

                using (session)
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

    // Not used. The TOTP step is not exercised by this example.
    public Passcode ProvideGoogleAuthPasscode() => Passcode.Cancel;

    public OneOf<CaptchaSolution, Canceled> SolveCaptcha(byte[] image, int attempt, CancellationToken cancellationToken)
    {
        // SolveCaptcha is invoked on a worker thread. Block here until the user submits or cancels.
        var pending = new TaskCompletionSource<OneOf<CaptchaSolution, Canceled>>();
        using var registration = cancellationToken.Register(() => pending.TrySetResult(new Canceled("operation canceled")));

        Dispatcher.UIThread.Post(() =>
        {
            using var stream = new MemoryStream(image);
            CaptchaImage.Source = new Bitmap(stream);
            CaptchaAnswerBox.Text = "";
            CaptchaPrompt.Text = attempt == 1 ? "Enter the CAPTCHA shown below" : $"Incorrect, try again (attempt {attempt})";
            CaptchaPanel.IsVisible = true;
            _pendingCaptcha = pending;
            CaptchaAnswerBox.Focus();
        });

        var result = pending.Task.GetAwaiter().GetResult();

        Dispatcher.UIThread.Post(() =>
        {
            CaptchaPanel.IsVisible = false;
            CaptchaImage.Source = null;
        });

        return result;
    }

    private TaskCompletionSource<OneOf<CaptchaSolution, Canceled>>? _pendingCaptcha;

    private void CaptchaSubmit_Click(object? sender, RoutedEventArgs e)
    {
        var answer = (CaptchaAnswerBox.Text ?? "").Trim();
        var pending = _pendingCaptcha;
        _pendingCaptcha = null;
        pending?.TrySetResult(answer.Length == 0 ? new Canceled("empty answer") : new CaptchaSolution(answer));
    }

    private void CaptchaCancel_Click(object? sender, RoutedEventArgs e)
    {
        var pending = _pendingCaptcha;
        _pendingCaptcha = null;
        pending?.TrySetResult(new Canceled("user clicked Cancel"));
    }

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
