// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System;
using System.IO;
using System.Threading;
using OneOf;
using PasswordManagerAccess.Common;
using PasswordManagerAccess.Example.Common;
using PasswordManagerAccess.ZohoVault;
using PasswordManagerAccess.ZohoVault.Ui;

namespace PasswordManagerAccess.Example.ZohoVault
{
    class TextUi : BaseUi, IUi
    {
        private readonly string _totpSecret;

        public TextUi(string totpSecret)
        {
            _totpSecret = totpSecret;
        }

        public void AuthorizeOAuth(string verificationUrl, CancellationToken libraryDone)
        {
            Console.WriteLine();
            Console.WriteLine("Open the following URL in your browser and approve the device:");
            Console.WriteLine($"  {verificationUrl}");
            Console.WriteLine("Waiting for approval... (Ctrl-C to abort)");
            // Block until the library finishes polling. Returning early is interpreted as
            // a user-initiated cancel, so a console UI that has no dialog to close must wait.
            libraryDone.WaitHandle.WaitOne();
        }

        public Passcode ProvideGoogleAuthPasscode()
        {
            if (string.IsNullOrEmpty(_totpSecret))
                return ProvideOtpPasscode("Google Authenticator");

            var totp = Util.CalculateGoogleAuthTotp(_totpSecret);
            Console.WriteLine($"Auto-generated TOTP: {totp}");
            Console.WriteLine("Remember this device: no");

            return new Passcode(totp, false);
        }

        public OneOf<CaptchaSolution, Canceled> SolveCaptcha(byte[] image, int attempt, CancellationToken cancellationToken)
        {
            var path = Path.Combine(Path.GetTempPath(), $"zoho-captcha-{Environment.ProcessId}-{attempt}.png");
            File.WriteAllBytes(path, image);

            Console.WriteLine();
            Console.WriteLine($"CAPTCHA image saved to: {path}");
            var answer = GetAnswer($"Please enter the CAPTCHA shown in the image {PressEnterToCancel}");
            return answer == "" ? new Canceled("user pressed ENTER") : new CaptchaSolution(answer);
        }

        //
        // Private
        //

        private static Passcode ProvideOtpPasscode(string method)
        {
            var answer = GetAnswer($"Please enter {method} code {PressEnterToCancel}");
            return answer == "" ? Passcode.Cancel : new Passcode(answer, GetRememberMe());
        }
    }

    static class Program
    {
        // Accepts either the domain ("zoho.eu") or the enum name ("Eu"), case-insensitive.
        static Region ParseRegion(string value) =>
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

        static void DumpAccount(Account account, string index)
        {
            Console.WriteLine(
                "{0}:\n"
                    + "          id: {1}\n"
                    + "        name: {2}\n"
                    + "    username: {3}\n"
                    + "    password: {4}\n"
                    + "         url: {5}\n"
                    + "        note: {6}\n",
                index,
                account.Id,
                account.Name,
                account.Username,
                account.Password,
                account.Url,
                account.Note
            );
        }

        static void Main(string[] args)
        {
            var config = Util.ReadConfig();
            config.TryGetValue("google-auth-totp-secret", out var totpSecret);

            var ui = new TextUi(totpSecret);

            // Username is required -- not for the login itself (OAuth and Self Client ignore it)
            // but to namespace the storage file so multiple users can share one storage.yaml.
            var storage = new MultiUserPlainStorage(config["username"]);

            Session session = null;
            try
            {
                // Stage 1: LogIn -- pick the login method based on `auth` in config.
                config.TryGetValue("auth", out var authMode);
                session = authMode switch
                {
                    "oauth" => Client.LogIn(
                        new OAuthCredentials { Region = ParseRegion(config["region"]), Passphrase = config["passphrase"] },
                        ui,
                        storage
                    ),
                    "self-client" => Client.LogIn(
                        new SelfClientCredentials
                        {
                            ClientId = config["client-id"],
                            ClientSecret = config["client-secret"],
                            Region = ParseRegion(config["region"]),
                            Passphrase = config["passphrase"],
                        },
                        storage
                    ),
                    _ => Client.LogIn(
                        new Credentials
                        {
                            Username = config["username"],
                            Password = config["password"],
                            Passphrase = config["passphrase"],
                            Region = config.TryGetValue("region", out var r) && !string.IsNullOrWhiteSpace(r) ? ParseRegion(r) : Region.Us,
                        },
                        ui,
                        storage
                    ),
                };

                // Enable this to get a single item from the vault
                var getSingleItem = false;

                if (getSingleItem)
                {
                    // Stage 2a: Get a single item from the vault by ID
                    // Replace with an actual item ID from your vault
                    var account = Client.GetItem("34896000000017025", session);

                    account.Switch(a => DumpAccount(a, "Single item retrieved"), no => Console.WriteLine($"No item: {no}"));
                }
                else
                {
                    // Stage 2b: Download entire vault
                    var vault = Client.DownloadVault(session);

                    // Print the decrypted accounts
                    for (var i = 0; i < vault.Accounts.Length; ++i)
                        DumpAccount(vault.Accounts[i], (i + 1).ToString());
                }
            }
            catch (BaseException e)
            {
                Util.PrintException(e);
            }
            finally
            {
                // Stage 3: LogOut
                if (session != null)
                {
                    // Enable this to keep the session cookies in the secure storage and not log out.
                    // This allows the subsequent logins to reuse the previous session without doing a full login.
                    // Zoho limits the number of full logins to 20 per day.
                    var keepSession = true;

                    // Either LogOut or Dispose is required to clean up the session.
                    if (keepSession)
                        session.Dispose();
                    else
                        Client.LogOut(session, storage);
                }
            }
        }
    }
}
