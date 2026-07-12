// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

namespace PasswordManagerAccess.Dashlane
{
    public abstract class Ui
    {
        //
        // MFA
        //

        // Passcode result
        public record Passcode(string Code, bool RememberMe)
        {
            // Return this to signal the cancellation of the operation
            public static readonly Passcode Cancel = new("cancel", false);

            // Return this to resend the email token (not valid for Google Auth)
            public static readonly Passcode Resend = new("resend", false);
        }

        // To cancel return Passcode.Cancel
        // DO NOT return Passcode.Resend, it's only valid for email passcode
        public abstract Passcode ProvideGoogleAuthPasscode(int attempt);

        // To cancel return Passcode.Cancel
        // To resend the token return Passcode.Resend
        public abstract Passcode ProvideEmailPasscode(int attempt);

        // Open the URL in a regular or embedded browser to perform the device registration.
        // The user completes the verification on the page and it displays a token request id.
        // For email 2FA the page also sends the verification code to the user's email.
        // Potentially the user might need to solve a CAPTCHA.
        // Return the token request id to continue, or an empty string to cancel.
        public abstract string OpenInBrowser(string url, int attempt);
    }
}
