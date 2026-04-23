// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System.Threading;

namespace PasswordManagerAccess.ZohoVault.Ui
{
    public interface IUi
    {
        // Opens `verificationUrl` in a browser so the user can sign in to Zoho and approve this
        // device. The library polls for approval in parallel; `libraryDone` fires when polling
        // finishes (success, error, or timeout) so a modal UI can close itself. The user is
        // considered to have canceled if this method returns before `libraryDone` fires.
        //
        // Default implementation is a no-op so existing IUi implementers on the password login
        // path don't need to change. Override when using the OAuth login path.
        void AuthorizeOAuth(string verificationUrl, CancellationToken libraryDone) { }

        // To cancel return Passcode.Cancel
        public abstract Passcode ProvideGoogleAuthPasscode();
    }

    // Passcode result
    public class Passcode
    {
        // Return this to signal the cancellation of the operation
        public static readonly Passcode Cancel = new Passcode("cancel", false);

        public readonly string Code;
        public readonly bool RememberMe;

        public Passcode(string code, bool rememberMe)
        {
            Code = code;
            RememberMe = rememberMe;
        }
    }
}
