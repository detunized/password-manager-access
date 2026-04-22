// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

namespace PasswordManagerAccess.ZohoVault.Ui
{
    public interface IUi
    {
        // Opens `verificationUrl` in a browser so the user can sign in to Zoho and approve this
        // device. `userCode` is displayed on the Zoho approval page for the user to confirm; it's
        // also already embedded in the URL, so opening the URL is usually enough. The library
        // polls for approval in parallel, so this method can return immediately — throw (or
        // Environment.Exit) to abort.
        //
        // Default implementation is a no-op so existing IUi implementers on the password login
        // path don't need to change. Override when using the OAuth login path.
        void AuthorizeOAuth(string verificationUrl, string userCode) { }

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
