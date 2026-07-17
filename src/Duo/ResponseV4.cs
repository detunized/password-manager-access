// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using Newtonsoft.Json;

namespace PasswordManagerAccess.Duo.ResponseV4
{
    public class Data
    {
        [JsonProperty("phones")]
        public Phone[] Phones;

        [JsonProperty("auth_method_order")]
        public Method[] Methods;
    }

    public class Phone
    {
        [JsonProperty("index")]
        public string Id;

        [JsonProperty("name")]
        public string Name;

        [JsonProperty("key")]
        public string Key;

        [JsonProperty("next_passcode")]
        public string NextPasscode;
    }

    public class Method
    {
        [JsonProperty("deviceKey")]
        public string DeviceKey;

        [JsonProperty("factor")]
        public string Factor;
    }

    public class Status
    {
        [JsonProperty("status_code")]
        public string Code;

        [JsonProperty("result")]
        public string Result;

        [JsonProperty("reason")]
        public string Reason;
    }

    public class PromptEvaluation
    {
        // Newer Duo tenants nest the factors under auth_factors_context. Older tenants expose them both
        // nested and at the top level, so the nested copy is present everywhere and is preferred.
        [JsonProperty("auth_factors_context")]
        public PromptAuthFactorsContext AuthFactorsContext;

        [JsonProperty("available_unified_auth_factors")]
        public PromptAvailableFactors AvailableFactors;
    }

    public class PromptAuthFactorsContext
    {
        [JsonProperty("available_unified_auth_factors")]
        public PromptAvailableFactors AvailableFactors;
    }

    public class PromptAvailableFactors
    {
        [JsonProperty("factors")]
        public PromptFactor[] Factors;
    }

    public class PromptFactor
    {
        [JsonProperty("factor_type")]
        public string Type;

        [JsonProperty("device_info")]
        public PromptDevice Device;

        [JsonProperty("phone_info")]
        public PromptDevice Phone;

        [JsonProperty("pkeys")]
        public string[] PKeys;
    }

    public class PromptDevice
    {
        [JsonProperty("pkey")]
        public string PKey;

        [JsonProperty("name")]
        public string Name;
    }

    public class FactorSubmit
    {
        [JsonProperty("push_txid")]
        public string PushTransactionId;

        [JsonProperty("txid")]
        public string TransactionId;
    }

    public class FactorStatusEnvelope
    {
        [JsonProperty("result")]
        public FactorStatus Result;
    }

    public class FactorStatus
    {
        [JsonProperty("result")]
        public string Outcome;

        [JsonProperty("reason")]
        public string Reason;

        // Set on intermediate polls (e.g. 13 = push sent). Terminal polls put the verdict's status
        // inside auth_result.authn_evaluation.status_enum instead.
        [JsonProperty("status_enum")]
        public int StatusEnum;

        // Present on the terminal poll response. The outer Outcome is "SUCCESS" even when the user
        // denied; the actual verdict lives in authn_evaluation.is_allowed inside auth_result.
        [JsonProperty("auth_result")]
        public AuthResult AuthResult;
    }

    public class PhoneCallStatus
    {
        [JsonProperty("result")]
        public string Result;

        [JsonProperty("status_enum")]
        public int StatusEnum;

        // Only present once polling reaches a terminal state. Carries the actual auth verdict
        // in authn_evaluation.is_allowed (Result remains "SUCCESS" even when the user denied).
        [JsonProperty("auth_result")]
        public AuthResult AuthResult;
    }

    // Shape used by terminal Duo responses: nested under "auth_result" for phone_call's poll,
    // or returned directly at .response for sms_otp's submit endpoint.
    public class AuthResult
    {
        [JsonProperty("authn_evaluation")]
        public AuthEvaluation AuthnEvaluation;
    }

    public class AuthEvaluation
    {
        [JsonProperty("is_allowed")]
        public bool IsAllowed;

        [JsonProperty("status_enum")]
        public int StatusEnum;
    }

    public class FinalizeAuth
    {
        [JsonProperty("url")]
        public string Url;
    }
}
