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
    }

    public class FinalizeAuth
    {
        [JsonProperty("url")]
        public string Url;
    }
}
