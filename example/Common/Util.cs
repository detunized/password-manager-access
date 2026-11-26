// Copyright (C) Dmitry Yakimenko (detunized@gmail.com).
// Licensed under the terms of the MIT license. See LICENCE for details.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using OtpNet;
using PasswordManagerAccess.Common;

namespace PasswordManagerAccess.Example.Common
{
    public static class Util
    {
        // Look for config.yaml starting form current directory and up to 4 levels and then load it
        public static Dictionary<string, string> ReadConfig()
        {
            var filename = FindFile("config.yaml", 3);
            if (filename == null)
                throw new InvalidOperationException("config.yaml not found");

            return ReadConfig(filename);
        }

        // Read YAML-like config. The values are taken as they are, except the ones in quotes, which lose the quotes
        // like in YAML. Example:
        // username: dude
        // password: farout
        // passphrase: "  far out  "
        // url: https://lebowski.com
        public static Dictionary<string, string> ReadConfig(string filename)
        {
            return ParseConfig(File.ReadAllLines(filename));
        }

        public static Dictionary<string, string> ParseConfig(string contents)
        {
            return ParseConfig(contents.Split('\n'));
        }

        public static Dictionary<string, string> ParseConfig(string[] lines)
        {
            return lines
                .Select(line => line.Trim())
                .Where(line => line.Length > 0 && !line.StartsWith("#"))
                .Select(line => line.Split(new[] { ':' }, 2))
                .Where(parts => parts.Length == 2)
                .ToDictionary(parts => parts[0].Trim(), parts => Unquote(parts[1].Trim()));
        }

        // Only the escapes of the quotes themselves are supported: \" and \\ in double quotes and '' in single quotes.
        // Any other value, like "abc\", "a\n" or 'a'b', is taken as it is.
        internal static string Unquote(string value)
        {
            if (value.Length < 2 || value[0] is not ('"' or '\'') || value[^1] != value[0])
                return value;

            var quote = value[0];
            var escape = quote == '"' ? '\\' : '\'';
            var inner = value[1..^1];
            var result = new StringBuilder();
            for (var i = 0; i < inner.Length; i++)
            {
                var c = inner[i];
                if (c == escape && i + 1 < inner.Length && (inner[i + 1] == quote || inner[i + 1] == escape))
                {
                    result.Append(inner[++i]);
                    continue;
                }

                // An unescaped quote or an unsupported escape
                if (c == quote || c == escape)
                    return value;

                result.Append(c);
            }

            return result.ToString();
        }

        public static string FindFile(string basename, int levelsUp)
        {
            var filename = basename;
            for (int i = 0; i <= levelsUp; ++i)
            {
                if (File.Exists(filename))
                    return filename;

                filename = $"../{filename}";
            }

            return null;
        }

        public static void PrintException(BaseException e)
        {
            var color = Console.ForegroundColor;

            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine(e.Message);
            Console.ForegroundColor = ConsoleColor.DarkYellow;
            Console.WriteLine(e.StackTrace);
            Console.ForegroundColor = color;
        }

        public static void WriteLine(string text, ConsoleColor color)
        {
            var originalColor = Console.ForegroundColor;
            try
            {
                Console.ForegroundColor = color;
                Console.WriteLine(text);
            }
            finally
            {
                Console.ForegroundColor = originalColor;
            }
        }

        public static string CalculateGoogleAuthTotp(string secret)
        {
            return CalculateGoogleAuthTotp(secret, DateTime.UtcNow);
        }

        public static string CalculateGoogleAuthTotp(string secret, DateTime timestamp)
        {
            return new Totp(Base32Encoding.ToBytes(secret)).ComputeTotp(timestamp);
        }
    }
}
