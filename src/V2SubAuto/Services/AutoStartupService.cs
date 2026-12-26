using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

namespace V2SubAuto.Services
{
    /// <summary>
    /// Registers or removes Windows 11 login auto-startup via HKCU\...\Run,
    /// matching V2RayN's AutoStartupHandler approach with per-path unique key.
    /// </summary>
    public static class AutoStartupService
    {
        private const string RunRegistryPath = @"Software\Microsoft\Windows\CurrentVersion\Run";

        public static string GetRegistryValueName()
        {
            var baseDir = AppContext.BaseDirectory.TrimEnd('\\', '/').ToLowerInvariant();
            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(baseDir)))[..12];
            return $"V2SubAuto_{hash}";
        }

        private static string? TryGetLegacyMd5RegistryValueName()
        {
            try
            {
                var baseDir = AppContext.BaseDirectory.TrimEnd('\\', '/').ToLowerInvariant();
                var hash = Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(baseDir)))[..8];
                return $"V2SubAuto_{hash}";
            }
            catch
            {
                // MD5 may be blocked when Windows FIPS 140-2 compliance policy is enabled
                return null;
            }
        }

        public static string GetExecutablePath()
        {
            if (!string.IsNullOrWhiteSpace(Environment.ProcessPath))
                return Environment.ProcessPath;

            try
            {
                using var currentProcess = Process.GetCurrentProcess();
                var mainModulePath = currentProcess.MainModule?.FileName;
                if (!string.IsNullOrWhiteSpace(mainModulePath))
                    return mainModulePath;
            }
            catch
            {
                // Fall back to default exe path
            }

            return Path.Combine(AppContext.BaseDirectory, "V2SubAuto.exe");
        }

        public static bool Apply(bool enable) => Apply(enable, out _);

        public static bool Apply(bool enable, out string? errorMessage)
        {
            errorMessage = null;
            try
            {
                var name = GetRegistryValueName();
                var legacyName = TryGetLegacyMd5RegistryValueName();

                if (enable)
                {
                    using var key = Registry.CurrentUser.CreateSubKey(RunRegistryPath, writable: true);
                    if (key == null)
                    {
                        errorMessage = $"Could not open or create HKCU\\{RunRegistryPath}.";
                        return false;
                    }

                    var exePath = GetExecutablePath();
                    key.SetValue(name, $"\"{exePath}\" --autostart", RegistryValueKind.String);
                    if (!string.IsNullOrEmpty(legacyName) && !string.Equals(legacyName, name, StringComparison.Ordinal))
                    {
                        key.DeleteValue(legacyName, throwOnMissingValue: false);
                    }
                }
                else
                {
                    using var key = Registry.CurrentUser.OpenSubKey(RunRegistryPath, writable: true);
                    if (key == null)
                    {
                        // Run key does not exist, so auto-start is already disabled
                        return true;
                    }

                    key.DeleteValue(name, throwOnMissingValue: false);
                    if (!string.IsNullOrEmpty(legacyName))
                    {
                        key.DeleteValue(legacyName, throwOnMissingValue: false);
                    }
                }
                return true;
            }
            catch (Exception ex)
            {
                errorMessage = ex.Message;
                return false;
            }
        }

        public static bool IsEnabled()
        {
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(RunRegistryPath, writable: false);
                if (key == null) return false;
                var val = key.GetValue(GetRegistryValueName()) as string;
                if (string.IsNullOrWhiteSpace(val)) return false;

                var exePath = GetExecutablePath();
                if (string.IsNullOrWhiteSpace(exePath)) return false;

                var trimmed = val.Trim();
                string storedPath = trimmed.StartsWith('"')
                    ? trimmed[1..Math.Max(1, trimmed.IndexOf('"', 1))]
                    : trimmed.Split(' ', 2)[0];
                return string.Equals(Path.GetFullPath(storedPath), Path.GetFullPath(exePath), StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }
    }
}
