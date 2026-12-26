using System;
using System.Runtime;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Data.Sqlite;

namespace V2SubAuto.Services
{
    /// <summary>
    /// Reclaims managed Gen2/LOH heap segments, SQLite connection pools,
    /// and trims the Windows process working set when the app transitions to idle
    /// (after pipeline runs, Share URL reloads, startup, or closing the UI to the tray).
    /// </summary>
    public static class MemoryTrimmer
    {
        private static readonly object TimerLock = new();
        private static Timer? _debounceTimer;
        private static int _isTrimming;
        private static volatile bool _isShuttingDown;

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetProcessWorkingSetSizeEx(
            IntPtr hProcess,
            nint dwMinimumWorkingSetSize,
            nint dwMaximumWorkingSetSize,
            uint flags);

        /// <summary>
        /// Schedules a debounced background memory trim after <paramref name="delayMs"/> milliseconds.
        /// </summary>
        public static void ScheduleTrim(int delayMs = 750)
        {
            if (_isShuttingDown) return;

            int effectiveDelay = Math.Max(50, delayMs);
            lock (TimerLock)
            {
                if (_isShuttingDown) return;
                _debounceTimer ??= new Timer(_ => TrimNow(), null, Timeout.Infinite, Timeout.Infinite);
                try
                {
                    _debounceTimer.Change(effectiveDelay, Timeout.Infinite);
                }
                catch
                {
                    // Ignore if timer was disposed during shutdown
                }
            }
        }

        /// <summary>
        /// Immediately compacts the managed heap (including LOH)
        /// and trims the OS working set on Windows.
        /// </summary>
        public static void TrimNow()
        {
            if (_isShuttingDown) return;
            if (Interlocked.Exchange(ref _isTrimming, 1) != 0)
                return;

            try
            {
                if (_isShuttingDown) return;
                try { SqliteConnection.ClearAllPools(); } catch { }

                if (_isShuttingDown) return;
                GC.WaitForPendingFinalizers();
                GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);

                if (!_isShuttingDown && OperatingSystem.IsWindows())
                {
                    try
                    {
                        _ = SetProcessWorkingSetSizeEx(GetCurrentProcess(), (nint)(-1), (nint)(-1), 0);
                    }
                    catch
                    {
                        // Best-effort OS working set trim
                    }
                }
            }
            catch
            {
                // Never crash background trim
            }
            finally
            {
                Interlocked.Exchange(ref _isTrimming, 0);
            }
        }

        public static void Shutdown()
        {
            _isShuttingDown = true;
            lock (TimerLock)
            {
                if (_debounceTimer != null)
                {
                    try { _debounceTimer.Dispose(); } catch { }
                    _debounceTimer = null;
                }
            }
        }
    }
}
