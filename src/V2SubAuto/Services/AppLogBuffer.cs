using System;
using System.Collections.Generic;

namespace V2SubAuto.Services
{
    /// <summary>
    /// Lightweight, thread-safe bounded log buffer owned by App so background logs
    /// are preserved while MainWindow is closed to the system tray.
    /// </summary>
    public sealed class AppLogBuffer
    {
        public const int MaxLines = 800;

        private readonly object _lock = new();
        private readonly object _dispatchLock = new();
        private readonly Queue<string> _lines = new(64);

        public event Action<string>? OnLineAdded;

        public void AddRaw(string formattedLine)
        {
            if (string.IsNullOrEmpty(formattedLine))
                return;

            // Serialize enqueue + non-blocking dispatch order so subscribers receive lines in exact buffer order
            lock (_dispatchLock)
            {
                lock (_lock)
                {
                    if (_lines.Count >= MaxLines)
                    {
                        _lines.Dequeue();
                    }
                    _lines.Enqueue(formattedLine);
                }

                OnLineAdded?.Invoke(formattedLine);
            }
        }

        public void AddTimestamped(string message)
        {
            AddRaw($"[{DateTime.Now:HH:mm:ss}] {message}");
        }

        public void AddWarning(string message)
        {
            AddRaw($"[{DateTime.Now:HH:mm:ss}] WARNING: {message}");
        }

        public string[] Snapshot()
        {
            lock (_lock)
            {
                return _lines.ToArray();
            }
        }

        /// <summary>
        /// Atomically captures the current log buffer and subscribes to future lines
        /// without missing or duplicating entries between snapshot and subscription.
        /// </summary>
        public string[] SnapshotAndSubscribe(Action<string> handler)
        {
            lock (_dispatchLock)
            {
                string[] snapshot;
                lock (_lock)
                {
                    snapshot = _lines.ToArray();
                }
                OnLineAdded += handler;
                return snapshot;
            }
        }

        public void Clear()
        {
            lock (_lock)
            {
                _lines.Clear();
            }
        }
    }
}
