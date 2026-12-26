using System;
using System.Buffers;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using V2SubAuto.Models;

namespace V2SubAuto.Services
{
    public sealed class CoreProcessInstance : IDisposable
    {
        private readonly Process _process;
        private readonly string _tempConfigPath;
        private readonly IReadOnlyCollection<int>? _leasedPorts;
        private readonly Action<int>? _onDisposed;
        private readonly int _processId;
        private bool _disposed;

        public CoreProcessInstance(
            Process process,
            string tempConfigPath,
            IReadOnlyCollection<int>? leasedPorts = null,
            Action<int>? onDisposed = null)
        {
            _process = process;
            _tempConfigPath = tempConfigPath;
            _leasedPorts = leasedPorts;
            _onDisposed = onDisposed;
            try { _processId = process.Id; } catch { _processId = -1; }
        }

        public bool HasExited
        {
            get
            {
                try { return _process.HasExited; } catch { return true; }
            }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;

            try
            {
                if (!_process.HasExited)
                {
                    _process.Kill(entireProcessTree: true);
                    _process.WaitForExit(1000);
                }
            }
            catch
            {
                // Best-effort cleanup
            }
            finally
            {
                if (_processId > 0)
                {
                    try { _onDisposed?.Invoke(_processId); } catch { }
                }
                try { _process.Dispose(); } catch { }
                try
                {
                    if (File.Exists(_tempConfigPath))
                        File.Delete(_tempConfigPath);
                }
                catch { }
                PortAllocator.ReleasePorts(_leasedPorts);
            }
        }
    }

    public sealed class CoreProcessRunner : IDisposable
    {
        private readonly string _tempDirectory;
        private readonly object _jobLock = new();
        private readonly ConcurrentDictionary<int, Process> _trackedProcesses = new();
        private IntPtr _jobHandle;
        private static readonly Regex AnsiEscapeRegex = new(@"\x1B\[[0-9;]*[A-Za-z]", RegexOptions.Compiled);
        private static readonly Regex NodeIdentifierRegex = new(@"(?:proxy|mixed|relay)\d+|(?:outbound|endpoint|inbound)\[\d+\]", RegexOptions.Compiled | RegexOptions.IgnoreCase);
        private bool _disposed;

        public event Action<string>? OnWarning;

        public CoreProcessRunner(string dataDirectory)
        {
            _tempDirectory = Path.Combine(dataDirectory, "temp");
            Directory.CreateDirectory(_tempDirectory);
            _jobHandle = OperatingSystem.IsWindows() ? CreateKillOnCloseJobObject() : IntPtr.Zero;
        }

        public async Task<(CoreProcessInstance? Instance, string? ErrorMessage)> StartCoreAsync(
            CoreEngineType coreType,
            string executablePath,
            string jsonConfig,
            int probePort,
            CancellationToken ct,
            IReadOnlyCollection<int>? leasedPorts = null,
            int nodeCount = 1,
            int firstProbePort = 0)
        {
            if (string.IsNullOrWhiteSpace(executablePath) || !File.Exists(executablePath))
            {
                PortAllocator.ReleasePorts(leasedPorts);
                return (null, $"Executable not found: {executablePath}");
            }

            string? configPath = null;
            Process? proc = null;
            int childPid = -1;

            try
            {
                Directory.CreateDirectory(_tempDirectory);
                configPath = Path.Combine(_tempDirectory, $"test_{coreType}_{Guid.NewGuid():N}.json");
                await File.WriteAllTextAsync(configPath, jsonConfig, ct).ConfigureAwait(false);

                var psi = new ProcessStartInfo
                {
                    FileName = executablePath,
                    WorkingDirectory = Path.GetDirectoryName(executablePath) ?? AppContext.BaseDirectory,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };

                psi.ArgumentList.Add("run");
                psi.ArgumentList.Add("-c");
                psi.ArgumentList.Add(configPath);

                var outputLock = new object();
                string? fatalLine = null;
                string? panicLine = null;
                string? lastNonWarningLine = null;
                var stdoutDone = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                var stderrDone = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

                void AppendOutput(string? line)
                {
                    if (string.IsNullOrWhiteSpace(line)) return;
                    var trimmed = AnsiEscapeRegex.Replace(line, string.Empty).Trim();

                    // Ignore Xray deprecation warnings so they never drown out real startup errors
                    if (trimmed.Contains("[Warning]", StringComparison.OrdinalIgnoreCase))
                        return;

                    lock (outputLock)
                    {
                        lastNonWarningLine = trimmed;

                        if (panicLine == null && trimmed.StartsWith("panic:", StringComparison.OrdinalIgnoreCase))
                        {
                            panicLine = trimmed;
                        }
                        if (trimmed.Contains("Failed to start", StringComparison.OrdinalIgnoreCase) ||
                            trimmed.Contains("infra/conf", StringComparison.OrdinalIgnoreCase) ||
                            trimmed.Contains("FATAL", StringComparison.OrdinalIgnoreCase))
                        {
                            if (fatalLine == null ||
                                (!NodeIdentifierRegex.IsMatch(fatalLine) && NodeIdentifierRegex.IsMatch(trimmed)))
                            {
                                fatalLine = trimmed;
                            }
                        }
                    }
                }

                proc = new Process { StartInfo = psi, EnableRaisingEvents = false };
                proc.ErrorDataReceived += (_, e) =>
                {
                    if (e.Data == null) stderrDone.TrySetResult(true);
                    else AppendOutput(e.Data);
                };
                proc.OutputDataReceived += (_, e) =>
                {
                    if (e.Data == null) stdoutDone.TrySetResult(true);
                    else AppendOutput(e.Data);
                };

                if (!proc.Start())
                {
                    proc.Dispose();
                    TryDelete(configPath);
                    PortAllocator.ReleasePorts(leasedPorts);
                    return (null, "Process failed to start.");
                }

                childPid = proc.Id;
                _trackedProcesses[childPid] = proc;

                lock (_jobLock)
                {
                    if (_disposed)
                    {
                        _trackedProcesses.TryRemove(childPid, out _);
                        KillAndWait(proc);
                        TryDelete(configPath);
                        PortAllocator.ReleasePorts(leasedPorts);
                        return (null, "CoreProcessRunner has been disposed.");
                    }

                    if (_jobHandle != IntPtr.Zero)
                    {
                        try
                        {
                            if (!AssignProcessToJobObject(_jobHandle, proc.Handle))
                            {
                                int win32Err = Marshal.GetLastWin32Error();
                                OnWarning?.Invoke($"AssignProcessToJobObject failed for core PID {childPid} (Win32 error {win32Err}); using explicit process-tree cleanup fallback.");
                            }
                        }
                        catch (Exception ex)
                        {
                            OnWarning?.Invoke($"AssignProcessToJobObject exception for core PID {childPid}: {ex.Message}");
                        }
                    }
                }

                proc.BeginOutputReadLine();
                proc.BeginErrorReadLine();

                // Fast readiness polling (15ms loop, scaled deadline for large batches, verifying child PID ownership on Windows)
                int startupBudgetMs = Math.Clamp(2500 + nodeCount * 8, 2500, 6000);
                var deadline = Stopwatch.StartNew();
                bool firstReady = firstProbePort <= 0 || firstProbePort == probePort;
                bool lastReady = probePort <= 0;
                string? portCollisionError = null;

                while (deadline.ElapsedMilliseconds < startupBudgetMs)
                {
                    ct.ThrowIfCancellationRequested();

                    if (proc.HasExited)
                    {
                        var err = await CaptureExitErrorAsync(proc, stdoutDone.Task, stderrDone.Task, outputLock, () => panicLine ?? fatalLine, () => lastNonWarningLine).ConfigureAwait(false);
                        UntrackProcess(childPid);
                        proc.Dispose();
                        TryDelete(configPath);
                        PortAllocator.ReleasePorts(leasedPorts);
                        return (null, err);
                    }

                    if (!firstReady)
                    {
                        var check = await CheckLocalPortReadyForPidAsync(firstProbePort, childPid, ct).ConfigureAwait(false);
                        if (check.ForeignOwnerPid > 0)
                        {
                            portCollisionError = $"Port {firstProbePort} is occupied by unrelated process PID {check.ForeignOwnerPid} (expected core PID {childPid}).";
                            break;
                        }
                        if (check.IsReady)
                        {
                            firstReady = true;
                        }
                    }

                    if (!lastReady)
                    {
                        var check = await CheckLocalPortReadyForPidAsync(probePort, childPid, ct).ConfigureAwait(false);
                        if (check.ForeignOwnerPid > 0)
                        {
                            portCollisionError = $"Port {probePort} is occupied by unrelated process PID {check.ForeignOwnerPid} (expected core PID {childPid}).";
                            break;
                        }
                        if (check.IsReady)
                        {
                            lastReady = true;
                        }
                    }

                    if (firstReady && lastReady)
                    {
                        // Brief settle window for large multi-inbound batches where inbounds bind concurrently
                        if (nodeCount > 50)
                        {
                            await Task.Delay(40, ct).ConfigureAwait(false);
                        }
                        break;
                    }

                    await Task.Delay(15, ct).ConfigureAwait(false);
                }

                if (portCollisionError != null)
                {
                    KillAndWait(proc);
                    UntrackProcess(childPid);
                    proc.Dispose();
                    TryDelete(configPath);
                    PortAllocator.ReleasePorts(leasedPorts);
                    return (null, portCollisionError);
                }

                if (proc.HasExited)
                {
                    var err = await CaptureExitErrorAsync(proc, stdoutDone.Task, stderrDone.Task, outputLock, () => panicLine ?? fatalLine, () => lastNonWarningLine).ConfigureAwait(false);
                    UntrackProcess(childPid);
                    proc.Dispose();
                    TryDelete(configPath);
                    PortAllocator.ReleasePorts(leasedPorts);
                    return (null, err);
                }

                if ((!firstReady || !lastReady) && probePort > 0)
                {
                    int missingPort = !firstReady ? firstProbePort : probePort;
                    KillAndWait(proc);
                    var err = await CaptureExitErrorAsync(proc, stdoutDone.Task, stderrDone.Task, outputLock, () => panicLine ?? fatalLine, () => lastNonWarningLine).ConfigureAwait(false);
                    UntrackProcess(childPid);
                    proc.Dispose();
                    TryDelete(configPath);
                    PortAllocator.ReleasePorts(leasedPorts);
                    return (null, $"Core (PID {childPid}) did not open port {missingPort} within {startupBudgetMs}ms ({err})");
                }

                return (new CoreProcessInstance(proc, configPath, leasedPorts, UntrackProcess), null);
            }
            catch (OperationCanceledException)
            {
                KillAndWait(proc);
                UntrackProcess(childPid);
                try { proc?.Dispose(); } catch { }
                if (configPath != null) TryDelete(configPath);
                PortAllocator.ReleasePorts(leasedPorts);
                throw;
            }
            catch (Exception ex)
            {
                KillAndWait(proc);
                UntrackProcess(childPid);
                try { proc?.Dispose(); } catch { }
                if (configPath != null) TryDelete(configPath);
                PortAllocator.ReleasePorts(leasedPorts);
                return (null, ex.Message);
            }
        }

        private void UntrackProcess(int pid)
        {
            if (pid > 0)
            {
                _trackedProcesses.TryRemove(pid, out _);
            }
        }

        private static void KillAndWait(Process? proc)
        {
            if (proc == null) return;
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                    proc.WaitForExit(1000);
                }
            }
            catch { }
        }

        private static async Task<string> CaptureExitErrorAsync(
            Process proc,
            Task stdoutDone,
            Task stderrDone,
            object outputLock,
            Func<string?> getFatal,
            Func<string?> getLast)
        {
            int exitCode = -1;
            try
            {
                // Wait briefly for async stdout/stderr callbacks to finish draining
                await Task.WhenAny(Task.WhenAll(stdoutDone, stderrDone), Task.Delay(400)).ConfigureAwait(false);
                if (proc.HasExited)
                {
                    exitCode = proc.ExitCode;
                }
            }
            catch { }

            lock (outputLock)
            {
                return getFatal() ?? getLast() ?? $"Core exited with code {exitCode}";
            }
        }

        private static async Task<(bool IsReady, int ForeignOwnerPid)> CheckLocalPortReadyForPidAsync(int port, int expectedPid, CancellationToken ct)
        {
            if (OperatingSystem.IsWindows())
            {
                if (TryGetWindowsTcpListenerOwnerPid(port, out int ownerPid))
                {
                    if (ownerPid == expectedPid)
                    {
                        return (true, 0);
                    }
                    if (ownerPid > 0)
                    {
                        return (false, ownerPid);
                    }
                    return (false, 0);
                }
            }

            // Fallback when non-Windows or TCP table query unavailable
            bool listening = await IsLocalPortListeningAsync(port, ct).ConfigureAwait(false);
            return (listening, 0);
        }

        private static async Task<bool> IsLocalPortListeningAsync(int port, CancellationToken ct)
        {
            try
            {
                using var tcp = new TcpClient();
                using var probeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                probeCts.CancelAfter(60);
                await tcp.ConnectAsync("127.0.0.1", port, probeCts.Token).ConfigureAwait(false);
                return true;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                return false;
            }
        }

        public void CleanupTempDirectory()
        {
            try
            {
                if (!Directory.Exists(_tempDirectory)) return;
                foreach (var file in Directory.GetFiles(_tempDirectory, "test_*.json"))
                {
                    TryDelete(file);
                }
            }
            catch { }
        }

        public void Dispose()
        {
            lock (_jobLock)
            {
                if (_disposed) return;
                _disposed = true;

                // Explicit fallback cleanup for any tracked child processes (e.g., if job assignment failed)
                foreach (var kvp in _trackedProcesses)
                {
                    if (_trackedProcesses.TryRemove(kvp.Key, out var p))
                    {
                        KillAndWait(p);
                    }
                }

                if (_jobHandle != IntPtr.Zero)
                {
                    try { CloseHandle(_jobHandle); } catch { }
                    _jobHandle = IntPtr.Zero;
                }
            }
        }

        private static void TryDelete(string path)
        {
            try { if (File.Exists(path)) File.Delete(path); } catch { }
        }

        // =====================================================================
        // Win32 TCP Listener Owner PID Check (GetExtendedTcpTable)
        // =====================================================================
        private const int AfInet = 2;
        private const int TcpTableOwnerPidListener = 3;
        private const uint MibTcpStateListen = 2;
        private const uint LoopbackIpv4NetworkOrder = 0x0100007F; // 127.0.0.1 in network byte order

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_OWNER_PID
        {
            public uint dwState;
            public uint dwLocalAddr;
            public uint dwLocalPort;
            public uint dwRemoteAddr;
            public uint dwRemotePort;
            public uint dwOwningPid;
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(
            IntPtr pTcpTable,
            ref int pdwSize,
            [MarshalAs(UnmanagedType.Bool)] bool bOrder,
            int ulAf,
            int tableClass,
            uint reserved);

        private const uint ErrorInsufficientBuffer = 122;

        private static bool TryGetWindowsTcpListenerOwnerPid(int targetPort, out int ownerPid)
        {
            ownerPid = 0;
            byte[]? rented = null;
            try
            {
                int bufferSize = 0;
                _ = GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, false, AfInet, TcpTableOwnerPidListener, 0);
                if (bufferSize <= 0)
                    return false;

                bufferSize += 1024; // Headroom for sockets opened between size query and table fetch

                for (int attempt = 0; attempt < 3; attempt++)
                {
                    if (rented == null || rented.Length < bufferSize)
                    {
                        if (rented != null) ArrayPool<byte>.Shared.Return(rented);
                        rented = ArrayPool<byte>.Shared.Rent(bufferSize);
                    }

                    int callSize = rented.Length;
                    var pin = GCHandle.Alloc(rented, GCHandleType.Pinned);
                    try
                    {
                        IntPtr buffer = pin.AddrOfPinnedObject();
                        uint ret = GetExtendedTcpTable(buffer, ref callSize, false, AfInet, TcpTableOwnerPidListener, 0);
                        if (ret == ErrorInsufficientBuffer)
                        {
                            bufferSize = Math.Max(callSize + 1024, rented.Length * 2);
                            continue;
                        }
                        if (ret != 0)
                            return false;

                        int rowCount = Marshal.ReadInt32(buffer);
                        IntPtr rowPtr = IntPtr.Add(buffer, 4);
                        int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();

                        for (int i = 0; i < rowCount; i++)
                        {
                            var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                            if (row.dwState == MibTcpStateListen &&
                                (row.dwLocalAddr == LoopbackIpv4NetworkOrder || row.dwLocalAddr == 0))
                            {
                                int localPort = (int)(((row.dwLocalPort & 0xFF) << 8) | ((row.dwLocalPort >> 8) & 0xFF));
                                if (localPort == targetPort)
                                {
                                    ownerPid = (int)row.dwOwningPid;
                                    return true;
                                }
                            }
                            rowPtr = IntPtr.Add(rowPtr, rowSize);
                        }

                        // Table query succeeded and no process is listening on targetPort yet
                        return true;
                    }
                    finally
                    {
                        pin.Free();
                    }
                }

                return false;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (rented != null)
                {
                    ArrayPool<byte>.Shared.Return(rented);
                }
            }
        }

        // =====================================================================
        // Win32 Job Object (KILL_ON_JOB_CLOSE) to prevent orphaned core processes
        // =====================================================================
        private const int JobObjectExtendedLimitInformationClass = 9;
        private const uint JobObjectLimitKillOnJobClose = 0x00002000;

        [StructLayout(LayoutKind.Sequential)]
        private struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string? lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetInformationJobObject(
            IntPtr hJob,
            int infoType,
            ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION lpJobObjectInfo,
            uint cbJobObjectInfoLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        private static IntPtr CreateKillOnCloseJobObject()
        {
            try
            {
                var handle = CreateJobObject(IntPtr.Zero, null);
                if (handle == IntPtr.Zero) return IntPtr.Zero;

                var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION
                {
                    BasicLimitInformation = new JOBOBJECT_BASIC_LIMIT_INFORMATION
                    {
                        LimitFlags = JobObjectLimitKillOnJobClose
                    }
                };

                uint length = (uint)Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
                if (!SetInformationJobObject(handle, JobObjectExtendedLimitInformationClass, ref info, length))
                {
                    CloseHandle(handle);
                    return IntPtr.Zero;
                }

                return handle;
            }
            catch
            {
                return IntPtr.Zero;
            }
        }
    }
}
