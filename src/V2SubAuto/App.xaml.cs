using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;
using V2SubAuto.Models;
using V2SubAuto.Services;
using V2SubAuto.Views;

namespace V2SubAuto
{
    public partial class App : Application
    {
        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        private Mutex? _singleInstanceMutex;
        private System.Windows.Forms.NotifyIcon? _trayIcon;
        private System.Windows.Forms.ContextMenuStrip? _trayMenu;
        private Font? _trayOpenFont;
        private Icon? _generatedIcon;

        private AppLogBuffer _logBuffer = null!;
        private SettingsService _settingsService = null!;
        private AppSettings _settings = null!;
        private CoreProcessRunner _coreRunner = null!;
        private SpeedtestEngine _speedtestEngine = null!;
        private LocalSubscriptionServer _localServer = null!;
        private V2RayNShareService _shareService = null!;
        private PipelineOrchestrator _orchestrator = null!;
        private MainWindow? _mainWindow;

        private bool _isExiting;

        protected override void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);

            DispatcherUnhandledException += OnDispatcherUnhandledException;
            AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
            TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;

            _logBuffer = new AppLogBuffer();
            _settingsService = new SettingsService();

            // Scope single-instance mutex to resolved DataDirectory so two copies sharing %LOCALAPPDATA% never collide on settings or ports
            var normalizedDataDir = Path.GetFullPath(_settingsService.DataDirectory)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                .ToUpperInvariant();
            var dataDirHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalizedDataDir)))[..16];
            var mutexName = $"V2SubAuto_SingleInstance_{dataDirHash}";
            _singleInstanceMutex = new Mutex(true, mutexName, out bool createdNew);
            if (!createdNew)
            {
                _singleInstanceMutex.Dispose();
                _singleInstanceMutex = null;
                MessageBox.Show(
                    "V2SubAuto is already running in the system tray.",
                    "V2SubAuto",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
                Shutdown();
                return;
            }

            bool isAutoStartArg = e.Args.Any(a =>
                a.Equals("--autostart", StringComparison.OrdinalIgnoreCase) ||
                a.Equals("--minimized", StringComparison.OrdinalIgnoreCase));
            _settings = _settingsService.Load();

            // Sync Windows 11 auto-startup registry entry with settings
            bool autoStartApplied = AutoStartupService.Apply(_settings.AutoStartWithWindows, out var autoStartError);

            _coreRunner = new CoreProcessRunner(_settingsService.DataDirectory);
            _coreRunner.OnWarning += msg => _logBuffer.AddWarning(msg);

            _speedtestEngine = new SpeedtestEngine(_coreRunner, _settingsService);
            _localServer = new LocalSubscriptionServer();
            _localServer.OnLog += msg => _logBuffer.AddTimestamped(msg);

            // Pre-load last good subscription so V2RayN can fetch immediately after boot
            // without eagerly parsing ProxyNode objects until the Dashboard window is opened.
            int cachedCount = 0;
            DateTime? cachedTimestamp = null;
            var (cachedRaw, cachedB64) = _settingsService.LoadLastSubscription();

            if (string.IsNullOrWhiteSpace(cachedRaw) && !string.IsNullOrWhiteSpace(cachedB64))
            {
                cachedRaw = NodeParser.TryDecodeBase64(cachedB64) ?? string.Empty;
            }

            if (!string.IsNullOrWhiteSpace(cachedRaw))
            {
                cachedCount = CountNonEmptyLines(cachedRaw);
                cachedTimestamp = File.Exists(_settingsService.LastSubRawPath)
                    ? File.GetLastWriteTimeUtc(_settingsService.LastSubRawPath)
                    : (File.Exists(_settingsService.LastSubBase64Path)
                        ? File.GetLastWriteTimeUtc(_settingsService.LastSubBase64Path)
                        : DateTime.UtcNow);

                _localServer.UpdatePayload(cachedRaw, cachedCount, cachedTimestamp.Value);
            }

            bool requireToken = !_settings.UseLegacyUnauthenticatedUrls;
            bool serverStarted = _localServer.Start(
                _settings.LocalServerPort,
                _settings.AllowLanAccess,
                _settings.LocalServerAccessToken,
                requireToken);

            _shareService = new V2RayNShareService();
            _shareService.OnLog += msg => _logBuffer.AddRaw(msg);
            bool shareServerStarted = _shareService.ApplyConfiguration(
                _settings.V2RayNConfigFolder,
                _settings.V2RayNSubscriptionGroup,
                _settings.ShareServerPort,
                _settings.ShareAllowLanAccess,
                _settings.ShareServerAccessToken,
                requireToken);

            _orchestrator = new PipelineOrchestrator(
                _settings,
                _settingsService,
                _speedtestEngine,
                _localServer,
                _coreRunner);
            _orchestrator.OnLog += msg => _logBuffer.AddRaw(msg);

            if (cachedCount > 0)
            {
                _orchestrator.InitializeCachedState(cachedCount, cachedTimestamp);
            }

            SetupTrayIcon(cachedCount);

            if (!autoStartApplied)
            {
                var detail = string.IsNullOrWhiteSpace(autoStartError) ? string.Empty : $" ({autoStartError})";
                _logBuffer.AddWarning($"Could not update Windows auto-startup registry entry{detail}.");
            }

            if (!serverStarted)
            {
                var msg = $"Subscription server could not bind to port {_settings.LocalServerPort}. Change the port in Settings and save.";
                _logBuffer.AddWarning(msg);
                _trayIcon?.ShowBalloonTip(4000, "V2SubAuto — Port Bind Error", msg, System.Windows.Forms.ToolTipIcon.Warning);
            }

            if (!shareServerStarted)
            {
                var msg = $"Share URL server could not bind to port {_settings.ShareServerPort}. Click Configure... next to Share URL to choose another port.";
                _logBuffer.AddWarning(msg);
            }

            _orchestrator.OnSnapshotChanged += snapshot =>
            {
                Dispatcher.BeginInvoke(() =>
                {
                    if (_trayIcon != null)
                    {
                        var tip = snapshot.IsRunning
                            ? $"V2SubAuto: {snapshot.CurrentStage}"
                            : $"V2SubAuto: Serving {snapshot.FinalSurvivingCount} configs";
                        _trayIcon.Text = tip.Length > 63 ? tip[..63] : tip;
                    }
                });
            };

            // Only instantiate MainWindow if starting visible; otherwise stay ultra-lightweight in the system tray
            if (!isAutoStartArg && !_settings.StartMinimizedToTray)
            {
                ShowMainWindow();
            }

            // Start periodic schedule and immediately run pipeline on startup if enabled
            _orchestrator.StartScheduler();
            if (_settings.RunImmediatelyOnStartup)
            {
                _ = Task.Run(() => _orchestrator.RunPipelineAsync());
            }
            else
            {
                MemoryTrimmer.ScheduleTrim(1500);
            }
        }

        private static int CountNonEmptyLines(string text)
        {
            int count = 0;
            bool inLine = false;
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (c == '\r' || c == '\n')
                {
                    if (inLine)
                    {
                        count++;
                        inLine = false;
                    }
                }
                else if (!char.IsWhiteSpace(c))
                {
                    inLine = true;
                }
            }
            if (inLine) count++;
            return count;
        }

        private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
        {
            if (_isExiting)
                return;

            try
            {
                _logBuffer?.AddWarning($"Unexpected UI error: {e.Exception.Message}");
            }
            catch { }

            // Allow fatal runtime exceptions to terminate rather than leaving the app in a corrupted state
            if (e.Exception is OutOfMemoryException or StackOverflowException or AccessViolationException)
                return;

            e.Handled = true;
        }

        private void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
        {
            if (_isExiting) return;
            try
            {
                var msg = e.ExceptionObject is Exception ex ? ex.Message : e.ExceptionObject?.ToString() ?? "Unknown error";
                _logBuffer?.AddWarning($"Unhandled background error: {msg}");
            }
            catch { }
        }

        private void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
        {
            if (_isExiting) return;
            try
            {
                _logBuffer?.AddWarning($"Unobserved task error: {e.Exception.GetBaseException().Message}");
            }
            catch { }
            e.SetObserved();
        }

        private void SetupTrayIcon(int initialServingCount)
        {
            _generatedIcon = CreateTrayIcon();
            _trayMenu = new System.Windows.Forms.ContextMenuStrip();

            var openItem = new System.Windows.Forms.ToolStripMenuItem("Open Dashboard");
            _trayOpenFont = new Font(openItem.Font, System.Drawing.FontStyle.Bold);
            openItem.Font = _trayOpenFont;
            openItem.Click += (_, _) => Dispatcher.BeginInvoke(ShowMainWindow);

            var runItem = new System.Windows.Forms.ToolStripMenuItem("Run Pipeline Now");
            runItem.Click += (_, _) => _ = Task.Run(() => _orchestrator.RunPipelineAsync());

            var stopItem = new System.Windows.Forms.ToolStripMenuItem("Stop Current Run");
            stopItem.Click += (_, _) => _orchestrator.CancelCurrentRun();

            var copyUrlItem = new System.Windows.Forms.ToolStripMenuItem("Copy Share URL");
            copyUrlItem.Click += (_, _) => Dispatcher.BeginInvoke(() =>
            {
                try
                {
                    if (_shareService.IsConfigured && _shareService.IsRunning && !string.IsNullOrEmpty(_shareService.ShareUrl))
                    {
                        Clipboard.SetText(_shareService.ShareUrl);
                        var tokenSuffix = _shareService.RequireAuthToken ? " (with access token)" : string.Empty;
                        _trayIcon?.ShowBalloonTip(2000, "V2SubAuto", $"Copied {_shareService.DisplayShareUrl}{tokenSuffix}", System.Windows.Forms.ToolTipIcon.Info);
                    }
                    else
                    {
                        var tipMsg = !_shareService.IsConfigured
                            ? "Share URL is not configured. Open Dashboard and click Configure..."
                            : "Share URL server is not running.";
                        _trayIcon?.ShowBalloonTip(2500, "V2SubAuto", tipMsg, System.Windows.Forms.ToolTipIcon.Warning);
                    }
                }
                catch { }
            });

            var copyLanUrlItem = new System.Windows.Forms.ToolStripMenuItem("Copy Sub URL");
            copyLanUrlItem.Click += (_, _) => Dispatcher.BeginInvoke(() =>
            {
                try
                {
                    if (_localServer.IsRunning)
                    {
                        var urlToCopy = _localServer.LanSubscriptionUrl ?? _localServer.SubscriptionUrl;
                        var displayUrl = _localServer.DisplayLanSubscriptionUrl ?? _localServer.DisplaySubscriptionUrl;
                        Clipboard.SetText(urlToCopy);
                        var tokenSuffix = _localServer.RequireAuthToken ? " (with access token)" : string.Empty;
                        _trayIcon?.ShowBalloonTip(2000, "V2SubAuto", $"Copied {displayUrl}{tokenSuffix}", System.Windows.Forms.ToolTipIcon.Info);
                    }
                    else
                    {
                        _trayIcon?.ShowBalloonTip(2500, "V2SubAuto", "Local subscription server is not running.", System.Windows.Forms.ToolTipIcon.Warning);
                    }
                }
                catch { }
            });

            var exitItem = new System.Windows.Forms.ToolStripMenuItem("Exit");
            exitItem.Click += (_, _) => Dispatcher.BeginInvoke(RequestExit);

            _trayMenu.Items.Add(openItem);
            _trayMenu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
            _trayMenu.Items.Add(runItem);
            _trayMenu.Items.Add(stopItem);
            _trayMenu.Items.Add(copyUrlItem);
            _trayMenu.Items.Add(copyLanUrlItem);
            _trayMenu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
            _trayMenu.Items.Add(exitItem);

            var initialTip = initialServingCount > 0
                ? $"V2SubAuto: Serving {initialServingCount} configs"
                : "V2SubAuto - Running";

            _trayIcon = new System.Windows.Forms.NotifyIcon
            {
                Icon = _generatedIcon,
                Text = initialTip.Length > 63 ? initialTip[..63] : initialTip,
                Visible = true,
                ContextMenuStrip = _trayMenu
            };

            _trayIcon.DoubleClick += (_, _) => Dispatcher.BeginInvoke(ShowMainWindow);
        }

        private void ShowMainWindow()
        {
            if (_isExiting) return;

            if (_mainWindow == null)
            {
                _mainWindow = new MainWindow(
                    _settings,
                    _settingsService,
                    _localServer,
                    _shareService,
                    _orchestrator,
                    _logBuffer,
                    RequestExit);
                _mainWindow.Closed += OnMainWindowClosed;
            }

            if (!_mainWindow.IsVisible)
            {
                _mainWindow.Show();
            }
            if (_mainWindow.WindowState == WindowState.Minimized)
            {
                _mainWindow.WindowState = WindowState.Normal;
            }
            _mainWindow.Activate();
        }

        private void OnMainWindowClosed(object? sender, EventArgs e)
        {
            if (sender is MainWindow w)
            {
                w.Closed -= OnMainWindowClosed;
                if (ReferenceEquals(_mainWindow, w))
                {
                    _mainWindow = null;
                }
            }

            if (!_isExiting)
            {
                // Release WPF visual tree, DataGrid containers, and D3D/MIL render surfaces back to Windows
                MemoryTrimmer.ScheduleTrim(500);
            }
        }

        private void RequestExit()
        {
            if (_isExiting) return;
            _isExiting = true;

            // Close MainWindow first while services are still alive so pending subscription edits commit cleanly
            if (_mainWindow != null)
            {
                _mainWindow.Closed -= OnMainWindowClosed;
                _mainWindow.AllowClose();
                try { _mainWindow.Close(); } catch { }
                _mainWindow = null;
            }

            try { MemoryTrimmer.Shutdown(); } catch { }
            try { _orchestrator.CancelCurrentRun(); } catch { }
            // Wait briefly off-dispatcher for any active pipeline run to unwind before disposing core runner & cleaning temp files
            try
            {
                var pauseLock = Task.Run(() => _orchestrator.TryPauseForCoreUpdateAsync(TimeSpan.FromSeconds(2))).GetAwaiter().GetResult();
                pauseLock?.Dispose();
            }
            catch { }

            try { _orchestrator.Dispose(); } catch { }
            try { _localServer.Dispose(); } catch { }
            try { _shareService?.Dispose(); } catch { }
            try { _coreRunner.Dispose(); } catch { }
            try { _coreRunner.CleanupTempDirectory(); } catch { }

            if (_trayIcon != null)
            {
                _trayIcon.Visible = false;
                _trayIcon.ContextMenuStrip = null;
                _trayIcon.Dispose();
                _trayIcon = null;
            }

            _trayMenu?.Dispose();
            _trayMenu = null;

            _trayOpenFont?.Dispose();
            _trayOpenFont = null;

            _generatedIcon?.Dispose();
            _generatedIcon = null;

            try { _singleInstanceMutex?.ReleaseMutex(); } catch { }
            _singleInstanceMutex?.Dispose();
            _singleInstanceMutex = null;

            Shutdown();
        }

        private static Icon CreateTrayIcon()
        {
            try
            {
                var resourceInfo = GetResourceStream(new Uri("pack://application:,,,/Assets/app.ico"));
                if (resourceInfo?.Stream != null)
                {
                    using var stream = resourceInfo.Stream;
                    return new Icon(stream, new System.Drawing.Size(32, 32));
                }
            }
            catch
            {
                // Fall back to generated vector icon if resource loading fails
            }

            using var bmp = new Bitmap(32, 32);
            using var g = Graphics.FromImage(bmp);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);

            using var bgBrush = new SolidBrush(Color.FromArgb(59, 130, 246));
            g.FillEllipse(bgBrush, 1, 1, 30, 30);

            using var font = new Font("Segoe UI", 11, System.Drawing.FontStyle.Bold, GraphicsUnit.Pixel);
            using var textBrush = new SolidBrush(Color.White);
            using var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
            g.DrawString("V2", font, textBrush, new RectangleF(0, 1, 32, 31), sf);

            IntPtr hIcon = bmp.GetHicon();
            try
            {
                using var temp = Icon.FromHandle(hIcon);
                return (Icon)temp.Clone();
            }
            finally
            {
                DestroyIcon(hIcon);
            }
        }
    }
}
