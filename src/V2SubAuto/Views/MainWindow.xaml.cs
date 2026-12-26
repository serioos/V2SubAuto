using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using V2SubAuto.Models;
using V2SubAuto.Services;

namespace V2SubAuto.Views
{
    public partial class MainWindow : Window
    {
        private static readonly SolidColorBrush BrushCoreOk = CreateFrozenBrush(52, 211, 153);
        private static readonly SolidColorBrush BrushCoreMissing = CreateFrozenBrush(251, 191, 36);
        private static readonly SolidColorBrush BrushBadgeRunning = CreateFrozenBrush(30, 58, 95);
        private static readonly SolidColorBrush BrushBadgeIdle = CreateFrozenBrush(15, 46, 34);
        private static readonly SolidColorBrush BrushShareActive = CreateFrozenBrush(96, 165, 250);
        private static readonly SolidColorBrush BrushLanActive = CreateFrozenBrush(52, 211, 153);
        private static readonly SolidColorBrush BrushLanMuted = CreateFrozenBrush(148, 163, 184);

        private AppSettings _settings;
        private readonly SettingsService _settingsService;
        private readonly LocalSubscriptionServer _localServer;
        private readonly V2RayNShareService _shareService;
        private readonly PipelineOrchestrator _orchestrator;
        private readonly AppLogBuffer _appLogBuffer;
        private readonly Action _exitAction;

        private readonly ObservableCollection<SubscriptionSource> _subscriptions = new();
        private readonly LinkedList<string> _logBuffer = new();
        private readonly ConcurrentQueue<string> _pendingLogs = new();
        private readonly DispatcherTimer _logFlushTimer;
        private readonly CancellationTokenSource _exitCts = new();
        private const int MaxLogLines = 800;
        private const int LogTrimHysteresis = 100;

        // Stored event delegates so MainWindow unsubscribes cleanly on Close and is immediately GC-eligible
        private readonly Action<string> _onLogAddedHandler;
        private readonly Action _onLocalNetworkChangedHandler;
        private readonly Action _onShareStatusChangedHandler;
        private readonly Action<PipelineSnapshot> _onSnapshotChangedHandler;
        private readonly Action<IReadOnlyList<SurvivingNodeSummary>> _onSurvivingNodesChangedHandler;

        private bool _allowClose;
        private bool _isClosed;
        private bool _isDownloadingCores;
        private bool _isCommittingSubEdit;
        private bool _logTrimDeferred;
        private int _deferredLogLines;
        private bool _subSavePending;
        private bool _subSaveLogPending;
        private bool _isServingSoFar;
        private int _serveSoFarFeedbackSeq;

        private static SolidColorBrush CreateFrozenBrush(byte r, byte g, byte b)
        {
            var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
            brush.Freeze();
            return brush;
        }

        public MainWindow(
            AppSettings settings,
            SettingsService settingsService,
            LocalSubscriptionServer localServer,
            V2RayNShareService shareService,
            PipelineOrchestrator orchestrator,
            AppLogBuffer appLogBuffer,
            Action exitAction)
        {
            InitializeComponent();

            _settings = settings;
            _settingsService = settingsService;
            _localServer = localServer;
            _shareService = shareService;
            _orchestrator = orchestrator;
            _appLogBuffer = appLogBuffer;
            _exitAction = exitAction;

            _logFlushTimer = new DispatcherTimer(DispatcherPriority.Background)
            {
                Interval = TimeSpan.FromMilliseconds(150)
            };
            _logFlushTimer.Tick += (_, _) => FlushPendingLogs();
            _logFlushTimer.Start();

            foreach (var u in AppSettings.PresetPingUrls) CmbPingUrl.Items.Add(u);
            foreach (var u in AppSettings.PresetSpeedTestUrls) CmbSpeedUrl.Items.Add(u);

            LoadSettingsIntoUi();
            RefreshCoreStatus();

            _onLogAddedHandler = EnqueueUiLog;
            // Atomically snapshot + subscribe so background logs written during window startup are never lost
            var existingLogs = _appLogBuffer.SnapshotAndSubscribe(_onLogAddedHandler);
            if (existingLogs.Length > 0)
            {
                foreach (var line in existingLogs)
                {
                    _logBuffer.AddLast(line);
                }
                TxtLogs.Text = string.Join(Environment.NewLine, _logBuffer);
                TxtLogs.ScrollToEnd();
            }

            _onLocalNetworkChangedHandler = () => Dispatcher.BeginInvoke(() =>
            {
                if (!_isClosed) UpdateSubscriptionUrlDisplay();
            });
            _onShareStatusChangedHandler = () => Dispatcher.BeginInvoke(() =>
            {
                if (!_isClosed) UpdateSubscriptionUrlDisplay();
            });
            _onSnapshotChangedHandler = snapshot => Dispatcher.BeginInvoke(() =>
            {
                if (!_isClosed) ApplySnapshot(snapshot);
            });
            _onSurvivingNodesChangedHandler = nodes => Dispatcher.BeginInvoke(() =>
            {
                if (_isClosed) return;
                NodesGrid.ItemsSource = nodes;
            });
            _localServer.OnNetworkChanged += _onLocalNetworkChangedHandler;
            _shareService.OnStatusChanged += _onShareStatusChangedHandler;
            _orchestrator.OnSnapshotChanged += _onSnapshotChangedHandler;
            _orchestrator.OnSurvivingNodesChanged += _onSurvivingNodesChangedHandler;

            var survivingNodes = _orchestrator.GetOrLoadSurvivingNodes();
            if (survivingNodes.Count > 0)
            {
                NodesGrid.ItemsSource = survivingNodes;
            }

            ApplySnapshot(_orchestrator.CurrentSnapshot);
        }

        public void AllowClose() => _allowClose = true;

        public void LogRaw(string formattedLine)
        {
            _appLogBuffer.AddRaw(formattedLine);
        }

        public void LogWarning(string message)
        {
            _appLogBuffer.AddWarning(message);
        }

        private void Window_Closing(object? sender, CancelEventArgs e)
        {
            bool committed = CommitPendingSubsGridEdits();
            if (committed || _subSavePending)
            {
                bool shouldLog = _subSaveLogPending;
                _subSavePending = false;
                _subSaveLogPending = false;
                SaveSubscriptionsToSettings(logChange: shouldLog);
            }

            // If a core download is actively running inside this window, hide instead of closing
            // so the user still sees the completion message; otherwise close completely to free WPF memory.
            if (!_allowClose && _isDownloadingCores)
            {
                e.Cancel = true;
                Hide();
                return;
            }

            _logFlushTimer.Stop();
            try { _exitCts.Cancel(); } catch { }
        }

        protected override void OnClosed(EventArgs e)
        {
            _isClosed = true;
            _logFlushTimer.Stop();

            _appLogBuffer.OnLineAdded -= _onLogAddedHandler;
            _localServer.OnNetworkChanged -= _onLocalNetworkChangedHandler;
            _shareService.OnStatusChanged -= _onShareStatusChangedHandler;
            _orchestrator.OnSnapshotChanged -= _onSnapshotChangedHandler;
            _orchestrator.OnSurvivingNodesChanged -= _onSurvivingNodesChangedHandler;

            try { _exitCts.Cancel(); } catch { }
            try { _exitCts.Dispose(); } catch { }

            NodesGrid.ItemsSource = null;
            SubsGrid.ItemsSource = null;
            _subscriptions.Clear();
            while (_pendingLogs.TryDequeue(out _)) { }
            _logBuffer.Clear();
            TxtLogs.Clear();

            base.OnClosed(e);
        }

        private void UpdateSubscriptionUrlDisplay()
        {
            if (!_shareService.IsConfigured)
            {
                TxtShareUrl.Text = "Not configured";
                TxtShareUrl.Foreground = BrushLanMuted;
                BtnCopyShareUrl.IsEnabled = false;
                TxtShareUrlMeta.Text = "(Click Configure... to share a V2RayN group)";
                TxtShareUrlMeta.Foreground = BrushLanMuted;
            }
            else if (!_shareService.IsRunning)
            {
                TxtShareUrl.Text = $"Port {_shareService.Port} unavailable";
                TxtShareUrl.Foreground = BrushLanMuted;
                BtnCopyShareUrl.IsEnabled = false;
                TxtShareUrlMeta.Text = "(Change Share URL port in Configure...)";
                TxtShareUrlMeta.Foreground = BrushCoreMissing;
            }
            else
            {
                var shareAuthLabel = _shareService.RequireAuthToken ? "token required" : "legacy · no token";
                var scopeLabel = _shareService.AllowLanAccess && !string.IsNullOrEmpty(_shareService.LanIpAddress)
                    ? $"LAN · {shareAuthLabel}"
                    : $"localhost · {shareAuthLabel}";
                TxtShareUrl.Text = $"{_shareService.DisplayShareUrl} ({scopeLabel})";
                TxtShareUrl.Foreground = BrushShareActive;
                BtnCopyShareUrl.IsEnabled = true;

                if (!string.IsNullOrEmpty(_shareService.LastError))
                {
                    TxtShareUrlMeta.Text = $"({_shareService.LastError})";
                    TxtShareUrlMeta.Foreground = BrushCoreMissing;
                }
                else
                {
                    var groupLabel = string.IsNullOrWhiteSpace(_shareService.ResolvedGroupName)
                        ? _shareService.GroupName
                        : _shareService.ResolvedGroupName;
                    TxtShareUrlMeta.Text = $"({groupLabel} · {_shareService.SharedConfigCount} config(s))";
                    TxtShareUrlMeta.Foreground = BrushLanMuted;
                }
            }

            if (!_localServer.IsRunning)
            {
                TxtLanSubUrl.Text = $"Port {_settings.LocalServerPort} unavailable (change in Settings)";
                TxtLanSubUrl.Foreground = BrushCoreMissing;
                BtnCopyLanUrl.IsEnabled = false;
            }
            else if (!_localServer.AllowLanAccess)
            {
                var localAuthLabel = _localServer.RequireAuthToken ? "token required" : "legacy · no token";
                TxtLanSubUrl.Text = $"{_localServer.DisplaySubscriptionUrl} (localhost · {localAuthLabel})";
                TxtLanSubUrl.Foreground = BrushLanActive;
                BtnCopyLanUrl.IsEnabled = true;
            }
            else if (!string.IsNullOrEmpty(_localServer.DisplayLanSubscriptionUrl))
            {
                var localAuthLabel = _localServer.RequireAuthToken ? "token required" : "legacy · no token";
                TxtLanSubUrl.Text = $"{_localServer.DisplayLanSubscriptionUrl} (LAN · {localAuthLabel})";
                TxtLanSubUrl.Foreground = BrushLanActive;
                BtnCopyLanUrl.IsEnabled = true;
            }
            else
            {
                TxtLanSubUrl.Text = $"{_localServer.DisplaySubscriptionUrl} (no private LAN IP; localhost only)";
                TxtLanSubUrl.Foreground = BrushLanMuted;
                BtnCopyLanUrl.IsEnabled = true;
            }
        }

        private void LoadSettingsIntoUi()
        {
            UpdateSubscriptionUrlDisplay();

            _subscriptions.Clear();
            foreach (var sub in _settings.Subscriptions)
            {
                _subscriptions.Add(new SubscriptionSource
                {
                    Name = sub.Name,
                    Url = sub.Url,
                    Enabled = sub.Enabled
                });
            }
            SubsGrid.ItemsSource = _subscriptions;

            ChkAutoStart.IsChecked = _settings.AutoStartWithWindows;
            ChkStartMinimized.IsChecked = _settings.StartMinimizedToTray;
            ChkRunOnStartup.IsChecked = _settings.RunImmediatelyOnStartup;
            ChkAutoSchedule.IsChecked = _settings.AutoScheduleEnabled;
            TxtIntervalMin.Text = _settings.RefreshIntervalMinutes.ToString(CultureInfo.InvariantCulture);

            TxtLocalPort.Text = _settings.LocalServerPort.ToString(CultureInfo.InvariantCulture);
            ChkAllowLan.IsChecked = _settings.AllowLanAccess;
            ChkLegacyNoToken.IsChecked = _settings.UseLegacyUnauthenticatedUrls;
            ChkAppendMetrics.IsChecked = _settings.AppendMetricsToRemarks;
            SelectSortOrderComboItem(_settings.OutputSortMode);
            TxtMaxOutput.Text = _settings.MaxOutputConfigs.ToString(CultureInfo.InvariantCulture);

            ChkStepDedup.IsChecked = _settings.EnableDeduplication;
            ChkStepTcping.IsChecked = _settings.EnableTcpingTest;
            ChkStepRealDelay.IsChecked = _settings.EnableRealDelayTest;
            ChkStepSpeedTest.IsChecked = _settings.EnableSpeedTest;

            ChkKeepOlderDedup.IsChecked = _settings.KeepOlderDedupl;
            ChkUseSystemProxy.IsChecked = _settings.UseSystemProxyForDownloads;
            ChkAllowInsecure.IsChecked = _settings.AllowInsecureAndUnencrypted;
            TxtTcpingBatch.Text = _settings.TcpingBatchSize.ToString(CultureInfo.InvariantCulture);
            TxtTcpingTimeout.Text = _settings.TcpingTimeoutSeconds.ToString(CultureInfo.InvariantCulture);
            TxtRealPingBatch.Text = _settings.RealPingBatchSize.ToString(CultureInfo.InvariantCulture);
            TxtRealPingTimeout.Text = _settings.RealPingTimeoutSeconds.ToString(CultureInfo.InvariantCulture);
            TxtMixedConcurrency.Text = _settings.MixedConcurrencyCount.ToString(CultureInfo.InvariantCulture);
            CmbPingUrl.Text = _settings.RealPingTestUrl;
            CmbSpeedUrl.Text = _settings.SpeedTestUrl;
            TxtSpeedTimeout.Text = _settings.SpeedTestTimeoutSeconds.ToString(CultureInfo.InvariantCulture);
            TxtMinSpeed.Text = _settings.MinDownloadSpeedMBps.ToString("0.##", CultureInfo.InvariantCulture);
            TxtBatchDelay.Text = _settings.BatchDelayIntervalSeconds.ToString(CultureInfo.InvariantCulture);

            TxtXrayPath.Text = _settings.XrayExecutablePath;
            TxtSingboxPath.Text = _settings.SingboxExecutablePath;
        }

        private void RefreshCoreStatus()
        {
            var configuredXray = string.IsNullOrWhiteSpace(TxtXrayPath.Text) ? _settings.XrayExecutablePath : TxtXrayPath.Text.Trim();
            var configuredSb = string.IsNullOrWhiteSpace(TxtSingboxPath.Text) ? _settings.SingboxExecutablePath : TxtSingboxPath.Text.Trim();
            var xrayPath = _settingsService.ResolvePath(configuredXray);
            var sbPath = _settingsService.ResolvePath(configuredSb);
            bool xrayOk = File.Exists(xrayPath);
            bool sbOk = File.Exists(sbPath);

            TxtCoreStatus.Text = $"Xray: {(xrayOk ? "Installed" : "Missing")}   |   sing-box: {(sbOk ? "Installed" : "Missing")}";
            TxtCoreStatus.Foreground = (xrayOk && sbOk) ? BrushCoreOk : BrushCoreMissing;
        }

        private void ApplySnapshot(PipelineSnapshot s)
        {
            TxtFetched.Text = s.FetchedCount.ToString("N0");
            TxtDedup.Text = s.AfterDedupCount.ToString("N0");
            TxtTcping.Text = s.AfterTcpingCount.ToString("N0");
            TxtRealDelay.Text = s.AfterRealDelayCount.ToString("N0");
            TxtServing.Text = s.FinalSurvivingCount.ToString("N0");

            TxtStage.Text = s.CurrentStage;
            TxtDetail.Text = s.DetailMessage;
            PipelineProgress.Value = s.ProgressPercent;

            TxtStatusBadge.Text = s.IsRunning ? "Running" : s.CurrentStage;
            StatusBadge.Background = s.IsRunning ? BrushBadgeRunning : BrushBadgeIdle;

            BtnRunNow.IsEnabled = !s.IsRunning;
            BtnServeSoFar.IsEnabled = s.IsRunning && !_isServingSoFar;
            BtnStopRun.IsEnabled = s.IsRunning;
            if (!s.IsRunning)
            {
                _serveSoFarFeedbackSeq++;
                BtnServeSoFar.Content = "⚡ Serve";
            }

            var lastStr = s.LastCompletedUtc.HasValue
                ? $"Last: {s.LastCompletedUtc.Value.ToLocalTime():HH:mm:ss}"
                : "Last: —";
            var nextStr = s.NextScheduledUtc.HasValue
                ? $"Next: {s.NextScheduledUtc.Value.ToLocalTime():HH:mm:ss}"
                : "Auto-refresh paused";
            TxtScheduleInfo.Text = $"{lastStr}  |  {nextStr}";
        }

        private void AppendLog(string line)
        {
            _appLogBuffer.AddRaw(line);
        }

        private void EnqueueUiLog(string line)
        {
            if (!_isClosed)
            {
                _pendingLogs.Enqueue(line);
            }
        }

        private void FlushPendingLogs()
        {
            if (_pendingLogs.IsEmpty && !_logTrimDeferred) return;

            var sb = new StringBuilder();
            bool hadExisting = _logBuffer.Count > 0;
            bool changed = false;

            int dequeuedCount = 0;
            while (_pendingLogs.TryDequeue(out var line))
            {
                _logBuffer.AddLast(line);
                if (hadExisting || sb.Length > 0)
                    sb.Append(Environment.NewLine);
                sb.Append(line);
                changed = true;
                dequeuedCount++;
            }

            bool hasSelection = TxtLogs.SelectionLength > 0;
            if (!changed && !(_logTrimDeferred && !hasSelection))
                return;

            // Always bound _logBuffer in memory even while text is selected
            if (_logBuffer.Count > MaxLogLines + LogTrimHysteresis)
            {
                while (_logBuffer.Count > MaxLogLines)
                {
                    _logBuffer.RemoveFirst();
                }
                _logTrimDeferred = true;
            }

            if (!hasSelection && _logTrimDeferred)
            {
                _logTrimDeferred = false;
                _deferredLogLines = 0;
                TxtLogs.Text = string.Join(Environment.NewLine, _logBuffer);
                TxtLogs.ScrollToEnd();
            }
            else if (changed)
            {
                if (hasSelection)
                {
                    _deferredLogLines += dequeuedCount;
                    if (_deferredLogLines > MaxLogLines)
                    {
                        // Cap WPF TextBox memory growth while user holds a selection; full tail restores when deselected
                        _logTrimDeferred = true;
                        return;
                    }
                }
                else
                {
                    _deferredLogLines = 0;
                }

                TxtLogs.AppendText(sb.ToString());
                if (!hasSelection)
                    TxtLogs.ScrollToEnd();
            }
        }

        /// <summary>
        /// Safely finishes any active DataGrid edit transaction without re-entering RowEditEnding
        /// or throwing InvalidOperationException when switching tabs, sorting, or deleting rows.
        /// </summary>
        private bool CommitPendingSubsGridEdits()
        {
            if (_isCommittingSubEdit)
                return false;

            if (SubsGrid.Items is not IEditableCollectionView editableView ||
                (!editableView.IsEditingItem && !editableView.IsAddingNew))
            {
                return false;
            }

            _isCommittingSubEdit = true;
            try
            {
                try
                {
                    SubsGrid.CommitEdit(DataGridEditingUnit.Cell, true);
                    SubsGrid.CommitEdit(DataGridEditingUnit.Row, true);
                }
                catch (InvalidOperationException)
                {
                    // Fallback: ensure the EditItem transaction is closed so WPF never throws on DeferRefresh/Remove/Sort
                    try { SubsGrid.CancelEdit(DataGridEditingUnit.Row); } catch { }
                }
                return true;
            }
            finally
            {
                _isCommittingSubEdit = false;
            }
        }

        private void SaveSubscriptionsToSettings(bool logChange = true)
        {
            try
            {
                int invalidCount = 0;
                var validSubs = new List<SubscriptionSource>();
                foreach (var x in _subscriptions)
                {
                    var trimmedUrl = (x.Url ?? string.Empty).Trim();
                    if (string.IsNullOrWhiteSpace(trimmedUrl))
                        continue;

                    if (!SubscriptionImportParser.TryParseHttpUrl(trimmedUrl, out _))
                    {
                        invalidCount++;
                        continue;
                    }

                    validSubs.Add(new SubscriptionSource
                    {
                        Name = (x.Name ?? string.Empty).Trim(),
                        Url = trimmedUrl,
                        Enabled = x.Enabled
                    });
                }

                _settings.Subscriptions = validSubs;
                _settingsService.Save(_settings);
                _orchestrator.UpdateSettings(_settings);

                if (invalidCount > 0)
                {
                    LogWarning($"Ignored {invalidCount} subscription row(s) with invalid http:// or https:// URLs.");
                }

                if (logChange)
                {
                    int enabledCount = _settings.Subscriptions.Count(x => x.Enabled);
                    AppendLog($"[{DateTime.Now:HH:mm:ss}] Subscriptions synced ({enabledCount}/{_settings.Subscriptions.Count} enabled).");
                }
            }
            catch (Exception ex)
            {
                LogWarning($"Could not save subscriptions: {ex.Message}");
            }
        }

        private void SyncAndSaveSubscriptions(bool logChange = true)
        {
            CommitPendingSubsGridEdits();
            SaveSubscriptionsToSettings(logChange);
        }

        private void BtnRunNow_Click(object sender, RoutedEventArgs e)
        {
            SyncAndSaveSubscriptions(logChange: false);
            _ = Task.Run(() => _orchestrator.RunPipelineAsync());
        }

        private async void BtnServeSoFar_Click(object sender, RoutedEventArgs e)
        {
            if (_isServingSoFar) return;
            _isServingSoFar = true;
            BtnServeSoFar.IsEnabled = false;
            var seq = ++_serveSoFarFeedbackSeq;

            try
            {
                var (servedCount, _) = await Task.Run(() => _orchestrator.ServePassedSoFar());
                if (_exitCts.IsCancellationRequested) return;

                BtnServeSoFar.Content = servedCount > 0
                    ? $"✓ Served {servedCount:N0}"
                    : "No Passes Yet";
            }
            catch (Exception ex)
            {
                LogWarning($"Failed to serve configs passed so far: {ex.Message}");
            }
            finally
            {
                _isServingSoFar = false;
                if (!_exitCts.IsCancellationRequested)
                {
                    BtnServeSoFar.IsEnabled = _orchestrator.CurrentSnapshot.IsRunning;
                }
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(2), _exitCts.Token);
                if (seq == _serveSoFarFeedbackSeq)
                {
                    BtnServeSoFar.Content = "⚡ Serve";
                }
            }
            catch (OperationCanceledException)
            {
            }
        }

        private void BtnStopRun_Click(object sender, RoutedEventArgs e)
        {
            _orchestrator.CancelCurrentRun();
        }

        private void BtnHideToTray_Click(object sender, RoutedEventArgs e)
        {
            Close();
        }

        private void BtnCopyShareUrl_Click(object sender, RoutedEventArgs e)
        {
            if (!_shareService.IsConfigured || !_shareService.IsRunning || string.IsNullOrEmpty(_shareService.ShareUrl)) return;
            try
            {
                Clipboard.SetText(_shareService.ShareUrl);
                var tokenNote = _shareService.RequireAuthToken ? " (with access token)" : string.Empty;
                AppendLog($"[{DateTime.Now:HH:mm:ss}] Copied Share URL{tokenNote}: {_shareService.DisplayShareUrl}");
            }
            catch { }
        }

        private void BtnConfigureShareUrl_Click(object sender, RoutedEventArgs e)
        {
            var dialog = new ShareUrlConfigDialog(
                _settings.V2RayNConfigFolder,
                _settings.V2RayNSubscriptionGroup,
                _settings.ShareServerPort,
                _settings.LocalServerPort,
                _settings.ShareAllowLanAccess)
            {
                Owner = this
            };

            if (dialog.ShowDialog() != true)
                return;

            int oldSharePort = _settings.ShareServerPort;
            bool oldShareAllowLan = _settings.ShareAllowLanAccess;
            bool wasShareRunning = _shareService.IsRunning;

            _settings.V2RayNConfigFolder = dialog.SelectedFolderPath;
            _settings.V2RayNSubscriptionGroup = dialog.SelectedGroupName;
            _settings.ShareServerPort = dialog.SelectedSharePort;
            _settings.ShareAllowLanAccess = dialog.SelectedAllowLan;

            bool started = _shareService.ApplyConfiguration(
                _settings.V2RayNConfigFolder,
                _settings.V2RayNSubscriptionGroup,
                _settings.ShareServerPort,
                _settings.ShareAllowLanAccess,
                _settings.ShareServerAccessToken,
                !_settings.UseLegacyUnauthenticatedUrls);

            if (!started)
            {
                LogWarning($"Could not bind Share URL server to port {_settings.ShareServerPort}.");
                bool portOrLanChanged = oldSharePort != _settings.ShareServerPort || oldShareAllowLan != _settings.ShareAllowLanAccess;
                if (portOrLanChanged)
                {
                    // Always revert failed port/LAN settings so an unusable port is never persisted,
                    // even when the server was previously stopped.
                    _settings.ShareServerPort = oldSharePort;
                    _settings.ShareAllowLanAccess = oldShareAllowLan;
                    if (wasShareRunning)
                    {
                        _shareService.ApplyConfiguration(
                            _settings.V2RayNConfigFolder,
                            _settings.V2RayNSubscriptionGroup,
                            oldSharePort,
                            oldShareAllowLan,
                            _settings.ShareServerAccessToken,
                            !_settings.UseLegacyUnauthenticatedUrls);
                    }
                }

                MessageBox.Show(
                    $"Share URL server could not bind to port {dialog.SelectedSharePort}. Previous port setting was preserved.",
                    "V2SubAuto",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            }

            _settingsService.Save(_settings);
            UpdateSubscriptionUrlDisplay();
        }

        private void BtnCopyLanUrl_Click(object sender, RoutedEventArgs e)
        {
            if (!_localServer.IsRunning) return;
            var urlToCopy = _localServer.LanSubscriptionUrl ?? _localServer.SubscriptionUrl;
            var displayUrl = _localServer.DisplayLanSubscriptionUrl ?? _localServer.DisplaySubscriptionUrl;
            try
            {
                Clipboard.SetText(urlToCopy);
                var tokenNote = _localServer.RequireAuthToken ? " (with access token)" : string.Empty;
                AppendLog($"[{DateTime.Now:HH:mm:ss}] Copied subscription URL{tokenNote}: {displayUrl}");
            }
            catch { }
        }

        private void BtnAddSub_Click(object sender, RoutedEventArgs e)
        {
            var url = TxtNewSubUrl.Text.Trim();
            if (!SubscriptionImportParser.TryParseHttpUrl(url, out var parsedUri))
            {
                MessageBox.Show(
                    "Please enter a valid http:// or https:// subscription URL.",
                    "V2SubAuto",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }

            CommitPendingSubsGridEdits();

            var normalizedNew = SubscriptionImportParser.NormalizeUrlForDedup(url);
            bool alreadyExists = _subscriptions.Any(s =>
                !string.IsNullOrWhiteSpace(s.Url) &&
                string.Equals(SubscriptionImportParser.NormalizeUrlForDedup(s.Url), normalizedNew, StringComparison.Ordinal));
            if (alreadyExists)
            {
                MessageBox.Show(
                    "This subscription URL is already in your list.",
                    "V2SubAuto",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
                return;
            }

            var name = string.IsNullOrWhiteSpace(TxtNewSubName.Text)
                ? SubscriptionImportParser.DeriveNameFromUri(parsedUri, _subscriptions.Count + 1)
                : TxtNewSubName.Text.Trim();

            _subscriptions.Add(new SubscriptionSource { Name = name, Url = url, Enabled = true });
            TxtNewSubName.Clear();
            TxtNewSubUrl.Clear();

            SaveSubscriptionsToSettings();
        }

        private void BtnImportSubs_Click(object sender, RoutedEventArgs e)
        {
            var dialog = new Microsoft.Win32.OpenFileDialog
            {
                Title = "Import Subscription URLs",
                Filter = "Text Files (*.txt)|*.txt|All Files (*.*)|*.*",
                CheckFileExists = true,
                Multiselect = false
            };

            if (dialog.ShowDialog(this) != true)
                return;

            string[] lines;
            try
            {
                lines = File.ReadAllLines(dialog.FileName);
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    $"Could not read the selected file:\n{ex.Message}",
                    "V2SubAuto",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
                return;
            }

            CommitPendingSubsGridEdits();

            var result = SubscriptionImportParser.ParseLines(
                lines,
                _subscriptions.Select(x => x.Url),
                _subscriptions.Count + 1);

            if (result.Added.Count > 0)
            {
                foreach (var sub in result.Added)
                {
                    _subscriptions.Add(sub);
                }

                SaveSubscriptionsToSettings(logChange: false);
            }

            var notes = new List<string>();
            if (result.DuplicateCount > 0)
                notes.Add($"{result.DuplicateCount} duplicate(s) skipped");
            if (result.InvalidLineCount > 0)
                notes.Add($"{result.InvalidLineCount} invalid line(s) ignored");

            var noteSuffix = notes.Count > 0 ? $" ({string.Join(", ", notes)})" : string.Empty;
            var fileName = Path.GetFileName(dialog.FileName);

            if (result.Added.Count > 0)
            {
                AppendLog($"[{DateTime.Now:HH:mm:ss}] Imported {result.Added.Count} subscription(s) from '{fileName}'{noteSuffix}.");
                MessageBox.Show(
                    $"Imported {result.Added.Count} subscription(s) from {fileName}{noteSuffix}.",
                    "V2SubAuto",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
            }
            else if (result.DuplicateCount > 0)
            {
                AppendLog($"[{DateTime.Now:HH:mm:ss}] No new subscriptions imported from '{fileName}'{noteSuffix}.");
                MessageBox.Show(
                    $"All valid URLs in {fileName} are already in your subscriptions list{noteSuffix}.",
                    "V2SubAuto",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
            }
            else
            {
                MessageBox.Show(
                    $"No valid http:// or https:// URLs were found in {fileName}.",
                    "V2SubAuto",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            }
        }

        private void BtnDeleteSub_Click(object sender, RoutedEventArgs e)
        {
            CommitPendingSubsGridEdits();

            var selectedItems = SubsGrid.SelectedItems.OfType<SubscriptionSource>().ToList();
            if (selectedItems.Count == 0)
                return;

            foreach (var item in selectedItems)
            {
                _subscriptions.Remove(item);
            }

            SaveSubscriptionsToSettings();
        }

        private void ScheduleSaveSubscriptions(bool logChange)
        {
            if (logChange) _subSaveLogPending = true;
            if (_subSavePending) return;
            _subSavePending = true;

            Dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
            {
                if (_isClosed || !_subSavePending) return;
                bool shouldLog = _subSaveLogPending;
                _subSavePending = false;
                _subSaveLogPending = false;
                SaveSubscriptionsToSettings(shouldLog);
            });
        }

        private void SubEnabledCheckBox_Click(object sender, RoutedEventArgs e)
        {
            // Defer so the TwoWay CheckBox binding updates the item before saving
            ScheduleSaveSubscriptions(logChange: true);
        }

        private void SubsGrid_CellEditEnding(object? sender, DataGridCellEditEndingEventArgs e)
        {
            if (_isCommittingSubEdit || e.EditAction != DataGridEditAction.Commit)
                return;

            // Coalesce cell/row commits into a single disk write after WPF completes commit
            ScheduleSaveSubscriptions(logChange: false);
        }

        private void SubsGrid_RowEditEnding(object? sender, DataGridRowEditEndingEventArgs e)
        {
            if (_isCommittingSubEdit || e.EditAction != DataGridEditAction.Commit)
                return;

            ScheduleSaveSubscriptions(logChange: true);
        }

        private void SubsGrid_LostKeyboardFocus(object sender, KeyboardFocusChangedEventArgs e)
        {
            if (_isCommittingSubEdit || SubsGrid.IsKeyboardFocusWithin)
                return;

            Dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
            {
                if (_isClosed) return;
                if (!SubsGrid.IsKeyboardFocusWithin && CommitPendingSubsGridEdits())
                {
                    SaveSubscriptionsToSettings();
                }
            });
        }

        private void SubsGrid_Sorting(object sender, DataGridSortingEventArgs e)
        {
            CommitPendingSubsGridEdits();
        }

        private void SubsGrid_Unloaded(object sender, RoutedEventArgs e)
        {
            if (CommitPendingSubsGridEdits())
            {
                SaveSubscriptionsToSettings(logChange: false);
            }
        }

        private void BtnSaveSubs_Click(object sender, RoutedEventArgs e)
        {
            SyncAndSaveSubscriptions();
            MessageBox.Show("Subscriptions saved.", "V2SubAuto", MessageBoxButton.OK, MessageBoxImage.Information);
        }

        private void BtnSaveSettings_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                var errors = new List<string>();

                if (!int.TryParse(TxtIntervalMin.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var interval) ||
                    interval < 1 || interval > SettingsService.MaxRefreshIntervalMinutes)
                {
                    errors.Add($"Refresh Interval (minutes) must be a whole number between 1 and {SettingsService.MaxRefreshIntervalMinutes}.");
                }

                if (!int.TryParse(TxtLocalPort.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var port) || port < 1024 || port > 65535)
                    errors.Add("Local HTTP Port must be between 1024 and 65535.");
                else if (port == _settings.ShareServerPort)
                    errors.Add($"Local HTTP Port cannot be the same as the Share URL port ({_settings.ShareServerPort}).");

                if (!int.TryParse(TxtMaxOutput.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var maxOut) || maxOut < 0)
                    errors.Add("Max Output Configs must be a whole number >= 0.");

                if (!int.TryParse(TxtTcpingBatch.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var tcpBatch) ||
                    tcpBatch < 1 || tcpBatch > SettingsService.MaxTcpingBatchSize)
                {
                    errors.Add($"Tcping Batch Size must be a whole number between 1 and {SettingsService.MaxTcpingBatchSize}.");
                }

                if (!int.TryParse(TxtTcpingTimeout.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var tcpTimeout) ||
                    tcpTimeout < 1 || tcpTimeout > SettingsService.MaxTcpingTimeoutSeconds)
                {
                    errors.Add($"Tcping Timeout (sec) must be a whole number between 1 and {SettingsService.MaxTcpingTimeoutSeconds}.");
                }

                if (!int.TryParse(TxtRealPingBatch.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var rpBatch) ||
                    rpBatch < 1 || rpBatch > AppSettings.MaxRealPingBatchSize)
                {
                    errors.Add($"Real Delay Batch must be a whole number between 1 and {AppSettings.MaxRealPingBatchSize}.");
                }

                if (!int.TryParse(TxtRealPingTimeout.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var rpTimeout) ||
                    rpTimeout < 2 || rpTimeout > SettingsService.MaxRealPingTimeoutSeconds)
                {
                    errors.Add($"Real Delay Timeout (sec) must be a whole number between 2 and {SettingsService.MaxRealPingTimeoutSeconds}.");
                }

                if (!int.TryParse(TxtMixedConcurrency.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var mixConc) ||
                    mixConc < 1 || mixConc > SettingsService.MaxMixedConcurrencyCount)
                {
                    errors.Add($"Speedtest Concurrency must be a whole number between 1 and {SettingsService.MaxMixedConcurrencyCount}.");
                }

                if (!int.TryParse(TxtSpeedTimeout.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var spTimeout) ||
                    spTimeout < 2 || spTimeout > SettingsService.MaxSpeedTestTimeoutSeconds)
                {
                    errors.Add($"Speedtest Timeout (sec) must be a whole number between 2 and {SettingsService.MaxSpeedTestTimeoutSeconds}.");
                }

                if (!double.TryParse(TxtMinSpeed.Text.Trim().Replace(',', '.'), NumberStyles.Float, CultureInfo.InvariantCulture, out var minSp) || double.IsNaN(minSp) || double.IsInfinity(minSp) || minSp < 0)
                    errors.Add("Min Download Speed (MB/s) must be a number >= 0.");

                if (!int.TryParse(TxtBatchDelay.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var batchDelay) ||
                    batchDelay < 0 || batchDelay > SettingsService.MaxBatchDelayIntervalSeconds)
                {
                    errors.Add($"Batch Delay (sec) must be a whole number between 0 and {SettingsService.MaxBatchDelayIntervalSeconds}.");
                }

                var pingUrl = CmbPingUrl.Text.Trim();
                if (!SubscriptionImportParser.TryParseHttpUrl(pingUrl, out _))
                    errors.Add("Real Delay Test URL must be a valid http:// or https:// URL.");

                var speedUrl = CmbSpeedUrl.Text.Trim();
                if (!SubscriptionImportParser.TryParseHttpUrl(speedUrl, out _))
                    errors.Add("Download Speed Test URL must be a valid http:// or https:// URL.");

                var xrayPathInput = TxtXrayPath.Text.Trim();
                if (string.IsNullOrWhiteSpace(xrayPathInput))
                    errors.Add("Xray Executable Path cannot be empty.");

                var singboxPathInput = TxtSingboxPath.Text.Trim();
                if (string.IsNullOrWhiteSpace(singboxPathInput))
                    errors.Add("sing-box Executable Path cannot be empty.");

                if (errors.Count > 0)
                {
                    MessageBox.Show(
                        "Please fix the following settings before saving:\n\n• " + string.Join("\n• ", errors),
                        "Invalid Settings",
                        MessageBoxButton.OK,
                        MessageBoxImage.Warning);
                    return;
                }

                // Commit any pending subscription edits so Save Settings never overwrites them with stale data
                CommitPendingSubsGridEdits();
                var validSubs = new List<SubscriptionSource>(_subscriptions.Count);
                int invalidSubCount = 0;
                foreach (var x in _subscriptions)
                {
                    if (SubscriptionImportParser.TryParseHttpUrl(x.Url, out _))
                    {
                        validSubs.Add(new SubscriptionSource
                        {
                            Name = (x.Name ?? string.Empty).Trim(),
                            Url = x.Url.Trim(),
                            Enabled = x.Enabled
                        });
                    }
                    else if (!string.IsNullOrWhiteSpace(x.Url) || !string.IsNullOrWhiteSpace(x.Name))
                    {
                        invalidSubCount++;
                    }
                }
                _settings.Subscriptions = validSubs;
                if (invalidSubCount > 0)
                {
                    LogWarning($"Ignored {invalidSubCount} subscription row(s) with invalid or non-HTTP(S) URLs while saving settings.");
                }

                int oldPort = _settings.LocalServerPort;
                bool oldAllowLan = _settings.AllowLanAccess;
                bool oldLegacyNoToken = _settings.UseLegacyUnauthenticatedUrls;
                bool wasServerRunning = _localServer.IsRunning;

                _settings.AutoStartWithWindows = ChkAutoStart.IsChecked == true;
                _settings.StartMinimizedToTray = ChkStartMinimized.IsChecked == true;
                _settings.RunImmediatelyOnStartup = ChkRunOnStartup.IsChecked == true;
                _settings.AutoScheduleEnabled = ChkAutoSchedule.IsChecked == true;
                _settings.RefreshIntervalMinutes = interval;
                _settings.LocalServerPort = port;
                _settings.AllowLanAccess = ChkAllowLan.IsChecked == true;
                _settings.UseLegacyUnauthenticatedUrls = ChkLegacyNoToken.IsChecked == true;

                _settings.AppendMetricsToRemarks = ChkAppendMetrics.IsChecked == true;
                _settings.OutputSortMode = GetSelectedSortOrderMode();
                _settings.MaxOutputConfigs = maxOut;

                _settings.EnableDeduplication = ChkStepDedup.IsChecked == true;
                _settings.EnableTcpingTest = ChkStepTcping.IsChecked == true;
                _settings.EnableRealDelayTest = ChkStepRealDelay.IsChecked == true;
                _settings.EnableSpeedTest = ChkStepSpeedTest.IsChecked == true;

                _settings.KeepOlderDedupl = ChkKeepOlderDedup.IsChecked == true;
                _settings.UseSystemProxyForDownloads = ChkUseSystemProxy.IsChecked == true;
                _settings.AllowInsecureAndUnencrypted = ChkAllowInsecure.IsChecked == true;
                _settings.TcpingBatchSize = tcpBatch;
                _settings.TcpingTimeoutSeconds = tcpTimeout;
                _settings.RealPingBatchSize = rpBatch;
                _settings.RealPingTimeoutSeconds = rpTimeout;
                _settings.BatchDelayIntervalSeconds = batchDelay;
                _settings.MixedConcurrencyCount = mixConc;

                _settings.RealPingTestUrl = pingUrl;
                _settings.SpeedTestUrl = speedUrl;

                _settings.SpeedTestTimeoutSeconds = spTimeout;
                _settings.MinDownloadSpeedMBps = minSp;

                _settings.XrayExecutablePath = xrayPathInput;
                _settings.SingboxExecutablePath = singboxPathInput;

                bool portWarning = false;
                bool portReverted = false;
                bool requireToken = !_settings.UseLegacyUnauthenticatedUrls;
                bool authModeChanged = oldLegacyNoToken != _settings.UseLegacyUnauthenticatedUrls;
                if (oldPort != _settings.LocalServerPort || oldAllowLan != _settings.AllowLanAccess || authModeChanged || !wasServerRunning)
                {
                    bool started = _localServer.Start(_settings.LocalServerPort, _settings.AllowLanAccess, _settings.LocalServerAccessToken, requireToken);
                    if (!started)
                    {
                        portWarning = true;
                        LogWarning($"Could not bind subscription server to port {_settings.LocalServerPort}.");

                        // Always revert failed port/LAN/auth settings so an unusable configuration is not persisted
                        if (oldPort != _settings.LocalServerPort || oldAllowLan != _settings.AllowLanAccess || authModeChanged)
                        {
                            portReverted = oldPort != _settings.LocalServerPort;
                            _settings.LocalServerPort = oldPort;
                            _settings.AllowLanAccess = oldAllowLan;
                            _settings.UseLegacyUnauthenticatedUrls = oldLegacyNoToken;
                            TxtLocalPort.Text = oldPort.ToString(CultureInfo.InvariantCulture);
                            ChkAllowLan.IsChecked = oldAllowLan;
                            ChkLegacyNoToken.IsChecked = oldLegacyNoToken;
                            requireToken = !oldLegacyNoToken;
                            authModeChanged = false;
                            if (wasServerRunning)
                            {
                                _localServer.Start(oldPort, oldAllowLan, _settings.LocalServerAccessToken, !oldLegacyNoToken);
                            }
                        }
                    }
                    UpdateSubscriptionUrlDisplay();
                }

                if (authModeChanged && _shareService.IsConfigured)
                {
                    _shareService.ApplyConfiguration(
                        _settings.V2RayNConfigFolder,
                        _settings.V2RayNSubscriptionGroup,
                        _settings.ShareServerPort,
                        _settings.ShareAllowLanAccess,
                        _settings.ShareServerAccessToken,
                        requireToken);
                    UpdateSubscriptionUrlDisplay();
                }

                _settingsService.Save(_settings);

                if (!AutoStartupService.Apply(_settings.AutoStartWithWindows, out var autoStartErr))
                {
                    var detail = string.IsNullOrWhiteSpace(autoStartErr) ? string.Empty : $" ({autoStartErr})";
                    LogWarning($"Could not update Windows auto-startup registry entry{detail}.");
                }

                _orchestrator.UpdateSettings(_settings);
                RefreshCoreStatus();

                AppendLog($"[{DateTime.Now:HH:mm:ss}] Settings saved.");
                MessageBox.Show(
                    portWarning
                        ? (portReverted
                            ? $"Settings saved, but the subscription server could not bind to port {port} (reverted to previous port {oldPort})."
                            : $"Settings saved, but the subscription server could not bind to port {port}.")
                        : "Settings saved and applied.",
                    "V2SubAuto",
                    MessageBoxButton.OK,
                    portWarning ? MessageBoxImage.Warning : MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Error saving settings: {ex.Message}", "V2SubAuto", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private async void BtnDownloadCores_Click(object sender, RoutedEventArgs e)
        {
            _isDownloadingCores = true;
            BtnDownloadCores.IsEnabled = false;
            BtnDownloadCores.Content = "Downloading Cores...";
            try
            {
                if (_orchestrator.CurrentSnapshot.IsRunning)
                {
                    AppendLog($"[{DateTime.Now:HH:mm:ss}] Cancelling active pipeline run before updating core binaries...");
                }

                using var updateLock = await _orchestrator.TryPauseForCoreUpdateAsync(TimeSpan.FromSeconds(10));
                if (_allowClose) return;
                if (updateLock == null)
                {
                    LogWarning("Timed out waiting for active pipeline run to stop before updating core binaries.");
                    MessageBox.Show(
                        "The pipeline is still shutting down. Please wait a moment and try again.",
                        "V2SubAuto",
                        MessageBoxButton.OK,
                        MessageBoxImage.Warning);
                    return;
                }

                var configuredXray = string.IsNullOrWhiteSpace(TxtXrayPath.Text)
                    ? _settings.XrayExecutablePath
                    : TxtXrayPath.Text.Trim();
                var configuredSb = string.IsNullOrWhiteSpace(TxtSingboxPath.Text)
                    ? _settings.SingboxExecutablePath
                    : TxtSingboxPath.Text.Trim();
                var useSystemProxy = ChkUseSystemProxy.IsChecked == true;

                var xrayPath = _settingsService.ResolveWritableCorePath(configuredXray);
                var sbPath = _settingsService.ResolveWritableCorePath(configuredSb);

                var (xrayOk, sbOk) = await CoreDownloaderService.DownloadLatestCoresAsync(
                    xrayPath, sbPath, msg => AppendLog($"[{DateTime.Now:HH:mm:ss}] {msg}"), _exitCts.Token, useSystemProxy);

                if (_allowClose) return;

                RefreshCoreStatus();
                MessageBox.Show(
                    $"Download finished.\nXray: {(xrayOk ? "OK" : "Failed")}\nsing-box: {(sbOk ? "OK" : "Failed")}",
                    "V2SubAuto",
                    MessageBoxButton.OK,
                    xrayOk && sbOk ? MessageBoxImage.Information : MessageBoxImage.Warning);
            }
            catch (OperationCanceledException) when (_allowClose || _isClosed)
            {
                // App is exiting or window closed
            }
            catch (Exception ex)
            {
                if (_allowClose || _isClosed) return;
                LogWarning($"Core download failed: {ex.Message}");
                MessageBox.Show(
                    $"Core download failed: {ex.Message}",
                    "V2SubAuto",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
            finally
            {
                _isDownloadingCores = false;
                if (!_allowClose && !_isClosed)
                {
                    BtnDownloadCores.Content = "Download / Update Latest Xray & sing-box";
                    BtnDownloadCores.IsEnabled = true;
                }
            }
        }

        private void BtnCopyLogs_Click(object sender, RoutedEventArgs e)
        {
            try { Clipboard.SetText(TxtLogs.Text); } catch { }
        }

        private void BtnClearLogs_Click(object sender, RoutedEventArgs e)
        {
            _appLogBuffer.Clear();
            while (_pendingLogs.TryDequeue(out _)) { }
            _logBuffer.Clear();
            _logTrimDeferred = false;
            TxtLogs.Clear();
        }

        private void BtnExitApp_Click(object sender, RoutedEventArgs e)
        {
            _exitAction();
        }

        private void SelectSortOrderComboItem(SortOrderMode mode)
        {
            var targetTag = mode.ToString();
            for (int i = 0; i < CmbSortOrder.Items.Count; i++)
            {
                if (CmbSortOrder.Items[i] is ComboBoxItem item &&
                    string.Equals(item.Tag as string, targetTag, StringComparison.OrdinalIgnoreCase))
                {
                    CmbSortOrder.SelectedIndex = i;
                    return;
                }
            }
            CmbSortOrder.SelectedIndex = 0;
        }

        private SortOrderMode GetSelectedSortOrderMode()
        {
            if (CmbSortOrder.SelectedItem is ComboBoxItem item &&
                item.Tag is string tag &&
                Enum.TryParse<SortOrderMode>(tag, ignoreCase: true, out var parsed))
            {
                return parsed;
            }
            return SortOrderMode.SpeedDescending;
        }
    }
}
