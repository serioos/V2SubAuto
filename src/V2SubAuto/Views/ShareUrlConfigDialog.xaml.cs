using System;
using System.Collections.Generic;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using V2SubAuto.Services;

namespace V2SubAuto.Views
{
    public partial class ShareUrlConfigDialog : Window
    {
        private static readonly SolidColorBrush BrushValid = CreateFrozenBrush(52, 211, 153);
        private static readonly SolidColorBrush BrushWarn = CreateFrozenBrush(251, 191, 36);
        private static readonly SolidColorBrush BrushMuted = CreateFrozenBrush(148, 163, 184);

        private readonly int _lanServerPort;
        private readonly DispatcherTimer _folderDebounceTimer;
        private CancellationTokenSource? _loadCts;
        private bool _isInitializing;

        public string SelectedFolderPath { get; private set; } = string.Empty;
        public string SelectedGroupName { get; private set; } = string.Empty;
        public int SelectedSharePort { get; private set; } = 18081;
        public bool SelectedAllowLan { get; private set; }

        private static SolidColorBrush CreateFrozenBrush(byte r, byte g, byte b)
        {
            var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
            brush.Freeze();
            return brush;
        }

        public ShareUrlConfigDialog(
            string currentFolderPath,
            string currentGroupName,
            int currentSharePort,
            int lanServerPort,
            bool currentAllowLan = false)
        {
            InitializeComponent();
            _lanServerPort = lanServerPort;

            _folderDebounceTimer = new DispatcherTimer
            {
                Interval = TimeSpan.FromMilliseconds(300)
            };
            _folderDebounceTimer.Tick += (_, _) =>
            {
                _folderDebounceTimer.Stop();
                _ = UpdateFolderValidationAndGroupsAsync(preserveGroupText: CmbGroupName.Text);
            };

            _isInitializing = true;
            TxtFolderPath.Text = currentFolderPath ?? string.Empty;
            TxtSharePort.Text = currentSharePort.ToString(CultureInfo.InvariantCulture);
            ChkShareAllowLan.IsChecked = currentAllowLan;
            CmbGroupName.Text = currentGroupName ?? string.Empty;
            _isInitializing = false;

            _ = UpdateFolderValidationAndGroupsAsync(preserveGroupText: currentGroupName ?? string.Empty);
        }

        protected override void OnClosed(EventArgs e)
        {
            _folderDebounceTimer.Stop();
            try { _loadCts?.Cancel(); } catch { }
            try { _loadCts?.Dispose(); } catch { }
            _loadCts = null;
            base.OnClosed(e);
        }

        private void TxtFolderPath_TextChanged(object sender, TextChangedEventArgs e)
        {
            if (_isInitializing) return;
            _folderDebounceTimer.Stop();
            _folderDebounceTimer.Start();
        }

        private void BtnBrowseFolder_Click(object sender, RoutedEventArgs e)
        {
            using var dialog = new System.Windows.Forms.FolderBrowserDialog
            {
                Description = "Select the V2RayN config folder containing guiNDB.db and guiNConfig.json",
                UseDescriptionForTitle = true,
                ShowNewFolderButton = false
            };

            var currentPath = TxtFolderPath.Text.Trim();
            if (!string.IsNullOrWhiteSpace(currentPath) && System.IO.Directory.Exists(currentPath))
            {
                dialog.InitialDirectory = currentPath;
            }

            if (dialog.ShowDialog() == System.Windows.Forms.DialogResult.OK &&
                !string.IsNullOrWhiteSpace(dialog.SelectedPath))
            {
                TxtFolderPath.Text = dialog.SelectedPath;
            }
        }

        private void BtnLoadGroups_Click(object sender, RoutedEventArgs e)
        {
            _folderDebounceTimer.Stop();
            _ = UpdateFolderValidationAndGroupsAsync(preserveGroupText: CmbGroupName.Text);
        }

        private async Task UpdateFolderValidationAndGroupsAsync(string preserveGroupText)
        {
            try { _loadCts?.Cancel(); } catch { }
            try { _loadCts?.Dispose(); } catch { }
            var cts = new CancellationTokenSource();
            _loadCts = cts;
            var ct = cts.Token;

            var folder = TxtFolderPath.Text.Trim();
            if (string.IsNullOrWhiteSpace(folder))
            {
                TxtFolderStatus.Text = "No folder selected.";
                TxtFolderStatus.Foreground = BrushMuted;
                CmbGroupName.Items.Clear();
                CmbGroupName.Text = preserveGroupText;
                TxtGroupHint.Text = "Type the exact V2RayN subscription group name or select a folder to load groups.";
                return;
            }

            TxtFolderStatus.Text = "Checking folder...";
            TxtFolderStatus.Foreground = BrushMuted;

            V2RayNFolderValidation validation;
            List<string> groups;
            try
            {
                (validation, groups) = await Task.Run(() =>
                {
                    var v = V2RayNConfigReader.ValidateFolder(folder);
                    var g = v.IsValid ? V2RayNConfigReader.GetSubscriptionGroups(folder) : new List<string>();
                    return (v, g);
                }, ct);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception ex)
            {
                if (ct.IsCancellationRequested) return;
                TxtFolderStatus.Text = $"Could not read folder: {ex.Message}";
                TxtFolderStatus.Foreground = BrushWarn;
                return;
            }

            if (ct.IsCancellationRequested)
                return;

            TxtFolderStatus.Text = validation.Message;
            TxtFolderStatus.Foreground = validation.IsValid ? BrushValid : BrushWarn;

            CmbGroupName.Items.Clear();
            if (validation.IsValid)
            {
                foreach (var g in groups)
                {
                    CmbGroupName.Items.Add(g);
                }

                TxtGroupHint.Text = groups.Count > 0
                    ? $"Detected {groups.Count} subscription group(s) in guiNDB.db. Pick one or type its name."
                    : "No named subscription groups were found in guiNDB.db yet. You can still type a group name.";
            }
            else
            {
                TxtGroupHint.Text = "Select a valid V2RayN folder containing both guiNDB.db and guiNConfig.json.";
            }

            CmbGroupName.Text = preserveGroupText;
        }

        private void BtnClear_Click(object sender, RoutedEventArgs e)
        {
            TxtFolderPath.Clear();
            CmbGroupName.Items.Clear();
            CmbGroupName.Text = string.Empty;
        }

        private void BtnCancel_Click(object sender, RoutedEventArgs e)
        {
            DialogResult = false;
            Close();
        }

        private async void BtnSave_Click(object sender, RoutedEventArgs e)
        {
            var folder = TxtFolderPath.Text.Trim();
            var group = (CmbGroupName.Text ?? string.Empty).Trim();

            if (!int.TryParse(TxtSharePort.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var port) ||
                port < 1024 || port > 65535)
            {
                MessageBox.Show(
                    "Share URL Port must be a whole number between 1024 and 65535.",
                    "Invalid Share URL Settings",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }

            if (port == _lanServerPort)
            {
                MessageBox.Show(
                    $"Share URL Port ({port}) cannot be the same as the existing Sub URL port ({_lanServerPort}). Please choose a different port.",
                    "Port Conflict",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }

            // Allow clearing both fields to unconfigure Share URL
            if (string.IsNullOrWhiteSpace(folder) && string.IsNullOrWhiteSpace(group))
            {
                SelectedFolderPath = string.Empty;
                SelectedGroupName = string.Empty;
                SelectedSharePort = port;
                SelectedAllowLan = ChkShareAllowLan.IsChecked == true;
                DialogResult = true;
                Close();
                return;
            }

            BtnSave.IsEnabled = false;
            V2RayNFolderValidation validation;
            try
            {
                validation = await Task.Run(() => V2RayNConfigReader.ValidateFolder(folder));
            }
            catch (Exception ex)
            {
                if (!IsLoaded) return;
                MessageBox.Show(
                    $"Could not validate V2RayN folder: {ex.Message}",
                    "Invalid V2RayN Config Folder",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }
            finally
            {
                if (IsLoaded)
                    BtnSave.IsEnabled = true;
            }

            if (!IsLoaded)
                return;

            if (!validation.IsValid)
            {
                MessageBox.Show(
                    validation.Message,
                    "Invalid V2RayN Config Folder",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }

            if (string.IsNullOrWhiteSpace(group))
            {
                MessageBox.Show(
                    "Please enter or select the V2RayN subscription group name to share.",
                    "Missing Subscription Group",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }

            SelectedFolderPath = folder;
            SelectedGroupName = group;
            SelectedSharePort = port;
            SelectedAllowLan = ChkShareAllowLan.IsChecked == true;
            DialogResult = true;
            Close();
        }
    }
}
