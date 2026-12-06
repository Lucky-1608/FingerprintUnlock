using System.ComponentModel;
using System.Drawing;
using System.IO;
using System.ServiceProcess;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using FingerprintUnlock.Service;
using QRCoder;
using Forms = System.Windows.Forms;

namespace FingerprintUnlock.App;

public partial class MainWindow : Window
{
    private readonly CryptoStore _store;
    private readonly string _fingerprint;
    private readonly DispatcherTimer _refreshTimer;
    private Forms.NotifyIcon? _trayIcon;
    private bool _exiting;

    private string? _activePairingUri;
    private long _activePairingExpiresAt;
    private int _pairedCountBeforeQr;

    public MainWindow()
    {
        InitializeComponent();

        _store = new CryptoStore();
        var cert = _store.LoadOrCreateCert();
        _fingerprint = CryptoStore.Fingerprint(cert);

        UsernameInput.Text = Environment.UserName;

        InitSystemTray();
        RefreshAll();

        _refreshTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _refreshTimer.Tick += (_, _) => OnTick();
        _refreshTimer.Start();
    }

    private void InitSystemTray()
    {
        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("Open FingerprintUnlock", null, (_, _) => RestoreFromTray());
        menu.Items.Add("Start Service", null, (_, _) => RunBackground("Starting service…", SystemInstaller.StartService));
        menu.Items.Add("Stop Service", null, (_, _) => RunBackground("Stopping service…", SystemInstaller.StopService));
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("Exit App", null, (_, _) => ExitApplication());

        _trayIcon = new Forms.NotifyIcon
        {
            Text = "FingerprintUnlock",
            Icon = SystemIcons.Shield,
            Visible = true,
            ContextMenuStrip = menu
        };
        _trayIcon.DoubleClick += (_, _) => RestoreFromTray();
    }

    private void RestoreFromTray()
    {
        Show();
        WindowState = WindowState.Normal;
        Activate();
        RefreshAll();
    }

    private void ExitApplication()
    {
        _exiting = true;
        _refreshTimer.Stop();
        if (_trayIcon is not null)
        {
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            _trayIcon = null;
        }
        System.Windows.Application.Current.Shutdown();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_exiting)
        {
            e.Cancel = true;
            Hide();
            _trayIcon?.ShowBalloonTip(2000, "FingerprintUnlock", "Still running in the system tray.", Forms.ToolTipIcon.Info);
            return;
        }
        base.OnClosing(e);
    }

    private void OnTick()
    {
        UpdateServiceStatusUi();

        if (_activePairingExpiresAt > 0)
        {
            var phones = _store.Phones;
            if (phones.Count > _pairedCountBeforeQr)
            {
                // Phone just paired!
                _activePairingExpiresAt = 0;
                _activePairingUri = null;
                QrFrame.Visibility = Visibility.Collapsed;
                QrPlaceholder.Visibility = Visibility.Visible;
                QrCountdownText.Text = "Phone paired successfully!";
                CopyUriBtn.IsEnabled = false;
                RefreshPhonesUi();
                SetFooter("New phone paired and added to your trusted devices.");
                return;
            }

            var remainingMs = _activePairingExpiresAt - DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            if (remainingMs <= 0)
            {
                _activePairingExpiresAt = 0;
                _activePairingUri = null;
                QrFrame.Visibility = Visibility.Collapsed;
                QrPlaceholder.Visibility = Visibility.Visible;
                QrCountdownText.Text = "QR code expired. Click Generate to try again.";
                CopyUriBtn.IsEnabled = false;
            }
            else
            {
                var ts = TimeSpan.FromMilliseconds(remainingMs);
                QrCountdownText.Text = $"Expires in {(int)ts.TotalMinutes}:{ts.Seconds:D2}";
            }
        }
    }

    private void RefreshAll()
    {
        UpdateServiceStatusUi();
        UpdateCredentialsUi();
        RefreshPhonesUi();
    }

    private void UpdateServiceStatusUi()
    {
        var status = SystemInstaller.GetServiceStatus();
        var providerOk = SystemInstaller.IsProviderRegistered();
        var ip = SystemInstaller.GetLocalLanIp();

        HostInfoText.Text = $"PC: {Environment.MachineName}  •  Wi-Fi IP: {ip}:{CryptoStore.DefaultPort}  •  Lock Screen Provider: {(providerOk ? "Installed" : "Not Installed")}";

        if (status == ServiceControllerStatus.Running)
        {
            StatusBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(6, 78, 59));
            StatusBadgeText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(110, 231, 183));
            StatusBadgeText.Text = "Service Running";
            StartStopBtn.Content = "Stop Service";
            StartStopBtn.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(51, 65, 85));
            StartStopBtn.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(71, 85, 105));
            StartStopBtn.IsEnabled = true;
        }
        else if (status is not null)
        {
            StatusBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(120, 53, 15));
            StatusBadgeText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(253, 230, 138));
            StatusBadgeText.Text = $"Service {status}";
            StartStopBtn.Content = "Start Service";
            StartStopBtn.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(37, 99, 235));
            StartStopBtn.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(37, 99, 235));
            StartStopBtn.IsEnabled = true;
        }
        else
        {
            StatusBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(127, 29, 29));
            StatusBadgeText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(252, 165, 165));
            StatusBadgeText.Text = "Not Installed";
            StartStopBtn.Content = "Start Service";
            StartStopBtn.IsEnabled = false;
        }
    }

    private void UpdateCredentialsUi()
    {
        if (_store.IsWindowsEnrolled)
        {
            EnrolledStatusText.Text = "Enrolled (DPAPI)";
            EnrolledStatusText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(52, 211, 153));
        }
        else
        {
            EnrolledStatusText.Text = "Not enrolled yet";
            EnrolledStatusText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(245, 158, 11));
        }
    }

    private void RefreshPhonesUi()
    {
        var phones = _store.Phones;
        PhonesHeading.Text = $"Paired Phones ({phones.Count})";
        PhonesListPanel.Children.Clear();

        if (phones.Count == 0)
        {
            PhonesListPanel.Children.Add(new TextBlock
            {
                Text = "No phones paired yet. Generate a QR code on the right to pair.",
                Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(100, 116, 139)),
                FontSize = 12.5,
                Margin = new Thickness(0, 8, 0, 0)
            });
            return;
        }

        foreach (var phone in phones)
        {
            var row = new Border
            {
                Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(15, 23, 42)),
                BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(30, 41, 59)),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(12, 8, 12, 8),
                Margin = new Thickness(0, 0, 0, 8)
            };

            var dock = new DockPanel();
            var revokeBtn = new System.Windows.Controls.Button
            {
                Content = "Revoke",
                Padding = new Thickness(10, 4, 10, 4),
                FontSize = 11.5,
                Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(252, 165, 165)),
                Background = System.Windows.Media.Brushes.Transparent,
                BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(69, 10, 10)),
                VerticalAlignment = VerticalAlignment.Center
            };
            var id = phone.Id;
            revokeBtn.Click += (_, _) =>
            {
                _store.RemovePhone(id);
                RefreshPhonesUi();
                SetFooter($"Revoked phone '{phone.Name}'.");
            };
            DockPanel.SetDock(revokeBtn, Dock.Right);
            dock.Children.Add(revokeBtn);

            var info = new StackPanel();
            info.Children.Add(new TextBlock
            {
                Text = phone.Name,
                FontWeight = FontWeights.SemiBold,
                FontSize = 13,
                Foreground = System.Windows.Media.Brushes.White
            });
            var when = DateTimeOffset.FromUnixTimeMilliseconds(phone.PairedAt).ToLocalTime().ToString("yyyy-MM-dd HH:mm");
            info.Children.Add(new TextBlock
            {
                Text = $"ID: {phone.Id}  •  Paired {when}",
                FontSize = 11,
                Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(148, 163, 184))
            });
            dock.Children.Add(info);

            row.Child = dock;
            PhonesListPanel.Children.Add(row);
        }
    }

    private void OnStartStopClick(object sender, RoutedEventArgs e)
    {
        var status = SystemInstaller.GetServiceStatus();
        if (status == ServiceControllerStatus.Running)
            RunBackground("Stopping FingerprintUnlockService…", SystemInstaller.StopService);
        else
            RunBackground("Starting FingerprintUnlockService…", SystemInstaller.StartService);
    }

    private void OnInstallClick(object sender, RoutedEventArgs e)
    {
        RunBackground("Installing Credential Provider, Windows Service, and Firewall rules…", SystemInstaller.InstallOrRepair);
    }

    private void OnUninstallClick(object sender, RoutedEventArgs e)
    {
        var res = System.Windows.MessageBox.Show(
            "Uninstall FingerprintUnlock Service and Lock Screen Credential Provider from this PC?",
            "Confirm Uninstall",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);
        if (res != MessageBoxResult.Yes) return;

        RunBackground("Uninstalling FingerprintUnlock…", SystemInstaller.Uninstall);
    }

    private void OnSaveCredentialsClick(object sender, RoutedEventArgs e)
    {
        var domain = DomainInput.Text.Trim();
        var user = UsernameInput.Text.Trim();
        var pwd = PasswordInput.Password;

        if (string.IsNullOrEmpty(user) || string.IsNullOrEmpty(pwd))
        {
            SetFooter("Please enter both your Windows Username (or Microsoft Email) and Password.");
            return;
        }

        try
        {
            _store.SaveWindowsCredentials(domain, user, pwd);
            PasswordInput.Clear();
            UpdateCredentialsUi();
            SetFooter("Windows credentials encrypted and saved with LocalMachine DPAPI.");
        }
        catch (Exception ex)
        {
            SetFooter($"Failed to save credentials: {ex.Message}");
        }
    }

    private void OnGenerateQrClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var session = _store.BeginPairing(300);
            var ip = SystemInstaller.GetLocalLanIp();
            _activePairingUri = $"phoneunlock://pair?host={ip}&port={CryptoStore.DefaultPort}&fp={_fingerprint}&code={session.Code}";
            _activePairingExpiresAt = session.ExpiresAt;
            _pairedCountBeforeQr = _store.Phones.Count;

            using var gen = new QRCodeGenerator();
            using var data = gen.CreateQrCode(_activePairingUri, QRCodeGenerator.ECCLevel.M);
            var pngBytes = new PngByteQRCode(data).GetGraphic(8);

            var bmp = new BitmapImage();
            using (var ms = new MemoryStream(pngBytes))
            {
                bmp.BeginInit();
                bmp.CacheOption = BitmapCacheOption.OnLoad;
                bmp.StreamSource = ms;
                bmp.EndInit();
                bmp.Freeze();
            }

            QrImage.Source = bmp;
            QrPlaceholder.Visibility = Visibility.Collapsed;
            QrFrame.Visibility = Visibility.Visible;
            CopyUriBtn.IsEnabled = true;
            QrCountdownText.Text = "Expires in 5:00";

            if (SystemInstaller.GetServiceStatus() != ServiceControllerStatus.Running)
                SetFooter("QR generated — note: click 'Start Service' or 'Install / Repair' so your phone can connect.");
            else
                SetFooter("QR ready! Open FingerprintUnlock on Android and tap 'Scan QR Code'.");
        }
        catch (Exception ex)
        {
            SetFooter($"Could not generate QR code: {ex.Message}");
        }
    }

    private void OnCopyUriClick(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(_activePairingUri)) return;
        System.Windows.Clipboard.SetText(_activePairingUri);
        SetFooter("Pairing URI copied to clipboard.");
    }

    private void OnRevokeAllClick(object sender, RoutedEventArgs e)
    {
        if (_store.Phones.Count == 0) return;
        var res = System.Windows.MessageBox.Show(
            "Revoke all paired Android phones? They will no longer be able to lock or unlock this PC.",
            "Confirm Revoke All",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);
        if (res != MessageBoxResult.Yes) return;

        var count = _store.RemoveAllPhones();
        RefreshPhonesUi();
        SetFooter($"Revoked {count} paired phone(s).");
    }

    private async void RunBackground(string progressMsg, Action action)
    {
        SetFooter(progressMsg);
        InstallBtn.IsEnabled = false;
        UninstallBtn.IsEnabled = false;
        StartStopBtn.IsEnabled = false;
        try
        {
            await Task.Run(action);
            SetFooter("Done.");
        }
        catch (Exception ex)
        {
            SetFooter($"Error: {ex.Message}");
            System.Windows.MessageBox.Show(ex.Message, "FingerprintUnlock", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            InstallBtn.IsEnabled = true;
            UninstallBtn.IsEnabled = true;
            RefreshAll();
        }
    }

    private void SetFooter(string msg) => FooterStatus.Text = msg;
}
