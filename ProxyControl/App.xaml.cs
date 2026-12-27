using ProxyControl.Services;
using System.IO;
using System;
using System.Configuration;
using System.Data;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using ProxyControl.ViewModels;
using System.Windows;

namespace ProxyControl
{
    /// <summary>
    /// Interaction logic for App.xaml
    /// </summary>
    public partial class App : Application
    {
        private const string MutexName = "Global\\ProxyManagerApp_Unique_Mutex_ID_v1";
        private const string ShowWindowEventName = "Global\\ProxyManagerApp_ShowWindow_Event_v1";
        private Mutex _mutex;
        private EventWaitHandle? _showWindowEvent;
        private CancellationTokenSource? _showWindowCts;
        internal static System.Threading.Tasks.Task StartupPreCleanTask { get; private set; } = System.Threading.Tasks.Task.CompletedTask;

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
        private const int SW_RESTORE = 9;

        public App()
        {
        }

        protected override void OnStartup(StartupEventArgs e)
        {
            bool createdNew;
            // Ensure the working directory is correct (fixes autostart issues where CWD is System32)
            Directory.SetCurrentDirectory(AppDomain.CurrentDomain.BaseDirectory);

            _mutex = new Mutex(true, MutexName, out createdNew);

            if (!createdNew)
            {
                try
                {
                    using var showEvent = EventWaitHandle.OpenExisting(ShowWindowEventName);
                    showEvent.Set();
                }
                catch
                {
                    ActivateExistingInstance();
                }

                Shutdown();
                return;
            }

            StartShowWindowListener();

            base.OnStartup(e);

            // Offload heavy pre-startup cleanup (orphaned processes, WinINet/DNS recovery, SafetyNet)
            // so the main window displays immediately without waiting for external tools/interfaces.
            StartupPreCleanTask = System.Threading.Tasks.Task.Run(() =>
            {
                try
                {
                    // Only the owning instance may recover settings left by a crashed run.
                    // A second launch must never reset the active instance's proxy.
                    SystemProxyHelper.RestoreSystemProxy();
                    TunService.StopOrphanedManagedProcesses();

                    // Reset DNS only if a previous ProxyControl-managed loopback DNS is still active.
                    if (SystemProxyHelper.IsAdministrator())
                    {
                        SystemProxyHelper.RestoreSystemDnsIfManagedByProxyControl();
                    }

                    SystemProxyHelper.EnableSafetyNet();
                }
                catch (Exception ex)
                {
                    var sanitized = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
                    ProxyControl.Services.AppLoggerService.Instance.Warning("Startup", $"Background startup pre-clean warning: {sanitized}");
                }
            });

            this.DispatcherUnhandledException += (s, args) =>
            {
                args.Handled = HandleDispatcherUnhandledException(
                    args.Exception,
                    message => MessageBox.Show(
                        $"An unexpected error occurred:\n\n{message}",
                        "ProxyControl Error",
                        MessageBoxButton.OK,
                        MessageBoxImage.Error));
            };

            System.AppDomain.CurrentDomain.UnhandledException += (s, args) =>
            {
                SystemProxyHelper.RestoreSystemProxy();
                if (SystemProxyHelper.IsAdministrator()) SystemProxyHelper.RestoreSystemDnsIfManagedByProxyControl();

                if (args.ExceptionObject is Exception ex)
                {
                    var sanitized = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.ToString());
                    ProxyControl.Services.AppLoggerService.Instance.Error("AppDomain", $"Unhandled domain exception: {sanitized}");
                }
            };

            ThemeService.Initialize(this);
            LoadLocalizationResources();

            var mainWindow = new Views.Hub.HubWindow();
            bool isAutostart = e.Args.Contains("--autostart");

            if (!isAutostart)
            {
                mainWindow.Show();
            }
        }

        internal static bool HandleDispatcherUnhandledException(Exception exception, Action<string>? showError = null)
        {
            // Application continues running (Handled = true), so WinINet and DNS must NOT be reset here.
            // Fatal AppDomain crashes and explicit OnExit handle WinINet/DNS restoration.
            var sanitizedFull = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(exception.ToString());
            ProxyControl.Services.AppLoggerService.Instance.Error("UI", $"Unhandled UI exception: {sanitizedFull}");
            var sanitizedMessage = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(exception.Message);
            showError?.Invoke(sanitizedMessage);
            return true;
        }

        public static event Action? LocalizationReloaded;

        public static void LoadLocalizationResources()
        {
            try
            {
                var rm = new System.Resources.ResourceManager("ProxyControl.Resources.Strings", typeof(App).Assembly);
                var rs = rm.GetResourceSet(System.Globalization.CultureInfo.CurrentUICulture, true, true);
                if (rs == null) return;
                if (Current != null)
                {
                    foreach (System.Collections.DictionaryEntry entry in rs)
                    {
                        if (entry.Key is string key && entry.Value is string val)
                        {
                            Current.Resources[key] = val;
                        }
                    }
                }
                LocalizationReloaded?.Invoke();
            }
            catch (Exception ex)
            {
                ProxyControl.Services.AppLoggerService.Instance.Warning("L10n", $"Failed to load localization resources: {ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message)}");
            }
        }

        private void StartShowWindowListener()
        {
            try
            {
                _showWindowEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowWindowEventName, out _);
                _showWindowCts = new CancellationTokenSource();
                var waitHandles = new WaitHandle[] { _showWindowEvent, _showWindowCts.Token.WaitHandle };

                System.Threading.Tasks.Task.Run(() =>
                {
                    try
                    {
                        while (!_showWindowCts.IsCancellationRequested)
                        {
                            int signaled = WaitHandle.WaitAny(waitHandles);
                            if (signaled != 0 || _showWindowCts.IsCancellationRequested)
                            {
                                break;
                            }

                            Dispatcher.Invoke(() =>
                            {
                                if (MainWindow is Views.Hub.HubWindow hubWindow)
                                {
                                    hubWindow.RestoreAndActivate();
                                }
                                else if (MainWindow != null)
                                {
                                    MainWindow.Show();
                                    if (MainWindow.WindowState == WindowState.Minimized)
                                    {
                                        MainWindow.WindowState = WindowState.Normal;
                                    }

                                    MainWindow.Activate();
                                    MainWindow.Topmost = true;
                                    MainWindow.Topmost = false;
                                    MainWindow.Focus();
                                }
                            });
                        }
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                    catch (Exception ex)
                    {
                        ProxyControl.Services.AppLoggerService.Instance.Debug("App", $"Show-window listener stopped: {ex.Message}");
                    }
                });
            }
            catch (Exception ex)
            {
                ProxyControl.Services.AppLoggerService.Instance.Warning("App", $"Failed to initialize show-window event: {ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message)}");
            }
        }

        private void ActivateExistingInstance()
        {
            Process current = Process.GetCurrentProcess();
            foreach (Process process in Process.GetProcessesByName(current.ProcessName))
            {
                if (process.Id != current.Id)
                {
                    IntPtr hWnd = process.MainWindowHandle;
                    if (hWnd != IntPtr.Zero)
                    {
                        ShowWindow(hWnd, SW_RESTORE);
                        SetForegroundWindow(hWnd);
                    }
                    break;
                }
            }
        }

        protected override void OnExit(ExitEventArgs e)
        {
            if (_showWindowCts != null)
            {
                try { _showWindowCts.Cancel(); }
                catch (ObjectDisposedException) { }
                _showWindowCts.Dispose();
                _showWindowCts = null;
            }

            if (_showWindowEvent != null)
            {
                _showWindowEvent.Dispose();
                _showWindowEvent = null;
            }

            if (_mutex != null)
            {
                try { _mutex.ReleaseMutex(); }
                catch (Exception ex) { ProxyControl.Services.AppLoggerService.Instance.Debug("App", $"Mutex release skipped: {ex.Message}"); }
                _mutex.Dispose();
            }
            // --- TUN Cleanup ---
            if (MainWindow is Views.Hub.HubWindow hubWindow)
            {
                hubWindow.DisposeTrayIcon();
            }

            if (MainWindow?.DataContext is MainViewModel vm)
            {
                vm.Cleanup();
            }
            // -------------------

            // Final, synchronous cleanup after every background service has been
            // stopped. This is intentionally last to prevent a worker from
            // re-applying settings during shutdown.
            SystemProxyHelper.DisableSafetyNet();
            SystemProxyHelper.RestoreSystemProxy();
            SystemProxyHelper.RestoreSystemDnsIfManagedByProxyControl();
            TunService.StopOrphanedManagedProcesses();

            base.OnExit(e);
        }
    }
}
