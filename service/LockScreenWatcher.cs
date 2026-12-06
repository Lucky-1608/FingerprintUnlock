using System.Diagnostics;
using System.Runtime.InteropServices;

namespace FingerprintUnlock.Service;

/// <summary>
/// Watches for the user returning to a locked PC (cold boot, wake from sleep/hibernation, or display
/// turning back ON while on the Lock Screen) and pushes an unlock_request to connected paired phones.
/// Intentionally ignores manual Win+L and idle auto-lock so locking the PC never triggers an unlock prompt.
/// </summary>
public sealed class LockScreenWatcher : BackgroundService
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan WakeJumpThreshold = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan BroadcastCooldown = TimeSpan.FromSeconds(6);

    private const uint DEVICE_NOTIFY_CALLBACK = 2;
    private const uint PBT_APMRESUMESUSPEND = 0x0007;
    private const uint PBT_APMRESUMEAUTOMATIC = 0x0012;
    private const uint PBT_POWERSETTINGCHANGE = 0x8013;

    // GUID_CONSOLE_DISPLAY_STATE: {6FE69556-704A-47A0-8F24-C28D936FDA47}
    private static readonly Guid GuidConsoleDisplayState = new("6FE69556-704A-47A0-8F24-C28D936FDA47");

    private readonly PhoneEventHub _hub;
    private readonly ILogger<LockScreenWatcher> _logger;
    private readonly object _gate = new();
    private DateTimeOffset _lastPush = DateTimeOffset.MinValue;
    private int _lastDisplayState = 1; // 0 = Off, 1 = On, 2 = Dimmed
    private CancellationToken _stoppingToken;

    // Keep callback delegates rooted while registered with powrprof.dll
    private DeviceNotifyCallbackRoutine? _displayCallback;
    private DeviceNotifyCallbackRoutine? _resumeCallback;

    public LockScreenWatcher(PhoneEventHub hub, ILogger<LockScreenWatcher> logger)
    {
        _hub = hub;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _stoppingToken = stoppingToken;
        IntPtr displayHandle = IntPtr.Zero;
        IntPtr resumeHandle = IntPtr.Zero;

        try
        {
            // 1. Register for console display state transitions (Off/Dimmed -> On)
            _displayCallback = OnDisplaySettingChanged;
            var displayParams = new DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS { Callback = _displayCallback, Context = IntPtr.Zero };
            var guid = GuidConsoleDisplayState;
            var displayErr = PowerSettingRegisterNotification(ref guid, DEVICE_NOTIFY_CALLBACK, ref displayParams, out displayHandle);
            if (displayErr != 0)
                _logger.LogWarning("PowerSettingRegisterNotification failed with code {Err}", displayErr);

            // 2. Register for system sleep/hibernation resume events
            _resumeCallback = OnSuspendResume;
            var resumeParams = new DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS { Callback = _resumeCallback, Context = IntPtr.Zero };
            var resumeErr = PowerRegisterSuspendResumeNotification(DEVICE_NOTIFY_CALLBACK, ref resumeParams, out resumeHandle);
            if (resumeErr != 0)
                _logger.LogWarning("PowerRegisterSuspendResumeNotification failed with code {Err}", resumeErr);

            // 3. Cold boot: if service started while PC is already on the Lock Screen
            if (IsLockScreenActive())
            {
                await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken);
                if (IsLockScreenActive())
                    await TryPushUnlockRequestAsync("boot_lock_screen", stoppingToken);
            }

            // 4. Lightweight clock-jump fallback for wake-from-sleep
            var lastTick = DateTimeOffset.UtcNow;
            while (!stoppingToken.IsCancellationRequested)
            {
                await Task.Delay(PollInterval, stoppingToken);
                var now = DateTimeOffset.UtcNow;
                var elapsed = now - lastTick;
                lastTick = now;

                if (elapsed >= WakeJumpThreshold && IsLockScreenActive())
                {
                    await TryPushUnlockRequestAsync("wake", stoppingToken);
                }
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            if (displayHandle != IntPtr.Zero) PowerSettingUnregisterNotification(displayHandle);
            if (resumeHandle != IntPtr.Zero) PowerUnregisterSuspendResumeNotification(resumeHandle);
        }
    }

    private uint OnDisplaySettingChanged(IntPtr context, uint type, IntPtr setting)
    {
        if (type != PBT_POWERSETTINGCHANGE || setting == IntPtr.Zero) return 0;
        try
        {
            var dataLen = Marshal.ReadInt32(setting, 16);
            if (dataLen >= 4)
            {
                var newState = Marshal.ReadInt32(setting, 20);
                var prevState = Interlocked.Exchange(ref _lastDisplayState, newState);
                // Only trigger when display transitions from Off (0) or Dimmed (2) -> On (1) while locked
                if (prevState != 1 && newState == 1 && IsLockScreenActive())
                {
                    _ = Task.Run(() => TryPushUnlockRequestAsync("display_on", _stoppingToken));
                }
            }
        }
        catch { }
        return 0;
    }

    private uint OnSuspendResume(IntPtr context, uint type, IntPtr setting)
    {
        if (type == PBT_APMRESUMESUSPEND || type == PBT_APMRESUMEAUTOMATIC)
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    // Give Wi-Fi & LogonUI a moment to settle after waking from sleep
                    await Task.Delay(TimeSpan.FromMilliseconds(1500), _stoppingToken);
                    if (IsLockScreenActive())
                        await TryPushUnlockRequestAsync("wake", _stoppingToken);
                }
                catch { }
            });
        }
        return 0;
    }

    private async Task TryPushUnlockRequestAsync(string reason, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        lock (_gate)
        {
            if ((now - _lastPush) < BroadcastCooldown) return;
            _lastPush = now;
        }
        _logger.LogInformation("PC wake/display-on detected on Lock Screen ({Reason}); notifying connected phones", reason);
        await _hub.BroadcastUnlockRequestAsync(reason, ct);
    }

    private static bool IsLockScreenActive()
    {
        try
        {
            var procs = Process.GetProcessesByName("LogonUI");
            var active = procs.Length > 0;
            foreach (var p in procs) p.Dispose();
            return active;
        }
        catch
        {
            return false;
        }
    }

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate uint DeviceNotifyCallbackRoutine(IntPtr context, uint type, IntPtr setting);

    [StructLayout(LayoutKind.Sequential)]
    private struct DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS
    {
        public DeviceNotifyCallbackRoutine Callback;
        public IntPtr Context;
    }

    [DllImport("powrprof.dll")]
    private static extern uint PowerSettingRegisterNotification(
        ref Guid settingGuid,
        uint flags,
        ref DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS recipient,
        out IntPtr registrationHandle);

    [DllImport("powrprof.dll")]
    private static extern uint PowerSettingUnregisterNotification(IntPtr registrationHandle);

    [DllImport("powrprof.dll")]
    private static extern uint PowerRegisterSuspendResumeNotification(
        uint flags,
        ref DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS recipient,
        out IntPtr registrationHandle);

    [DllImport("powrprof.dll")]
    private static extern uint PowerUnregisterSuspendResumeNotification(IntPtr registrationHandle);
}
