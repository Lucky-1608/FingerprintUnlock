using System.Diagnostics;

namespace FingerprintUnlock.Service;

/// <summary>
/// Watches for the Windows Lock Screen (LogonUI.exe) appearing or the PC waking from sleep/hibernation,
/// and automatically pushes an unlock_request event to connected paired Android phones.
/// </summary>
public sealed class LockScreenWatcher : BackgroundService
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(750);
    private static readonly TimeSpan WakeJumpThreshold = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan BroadcastCooldown = TimeSpan.FromSeconds(6);

    private readonly PhoneEventHub _hub;
    private readonly ILogger<LockScreenWatcher> _logger;

    public LockScreenWatcher(PhoneEventHub hub, ILogger<LockScreenWatcher> logger)
    {
        _hub = hub;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        bool wasLocked = IsLockScreenActive();
        var lastTick = DateTimeOffset.UtcNow;
        var lastPush = DateTimeOffset.MinValue;

        if (wasLocked)
        {
            // Service just started while PC is on the Lock Screen (e.g. cold boot)
            await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken);
            if (IsLockScreenActive())
            {
                lastPush = DateTimeOffset.UtcNow;
                await _hub.BroadcastUnlockRequestAsync("boot_lock_screen", stoppingToken);
            }
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(PollInterval, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            var now = DateTimeOffset.UtcNow;
            var elapsed = now - lastTick;
            lastTick = now;

            bool isLocked = IsLockScreenActive();
            bool justWokeFromSleep = elapsed >= WakeJumpThreshold;
            bool justLocked = isLocked && !wasLocked;

            if (isLocked && (justLocked || justWokeFromSleep) && (now - lastPush) >= BroadcastCooldown)
            {
                lastPush = now;
                var reason = justWokeFromSleep ? "wake" : "lock_screen";
                _logger.LogInformation("Detected Lock Screen ({Reason}); notifying connected phones", reason);
                await _hub.BroadcastUnlockRequestAsync(reason, stoppingToken);
            }

            wasLocked = isLocked;
        }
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
}
