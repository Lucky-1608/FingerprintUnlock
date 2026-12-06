using System.Diagnostics;
using System.Runtime.InteropServices;

namespace FingerprintUnlock.Service;

/// <summary>
/// Locks the active interactive Windows desktop session from either Session 0 (LocalSystem Windows Service)
/// or an interactive console session (--console).
/// </summary>
public static class SessionLocker
{
    private const uint InvalidSessionId = 0xFFFFFFFF;
    private const uint MAXIMUM_ALLOWED = 0x02000000;
    private const uint CREATE_NO_WINDOW = 0x08000000;
    private const int SecurityImpersonation = 2;
    private const int TokenPrimary = 1;

    public static (bool Ok, string? Error) LockActiveSession()
    {
        // When running interactively (--console), LockWorkStation works directly.
        if (Process.GetCurrentProcess().SessionId != 0)
        {
            return LockWorkStation()
                ? (true, null)
                : (false, $"LockWorkStation failed (Win32 error {Marshal.GetLastWin32Error()})");
        }

        // Running as LocalSystem Windows Service in Session 0: launch rundll32 in the active console session.
        var sessionId = WTSGetActiveConsoleSessionId();
        if (sessionId == InvalidSessionId)
            return (false, "No active Windows desktop session found");

        IntPtr userToken = IntPtr.Zero;
        IntPtr primaryToken = IntPtr.Zero;
        var pi = new PROCESS_INFORMATION();

        try
        {
            if (!WTSQueryUserToken(sessionId, out userToken))
                return (false, $"No signed-in user in active session (Win32 error {Marshal.GetLastWin32Error()})");

            if (!DuplicateTokenEx(userToken, MAXIMUM_ALLOWED, IntPtr.Zero, SecurityImpersonation, TokenPrimary, out primaryToken))
                return (false, $"DuplicateTokenEx failed (Win32 error {Marshal.GetLastWin32Error()})");

            var si = new STARTUPINFO
            {
                cb = Marshal.SizeOf<STARTUPINFO>(),
                lpDesktop = @"winsta0\default"
            };

            var app = Path.Combine(Environment.SystemDirectory, "rundll32.exe");
            var cmd = $"\"{app}\" user32.dll,LockWorkStation";

            if (!CreateProcessAsUserW(
                    primaryToken,
                    app,
                    cmd,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    false,
                    CREATE_NO_WINDOW,
                    IntPtr.Zero,
                    null,
                    ref si,
                    out pi))
            {
                return (false, $"CreateProcessAsUser failed (Win32 error {Marshal.GetLastWin32Error()})");
            }

            return (true, null);
        }
        finally
        {
            if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
            if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            if (primaryToken != IntPtr.Zero) CloseHandle(primaryToken);
            if (userToken != IntPtr.Zero) CloseHandle(userToken);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool LockWorkStation();

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(
        IntPtr hExistingToken,
        uint dwDesiredAccess,
        IntPtr lpTokenAttributes,
        int impersonationLevel,
        int tokenType,
        out IntPtr phNewToken);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessAsUserW(
        IntPtr hToken,
        string? lpApplicationName,
        string lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
