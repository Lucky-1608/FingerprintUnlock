using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.ServiceProcess;
using Microsoft.Win32;

namespace FingerprintUnlock.App;

public static class SystemInstaller
{
    public const string ServiceName = "FingerprintUnlockService";
    public const string Clsid = "{7E4B9C2A-5F14-4D83-9A2E-8C1B6D0F3E51}";
    public static string SystemDllPath => Path.Combine(Environment.SystemDirectory, "PhoneUnlockProvider.dll");
    public static string InstallDir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "FingerprintUnlock");
    public static string InstalledServiceExe => Path.Combine(InstallDir, "FingerprintUnlockService.exe");

    public static bool IsProviderRegistered()
    {
        using var k1 = Registry.LocalMachine.OpenSubKey($@"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{Clsid}");
        using var k2 = Registry.LocalMachine.OpenSubKey($@"SOFTWARE\Classes\CLSID\{Clsid}\InprocServer32");
        return k1 is not null && k2 is not null && File.Exists(SystemDllPath);
    }

    public static ServiceControllerStatus? GetServiceStatus()
    {
        try
        {
            using var sc = new ServiceController(ServiceName);
            return sc.Status;
        }
        catch
        {
            return null;
        }
    }

    public static string GetLocalLanIp()
    {
        try
        {
            using var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, 0);
            s.Connect("8.8.8.8", 65530);
            return (s.LocalEndPoint as IPEndPoint)?.Address.ToString() ?? "127.0.0.1";
        }
        catch { return "127.0.0.1"; }
    }

    public static (string? DllPath, string? ServiceExePath) LocateBuildArtifacts()
    {
        var baseDir = AppContext.BaseDirectory;

        // 1. Bundled release folder (all files side-by-side)
        var bundledDll = Path.Combine(baseDir, "PhoneUnlockProvider.dll");
        var bundledSvc = Path.Combine(baseDir, "FingerprintUnlockService.exe");
        if (File.Exists(bundledDll) && File.Exists(bundledSvc))
            return (bundledDll, bundledSvc);

        // 2. Walk upward to find the workspace root
        var dir = new DirectoryInfo(baseDir);
        for (int i = 0; i < 8 && dir is not null; i++)
        {
            var repoDll = Path.Combine(dir.FullName, "credential-provider", "build", "Release", "PhoneUnlockProvider.dll");
            var repoSvc = Path.Combine(dir.FullName, "service", "bin", "Release", "net8.0-windows", "win-x64", "publish", "FingerprintUnlockService.exe");
            if (File.Exists(repoDll) || File.Exists(repoSvc))
            {
                return (File.Exists(repoDll) ? repoDll : (File.Exists(SystemDllPath) ? SystemDllPath : null),
                        File.Exists(repoSvc) ? repoSvc : (File.Exists(InstalledServiceExe) ? InstalledServiceExe : null));
            }
            dir = dir.Parent;
        }

        return (File.Exists(SystemDllPath) ? SystemDllPath : null,
                File.Exists(InstalledServiceExe) ? InstalledServiceExe : null);
    }

    public static void InstallOrRepair()
    {
        var (dllPath, svcExePath) = LocateBuildArtifacts();
        if (dllPath is null)
            throw new FileNotFoundException("PhoneUnlockProvider.dll was not found. Build credential-provider/ with CMake first.");
        if (svcExePath is null)
            throw new FileNotFoundException("FingerprintUnlockService.exe was not found. Publish service/ with dotnet publish first.");

        // 1. Copy Credential Provider DLL to System32
        if (!string.Equals(Path.GetFullPath(dllPath), Path.GetFullPath(SystemDllPath), StringComparison.OrdinalIgnoreCase))
            File.Copy(dllPath, SystemDllPath, overwrite: true);

        // 2. Register COM CLSID and Credential Provider in HKLM
        using (var clsidKey = Registry.LocalMachine.CreateSubKey($@"SOFTWARE\Classes\CLSID\{Clsid}"))
        {
            clsidKey.SetValue("", "PhoneUnlockProvider");
            using var inproc = clsidKey.CreateSubKey("InprocServer32");
            inproc.SetValue("", "PhoneUnlockProvider.dll");
            inproc.SetValue("ThreadingModel", "Apartment");
        }
        using (var cpKey = Registry.LocalMachine.CreateSubKey($@"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{Clsid}"))
        {
            cpKey.SetValue("", "PhoneUnlockProvider");
        }

        // 3. Stop & remove existing service before copying updated files
        if (GetServiceStatus() is not null)
        {
            StopService();
            RunTool("sc.exe", $"delete {ServiceName}");
            Thread.Sleep(1000);
        }

        Directory.CreateDirectory(InstallDir);
        var srcDir = Path.GetDirectoryName(svcExePath)!;
        if (!string.Equals(Path.GetFullPath(srcDir), Path.GetFullPath(InstallDir), StringComparison.OrdinalIgnoreCase))
        {
            CopyDirectory(srcDir, InstallDir);
        }

        RunTool("sc.exe", $"create {ServiceName} binPath= \"\\\"{InstalledServiceExe}\\\"\" DisplayName= \"FingerprintUnlock Service\" start= auto");
        RunTool("sc.exe", $"failure {ServiceName} reset= 86400 actions= restart/5000/restart/5000/restart/5000");

        // 4. Firewall rules (Private profile)
        RunTool("netsh", "advfirewall firewall delete rule name=\"FingerprintUnlock HTTPS (9842)\"");
        RunTool("netsh", "advfirewall firewall add rule name=\"FingerprintUnlock HTTPS (9842)\" dir=in action=allow protocol=TCP localport=9842 profile=private");
        RunTool("netsh", "advfirewall firewall delete rule name=\"FingerprintUnlock mDNS (5353)\"");
        RunTool("netsh", "advfirewall firewall add rule name=\"FingerprintUnlock mDNS (5353)\" dir=in action=allow protocol=UDP localport=5353 profile=private");

        StartService();
    }

    public static void Uninstall()
    {
        if (GetServiceStatus() is not null)
        {
            StopService();
            RunTool("sc.exe", $"delete {ServiceName}");
            Thread.Sleep(1000);
        }

        Registry.LocalMachine.DeleteSubKeyTree($@"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{Clsid}", throwOnMissingSubKey: false);
        Registry.LocalMachine.DeleteSubKeyTree($@"SOFTWARE\Classes\CLSID\{Clsid}", throwOnMissingSubKey: false);

        RunTool("netsh", "advfirewall firewall delete rule name=\"FingerprintUnlock HTTPS (9842)\"");
        RunTool("netsh", "advfirewall firewall delete rule name=\"FingerprintUnlock mDNS (5353)\"");

        try { if (Directory.Exists(InstallDir)) Directory.Delete(InstallDir, recursive: true); } catch { }
        try { if (File.Exists(SystemDllPath)) File.Delete(SystemDllPath); } catch { }
    }

    public static void StartService()
    {
        using var sc = new ServiceController(ServiceName);
        if (sc.Status != ServiceControllerStatus.Running && sc.Status != ServiceControllerStatus.StartPending)
            sc.Start();
        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(15));
    }

    public static void StopService()
    {
        using var sc = new ServiceController(ServiceName);
        if (sc.Status != ServiceControllerStatus.Stopped && sc.Status != ServiceControllerStatus.StopPending)
            sc.Stop();
        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15));
    }

    private static void CopyDirectory(string sourceDir, string destDir)
    {
        Directory.CreateDirectory(destDir);
        foreach (var file in Directory.GetFiles(sourceDir))
        {
            var dest = Path.Combine(destDir, Path.GetFileName(file));
            File.Copy(file, dest, overwrite: true);
        }
        foreach (var sub in Directory.GetDirectories(sourceDir))
        {
            CopyDirectory(sub, Path.Combine(destDir, Path.GetFileName(sub)));
        }
    }

    private static void RunTool(string fileName, string arguments)
    {
        using var p = Process.Start(new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            CreateNoWindow = true,
            UseShellExecute = false
        });
        p?.WaitForExit(10000);
    }
}
