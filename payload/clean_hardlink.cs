// cleanup_hardlink_safe.cs
// Only acts if the hard link file exists. Never touches the original hosts file directly.
// Compile: C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:library /platform:x64 /out:.\payload\cleanup_hardlink_safe.dll .\payload\cleanup_hardlink_safe.cs

using System;
using System.IO;

public class CleanupPayload
{
    private const string HostsLink = @"C:\Windows\System32\drivers\etc\links";
    private const string EntryToRemove = "127.0.0.1 redbear96sensorapi.atp.azure.com";

    // Static constructor → runs automatically when the DLL is loaded
    static CleanupPayload()
    {
        try
        {
            // Critical safety check: Do nothing if the hard link file does not exist
            if (!File.Exists(HostsLink))
            {
                return; // Stop immediately, no action taken
            }

            // Read the file via the hard link
            string[] lines = File.ReadAllLines(HostsLink);
            bool modified = false;

            for (int i = 0; i < lines.Length; i++)
            {
                if (lines[i].TrimStart().StartsWith("127.0.0.1") &&
                    lines[i].Contains("redbear96sensorapi.atp.azure.com"))
                {
                    lines[i] = ""; // Mark for removal
                    modified = true;
                }
            }

            if (modified)
            {
                // Remove empty lines and rewrite through the hard link
                string cleanedContent = string.Join(Environment.NewLine,
                    Array.FindAll(lines, line => !string.IsNullOrWhiteSpace(line)));

                // Ensure trailing newline like the original hosts file usually has
                if (!cleanedContent.EndsWith(Environment.NewLine))
                    cleanedContent += Environment.NewLine;

                File.WriteAllText(HostsLink, cleanedContent);
            }

            // Remove the hard link itself
            File.Delete(HostsLink);
        }
        catch { /* silent */ }
    }
}