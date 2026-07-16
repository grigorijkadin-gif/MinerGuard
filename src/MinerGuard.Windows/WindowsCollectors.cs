using Microsoft.Win32;
using MinerGuard.Core;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Xml.Linq;

namespace MinerGuard.Windows;

public static class WindowsCollectorFactory
{
    public static IReadOnlyList<ISystemCollector> CreateDefault() =>
    [
        new ProcessCollector(),
        new StartupCollector(),
        new ServiceCollector(),
        new ScheduledTaskCollector()
    ];
}

public sealed class ProcessCollector : ISystemCollector
{
    public string Name => "Запущенные процессы";

    public async Task<CollectorResult> CollectAsync(CancellationToken cancellationToken = default)
    {
        var findings = new List<ScanFinding>();
        var errors = new List<string>();
        var snapshots = new List<ProcessSnapshot>();

        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    snapshots.Add(new ProcessSnapshot(process.Id, process.ProcessName,
                        process.MainModule?.FileName ?? string.Empty,
                        process.TotalProcessorTime, process.WorkingSet64));
                }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
                {
                    // Protected system processes are expected to deny access.
                }
            }
        }

        var sampleStarted = Stopwatch.GetTimestamp();
        await Task.Delay(TimeSpan.FromMilliseconds(800), cancellationToken);
        var elapsedSeconds = Stopwatch.GetElapsedTime(sampleStarted).TotalSeconds;

        foreach (var snapshot in snapshots)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var process = Process.GetProcessById(snapshot.Id);
                var cpuDelta = (process.TotalProcessorTime - snapshot.CpuTime).TotalSeconds;
                var cpuPercent = Math.Max(0, cpuDelta / elapsedSeconds / Environment.ProcessorCount * 100);
                var parentId = ProcessInspector.GetParentProcessId(process.Handle);
                var parentName = ProcessInspector.TryGetProcessName(parentId);
                var signature = SignatureInspector.HasEmbeddedCertificate(snapshot.Path);

                PortableExecutableInfo? pe = null;
                string? hash = null;
                if (ShouldInspectFile(snapshot.Name, snapshot.Path, signature, cpuPercent))
                {
                    pe = PortableExecutableInspector.TryAnalyze(snapshot.Path);
                    hash = FileHash.TrySha256(snapshot.Path);
                }

                var finding = DetectionRules.Evaluate(new DetectionSubject(
                    FindingCategory.Process, snapshot.Name, snapshot.Path,
                    HasValidSignature: signature,
                    CpuPercent: cpuPercent,
                    WorkingSetMb: snapshot.WorkingSetBytes / 1024 / 1024,
                    ProcessId: snapshot.Id,
                    ParentProcessId: parentId > 0 ? parentId : null,
                    ParentProcessName: parentName,
                    Sha256: hash,
                    PortableExecutable: pe));
                if (finding is not null) findings.Add(finding);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                // Process exited or became protected during sampling.
            }
        }

        var uniqueFindings = findings
            .GroupBy(x => $"{x.Name}|{x.Location}", StringComparer.OrdinalIgnoreCase)
            .Select(x => x.First())
            .ToArray();
        return new CollectorResult(Name, snapshots.Count, uniqueFindings, errors);
    }

    private static bool ShouldInspectFile(string name, string path, bool? signature, double cpuPercent) =>
        DetectionRules.IsUserWritableLocation(path) || signature == false || cpuPercent >= 25 ||
        DetectionRules.LooksLikeMisplacedSystemBinary(name, path) ||
        path.Contains("miner", StringComparison.OrdinalIgnoreCase);

    private sealed record ProcessSnapshot(int Id, string Name, string Path, TimeSpan CpuTime, long WorkingSetBytes);
}

public sealed class StartupCollector : ISystemCollector
{
    private static readonly string[] Keys =
    [
        @"Software\Microsoft\Windows\CurrentVersion\Run",
        @"Software\Microsoft\Windows\CurrentVersion\RunOnce"
    ];

    public string Name => "Автозагрузка";

    public Task<CollectorResult> CollectAsync(CancellationToken cancellationToken = default)
    {
        var findings = new List<ScanFinding>();
        var errors = new List<string>();
        var examined = 0;

        foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        foreach (var keyPath in Keys)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                using var key = baseKey.OpenSubKey(keyPath);
                if (key is null) continue;
                foreach (var valueName in key.GetValueNames())
                {
                    examined++;
                    var command = key.GetValue(valueName)?.ToString() ?? string.Empty;
                    var location = CommandPath.Extract(command);
                    var finding = DetectionRules.Evaluate(new DetectionSubject(
                        FindingCategory.Startup, valueName, location, command,
                        SignatureInspector.HasEmbeddedCertificate(location), true));
                    if (finding is not null) findings.Add(finding);
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
            {
                errors.Add($"{hive}\\{keyPath}: недостаточно прав");
            }
        }

        return Task.FromResult(new CollectorResult(Name, examined, Deduplicate(findings), errors));
    }

    private static IReadOnlyList<ScanFinding> Deduplicate(IEnumerable<ScanFinding> findings) =>
        findings.GroupBy(x => $"{x.Name}|{x.Location}", StringComparer.OrdinalIgnoreCase)
            .Select(x => x.First()).ToArray();
}

public sealed class ServiceCollector : ISystemCollector
{
    public string Name => "Службы Windows";

    public Task<CollectorResult> CollectAsync(CancellationToken cancellationToken = default)
    {
        var findings = new List<ScanFinding>();
        var errors = new List<string>();
        var examined = 0;

        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (services is not null)
            foreach (var serviceName in services.GetSubKeyNames())
            {
                cancellationToken.ThrowIfCancellationRequested();
                examined++;
                using var service = services.OpenSubKey(serviceName);
                var command = service?.GetValue("ImagePath")?.ToString() ?? string.Empty;
                if (string.IsNullOrWhiteSpace(command)) continue;
                var start = service?.GetValue("Start") as int?;
                var location = CommandPath.Extract(command);
                var finding = DetectionRules.Evaluate(new DetectionSubject(
                    FindingCategory.Service, serviceName, location, command,
                    SignatureInspector.HasEmbeddedCertificate(location), start == 2));
                if (finding is not null) findings.Add(finding);
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        {
            errors.Add("Не удалось прочитать список служб: недостаточно прав");
        }

        return Task.FromResult(new CollectorResult(Name, examined, findings, errors));
    }
}

public sealed class ScheduledTaskCollector : ISystemCollector
{
    public string Name => "Планировщик заданий";

    public Task<CollectorResult> CollectAsync(CancellationToken cancellationToken = default)
    {
        var findings = new List<ScanFinding>();
        var errors = new List<string>();
        var examined = 0;
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks");

        try
        {
            foreach (var file in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
            {
                cancellationToken.ThrowIfCancellationRequested();
                examined++;
                try
                {
                    var document = XDocument.Load(file);
                    var commands = document.Descendants().Where(x => x.Name.LocalName == "Command").Select(x => x.Value);
                    var arguments = document.Descendants().Where(x => x.Name.LocalName == "Arguments").Select(x => x.Value);
                    var command = string.Join(" ", commands.Concat(arguments));
                    var location = CommandPath.Extract(command);
                    var finding = DetectionRules.Evaluate(new DetectionSubject(
                        FindingCategory.ScheduledTask,
                        Path.GetRelativePath(root, file), location, command,
                        SignatureInspector.HasEmbeddedCertificate(location), true));
                    if (finding is not null) findings.Add(finding);
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Xml.XmlException)
                {
                    errors.Add($"Не удалось прочитать задание {Path.GetFileName(file)}");
                }
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or DirectoryNotFoundException)
        {
            errors.Add("Не удалось открыть каталог планировщика");
        }

        return Task.FromResult(new CollectorResult(Name, examined, findings, errors));
    }
}

internal static class CommandPath
{
    public static string Extract(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return string.Empty;
        var expanded = Environment.ExpandEnvironmentVariables(command.Trim());
        if (expanded.StartsWith('"'))
        {
            var end = expanded.IndexOf('"', 1);
            return end > 1 ? expanded[1..end] : expanded.Trim('"');
        }

        var exe = expanded.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        return exe >= 0 ? expanded[..(exe + 4)] : expanded.Split(' ', 2)[0];
    }
}

internal static class SignatureInspector
{
    private static readonly Guid WinTrustActionGenericVerifyV2 = new("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");

    public static bool? HasEmbeddedCertificate(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return null;
        var fileInfo = new WinTrustFileInfo(path);
        var filePointer = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(fileInfo, filePointer, false);
            var data = new WinTrustData(filePointer);
            return WinVerifyTrust(new IntPtr(-1), WinTrustActionGenericVerifyV2, ref data) == 0;
        }
        catch (Exception ex) when (ex is ExternalException or ArgumentException)
        {
            return false;
        }
        finally
        {
            Marshal.DestroyStructure<WinTrustFileInfo>(filePointer);
            Marshal.FreeHGlobal(filePointer);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid actionId, ref WinTrustData data);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint StructSize;
        [MarshalAs(UnmanagedType.LPWStr)] public string FilePath;
        public IntPtr FileHandle;
        public IntPtr KnownSubject;

        public WinTrustFileInfo(string path)
        {
            StructSize = (uint)Marshal.SizeOf<WinTrustFileInfo>();
            FilePath = path;
            FileHandle = IntPtr.Zero;
            KnownSubject = IntPtr.Zero;
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        public uint StructSize;
        public IntPtr PolicyCallbackData;
        public IntPtr SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public IntPtr FileInfo;
        public uint StateAction;
        public IntPtr StateData;
        public IntPtr UrlReference;
        public uint ProviderFlags;
        public uint UiContext;

        public WinTrustData(IntPtr fileInfo)
        {
            StructSize = (uint)Marshal.SizeOf<WinTrustData>();
            PolicyCallbackData = IntPtr.Zero;
            SipClientData = IntPtr.Zero;
            UiChoice = 2; // WTD_UI_NONE
            RevocationChecks = 0;
            UnionChoice = 1; // WTD_CHOICE_FILE
            FileInfo = fileInfo;
            StateAction = 0;
            StateData = IntPtr.Zero;
            UrlReference = IntPtr.Zero;
            ProviderFlags = 0x1000; // WTD_CACHE_ONLY_URL_RETRIEVAL
            UiContext = 0;
        }
    }
}

internal static class ProcessInspector
{
    public static int GetParentProcessId(IntPtr processHandle)
    {
        var status = NtQueryInformationProcess(processHandle, 0, out var info,
            Marshal.SizeOf<ProcessBasicInformation>(), out _);
        return status == 0 ? info.InheritedFromUniqueProcessId.ToInt32() : 0;
    }

    public static string? TryGetProcessName(int processId)
    {
        if (processId <= 0) return null;
        try
        {
            using var process = Process.GetProcessById(processId);
            return process.ProcessName;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr processHandle, int informationClass,
        out ProcessBasicInformation processInformation, int processInformationLength, out int returnLength);

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInformation
    {
        public IntPtr Reserved1;
        public IntPtr PebBaseAddress;
        public IntPtr Reserved2_0;
        public IntPtr Reserved2_1;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }
}

internal static class FileHash
{
    public static string? TrySha256(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.SequentialScan);
            return Convert.ToHexString(SHA256.HashData(stream));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}

internal static class PortableExecutableInspector
{
    private const uint Executable = 0x20000000;
    private const uint Writable = 0x80000000;

    public static PortableExecutableInfo? TryAnalyze(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.RandomAccess);
            using var reader = new BinaryReader(stream);
            if (reader.ReadUInt16() != 0x5A4D) return null;
            stream.Position = 0x3C;
            var peOffset = reader.ReadInt32();
            if (peOffset < 0 || peOffset > stream.Length - 256) return null;
            stream.Position = peOffset;
            if (reader.ReadUInt32() != 0x00004550) return null;

            var machine = reader.ReadUInt16();
            var sectionCount = reader.ReadUInt16();
            stream.Position += 12;
            var optionalHeaderSize = reader.ReadUInt16();
            stream.Position += 2;
            var optionalStart = stream.Position;
            var magic = reader.ReadUInt16();
            var architecture = machine switch
            {
                0x014c => "x86",
                0x8664 => "x64",
                0xAA64 => "ARM64",
                _ => $"0x{machine:X4}"
            };

            var dataDirectoryOffset = magic == 0x20B ? 112 : 96;
            var isDotNet = false;
            if (optionalHeaderSize >= dataDirectoryOffset + 15 * 8)
            {
                stream.Position = optionalStart + dataDirectoryOffset + 14 * 8;
                isDotNet = reader.ReadUInt32() != 0 && reader.ReadUInt32() != 0;
            }

            stream.Position = optionalStart + optionalHeaderSize;
            var highestEntropy = 0d;
            var hasWritableExecutable = false;
            for (var i = 0; i < sectionCount && i < 96; i++)
            {
                var header = reader.ReadBytes(40);
                if (header.Length != 40) break;
                var rawSize = BitConverter.ToUInt32(header, 16);
                var rawPointer = BitConverter.ToUInt32(header, 20);
                var characteristics = BitConverter.ToUInt32(header, 36);
                hasWritableExecutable |= (characteristics & Executable) != 0 && (characteristics & Writable) != 0;
                var nextHeader = stream.Position;
                if (rawSize > 0 && rawSize <= 64 * 1024 * 1024 && rawPointer + rawSize <= stream.Length)
                {
                    stream.Position = rawPointer;
                    highestEntropy = Math.Max(highestEntropy, Entropy(reader.ReadBytes((int)rawSize)));
                }
                stream.Position = nextHeader;
            }

            return new PortableExecutableInfo(architecture, sectionCount, highestEntropy,
                hasWritableExecutable, isDotNet);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or EndOfStreamException)
        {
            return null;
        }
    }

    private static double Entropy(byte[] bytes)
    {
        if (bytes.Length == 0) return 0;
        Span<int> frequencies = stackalloc int[256];
        foreach (var value in bytes) frequencies[value]++;
        var entropy = 0d;
        foreach (var count in frequencies)
        {
            if (count == 0) continue;
            var probability = (double)count / bytes.Length;
            entropy -= probability * Math.Log2(probability);
        }
        return entropy;
    }
}
