using MinerGuard.Core;
using MinerGuard.Windows;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

Console.OutputEncoding = Encoding.UTF8;

if (args.Contains("--help") || args.Contains("-h"))
{
    Console.WriteLine("MinerGuard CLI 0.2 — безопасный аудит Windows");
    Console.WriteLine("  --json              вывести отчёт в JSON");
    Console.WriteLine("  --output <путь>     сохранить JSON-отчёт в файл");
    return 0;
}

var jsonMode = args.Contains("--json");
var outputIndex = Array.IndexOf(args, "--output");
var outputPath = outputIndex >= 0 && outputIndex + 1 < args.Length ? args[outputIndex + 1] : null;

var allowList = AllowList.LoadDefault();
var engine = new ScanEngine(WindowsCollectorFactory.CreateDefault(), allowList.List);
var progress = jsonMode ? null : new Progress<string>(message => Console.WriteLine($"[#] {message}"));
var report = await engine.ScanAsync(progress);

var json = JsonSerializer.Serialize(report, new JsonSerializerOptions
{
    WriteIndented = true,
    Converters = { new JsonStringEnumConverter() }
});

if (outputPath is not null)
{
    await File.WriteAllTextAsync(outputPath, json);
    if (!jsonMode) Console.WriteLine($"[+] Отчёт сохранён: {Path.GetFullPath(outputPath)}");
}

if (jsonMode)
{
    Console.WriteLine(json);
}
else
{
    Console.WriteLine();
    Console.WriteLine($"Проверено объектов: {report.Examined}");
    Console.WriteLine($"Найдено подозрительных объектов: {report.Findings.Count}");
    Console.WriteLine($"Белый список: {allowList.Path}");
    foreach (var finding in report.Findings)
    {
        Console.WriteLine($"[{finding.Severity}] {finding.Category}: {finding.Name} ({finding.RiskScore}/100)");
        Console.WriteLine($"    {finding.Location}");
        if (!string.IsNullOrWhiteSpace(finding.Details)) Console.WriteLine($"    {finding.Details}");
        if (!string.IsNullOrWhiteSpace(finding.Sha256)) Console.WriteLine($"    SHA-256: {finding.Sha256}");
        foreach (var evidence in finding.Evidence)
            Console.WriteLine($"    - {evidence.RuleId}: {evidence.Description} (+{evidence.Score})");
    }

    foreach (var error in report.Errors)
        Console.WriteLine($"[!] {error}");
}

return report.Findings.Any(x => x.Severity == FindingSeverity.Confirmed) ? 2 :
       report.Findings.Any(x => x.Severity == FindingSeverity.Probable) ? 1 : 0;
