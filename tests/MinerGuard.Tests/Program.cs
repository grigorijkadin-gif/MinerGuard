using MinerGuard.Core;

var tests = new (string Name, Action Run)[]
{
    ("Known miner is confirmed", () =>
    {
        var result = DetectionRules.Evaluate(new DetectionSubject(
            FindingCategory.Process, "xmrig", @"C:\Temp\xmrig.exe", HasValidSignature: false));
        Assert(result?.Severity == FindingSeverity.Confirmed, "Expected confirmed finding");
        Assert(result?.RiskScore == 100, "Expected capped score of 100");
    }),
    ("Normal signed process is ignored", () =>
    {
        var result = DetectionRules.Evaluate(new DetectionSubject(
            FindingCategory.Process, "notepad", @"C:\Windows\System32\notepad.exe", HasValidSignature: true));
        Assert(result is null, "Expected no finding");
    }),
    ("Encoded PowerShell is probable", () =>
    {
        var result = DetectionRules.Evaluate(new DetectionSubject(
            FindingCategory.ScheduledTask, "Updater", "powershell.exe",
            "powershell.exe -WindowStyle Hidden -EncodedCommand AAAA", StartsAutomatically: true));
        Assert(result?.Severity == FindingSeverity.Probable, "Expected probable finding");
        Assert(result?.Evidence.Any(x => x.RuleId == "MG005") == true, "Expected MG005 evidence");
    }),
    ("User writable path detection", () =>
    {
        Assert(DetectionRules.IsUserWritableLocation(@"C:\Users\Test\AppData\Local\tool.exe"), "AppData should match");
        Assert(!DetectionRules.IsUserWritableLocation(@"C:\Program Files\Tool\tool.exe"), "Program Files should not match");
    }),
    ("Risk levels are stable", () =>
    {
        Assert(DetectionRules.Classify(24) == FindingSeverity.Informational, "24");
        Assert(DetectionRules.Classify(25) == FindingSeverity.Suspicious, "25");
        Assert(DetectionRules.Classify(60) == FindingSeverity.Probable, "60");
        Assert(DetectionRules.Classify(85) == FindingSeverity.Confirmed, "85");
    }),
    ("High CPU adds explainable evidence", () =>
    {
        var result = DetectionRules.Evaluate(new DetectionSubject(
            FindingCategory.Process, "worker", @"C:\Program Files\Worker\worker.exe",
            HasValidSignature: true, CpuPercent: 82));
        Assert(result?.Evidence.Any(x => x.RuleId == "MG007") == true, "Expected MG007");
        Assert(result?.Details?.Contains("CPU 82") == true, "Expected CPU details");
    }),
    ("Misplaced system binary is probable", () =>
    {
        var result = DetectionRules.Evaluate(new DetectionSubject(
            FindingCategory.Process, "svchost", @"C:\Users\Public\svchost.exe", HasValidSignature: false));
        Assert(result?.Evidence.Any(x => x.RuleId == "MG010") == true, "Expected MG010");
        Assert(result?.Severity >= FindingSeverity.Probable, "Expected probable or confirmed");
    }),
    ("Writable executable PE section is detected", () =>
    {
        var pe = new PortableExecutableInfo("x64", 5, 7.5, true, false);
        var result = DetectionRules.Evaluate(new DetectionSubject(
            FindingCategory.Process, "packed", @"C:\Temp\packed.exe", HasValidSignature: false,
            Sha256: new string('A', 64), PortableExecutable: pe));
        Assert(result?.Evidence.Any(x => x.RuleId == "MG009") == true, "Expected MG009");
        Assert(result?.Sha256?.Length == 64, "Expected hash");
    }),
    ("Allow list matches hash and wildcard path", () =>
    {
        var allowList = new AllowList(new AllowListDocument(
            [new string('B', 64)], [@"C:\Trusted\*"]));
        var byHash = new ScanFinding(FindingCategory.Process, "a", "x", 20,
            FindingSeverity.Informational, [], new string('B', 64));
        var byPath = new ScanFinding(FindingCategory.Process, "b", @"C:\Trusted\tool.exe", 20,
            FindingSeverity.Informational, []);
        Assert(allowList.Contains(byHash), "Hash should match");
        Assert(allowList.Contains(byPath), "Wildcard path should match");
    }),
    ("Broken allow list fails open", () =>
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, "{ broken json");
            var allowList = AllowList.Load(path);
            var finding = new ScanFinding(FindingCategory.Process, "test", "test.exe", 90,
                FindingSeverity.Confirmed, []);
            Assert(!allowList.Contains(finding), "Broken configuration must not suppress findings");
        }
        finally
        {
            File.Delete(path);
        }
    })
};

var failed = 0;
foreach (var test in tests)
{
    try
    {
        test.Run();
        Console.WriteLine($"PASS {test.Name}");
    }
    catch (Exception ex)
    {
        failed++;
        Console.WriteLine($"FAIL {test.Name}: {ex.Message}");
    }
}

Console.WriteLine($"{tests.Length - failed}/{tests.Length} tests passed");
return failed == 0 ? 0 : 1;

static void Assert(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}
