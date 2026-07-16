namespace MinerGuard.Core;

public interface ISystemCollector
{
    string Name { get; }
    Task<CollectorResult> CollectAsync(CancellationToken cancellationToken = default);
}

public sealed class ScanEngine(IEnumerable<ISystemCollector> collectors, AllowList? allowList = null)
{
    private readonly IReadOnlyList<ISystemCollector> _collectors = collectors.ToArray();

    public async Task<ScanReport> ScanAsync(
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var started = DateTimeOffset.Now;
        var results = new List<CollectorResult>();

        foreach (var collector in _collectors)
        {
            cancellationToken.ThrowIfCancellationRequested();
            progress?.Report($"Проверка: {collector.Name}");
            try
            {
                var result = await collector.CollectAsync(cancellationToken);
                if (allowList is not null)
                    result = result with { Findings = result.Findings.Where(x => !allowList.Contains(x)).ToArray() };
                results.Add(result);
            }
            catch (Exception ex)
            {
                results.Add(new CollectorResult(collector.Name, 0, [], [ex.Message]));
            }
        }

        progress?.Report("Сканирование завершено");
        return new ScanReport(started, DateTimeOffset.Now, results);
    }
}
