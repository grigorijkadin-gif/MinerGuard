using MinerGuard.Core;
using MinerGuard.Windows;
using System.Windows;

namespace MinerGuard.App;

public partial class MainWindow : Window
{
    public MainWindow() => InitializeComponent();

    private async void ScanButton_Click(object sender, RoutedEventArgs e)
    {
        ScanButton.IsEnabled = false;
        FindingsGrid.ItemsSource = null;
        StatusText.Text = "Подготовка...";

        try
        {
            var progress = new Progress<string>(message => StatusText.Text = message);
            var allowList = AllowList.LoadDefault();
            var engine = new ScanEngine(WindowsCollectorFactory.CreateDefault(), allowList.List);
            var report = await Task.Run(() => engine.ScanAsync(progress));

            var rows = report.Findings.Select(f => new FindingRow(
                f.RiskScore,
                SeverityText(f.Severity),
                CategoryText(f.Category),
                f.Name,
                f.Location,
                f.Details ?? string.Empty,
                f.Sha256 ?? string.Empty,
                string.Join("; ", f.Evidence.Select(x => $"{x.RuleId}: {x.Description}")))).ToArray();

            FindingsGrid.ItemsSource = rows;
            ExaminedText.Text = report.Examined.ToString();
            FindingsText.Text = report.Findings.Count.ToString();
            HighRiskText.Text = report.Findings.Count(x => x.Severity >= FindingSeverity.Probable).ToString();
            StatusText.Text = report.Errors.Count == 0
                ? "Сканирование завершено. Изменения в систему не вносились."
                : $"Сканирование завершено с {report.Errors.Count} предупреждениями о доступе.";
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Ошибка: {ex.Message}";
        }
        finally
        {
            ScanButton.IsEnabled = true;
        }
    }

    private static string SeverityText(FindingSeverity severity) => severity switch
    {
        FindingSeverity.Confirmed => "Критический",
        FindingSeverity.Probable => "Высокий",
        FindingSeverity.Suspicious => "Подозрение",
        _ => "Сведения"
    };

    private static string CategoryText(FindingCategory category) => category switch
    {
        FindingCategory.Process => "Процесс",
        FindingCategory.Startup => "Автозагрузка",
        FindingCategory.Service => "Служба",
        FindingCategory.ScheduledTask => "Задание",
        _ => category.ToString()
    };

    private sealed record FindingRow(int Risk, string Severity, string Category, string Name, string Location,
        string Details, string Sha256, string Reasons);
}
