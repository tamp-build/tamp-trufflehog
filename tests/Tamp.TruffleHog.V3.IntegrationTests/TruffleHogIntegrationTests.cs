using System.IO;
using Tamp;
using Xunit;
using Xunit.Abstractions;

namespace Tamp.TruffleHog.V3.IntegrationTests;

/// <summary>
/// Exercises the wrapper against a real TruffleHog 3.x binary. We
/// scan tiny local fixtures — no network calls, no API verification.
/// </summary>
public sealed class TruffleHogIntegrationTests : IDisposable
{
    private readonly ITestOutputHelper _output;
    private readonly AbsolutePath _workdir;

    public TruffleHogIntegrationTests(ITestOutputHelper output)
    {
        _output = output;
        _workdir = AbsolutePath.Create(Path.Combine(Path.GetTempPath(), $"tamp-th-it-{Guid.NewGuid():N}"));
        Directory.CreateDirectory(_workdir.Value);

        // A file with no secrets — clean scan baseline.
        File.WriteAllText(Path.Combine(_workdir.Value, "clean.txt"), """
            This is a perfectly innocuous text file.
            No secrets here. Just words.
            """);

        // Synthetic Slack webhook URL — trufflehog's SlackWebhook
        // detector fires on this pattern reliably. Other shapes we
        // tried (AWS docs example, generic RSA PEM) are filtered out
        // as known-fake or fail PEM structural validation.
        //
        // Hosts and tokens are concatenated at runtime so this file
        // doesn't itself trip a secret scan on the wrapper repo.
        var host = "https://hooks." + "slack" + ".com/services";
        File.WriteAllText(Path.Combine(_workdir.Value, "dirty.txt"), $"""
            # synthetic incident-bot webhook (fake)
            INCIDENT_WEBHOOK_URL={host}/T08ZXKLMN/B0907QWERTY/aB3xR9p2zQ7vM4nL5kJ6hF8d
            """);
    }

    private static string? ResolveOnPath(string baseName)
    {
        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
        var names = OperatingSystem.IsWindows()
            ? new[] { $"{baseName}.exe", $"{baseName}.cmd", $"{baseName}.bat", baseName }
            : new[] { baseName };
        foreach (var dir in pathEnv.Split(Path.PathSeparator))
        {
            if (string.IsNullOrEmpty(dir)) continue;
            foreach (var n in names)
            {
                var c = Path.Combine(dir, n);
                if (File.Exists(c)) return c;
            }
        }
        return null;
    }

    private static Tool ResolveTool() =>
        new(AbsolutePath.Create(ResolveOnPath("trufflehog")
            ?? throw new InvalidOperationException("trufflehog not found on PATH. Install: https://github.com/trufflesecurity/trufflehog")));

    private CaptureResult Run(CommandPlan plan)
    {
        _output.WriteLine($"$ {plan.Executable} {string.Join(' ', plan.Arguments)}");
        var elapsed = System.Diagnostics.Stopwatch.StartNew();
        var result = ProcessRunner.Capture(plan);
        elapsed.Stop();
        foreach (var line in result.Lines)
            _output.WriteLine($"  [{line.Type}] {line.Text}");
        _output.WriteLine($"  → exit {result.ExitCode} after {elapsed.ElapsedMilliseconds} ms");
        return result;
    }

    [Fact]
    public void Raw_Version_Reports_3_x()
    {
        var tool = ResolveTool();
        var plan = TruffleHog.Raw(tool, "--version");
        var result = Run(plan);
        Assert.Equal(0, result.ExitCode);
        var combined = result.StdoutText + result.StderrText;
        Assert.Matches(@"3\.\d+\.\d+", combined);
    }

    [Fact]
    public void Filesystem_Clean_File_Exits_Zero()
    {
        var tool = ResolveTool();
        var plan = TruffleHog.Filesystem(tool, s => s
            .AddPath(Path.Combine(_workdir.Value, "clean.txt"))
            .SetNoVerification()
            .SetNoUpdate());
        var result = Run(plan);
        Assert.Equal(0, result.ExitCode);
    }

    [Fact]
    public void Filesystem_Dirty_File_Without_Fail_Still_Exits_Zero()
    {
        // Default behavior: report findings but exit 0. CI gate requires
        // explicit --fail.
        var tool = ResolveTool();
        var plan = TruffleHog.Filesystem(tool, s => s
            .AddPath(Path.Combine(_workdir.Value, "dirty.txt"))
            .SetNoVerification()
            .SetNoUpdate());
        var result = Run(plan);
        Assert.Equal(0, result.ExitCode);
    }

    [Fact]
    public void Filesystem_Dirty_File_With_Fail_Exits_NonZero()
    {
        var tool = ResolveTool();
        var plan = TruffleHog.Filesystem(tool, s => s
            .AddPath(Path.Combine(_workdir.Value, "dirty.txt"))
            .SetNoVerification()
            .SetNoUpdate()
            .SetFail());
        var result = Run(plan);
        Assert.NotEqual(0, result.ExitCode);
    }

    [Fact]
    public void Filesystem_Json_Output_Is_Parseable()
    {
        var tool = ResolveTool();
        var plan = TruffleHog.Filesystem(tool, s => s
            .AddPath(Path.Combine(_workdir.Value, "dirty.txt"))
            .SetNoVerification()
            .SetNoUpdate()
            .SetJson());
        var result = Run(plan);
        Assert.Equal(0, result.ExitCode);
        // Each line of JSON output should parse as a top-level JSON object.
        // (TruffleHog emits NDJSON, not a JSON array.)
        var lines = result.StdoutText
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Where(l => l.TrimStart().StartsWith('{'))
            .ToList();
        Assert.NotEmpty(lines);
        foreach (var line in lines)
        {
            using var doc = System.Text.Json.JsonDocument.Parse(line);
            Assert.Equal(System.Text.Json.JsonValueKind.Object, doc.RootElement.ValueKind);
        }
    }

    [Fact]
    public void Filesystem_ExcludeDetectors_Suppresses_SlackWebhook_Detection()
    {
        // With SlackWebhook detector excluded, the fake webhook URL
        // shouldn't trigger --fail. Demonstrates the detector filter
        // actually flows through to trufflehog.
        var tool = ResolveTool();
        var plan = TruffleHog.Filesystem(tool, s => s
            .AddPath(Path.Combine(_workdir.Value, "dirty.txt"))
            .SetNoVerification()
            .SetNoUpdate()
            .SetFail()
            .AddExcludeDetector("SlackWebhook"));
        var result = Run(plan);
        Assert.Equal(0, result.ExitCode);
    }

    // ---- #34: the reader against real output ----

    private SecretScanResult ScanFile(string name, out CaptureResult capture)
    {
        capture = Run(TruffleHog.Filesystem(ResolveTool(), s => s
            .AddPath(Path.Combine(_workdir.Value, name))
            .SetJson()
            .SetFail()
            .SetNoVerification()
            .SetNoUpdate()));
        return Report(TruffleHogReport.Read(capture, new SecretScanOptions { SourceRoot = _workdir.Value }));
    }

    private SecretScanResult Report(SecretScanResult result)
    {
        _output.WriteLine($"  = {result}");
        return result;
    }

    [Fact]
    public void Read_Tells_A_Clean_Scan_A_Dirty_Scan_And_A_Failed_Scan_Apart()
    {
        var clean = ScanFile("clean.txt", out _);
        Assert.Equal(SecretScanStatus.Success, clean.Status);
        Assert.Empty(clean.Findings);
        Assert.Matches(@"^3\.\d+\.\d+", clean.ScannerVersion);

        var dirty = ScanFile("dirty.txt", out var dirtyRun);
        Assert.Equal(SecretScanStatus.Success, dirty.Status);
        Assert.Equal("dirty.txt", Assert.Single(dirty.Findings).File);
        Assert.Equal(SecretScanOptions.SecretsFoundExitCode, dirtyRun.ExitCode);

        // TruffleHog exits 0 here, exactly as for the clean file.
        var missing = ScanFile("no-such-file.txt", out var missingRun);
        Assert.Equal(SecretScanStatus.Failure, missing.Status);
        Assert.Equal(0, missingRun.ExitCode);
    }

    [Fact]
    public void One_Stream_Alone_Of_A_Dirty_Scan_Is_A_Failure()
    {
        ScanFile("dirty.txt", out var run);

        Assert.Equal(SecretScanStatus.Failure, Report(TruffleHogReport.Read(run.StdoutText, new SecretScanOptions())).Status);
        Assert.Equal(SecretScanStatus.Failure, Report(TruffleHogReport.Read(run.StderrText, new SecretScanOptions())).Status);
    }

    [Fact]
    public void Read_Of_A_Run_Without_Json_Is_A_Failure()
    {
        var run = Run(TruffleHog.Filesystem(ResolveTool(), s => s
            .AddPath(Path.Combine(_workdir.Value, "clean.txt"))
            .SetNoVerification()
            .SetNoUpdate()));

        var result = Report(TruffleHogReport.Read(run, new SecretScanOptions()));

        Assert.Equal(SecretScanStatus.Failure, result.Status);
        Assert.Contains(result.Messages, m => m.Contains("--json", StringComparison.Ordinal));
    }

    // ---- #35: the range of the git source ----

    private string Git(string repo, params string[] arguments)
    {
        var git = ResolveOnPath("git") ?? throw new InvalidOperationException("git not found on PATH.");
        var result = Run(new CommandPlan
        {
            Executable = git,
            Arguments = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", .. arguments],
            WorkingDirectory = repo,
        });
        Assert.Equal(0, result.ExitCode);
        return result.StdoutText.Trim();
    }

    private string Commit(string repo, string file, string text)
    {
        File.WriteAllText(Path.Combine(repo, file), text);
        Git(repo, "add", ".");
        Git(repo, "commit", "-q", "-m", file);
        return Git(repo, "rev-parse", "HEAD");
    }

    [Fact]
    public void Git_Range_Covers_Exactly_The_Commits_After_The_Base_Up_To_The_Head()
    {
        var tool = ResolveTool();
        var repo = Path.Combine(_workdir.Value, "repo");
        Directory.CreateDirectory(repo);
        Git(repo, "init", "-q");
        var before = Commit(repo, "one.txt", "just words\n");
        var leak = Commit(repo, "two.txt", File.ReadAllText(Path.Combine(_workdir.Value, "dirty.txt")));
        var after = Commit(repo, "three.txt", "more words\n");

        SecretScanResult Scan(Action<TruffleHogGitSettings> range)
        {
            var run = Run(TruffleHog.Git(tool, s =>
            {
                s.SetUri("file://" + repo.Replace('\\', '/')).SetJson().SetNoVerification().SetNoUpdate();
                range(s);
            }));
            return Report(TruffleHogReport.Read(run, new SecretScanOptions()));
        }

        var containing = Scan(s => s.SetSinceCommit(before).SetBranch(leak));
        Assert.Equal(SecretScanStatus.Success, containing.Status);
        Assert.Equal(leak, Assert.Single(containing.Findings).Commit);

        // The base is excluded.
        var later = Scan(s => s.SetSinceCommit(leak).SetBranch(after));
        Assert.Equal(SecretScanStatus.Success, later.Status);
        Assert.Empty(later.Findings);

        // The head bounds the scan: the secret is committed after it.
        var earlier = Scan(s => s.SetBranch(before));
        Assert.Equal(SecretScanStatus.Success, earlier.Status);
        Assert.Empty(earlier.Findings);

#pragma warning disable CS0618 // the obsolete spelling does what it says now
        var obsolete = Scan(s => s.SetSinceCommit(before).SetHead(leak));
#pragma warning restore CS0618
        Assert.Equal(SecretScanStatus.Success, obsolete.Status);
        Assert.Single(obsolete.Findings);

        // A base that is not in the clone scans nothing, and TruffleHog exits 0.
        Assert.Equal(SecretScanStatus.Failure, Scan(s => s.SetSinceCommit(new string('1', 40)).SetBranch(after)).Status);
    }

    [Fact]
    public void GitHub_Flags_Are_Known_To_TruffleHog()
    {
        // --help stops after argument parsing, so nothing is sent; an unknown flag exits 1 before it.
        var plan = TruffleHog.GitHub(ResolveTool(), s => s
            .AddOrg("acme")
            .SetIncludeForks()
            .SetIncludeMembers()
            .SetIncludeWikis()
            .SetIssueComments()
            .SetPrComments()
            .SetGistComments()
            .SetCommentsTimeframeDays(30)
            .SetEndpoint("https://ghe.example.invalid/api/v3")
            .SetJson());

        var result = Run(TruffleHog.Raw(ResolveTool(), [.. plan.Arguments, "--help"]));

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("--comments-timeframe", result.StdoutText + result.StderrText);
    }

    public void Dispose()
    {
        try
        {
            // Git marks its object files read-only, and Windows does not delete a read-only file.
            foreach (var file in Directory.EnumerateFiles(_workdir.Value, "*", SearchOption.AllDirectories))
                File.SetAttributes(file, FileAttributes.Normal);
            Directory.Delete(_workdir.Value, recursive: true);
        }
        catch { }
    }
}
