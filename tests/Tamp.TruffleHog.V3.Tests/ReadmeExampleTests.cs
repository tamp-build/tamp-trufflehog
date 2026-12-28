using System;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Tamp;
using Tamp.TruffleHog.V3;
using Xunit;

namespace Tamp.TruffleHog.V3.Tests;

/// <summary>
/// The README's C# examples, compiled. An example that did not compile hid #34 and #35: it called a
/// Tamp.Core API that does not exist and a flag TruffleHog does not have.
/// </summary>
public sealed class ReadmeExampleTests
{
    /// <summary>The examples. Between the markers, each block is in the README word for word.</summary>
    private sealed class ExampleBuild : TampBuild
    {
        private AbsolutePath Artifacts => RootDirectory / "artifacts";

        // <readme>
        [NuGetPackage("trufflehog", UseSystemPath = true)]
        readonly Tool TruffleHogTool = null!;

        [Parameter("First commit not to scan", EnvironmentVariable = "BASE_SHA")]
        readonly string BaseSha = "";

        [Parameter("Last commit to scan", EnvironmentVariable = "HEAD_SHA")]
        readonly string HeadSha = "";

        Target SecretScan => _ => _
            .Description("[Security] TruffleHog over the commits of a pull request, with a publishable report")
            .Executes(() =>
            {
                var settings = new TruffleHogGitSettings()
                    .SetUri($"file://{RootDirectory}")
                    .SetSinceCommit(BaseSha)
                    .SetBranch(HeadSha)              // a branch or a commit SHA: the head of the range
                    .SetJson()                       // the reader needs JSON
                    .SetNoUpdate();

                var started = DateTimeOffset.UtcNow;
                var run = ProcessRunner.Capture(TruffleHog.Git(TruffleHogTool, settings));   // holds raw secrets: do not print it

                var options = new SecretScanOptions
                {
                    SourceRoot = RootDirectory,
                    CommitSha = HeadSha,
                    StartedAt = started,
                    EndedAt = DateTimeOffset.UtcNow,
                }.SetVerificationFrom(settings);

                var result = TruffleHogReport.Read(run, options);   // both streams and the exit code
                Console.WriteLine(result);   // "secret scan completed: 1 finding(s), 0 verified, 560 byte(s) examined"

                TruffleHogReport.WriteGitLabSecretDetection(result, Artifacts / "gl-secret-detection-report.json", options);
                TruffleHogReport.WriteSarif(result, Artifacts / "secrets.sarif");

                if (result.Status == SecretScanStatus.Failure)
                    throw new InvalidOperationException("The secret scan did not run: " + string.Join("; ", result.Messages));
                if (result.Findings.Count > 0)
                    throw new InvalidOperationException($"The secret scan found {result.Findings.Count} secret(s).");
            });
        // </readme>

        // <readme>
        [Secret("GitHub PAT", EnvironmentVariable = "GH_TOKEN")]
        readonly Secret? GitHubToken = null;

        Target ScanGitHubRepo => _ => _.Executes(() =>
            TruffleHog.GitHub(TruffleHogTool, s => s
                .AddRepo("https://github.com/my-org/my-repo")
                .SetToken(GitHubToken)
                .SetPrComments()
                .SetCommentsTimeframeDays(30)        // limits comments; commits of any age are scanned
                .SetOnlyVerified()
                .SetFail()
                .SetNoUpdate()));
        // </readme>
    }

    private static string RepositoryFile(params string[] parts)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "Tamp.TruffleHog.slnx")))
                return File.ReadAllText(Path.Combine([dir.FullName, .. parts]));
        throw new InvalidOperationException($"No Tamp.TruffleHog.slnx above {AppContext.BaseDirectory}.");
    }

    private static string WithoutIndentation(string text)
        => string.Join('\n', text.Split('\n').Select(l => l.Trim())).Trim();

    [Fact]
    public void The_Readme_Shows_The_Examples_That_Are_Compiled_Here()
    {
        var source = RepositoryFile("tests", "Tamp.TruffleHog.V3.Tests", "ReadmeExampleTests.cs");
        var readme = WithoutIndentation(RepositoryFile("README.md"));

        var blocks = Regex.Matches(source, @"^ *// <readme>\r?$(.*?)^ *// </readme>\r?$",
            RegexOptions.Singleline | RegexOptions.Multiline, TimeSpan.FromSeconds(180));

        Assert.Equal(2, blocks.Count);
        Assert.All(blocks, b => Assert.Contains(WithoutIndentation(b.Groups[1].Value), readme, StringComparison.Ordinal));
        Assert.NotNull(typeof(ExampleBuild));
    }

    [Theory]
    [InlineData("--head")]
    [InlineData("--commit-since")]
    [InlineData("--output")]
    [InlineData("SetHead")]
    [InlineData("SetCommitSince")]
    [InlineData("`slack`")]
    [InlineData("`jira`")]
    public void The_Readme_Does_Not_Offer_What_TruffleHog_Does_Not_Have(string text)
        => Assert.DoesNotContain(text, RepositoryFile("README.md"), StringComparison.Ordinal);
}
