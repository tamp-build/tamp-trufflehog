namespace Tamp.TruffleHog.V3;

/// <summary>
/// Settings for <c>trufflehog github</c> — scan GitHub repos / orgs.
/// The <see cref="Token"/> is typed as <see cref="Secret"/> so it
/// joins the runner's redaction table — anything that reaches a log
/// pipeline will be masked.
/// </summary>
public sealed class TruffleHogGitHubSettings : TruffleHogSettingsBase
{
    /// <summary>Repos to scan. Repeated as <c>--repo &lt;url&gt;</c>.</summary>
    public List<string> Repos { get; } = [];

    /// <summary>Orgs to scan. Repeated as <c>--org &lt;name&gt;</c>.</summary>
    public List<string> Orgs { get; } = [];

    /// <summary>GitHub PAT for API access. Stays in the redaction table.</summary>
    public Secret? Token { get; set; }

    /// <summary>Scan forks. Maps to <c>--include-forks</c>.</summary>
    public bool IncludeForks { get; set; }

    /// <summary>Scan org members' personal repos. Maps to <c>--include-members</c>.</summary>
    public bool IncludeMembers { get; set; }

    /// <summary>Scan wiki content. Maps to <c>--include-wikis</c>.</summary>
    public bool IncludeWikis { get; set; }

    /// <summary>Scan issue comments. Maps to <c>--issue-comments</c>.</summary>
    public bool IssueComments { get; set; }

    /// <summary>Scan PR comments. Maps to <c>--pr-comments</c>.</summary>
    public bool PrComments { get; set; }

    /// <summary>Scan gist comments. Maps to <c>--gist-comments</c>.</summary>
    public bool GistComments { get; set; }

    private string? _commitSince;

    /// <summary>
    /// Not supported: <c>trufflehog github</c> cannot filter commits by date, and building the plan throws
    /// when this is set. To scan a range of commits use <see cref="TruffleHogGitSettings.SinceCommit"/>.
    /// </summary>
    [Obsolete("trufflehog github cannot filter commits by date. Scan a commit range with TruffleHog.Git and SetSinceCommit; CommentsTimeframeDays limits the age of comments only.")]
    public string? CommitSince { get => _commitSince; set => _commitSince = value; }

    /// <summary>
    /// How many days back to scan issue, PR and gist comments. It limits comments only: commits of any age
    /// are scanned. Maps to <c>--comments-timeframe</c>.
    /// </summary>
    public int? CommentsTimeframeDays { get; set; }

    /// <summary>Custom Enterprise GitHub host. Maps to <c>--endpoint</c>.</summary>
    public string? Endpoint { get; set; }

    public TruffleHogGitHubSettings AddRepo(string url) { Repos.Add(url); return this; }
    public TruffleHogGitHubSettings AddOrg(string name) { Orgs.Add(name); return this; }
    public TruffleHogGitHubSettings SetToken(Secret? token) { Token = token; return this; }
    public TruffleHogGitHubSettings SetIncludeForks(bool v = true) { IncludeForks = v; return this; }
    public TruffleHogGitHubSettings SetIncludeMembers(bool v = true) { IncludeMembers = v; return this; }
    public TruffleHogGitHubSettings SetIncludeWikis(bool v = true) { IncludeWikis = v; return this; }
    public TruffleHogGitHubSettings SetIssueComments(bool v = true) { IssueComments = v; return this; }
    public TruffleHogGitHubSettings SetPrComments(bool v = true) { PrComments = v; return this; }
    public TruffleHogGitHubSettings SetGistComments(bool v = true) { GistComments = v; return this; }

    /// <summary>Not supported; see <see cref="CommitSince"/>.</summary>
    [Obsolete("trufflehog github cannot filter commits by date. Scan a commit range with TruffleHog.Git and SetSinceCommit; SetCommentsTimeframeDays limits the age of comments only.")]
    public TruffleHogGitHubSettings SetCommitSince(string isoDate) { _commitSince = isoDate; return this; }

    /// <summary>Set <see cref="CommentsTimeframeDays"/>.</summary>
    public TruffleHogGitHubSettings SetCommentsTimeframeDays(int days) { CommentsTimeframeDays = days; return this; }

    public TruffleHogGitHubSettings SetEndpoint(string endpoint) { Endpoint = endpoint; return this; }

    protected override IEnumerable<string> BuildSourceArguments()
    {
        if (Repos.Count == 0 && Orgs.Count == 0)
            throw new InvalidOperationException("trufflehog github: at least one --repo or --org is required.");
        if (!string.IsNullOrEmpty(_commitSince))
            throw new InvalidOperationException(
                "trufflehog github: TruffleHog cannot filter commits by date, so SetCommitSince cannot work. Remove it. To "
                + "scan a range of commits use TruffleHog.Git with SetSinceCommit and SetBranch; to limit the age of "
                + "scanned comments use SetCommentsTimeframeDays.");
        yield return "github";
        foreach (var r in Repos) { yield return "--repo"; yield return r; }
        foreach (var o in Orgs) { yield return "--org"; yield return o; }
        if (Token is not null) { yield return "--token"; yield return Token.Reveal(); }
        if (!string.IsNullOrEmpty(Endpoint)) { yield return "--endpoint"; yield return Endpoint!; }
        if (IncludeForks) yield return "--include-forks";
        if (IncludeMembers) yield return "--include-members";
        if (IncludeWikis) yield return "--include-wikis";
        if (IssueComments) yield return "--issue-comments";
        if (PrComments) yield return "--pr-comments";
        if (GistComments) yield return "--gist-comments";
        if (CommentsTimeframeDays is { } days) { yield return "--comments-timeframe"; yield return days.ToString(System.Globalization.CultureInfo.InvariantCulture); }
    }

    protected override IReadOnlyList<Secret> CollectSecrets() =>
        Token is null ? Array.Empty<Secret>() : new[] { Token };
}
