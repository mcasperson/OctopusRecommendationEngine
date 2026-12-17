package security

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	projects2 "github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/projects"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/client_wrapper"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintInsecureGitRepositories = "OctoLintInsecureGitRepositories"

// OctopusInsecureGitRepositoriesCheck reports Git repositories that projects use over HTTP, or with credentials in their
// URL. This covers the repositories version-controlled projects are stored in, and the repositories steps pull files
// from. Octopus doesn't check the scheme of these URLs. Over HTTP, the Git credentials, and the deployment process,
// scripts and manifests fetched from the repository, can be read or changed in transit. Credentials in a URL bypass Git
// credentials, and are shown in plain text to anyone who can view the project.
type OctopusInsecureGitRepositoriesCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusInsecureGitRepositoriesCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusInsecureGitRepositoriesCheck {
	return OctopusInsecureGitRepositoriesCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusInsecureGitRepositoriesCheck) Id() string {
	return OctoLintInsecureGitRepositories
}

func (o OctopusInsecureGitRepositoriesCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	allProjects, err := client_wrapper.GetProjectsWithFilter(
		o.client,
		o.client.GetSpaceID(),
		o.config.ExcludeProjectsExcept,
		o.config.ExcludeProjects,
		o.config.MaxInsecureGitRepositoriesProjects)
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	findings := threadsafe.NewSlice[checks.OctopusCheckFinding]()
	goroutineErrors := threadsafe.NewSlice[error]()

	recordError := func(message string, err error) {
		logging.VerboseError(message+" in check "+o.Id(), zap.Error(err))
		if !o.errorHandler.ShouldContinue(err) {
			goroutineErrors.Append(err)
		}
	}

	// The repositories version-controlled projects are stored in
	for _, p := range allProjects {
		if finding, ok := projectRepositoryFinding(p); ok {
			findings.Append(finding)
		}
	}

	// The repositories steps pull files from
	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	walkProjectProcesses(o.client, allProjects, g, func(owner string, projectID string, p process) {
		for _, finding := range processRepositoryFindings(owner, projectID, p) {
			findings.Append(finding)
		}
	}, recordError)

	if err := g.Wait(); err != nil {
		return nil, err
	}

	// Treat the first error as the root cause
	if goroutineErrors.Length() > 0 {
		return o.errorHandler.HandleError(o.Id(), checks.Security, goroutineErrors.Values()[0])
	}

	if findings.Length() > 0 {
		allFindings := findings.Values()
		checks.SortFindings(allFindings)

		return checks.NewOctopusCheckResultWithFindings(
			"The following Git repositories are used over HTTP, or have credentials in their URL. Use HTTPS or SSH URLs, "+
				"and store credentials as Git credentials rather than in the URL. Revoke any credentials that were in a URL",
			allFindings,
			o.Id(),
			"",
			checks.Error,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No Git repositories are used over HTTP or have credentials in their URL",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// projectRepositoryFinding returns a finding if a version-controlled project is stored in an insecure repository.
func projectRepositoryFinding(p *projects2.Project) (checks.OctopusCheckFinding, bool) {
	if !p.IsVersionControlled {
		return checks.OctopusCheckFinding{}, false
	}

	gitSettings, ok := p.PersistenceSettings.(projects2.GitPersistenceSettings)
	if !ok || gitSettings.URL() == nil {
		return checks.OctopusCheckFinding{}, false
	}

	return insecureGitRepositoryFinding(p.ID, `Project "`+p.Name+`" version control settings`, gitSettings.URL().String())
}

// processRepositoryFindings returns a finding for each insecure repository the steps of a process pull files from.
func processRepositoryFindings(owner string, projectID string, p process) []checks.OctopusCheckFinding {
	findings := []checks.OctopusCheckFinding{}
	for _, step := range p.Steps {
		for _, action := range step.Actions {
			name := action.Name
			if name == "" {
				name = step.Name
			}
			for _, dependency := range action.GitDependencies {
				if finding, ok := insecureGitRepositoryFinding(projectID, owner+` step "`+name+`"`, dependency.RepositoryUri); ok {
					findings = append(findings, finding)
				}
			}
		}
	}
	return findings
}

// insecureGitRepositoryFinding returns a finding if a repository URL uses HTTP or has credentials in it. Credentials are
// redacted from the URL in the finding.
func insecureGitRepositoryFinding(sourceID string, description string, repositoryURL string) (checks.OctopusCheckFinding, bool) {
	problems := insecureGitURLProblems(repositoryURL)
	if len(problems) == 0 {
		return checks.OctopusCheckFinding{}, false
	}

	return checks.OctopusCheckFinding{
		SourceID:          sourceID,
		SourceDescription: description,
		Type:              "insecure-git-repository",
		Value:             redactURLCredentials(repositoryURL),
		Details:           strings.Join(problems, ", "),
	}, true
}

// insecureGitURLProblems describes what makes a repository URL insecure. SSH URLs, such as git@github.com:org/repo.git,
// always have a user name, so only HTTP and HTTPS URLs are checked for credentials.
func insecureGitURLProblems(repositoryURL string) []string {
	problems := []string{}
	trimmed := strings.TrimSpace(repositoryURL)
	lower := strings.ToLower(trimmed)

	if strings.HasPrefix(lower, "http://") {
		problems = append(problems, "Uses HTTP")
	}

	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return problems
	}

	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.User == nil {
		return problems
	}

	if _, hasPassword := parsed.User.Password(); hasPassword {
		problems = append(problems, "Has a user name and password in the URL")
	} else if parsed.User.Username() != "" {
		// Services such as GitHub accept an access token as the user name
		problems = append(problems, "Has a user name in the URL, which may be an access token")
	}

	return problems
}

// redactURLCredentials replaces any credentials in an HTTP or HTTPS URL, so they aren't printed in the report.
func redactURLCredentials(repositoryURL string) string {
	trimmed := strings.TrimSpace(repositoryURL)
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return trimmed
	}

	schemeEnd := strings.Index(trimmed, "://") + len("://")
	rest := trimmed[schemeEnd:]
	hostEnd := strings.IndexAny(rest, "/?#")
	if hostEnd == -1 {
		hostEnd = len(rest)
	}

	at := strings.LastIndex(rest[:hostEnd], "@")
	if at == -1 {
		return trimmed
	}

	return trimmed[:schemeEnd] + "REDACTED@" + rest[at+1:]
}
