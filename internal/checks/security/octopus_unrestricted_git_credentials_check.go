package security

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/resources"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintUnrestrictedGitCredentials = "OctoLintUnrestrictedGitCredentials"

// gitCredential is the subset of a Git credential that this check reads. It never reads the credential's secret.
type gitCredential struct {
	Id      string `json:"Id"`
	Name    string `json:"Name"`
	Details struct {
		Type string `json:"Type"`
	} `json:"Details"`
	RepositoryRestrictions struct {
		Enabled             bool     `json:"Enabled"`
		AllowedRepositories []string `json:"AllowedRepositories"`
	} `json:"RepositoryRestrictions"`
}

// gitCredentialUsage is the response of /api/{space}/git-credentials/{id}/usage. It lists some of the projects that
// use the credential, and counts the rest in OtherProjects.
type gitCredentialUsage struct {
	Projects []struct {
		Name string `json:"Name"`
	} `json:"Projects"`
	OtherProjects int `json:"OtherProjects"`
}

// OctopusUnrestrictedGitCredentialsCheck reports Git credentials whose repository restrictions are turned off. Octopus
// only uses a credential with a repository its restrictions allow, but when the restrictions are off it can be used
// with any repository URL (see GitCredentialRepositoryRestrictionsExtensionMethods.CanUseForRepository in the
// Octopus Server source). Anyone who can change a project's version control settings could then point a project
// that uses the credential at a Git server they control, and Octopus would send the credential to it.
type OctopusUnrestrictedGitCredentialsCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusUnrestrictedGitCredentialsCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusUnrestrictedGitCredentialsCheck {
	return OctopusUnrestrictedGitCredentialsCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusUnrestrictedGitCredentialsCheck) Id() string {
	return OctoLintUnrestrictedGitCredentials
}

func (o OctopusUnrestrictedGitCredentialsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	credentials, err := o.gitCredentials()
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	findings := threadsafe.NewSlice[checks.OctopusCheckFinding]()

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	for _, credential := range credentials {
		if !isUnrestrictedGitCredential(credential) {
			continue
		}

		g.Go(func() error {
			// The projects that use the credential make the finding easier to act on, but the credential is reported
			// even if they can't be found
			usage, err := o.usage(credential.Id)
			if err != nil {
				logging.VerboseError("Failed to get the usage of Git credential "+credential.Name+" in check "+o.Id(), zap.Error(err))
				usage = nil
			}

			findings.Append(unrestrictedGitCredentialFinding(credential, usage))
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, err
	}

	if findings.Length() > 0 {
		allFindings := findings.Values()
		checks.SortFindings(allFindings)

		return checks.NewOctopusCheckResultWithFindings(
			"The following Git credentials can be used with any repository, because their repository restrictions are turned off. "+
				"Restrict each credential to the repositories that need it",
			allFindings,
			o.Id(),
			"",
			checks.High,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"All Git credentials are restricted to specific repositories",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// gitCredentials returns every Git credential in the space.
func (o OctopusUnrestrictedGitCredentialsCheck) gitCredentials() ([]gitCredential, error) {
	credentials := []gitCredential{}

	for skip := 0; ; skip += pageSize {
		page, err := newclient.Get[resources.Resources[gitCredential]](
			o.client.HttpSession(),
			o.client.HttpSession().BaseURL.String()+"/api/"+o.client.GetSpaceID()+"/git-credentials?skip="+strconv.Itoa(skip)+"&take="+strconv.Itoa(pageSize))
		if err != nil {
			return nil, err
		}

		credentials = append(credentials, page.Items...)

		if len(page.Items) < pageSize {
			return credentials, nil
		}
	}
}

// usage returns the projects that use a Git credential.
func (o OctopusUnrestrictedGitCredentialsCheck) usage(credentialID string) (*gitCredentialUsage, error) {
	return newclient.Get[gitCredentialUsage](
		o.client.HttpSession(),
		o.client.HttpSession().BaseURL.String()+"/api/"+o.client.GetSpaceID()+"/git-credentials/"+url.PathEscape(credentialID)+"/usage")
}

// isUnrestrictedGitCredential reports whether a credential can be used with any repository. A credential with
// restrictions turned on but no allowed repositories can't be used with any repository, so it is not reported.
func isUnrestrictedGitCredential(credential gitCredential) bool {
	return !credential.RepositoryRestrictions.Enabled
}

// unrestrictedGitCredentialFinding returns the finding for an unrestricted credential. usage lists the projects that
// use it, or is nil if they couldn't be found.
func unrestrictedGitCredentialFinding(credential gitCredential, usage *gitCredentialUsage) checks.OctopusCheckFinding {
	return checks.OctopusCheckFinding{
		SourceID:          credential.Id,
		SourceDescription: credential.Name,
		Type:              "unrestricted-git-credential",
		Value:             credential.Details.Type,
		Details:           describeGitCredentialUsage(usage),
	}
}

// describeGitCredentialUsage describes the projects that use a credential, e.g. "Used by Web, API and 3 other
// projects".
func describeGitCredentialUsage(usage *gitCredentialUsage) string {
	if usage == nil {
		return ""
	}

	names := []string{}
	for _, p := range usage.Projects {
		names = append(names, p.Name)
	}

	switch {
	case len(names) == 0 && usage.OtherProjects == 0:
		return "Not used by any project"
	case len(names) == 0:
		return fmt.Sprintf("Used by %d projects", usage.OtherProjects)
	case usage.OtherProjects > 0:
		return fmt.Sprintf("Used by %s and %d other projects", strings.Join(names, ", "), usage.OtherProjects)
	default:
		return "Used by " + strings.Join(names, ", ")
	}
}
