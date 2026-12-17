package security

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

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

const OctoLintGitHubApiKeys = "OctoLintGitHubApiKeys"

// gitHubActionsOidcDocs documents how GitHub Actions can authenticate to Octopus with OIDC instead of an API key.
const gitHubActionsOidcDocs = "https://octopus.com/docs/api/authentication/openid-connect/github-actions"

// gitHubPurposePattern matches phrases in an API key's purpose that link it to GitHub or GitHub Actions: "GitHub",
// "Git Hub" or "Git-Hub" (which also covers "GitHub Actions"), "GHA", "GH Actions", and ".github/workflows", where
// workflows are stored. "Actions" or "workflow" on their own are not matched, because they also describe Octopus
// runbooks and other CI systems.
var gitHubPurposePattern = regexp.MustCompile(`(?i)git[\s._-]?hub|\bgha\b|\bgh[\s._-]?actions?\b|\.github/workflows`)

// apiKeyDetails is the subset of an API key that this check reads. It never reads the key itself.
type apiKeyDetails struct {
	Id                       string     `json:"Id"`
	Purpose                  string     `json:"Purpose"`
	Expires                  *time.Time `json:"Expires"`
	LastUsedTimeStamp        *time.Time `json:"LastUsedTimeStamp"`
	IsLastUsedTimestampKnown bool       `json:"IsLastUsedTimestampKnown"`
}

// OctopusGitHubApiKeysCheck reports API keys whose purpose suggests they are used by GitHub or GitHub Actions. An API
// key stored as a GitHub secret is a long-lived credential that anyone who can change a workflow, or read the
// repository's secrets, can use. GitHub Actions can instead authenticate to Octopus with OIDC: an Octopus service
// account trusts the tokens GitHub issues to a workflow run, so no API key is stored in GitHub at all.
type OctopusGitHubApiKeysCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusGitHubApiKeysCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusGitHubApiKeysCheck {
	return OctopusGitHubApiKeysCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusGitHubApiKeysCheck) Id() string {
	return OctoLintGitHubApiKeys
}

func (o OctopusGitHubApiKeysCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	allUsers, err := newclient.Get[[]octopusUser](o.client.HttpSession(), o.client.HttpSession().BaseURL.String()+"/api/users/all")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	findings := threadsafe.NewSlice[checks.OctopusCheckFinding]()
	goroutineErrors := threadsafe.NewSlice[error]()

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	for _, u := range *allUsers {
		// The API keys of a disabled user can't be used
		if !u.IsActive {
			continue
		}

		g.Go(func() error {
			keys, err := getUserApiKeys(o.client, u.Id)
			if err != nil {
				logging.VerboseError("Failed to get the API keys of user "+u.Username+" in check "+o.Id(), zap.Error(err))
				if !o.errorHandler.ShouldContinue(err) {
					goroutineErrors.Append(err)
				}
				return nil
			}

			for _, key := range keys {
				if finding, ok := gitHubApiKeyFinding(u, key); ok {
					findings.Append(finding)
				}
			}

			return nil
		})
	}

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
			"The following API keys appear to be used by GitHub or GitHub Actions. Use GitHub Actions OpenID Connect (OIDC) with "+
				"an Octopus service account instead, so workflows sign in with short-lived tokens and no API key is stored in "+
				"GitHub. See "+gitHubActionsOidcDocs,
			allFindings,
			o.Id(),
			"",
			checks.Error,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No API keys appear to be used by GitHub or GitHub Actions",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// getUserApiKeys returns all the API keys of a user.
func getUserApiKeys(c *client.Client, userID string) ([]apiKeyDetails, error) {
	keys := []apiKeyDetails{}

	for skip := 0; ; skip += pageSize {
		page, err := newclient.Get[resources.Resources[apiKeyDetails]](
			c.HttpSession(),
			c.HttpSession().BaseURL.String()+"/api/users/"+url.PathEscape(userID)+"/apikeys?skip="+strconv.Itoa(skip)+"&take="+strconv.Itoa(pageSize))
		if err != nil {
			return nil, err
		}

		keys = append(keys, page.Items...)

		if len(page.Items) < pageSize {
			return keys, nil
		}
	}
}

// apiKeyUsageNotes describes when an API key was last used and when it expires.
func apiKeyUsageNotes(key apiKeyDetails) string {
	notes := []string{}
	switch {
	case !key.IsLastUsedTimestampKnown || key.LastUsedTimeStamp == nil:
		notes = append(notes, "Last use unknown")
	default:
		notes = append(notes, "Last used on "+key.LastUsedTimeStamp.UTC().Format("2006-01-02"))
	}
	if key.Expires == nil {
		notes = append(notes, "never expires")
	} else {
		notes = append(notes, "expires on "+key.Expires.UTC().Format("2006-01-02"))
	}
	return strings.Join(notes, "; ")
}

// gitHubApiKeyFinding returns a finding if an API key's purpose links it to GitHub or GitHub Actions.
func gitHubApiKeyFinding(u octopusUser, key apiKeyDetails) (checks.OctopusCheckFinding, bool) {
	if !gitHubPurposePattern.MatchString(key.Purpose) {
		return checks.OctopusCheckFinding{}, false
	}

	description := `User "` + u.Username + `"`
	if u.IsService {
		description = `Service account "` + u.Username + `"`
	}

	return checks.OctopusCheckFinding{
		SourceID:          key.Id,
		SourceDescription: description,
		Type:              "github-api-key",
		// The purpose is the key's name and description, not the key itself
		Value:   key.Purpose,
		Details: apiKeyUsageNotes(key),
	}, true
}
