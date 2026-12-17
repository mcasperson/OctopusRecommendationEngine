package security

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"github.com/samber/lo"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintBroadOidcIdentities = "OctoLintBroadOidcIdentities"

// gitHubRepositoryClaims are GitHub Actions token claims that pin an identity to a single repository, so a claim
// condition on one of them with exact values limits an identity whose subject matches many repositories.
var gitHubRepositoryClaims = []string{"repository", "repository_id"}

// oidcIdentity is the subset of a service account OIDC identity that this check reads.
type oidcIdentity struct {
	Id              string `json:"Id"`
	Name            string `json:"Name"`
	Issuer          string `json:"Issuer"`
	Subject         string `json:"Subject"`
	Audience        string `json:"Audience"`
	ClaimConditions []struct {
		Claim  string   `json:"Claim"`
		Values []string `json:"Values"`
	} `json:"ClaimConditions"`
}

// oidcIdentities is the response of /api/serviceaccounts/{id}/oidcidentities/v1.
type oidcIdentities struct {
	OidcIdentities []oidcIdentity `json:"OidcIdentities"`
	Count          int            `json:"Count"`
}

// OctopusBroadOidcIdentitiesCheck reports service account OIDC identities whose subject uses wildcards to match far
// more than one workload, such as "*", or the GitHub Actions subject "repo:my-org/*", which matches every repository
// in the organization. Anyone who can run a workload that matches, such as a workflow in any of those repositories,
// can sign in to Octopus as the service account and use the permissions of its teams.
type OctopusBroadOidcIdentitiesCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusBroadOidcIdentitiesCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusBroadOidcIdentitiesCheck {
	return OctopusBroadOidcIdentitiesCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusBroadOidcIdentitiesCheck) Id() string {
	return OctoLintBroadOidcIdentities
}

func (o OctopusBroadOidcIdentitiesCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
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
		// Only service accounts have OIDC identities, and a disabled service account can't sign in
		if !u.IsService || !u.IsActive {
			continue
		}

		g.Go(func() error {
			identities, err := o.oidcIdentities(u.Id)
			if err != nil {
				logging.VerboseError("Failed to get the OIDC identities of service account "+u.Username+" in check "+o.Id(), zap.Error(err))
				if !o.errorHandler.ShouldContinue(err) {
					goroutineErrors.Append(err)
				}
				return nil
			}

			for _, identity := range identities {
				if finding, ok := broadOidcIdentityFinding(u, identity); ok {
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
			"The following service account OIDC identities have subjects with wildcards that match many workloads, so anyone "+
				"who can run a matching workload can sign in as the service account. Make each subject match only the "+
				"repository, branch or environment that needs access, or add a claim condition that does",
			allFindings,
			o.Id(),
			"",
			checks.High,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No service account OIDC identities have subjects that match many workloads",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// oidcIdentities returns all the OIDC identities of a service account.
func (o OctopusBroadOidcIdentitiesCheck) oidcIdentities(serviceAccountID string) ([]oidcIdentity, error) {
	identities := []oidcIdentity{}
	for skip := 0; ; skip += pageSize {
		page, err := newclient.Get[oidcIdentities](
			o.client.HttpSession(),
			o.client.HttpSession().BaseURL.String()+"/api/serviceaccounts/"+url.PathEscape(serviceAccountID)+
				"/oidcidentities/v1?skip="+strconv.Itoa(skip)+"&take="+strconv.Itoa(pageSize))
		if err != nil {
			return nil, err
		}

		identities = append(identities, page.OidcIdentities...)

		if len(page.OidcIdentities) == 0 || len(identities) >= page.Count {
			return identities, nil
		}
	}
}

// broadOidcIdentityFinding returns a finding if an OIDC identity's subject matches many workloads, and no claim
// condition limits it to a single repository.
func broadOidcIdentityFinding(u octopusUser, identity oidcIdentity) (checks.OctopusCheckFinding, bool) {
	reason := broadSubjectReason(identity.Subject)
	if reason == "" || hasRepositoryClaimCondition(identity) {
		return checks.OctopusCheckFinding{}, false
	}

	details := "The subject " + reason
	if identity.Issuer != "" {
		details += ". Issuer: " + identity.Issuer
	}
	if identity.Audience != "" {
		details += ". Audience: " + identity.Audience
	}

	return checks.OctopusCheckFinding{
		SourceID:          identity.Id,
		SourceDescription: `OIDC identity "` + identity.Name + `" of service account "` + u.Username + `"`,
		Type:              "broad-oidc-subject",
		Value:             identity.Subject,
		Details:           details,
	}, true
}

// broadSubjectReason describes why a subject pattern matches many workloads, or returns an empty string if it doesn't.
// Subjects are matched with `*` (any characters) and `?` (one character), and `\*` and `\\` are literals.
func broadSubjectReason(subject string) string {
	if subject == "" {
		return ""
	}

	if isOnlyWildcards(subject) {
		return "matches any subject"
	}

	if strings.HasPrefix(subject, "*") {
		return "starts with a wildcard, so it matches subjects with any prefix"
	}

	// GitHub Actions subjects start with repo:OWNER/REPO, e.g. repo:my-org/my-repo:ref:refs/heads/main
	if rest, ok := strings.CutPrefix(subject, "repo:"); ok {
		repository, _, _ := strings.Cut(rest, ":")
		owner, repo, hasRepo := strings.Cut(repository, "/")

		if hasWildcard(owner) || !hasRepo {
			return "matches repositories of any GitHub owner"
		}

		if hasWildcard(repo) {
			return "matches every repository of the GitHub owner " + owner + " whose name matches " + repo
		}
	}

	return ""
}

// hasRepositoryClaimCondition reports whether a claim condition limits an identity to exact GitHub repositories.
func hasRepositoryClaimCondition(identity oidcIdentity) bool {
	for _, condition := range identity.ClaimConditions {
		if !lo.Contains(gitHubRepositoryClaims, condition.Claim) || len(condition.Values) == 0 {
			continue
		}

		if !lo.SomeBy(condition.Values, hasWildcard) {
			return true
		}
	}
	return false
}

// wildcards returns, for each character of a pattern, whether it is an unescaped wildcard, skipping escape characters.
func wildcards(pattern string) []bool {
	result := []bool{}
	runes := []rune(pattern)
	for i := 0; i < len(runes); i++ {
		if runes[i] == '\\' && i+1 < len(runes) && (runes[i+1] == '*' || runes[i+1] == '\\') {
			result = append(result, false)
			i++
			continue
		}
		result = append(result, runes[i] == '*' || runes[i] == '?')
	}
	return result
}

// hasWildcard reports whether a pattern has an unescaped wildcard.
func hasWildcard(pattern string) bool {
	return lo.Contains(wildcards(pattern), true)
}

// isOnlyWildcards reports whether every character of a pattern is an unescaped wildcard.
func isOnlyWildcards(pattern string) bool {
	w := wildcards(pattern)
	return len(w) > 0 && !lo.Contains(w, false)
}
