package security

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintOidcServiceAccountApiKeys = "OctoLintOidcServiceAccountApiKeys"

// OctopusOidcServiceAccountApiKeysCheck reports API keys of service accounts that also sign in with OIDC. A service
// account with an OIDC identity gets short-lived tokens when it signs in, so an API key is a long-lived credential it
// doesn't need. API keys keep working after an OIDC identity is added, and are often forgotten after the switch.
type OctopusOidcServiceAccountApiKeysCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusOidcServiceAccountApiKeysCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusOidcServiceAccountApiKeysCheck {
	return OctopusOidcServiceAccountApiKeysCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusOidcServiceAccountApiKeysCheck) Id() string {
	return OctoLintOidcServiceAccountApiKeys
}

func (o OctopusOidcServiceAccountApiKeysCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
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

	now := time.Now()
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
			identities, err := getOidcIdentities(o.client, u.Id)
			if err == nil && len(identities) > 0 {
				var keys []apiKeyDetails
				keys, err = getUserApiKeys(o.client, u.Id)
				if err == nil {
					for _, finding := range oidcServiceAccountApiKeyFindings(u, len(identities), keys, now) {
						findings.Append(finding)
					}
				}
			}

			if err != nil {
				logging.VerboseError("Failed to get the OIDC identities or API keys of service account "+u.Username+" in check "+o.Id(), zap.Error(err))
				if !o.errorHandler.ShouldContinue(err) {
					goroutineErrors.Append(err)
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
			"The following service accounts sign in with OIDC, but also have API keys. OIDC gives a service account "+
				"short-lived tokens, so these long-lived API keys aren't needed. Delete each API key once nothing uses it",
			allFindings,
			o.Id(),
			"",
			checks.Warning,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No service accounts that sign in with OIDC have API keys",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// oidcServiceAccountApiKeyFindings returns a finding for each API key of a service account with OIDC identities, other
// than keys that have expired and can no longer be used.
func oidcServiceAccountApiKeyFindings(u octopusUser, identityCount int, keys []apiKeyDetails, now time.Time) []checks.OctopusCheckFinding {
	findings := []checks.OctopusCheckFinding{}
	if identityCount == 0 {
		return findings
	}

	identities := strconv.Itoa(identityCount) + " OIDC identities"
	if identityCount == 1 {
		identities = "1 OIDC identity"
	}

	for _, key := range keys {
		if key.Expires != nil && key.Expires.Before(now) {
			continue
		}

		findings = append(findings, checks.OctopusCheckFinding{
			SourceID:          key.Id,
			SourceDescription: `Service account "` + u.Username + `"`,
			Type:              "oidc-service-account-api-key",
			// The purpose is the key's name and description, not the key itself
			Value:   key.Purpose,
			Details: "Has " + identities + ". " + apiKeyUsageNotes(key),
		})
	}

	return findings
}
