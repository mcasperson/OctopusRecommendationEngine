package security

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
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

const (
	OctoLintStaticFeedCredentials    = "OctoLintStaticFeedCredentials"
	OctoLintUnrotatedFeedCredentials = "OctoLintUnrotatedFeedCredentials"
)

// maxTimeSinceFeedCredentialChange is how long a feed's stored credential can go unchanged before it is reported.
const maxTimeSinceFeedCredentialChange = time.Hour * 24 * 90

// sensitiveValue is how the Octopus API describes a secret: whether it has a value, never the value itself.
type sensitiveValue struct {
	HasValue bool `json:"HasValue"`
}

// feedSummary is the subset of a feed that the feed credential checks read. Feeds of different types have different
// credential fields, so all of them are optional. Secrets are never returned by the API.
type feedSummary struct {
	Id                    string          `json:"Id"`
	Name                  string          `json:"Name"`
	FeedType              string          `json:"FeedType"`
	Password              *sensitiveValue `json:"Password"`
	SecretKey             *sensitiveValue `json:"SecretKey"`
	ServiceAccountJsonKey *sensitiveValue `json:"ServiceAccountJsonKey"`
	UseMachineCredentials bool            `json:"UseMachineCredentials"`
	OidcAuthentication    json.RawMessage `json:"OidcAuthentication"`
}

// usesOidc reports whether a feed authenticates with OpenID Connect.
func (f feedSummary) usesOidc() bool {
	return len(f.OidcAuthentication) != 0 && string(f.OidcAuthentication) != "null"
}

// storedSecret describes the long-lived secret a feed stores, or returns "" if it stores none. A feed that uses
// OpenID Connect, or the machine's own credentials, doesn't use a stored secret.
func (f feedSummary) storedSecret() string {
	if f.usesOidc() || f.UseMachineCredentials {
		return ""
	}

	switch {
	case f.SecretKey != nil && f.SecretKey.HasValue:
		return "an access key"
	case f.ServiceAccountJsonKey != nil && f.ServiceAccountJsonKey.HasValue:
		return "a service account JSON key"
	case f.Password != nil && f.Password.HasValue:
		return "a password"
	default:
		return ""
	}
}

// oidcFeedTypes are the feed types that can authenticate with OpenID Connect instead of a stored secret (the feed
// resources with an OidcAuthentication property in the Octopus Server source).
var oidcFeedTypes = map[string]string{
	"AzureContainerRegistry":      "Azure Container Registry",
	"AwsElasticContainerRegistry": "AWS Elastic Container Registry",
	"GoogleContainerRegistry":     "Google Container Registry",
	"GcsStorage":                  "Google Cloud Storage",
}

// getFeeds returns every feed in the space.
func getFeeds(c *client.Client) ([]feedSummary, error) {
	feeds, err := newclient.Get[[]feedSummary](
		c.HttpSession(),
		c.HttpSession().BaseURL.String()+"/api/"+c.GetSpaceID()+"/feeds/all")
	if err != nil {
		return nil, err
	}
	return *feeds, nil
}

// OctopusStaticFeedCredentialsCheck reports feeds that store a long-lived secret when they could use OpenID Connect
// instead. With OpenID Connect, Octopus gets a short-lived token for each use, so there is no secret to leak or rotate.
type OctopusStaticFeedCredentialsCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusStaticFeedCredentialsCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusStaticFeedCredentialsCheck {
	return OctopusStaticFeedCredentialsCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusStaticFeedCredentialsCheck) Id() string {
	return OctoLintStaticFeedCredentials
}

func (o OctopusStaticFeedCredentialsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	feeds, err := getFeeds(o.client)
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	findings := []checks.OctopusCheckFinding{}
	for _, feed := range feeds {
		if finding, ok := staticFeedCredentialFinding(feed); ok {
			findings = append(findings, finding)
		}
	}

	if len(findings) > 0 {
		checks.SortFindings(findings)

		return checks.NewOctopusCheckResultWithFindings(
			"The following feeds store a long-lived secret, but could use OpenID Connect (OIDC) instead, so there is no "+
				"secret to leak or rotate. Consider configuring OIDC authentication for them",
			findings,
			o.Id(),
			"",
			checks.Error,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No feeds store a secret that could be replaced with OpenID Connect",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// staticFeedCredentialFinding returns a finding if a feed that supports OpenID Connect stores a secret instead.
func staticFeedCredentialFinding(feed feedSummary) (checks.OctopusCheckFinding, bool) {
	feedTypeName, supportsOidc := oidcFeedTypes[feed.FeedType]
	secret := feed.storedSecret()
	if !supportsOidc || secret == "" {
		return checks.OctopusCheckFinding{}, false
	}

	return checks.OctopusCheckFinding{
		SourceID:          feed.Id,
		SourceDescription: feed.Name,
		Type:              "static-feed-credential",
		Value:             feed.FeedType,
		Details:           "Uses " + secret + ". " + feedTypeName + " feeds support OpenID Connect",
	}, true
}

// OctopusUnrotatedFeedCredentialsCheck reports feeds that store a secret, such as a password, that hasn't been
// changed in 90 days. Octopus doesn't record when a feed was last modified on the feed itself, so the check reads
// the audit log for the feed's Created and Modified events.
type OctopusUnrotatedFeedCredentialsCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusUnrotatedFeedCredentialsCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusUnrotatedFeedCredentialsCheck {
	return OctopusUnrotatedFeedCredentialsCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusUnrotatedFeedCredentialsCheck) Id() string {
	return OctoLintUnrotatedFeedCredentials
}

func (o OctopusUnrotatedFeedCredentialsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	feeds, err := getFeeds(o.client)
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	since := time.Now().Add(-maxTimeSinceFeedCredentialChange)

	findings := threadsafe.NewSlice[checks.OctopusCheckFinding]()
	goroutineErrors := threadsafe.NewSlice[error]()

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	for _, feed := range feeds {
		secret := feed.storedSecret()
		if secret == "" {
			continue
		}

		g.Go(func() error {
			changed, err := o.changedSince(feed.Id, since)
			if err != nil {
				logging.VerboseError("Failed to get the audit events for feed "+feed.Name+" in check "+o.Id(), zap.Error(err))
				if !o.errorHandler.ShouldContinue(err) {
					goroutineErrors.Append(err)
				}
				return nil
			}

			if !changed {
				findings.Append(unrotatedFeedCredentialFinding(feed, secret))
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
			"The following feeds store a secret that has not been changed in 90 days. Rotate the secret with the feed's "+
				"provider, and update the feed in Octopus",
			allFindings,
			o.Id(),
			"",
			checks.High,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"All feed secrets have been changed in the last 90 days",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// changedSince reports whether the audit log records a feed being created or modified since a time.
func (o OctopusUnrotatedFeedCredentialsCheck) changedSince(feedID string, since time.Time) (bool, error) {
	events, err := newclient.Get[resources.Resources[userEvent]](
		o.client.HttpSession(),
		o.client.HttpSession().BaseURL.String()+"/api/events?take=1&eventCategories=Created&eventCategories=Modified"+
			"&regardingAny="+url.QueryEscape(feedID)+"&from="+url.QueryEscape(since.Format(eventTimeFormat)))
	if err != nil {
		return false, err
	}
	return len(events.Items) != 0, nil
}

// unrotatedFeedCredentialFinding returns the finding for a feed whose secret hasn't changed in 90 days.
func unrotatedFeedCredentialFinding(feed feedSummary, secret string) checks.OctopusCheckFinding {
	return checks.OctopusCheckFinding{
		SourceID:          feed.Id,
		SourceDescription: feed.Name,
		Type:              "unrotated-feed-credential",
		Value:             feed.FeedType,
		Details:           "Stores " + secret + " that has not been changed in the last 90 days",
	}
}
