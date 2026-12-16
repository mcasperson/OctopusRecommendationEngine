package security

import (
	"errors"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/accounts"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"go.uber.org/zap"
)

const OctoLintStaticCloudCredentials = "OctoLintStaticCloudCredentials"

// staticCloudAccount describes an account type that stores a long-lived cloud credential, and the OIDC account type
// that replaces it. OIDC accounts store no secret: Octopus issues a short-lived token for each deployment, which
// the cloud provider exchanges for temporary credentials.
type staticCloudAccount struct {
	credential  string
	replacement string
	severity    int
}

// staticCloudAccounts is keyed by the account type names used by the Octopus Server (see the AccountTypes classes in
// the Octopus Server source).
var staticCloudAccounts = map[string]staticCloudAccount{
	"AzureServicePrincipal": {
		credential:  "a client secret",
		replacement: "an Azure OpenID Connect account",
		severity:    checks.Info,
	},
	"AmazonWebServicesAccount": {
		credential:  "an access key",
		replacement: "an AWS OpenID Connect account",
		severity:    checks.Info,
	},
	"GoogleCloudAccount": {
		credential:  "a JSON key file",
		replacement: "a Google Cloud OpenID Connect account",
		severity:    checks.Info,
	},
	// Azure management certificates are being deprecated, and Octopus can no longer verify these accounts
	// (see AzureSubscriptionAccountVerifier in the Octopus Server source).
	"AzureSubscription": {
		credential:  "a deprecated Azure management certificate",
		replacement: "an Azure OpenID Connect account",
		severity:    checks.Warning,
	},
}

// OctopusStaticCloudCredentialsCheck reports cloud accounts that store a long-lived secret when an OpenID Connect
// account type is available instead. OctoLintUnrotatedAccounts reports secrets that have not been rotated; this
// check recommends removing the stored secret altogether.
type OctopusStaticCloudCredentialsCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusStaticCloudCredentialsCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusStaticCloudCredentialsCheck {
	return OctopusStaticCloudCredentialsCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusStaticCloudCredentialsCheck) Id() string {
	return OctoLintStaticCloudCredentials
}

func (o OctopusStaticCloudCredentialsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	allAccounts, err := newclient.GetAll[accounts.AccountResource](o.client, "/api/{spaceId}/accounts", o.client.GetSpaceID())
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	severity := checks.Info
	findings := []checks.OctopusCheckFinding{}
	for _, account := range allAccounts {
		if account == nil {
			continue
		}

		if finding, accountSeverity, ok := staticCloudCredentialFinding(account.GetID(), account.GetName(), string(account.GetAccountType())); ok {
			findings = append(findings, finding)
			severity = max(severity, accountSeverity)
		}
	}

	if len(findings) == 0 {
		return checks.NewOctopusCheckResultImpl(
			"No cloud accounts store long-lived credentials",
			o.Id(),
			"",
			checks.Ok,
			checks.Security), nil
	}

	checks.SortFindings(findings)

	return checks.NewOctopusCheckResultWithFindings(
		"The following cloud accounts store long-lived credentials. OpenID Connect accounts store no secret, so there is "+
			"nothing to leak or rotate. Consider replacing them",
		findings,
		o.Id(),
		"",
		severity,
		checks.Security), nil
}

// staticCloudCredentialFinding returns a finding and severity if an account of accountType stores a long-lived
// cloud credential that an OpenID Connect account could replace.
func staticCloudCredentialFinding(id string, name string, accountType string) (checks.OctopusCheckFinding, int, bool) {
	account, ok := staticCloudAccounts[accountType]
	if !ok {
		return checks.OctopusCheckFinding{}, checks.Ok, false
	}

	return checks.OctopusCheckFinding{
		SourceID:          id,
		SourceDescription: name,
		Type:              "static-cloud-credential",
		Value:             accountType,
		Details:           "uses " + account.credential + ". Replace it with " + account.replacement + ".",
	}, account.severity, true
}
