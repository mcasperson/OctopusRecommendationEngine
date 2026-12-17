package security

import (
	"errors"
	"fmt"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"go.uber.org/zap"
)

const OctoLintUnscopedAccounts = "OctoLintUnscopedAccounts"

// accountSummary is the subset of an account that the account checks read. It never reads the account's secrets.
type accountSummary struct {
	Id             string   `json:"Id"`
	Name           string   `json:"Name"`
	AccountType    string   `json:"AccountType"`
	EnvironmentIds []string `json:"EnvironmentIds"`
	// DeploymentSubjectKeys are the parts of the subject of the OIDC tokens an OIDC account requests for deployments
	// and runbook runs. Only OIDC accounts have them.
	DeploymentSubjectKeys []string `json:"DeploymentSubjectKeys"`
}

// environmentSummary is the subset of an environment that the account checks read.
type environmentSummary struct {
	Id   string `json:"Id"`
	Name string `json:"Name"`
}

// getEnvironments returns every environment in the space.
func getEnvironments(c *client.Client) ([]environmentSummary, error) {
	environments, err := newclient.Get[[]environmentSummary](
		c.HttpSession(),
		c.HttpSession().BaseURL.String()+"/api/"+c.GetSpaceID()+"/environments/all")
	if err != nil {
		return nil, err
	}
	return *environments, nil
}

// getAccounts returns every account in the space.
func getAccounts(c *client.Client) ([]accountSummary, error) {
	accounts, err := newclient.Get[[]accountSummary](
		c.HttpSession(),
		c.HttpSession().BaseURL.String()+"/api/"+c.GetSpaceID()+"/accounts/all")
	if err != nil {
		return nil, err
	}
	return *accounts, nil
}

// OctopusUnscopedAccountsCheck reports accounts that are not restricted to any environments. An account with no
// environments can be used in every environment (see ExecutionFactory and CreateAccountOrchestrator in the Octopus
// Server source), so, for example, an account for a production cloud subscription can be used by a deployment to a
// development environment, or by any runbook.
type OctopusUnscopedAccountsCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusUnscopedAccountsCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusUnscopedAccountsCheck {
	return OctopusUnscopedAccountsCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusUnscopedAccountsCheck) Id() string {
	return OctoLintUnscopedAccounts
}

func (o OctopusUnscopedAccountsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	environments, err := getEnvironments(o.client)
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	// With a single environment, restricting an account to it changes nothing
	if len(environments) <= 1 {
		return checks.NewOctopusCheckResultImpl(
			"The space has one environment or fewer, so accounts don't need to be restricted to environments",
			o.Id(),
			"",
			checks.Ok,
			checks.Security), nil
	}

	accounts, err := getAccounts(o.client)
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	findings := []checks.OctopusCheckFinding{}
	for _, account := range accounts {
		if finding, ok := unscopedAccountFinding(account, len(environments)); ok {
			findings = append(findings, finding)
		}
	}

	if len(findings) > 0 {
		checks.SortFindings(findings)

		return checks.NewOctopusCheckResultWithFindings(
			"The following accounts are not restricted to any environments, so they can be used in every environment. "+
				"Restrict each account to the environments that need it",
			findings,
			o.Id(),
			"",
			checks.Error,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"All accounts are restricted to specific environments",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// unscopedAccountFinding returns a finding if an account is not restricted to any environments. environmentCount is
// the number of environments in the space, which the account can be used in.
func unscopedAccountFinding(account accountSummary, environmentCount int) (checks.OctopusCheckFinding, bool) {
	if len(account.EnvironmentIds) != 0 {
		return checks.OctopusCheckFinding{}, false
	}

	return checks.OctopusCheckFinding{
		SourceID:          account.Id,
		SourceDescription: account.Name,
		Type:              "unscoped-account",
		Value:             account.AccountType,
		Details:           fmt.Sprintf("Can be used in all %d environments in the space", environmentCount),
	}, true
}
