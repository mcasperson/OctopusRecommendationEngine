package security

import (
	"errors"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/samber/lo"
	"go.uber.org/zap"
)

const OctoLintOidcAccountSubjectWithoutEnvironment = "OctoLintOidcAccountSubjectWithoutEnvironment"

// executionSubjectKeys are the subject keys an OIDC account can use for deployments and runbook runs. Requested keys
// outside this list are ignored, and if none are left, the default keys are used (see OidcSubjectGenerator in the
// Octopus Server source). The default keys are space, project, environment and tenant.
var executionSubjectKeys = []string{"space", "project", "project-group", "environment", "tenant", "account", "runbook", "type"}

// OctopusOidcAccountSubjectCheck reports OIDC accounts whose deployment token subject doesn't include the environment.
// When Octopus requests cloud credentials with an OIDC account, the token's subject is built from the account's subject
// keys. Without the environment, a deployment to a development environment gets a token with the same subject as a
// deployment to production, so the cloud provider's trust policy can't tell them apart.
type OctopusOidcAccountSubjectCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusOidcAccountSubjectCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusOidcAccountSubjectCheck {
	return OctopusOidcAccountSubjectCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusOidcAccountSubjectCheck) Id() string {
	return OctoLintOidcAccountSubjectWithoutEnvironment
}

func (o OctopusOidcAccountSubjectCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	accounts, err := getAccounts(o.client)
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	findings := []checks.OctopusCheckFinding{}
	for _, account := range accounts {
		if finding, ok := oidcAccountSubjectFinding(account); ok {
			findings = append(findings, finding)
		}
	}

	if len(findings) > 0 {
		checks.SortFindings(findings)

		return checks.NewOctopusCheckResultWithFindings(
			"The following OIDC accounts request tokens whose subject doesn't include the environment, so the cloud "+
				"provider can't tell a deployment to production from a deployment to any other environment. Add the "+
				"environment to the account's deployment subject keys, and update the cloud provider's trust policy to match",
			findings,
			o.Id(),
			"",
			checks.Warning,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"All OIDC accounts include the environment in the subject of their deployment tokens",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// oidcAccountSubjectFinding returns a finding if an account's deployment subject keys leave out the environment.
// Accounts without subject keys, which includes every account that isn't an OIDC account, use the default keys, which
// include the environment.
func oidcAccountSubjectFinding(account accountSummary) (checks.OctopusCheckFinding, bool) {
	keys := effectiveSubjectKeys(account.DeploymentSubjectKeys)
	if keys == nil || lo.Contains(keys, "environment") {
		return checks.OctopusCheckFinding{}, false
	}

	details := "The subject is built from " + strings.Join(keys, ", ") + ", and doesn't include the environment"
	if !lo.Contains(keys, "project") {
		details += " or the project"
	}

	return checks.OctopusCheckFinding{
		SourceID:          account.Id,
		SourceDescription: `Account "` + account.Name + `"`,
		Type:              "oidc-subject-without-environment",
		Value:             account.AccountType,
		Details:           details,
	}, true
}

// effectiveSubjectKeys returns the subject keys Octopus uses for an account's deployment tokens, or nil if it uses the
// default keys.
func effectiveSubjectKeys(requested []string) []string {
	keys := lo.Uniq(lo.Filter(requested, func(key string, _ int) bool {
		return lo.Contains(executionSubjectKeys, key)
	}))
	if len(keys) == 0 {
		return nil
	}
	return keys
}
