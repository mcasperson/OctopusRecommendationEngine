package security

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintUnusedAccounts = "OctoLintUnusedAccounts"

// accountUsage is the response of /api/{space}/accounts/{id}/usages, which lists everything that refers to an
// account (see AccountUsageResource in the Octopus Server source). Only the number of entries in each list is read.
type accountUsage struct {
	Targets                []json.RawMessage `json:"Targets"`
	DeploymentProcesses    []json.RawMessage `json:"DeploymentProcesses"`
	Releases               []json.RawMessage `json:"Releases"`
	ProjectVariableSets    []json.RawMessage `json:"ProjectVariableSets"`
	LibraryVariableSets    []json.RawMessage `json:"LibraryVariableSets"`
	RunbookProcesses       []json.RawMessage `json:"RunbookProcesses"`
	RunbookSnapshots       []json.RawMessage `json:"RunbookSnapshots"`
	ProjectTenantVariables []json.RawMessage `json:"ProjectTenantVariables"`
	CommonTenantVariables  []json.RawMessage `json:"CommonTenantVariables"`
}

// isUnused reports whether nothing refers to the account. Use by releases and runbook snapshots counts, because
// deploying an old release, or running an old snapshot, still needs the account.
func (u accountUsage) isUnused() bool {
	for _, usages := range [][]json.RawMessage{
		u.Targets, u.DeploymentProcesses, u.Releases, u.ProjectVariableSets, u.LibraryVariableSets,
		u.RunbookProcesses, u.RunbookSnapshots, u.ProjectTenantVariables, u.CommonTenantVariables,
	} {
		if len(usages) != 0 {
			return false
		}
	}
	return true
}

// OctopusUnusedAccountsCheck reports accounts that nothing refers to: no deployment targets, deployment processes,
// runbooks, releases, runbook snapshots, variable sets or tenant variables. An unused account is a stored credential
// with no purpose: if it leaks it still works, and its use would go unnoticed.
type OctopusUnusedAccountsCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusUnusedAccountsCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusUnusedAccountsCheck {
	return OctopusUnusedAccountsCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusUnusedAccountsCheck) Id() string {
	return OctoLintUnusedAccounts
}

func (o OctopusUnusedAccountsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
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

	findings := threadsafe.NewSlice[checks.OctopusCheckFinding]()
	goroutineErrors := threadsafe.NewSlice[error]()

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	for _, account := range accounts {
		g.Go(func() error {
			usage, err := newclient.Get[accountUsage](
				o.client.HttpSession(),
				o.client.HttpSession().BaseURL.String()+"/api/"+o.client.GetSpaceID()+"/accounts/"+url.PathEscape(account.Id)+"/usages")
			if err != nil {
				logging.VerboseError("Failed to get the usage of account "+account.Name+" in check "+o.Id(), zap.Error(err))
				if !o.errorHandler.ShouldContinue(err) {
					goroutineErrors.Append(err)
				}
				return nil
			}

			if finding, ok := unusedAccountFinding(account, *usage); ok {
				findings.Append(finding)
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
			"The following accounts are not used by any deployment target, deployment process, runbook, release, variable set "+
				"or tenant variable. Delete accounts that are no longer needed (note that references from version-controlled "+
				"projects may not be detected)",
			allFindings,
			o.Id(),
			"",
			checks.Warning,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"All accounts are used",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// unusedAccountFinding returns a finding if nothing refers to an account.
func unusedAccountFinding(account accountSummary, usage accountUsage) (checks.OctopusCheckFinding, bool) {
	if !usage.isUnused() {
		return checks.OctopusCheckFinding{}, false
	}

	return checks.OctopusCheckFinding{
		SourceID:          account.Id,
		SourceDescription: account.Name,
		Type:              "unused-account",
		Value:             account.AccountType,
	}, true
}
