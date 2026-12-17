package security

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sync"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/client_wrapper"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintUnscopedSensitiveVariables = "OctoLintUnscopedSensitiveVariables"

// lifecycleSummary is the subset of a lifecycle that this check reads.
type lifecycleSummary struct {
	Id     string `json:"Id"`
	Phases []struct {
		AutomaticDeploymentTargets []string `json:"AutomaticDeploymentTargets"`
		OptionalDeploymentTargets  []string `json:"OptionalDeploymentTargets"`
	} `json:"Phases"`
}

// lifecycleEnvironmentCount returns the number of environments a lifecycle can deploy to. A lifecycle with no phases
// includes every environment (see Lifecycle.BuildPhaseView in the Octopus Server source), and so does a phase with no
// environments listed (Phase.CanTargetAnyEnvironment).
func lifecycleEnvironmentCount(lifecycle lifecycleSummary, environmentCount int) int {
	if len(lifecycle.Phases) == 0 {
		return environmentCount
	}

	environments := map[string]bool{}
	for _, phase := range lifecycle.Phases {
		if len(phase.AutomaticDeploymentTargets) == 0 && len(phase.OptionalDeploymentTargets) == 0 {
			return environmentCount
		}
		for _, id := range phase.AutomaticDeploymentTargets {
			environments[id] = true
		}
		for _, id := range phase.OptionalDeploymentTargets {
			environments[id] = true
		}
	}

	return len(environments)
}

// scopedVariable is the subset of a variable that this check reads. The values of sensitive variables are never
// returned by the API.
type scopedVariable struct {
	Name        string `json:"Name"`
	IsSensitive bool   `json:"IsSensitive"`
	Scope       struct {
		Environment []string `json:"Environment"`
	} `json:"Scope"`
}

// isUnscopedSensitive reports whether a variable is sensitive and not restricted to any environments, so it applies
// in every environment.
func (v scopedVariable) isUnscopedSensitive() bool {
	return v.IsSensitive && len(v.Scope.Environment) == 0
}

// OctopusUnscopedSensitiveVariablesCheck reports sensitive variables that are not restricted to any environments, in
// projects that deploy to more than one environment. A variable with no environment scope applies in every
// environment, so the same secret is used for, say, development and production, and anyone able to run a development
// deployment or runbook can use the production secret.
type OctopusUnscopedSensitiveVariablesCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusUnscopedSensitiveVariablesCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusUnscopedSensitiveVariablesCheck {
	return OctopusUnscopedSensitiveVariablesCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusUnscopedSensitiveVariablesCheck) Id() string {
	return OctoLintUnscopedSensitiveVariables
}

func (o OctopusUnscopedSensitiveVariablesCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	spaceURL := o.client.HttpSession().BaseURL.String() + "/api/" + o.client.GetSpaceID()

	environments, err := getEnvironments(o.client)
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	allLifecycles, err := newclient.Get[[]lifecycleSummary](o.client.HttpSession(), spaceURL+"/lifecycles/all")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}
	lifecycles := map[string]lifecycleSummary{}
	for _, l := range *allLifecycles {
		lifecycles[l.Id] = l
	}

	allProjects, err := client_wrapper.GetProjectsWithFilter(
		o.client,
		o.client.GetSpaceID(),
		o.config.ExcludeProjectsExcept,
		o.config.ExcludeProjects,
		o.config.MaxUnscopedSensitiveVariablesProjects)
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

	// Library variable sets used by projects that deploy to several environments, and how many such projects use each
	sharedSets := map[string]int{}
	var sharedSetsMutex sync.Mutex

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	for _, p := range allProjects {
		// A project's lifecycle can't be found if, for example, the API key can't view it
		lifecycle, found := lifecycles[p.LifecycleID]
		if !found {
			continue
		}
		reachable := lifecycleEnvironmentCount(lifecycle, len(environments))
		if reachable < 2 {
			continue
		}

		sharedSetsMutex.Lock()
		for _, id := range p.IncludedLibraryVariableSets {
			sharedSets[id]++
		}
		sharedSetsMutex.Unlock()

		g.Go(func() error {
			variables, err := getScopedVariables(o.client, spaceURL, p.VariableSetID)
			if err != nil {
				recordError("Failed to get the variables of project "+p.Name, err)
				return nil
			}

			for _, v := range variables {
				if v.isUnscopedSensitive() {
					findings.Append(checks.OctopusCheckFinding{
						SourceID:          p.ID,
						SourceDescription: `Project "` + p.Name + `" variable "` + v.Name + `"`,
						Type:              "unscoped-sensitive-variable",
						Details:           fmt.Sprintf("Applies in all %d environments the project deploys to", reachable),
					})
				}
			}
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, err
	}

	o.scanLibraryVariableSets(spaceURL, sharedSets, findings, recordError)

	// Treat the first error as the root cause
	if goroutineErrors.Length() > 0 {
		return o.errorHandler.HandleError(o.Id(), checks.Security, goroutineErrors.Values()[0])
	}

	if findings.Length() > 0 {
		allFindings := findings.Values()
		checks.SortFindings(allFindings)

		return checks.NewOctopusCheckResultWithFindings(
			"The following sensitive variables are not restricted to any environments, so the same secret is used in every "+
				"environment the project deploys to. Give each environment its own value, scoped to that environment",
			allFindings,
			o.Id(),
			"",
			checks.Warning,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"All sensitive variables in projects that deploy to several environments are restricted to environments",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// scanLibraryVariableSets reports the unscoped sensitive variables in library variable sets used by projects that
// deploy to several environments.
func (o OctopusUnscopedSensitiveVariablesCheck) scanLibraryVariableSets(spaceURL string, sharedSets map[string]int,
	findings *threadsafe.Slice[checks.OctopusCheckFinding], recordError func(string, error)) {
	if len(sharedSets) == 0 {
		return
	}

	sets, err := newclient.Get[[]libraryVariableSetName](o.client.HttpSession(), spaceURL+"/libraryvariablesets/all")
	if err != nil {
		recordError("Failed to get library variable sets", err)
		return
	}

	for _, set := range *sets {
		projectCount, used := sharedSets[set.Id]
		if !used || set.ContentType != "Variables" {
			continue
		}

		variables, err := getScopedVariables(o.client, spaceURL, set.VariableSetId)
		if err != nil {
			recordError("Failed to get the variables of library variable set "+set.Name, err)
			continue
		}

		for _, v := range variables {
			if v.isUnscopedSensitive() {
				findings.Append(checks.OctopusCheckFinding{
					SourceID:          set.Id,
					SourceDescription: `Library variable set "` + set.Name + `" variable "` + v.Name + `"`,
					Type:              "unscoped-sensitive-variable",
					Details:           sharedSetDetails(projectCount),
				})
			}
		}
	}
}

// libraryVariableSetName is the subset of a library variable set that this check reads.
type libraryVariableSetName struct {
	Id            string `json:"Id"`
	Name          string `json:"Name"`
	ContentType   string `json:"ContentType"`
	VariableSetId string `json:"VariableSetId"`
}

// getScopedVariables returns the variables in a variable set.
func getScopedVariables(c *client.Client, spaceURL string, variableSetID string) ([]scopedVariable, error) {
	variableSet, err := newclient.Get[struct {
		Variables []scopedVariable `json:"Variables"`
	}](c.HttpSession(), spaceURL+"/variables/"+url.PathEscape(variableSetID))
	if err != nil {
		return nil, err
	}
	return variableSet.Variables, nil
}

// sharedSetDetails describes how widely a library variable set's unscoped sensitive variable applies.
func sharedSetDetails(projectCount int) string {
	if projectCount == 1 {
		return "Applies in every environment of the project that uses it, which deploys to several environments"
	}
	return fmt.Sprintf("Applies in every environment of the %d projects that use it and deploy to several environments", projectCount)
}
