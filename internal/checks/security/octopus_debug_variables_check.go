package security

import (
	"context"
	"errors"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/variables"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/client_wrapper"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintDebugVariablesEnabled = "OctoLintDebugVariablesEnabled"

// DebugVariablesSeverity is the severity reported when debug variable logging is turned on. It is below the default
// minimum severity of the report (checks.Warning), so it is only shown when the report is run with a lower
// -minSeverity.
const DebugVariablesSeverity = 5

// debugVariables write variables into the task log when set to true. OctopusPrintVariables logs every variable
// before it is evaluated, and OctopusPrintEvaluatedVariables logs every variable after evaluation, so the log shows
// values that were never meant to be printed, such as connection strings stored as plain variables. Octopus has
// to patch its own code paths to stop these leaking sensitive values (see HealthCheckSpaceAccountContributor in
// the Octopus Server source). They are intended for one-off troubleshooting: Octopus can turn them on for a single
// run, so a variable that sets them permanently is almost always left over from debugging.
var debugVariables = []string{
	"OctopusPrintVariables",
	"OctopusPrintEvaluatedVariables",
}

// OctopusDebugVariablesCheck reports project and library variable sets that turn on debug variable logging.
type OctopusDebugVariablesCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusDebugVariablesCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusDebugVariablesCheck {
	return OctopusDebugVariablesCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusDebugVariablesCheck) Id() string {
	return OctoLintDebugVariablesEnabled
}

func (o OctopusDebugVariablesCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	findings := threadsafe.NewSlice[checks.OctopusCheckFinding]()
	goroutineErrors := threadsafe.NewSlice[error]()

	// Record an API error. Errors the handler says are safe to ignore (e.g. permissions) are logged and skipped.
	recordError := func(message string, err error) {
		logging.VerboseError(message+" in check "+o.Id(), zap.Error(err))
		if !o.errorHandler.ShouldContinue(err) {
			goroutineErrors.Append(err)
		}
	}

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	checkVariableSet := func(ownerID string, location string) {
		g.Go(func() error {
			variableSet, err := o.client.Variables.GetAll(ownerID)
			if err != nil {
				recordError("Failed to get variables for "+location, err)
				return nil
			}

			for _, v := range variableSet.Variables {
				if finding, ok := debugVariableFinding(ownerID, location, v); ok {
					findings.Append(finding)
				}
			}

			return nil
		})
	}

	projects, err := client_wrapper.GetProjectsWithFilter(
		o.client,
		o.client.GetSpaceID(),
		o.config.ExcludeProjectsExcept,
		o.config.ExcludeProjects,
		o.config.MaxDebugVariablesProjects)

	if err != nil {
		recordError("Failed to get projects", err)
	} else {
		for _, p := range projects {
			checkVariableSet(p.ID, "Project \""+p.Name+"\"")
		}
	}

	libraryVariableSets, err := client_wrapper.GetVariableLibraryVariableSets(o.client, o.client.GetSpaceID())

	if err != nil {
		recordError("Failed to get library variable sets", err)
	} else {
		for _, lvs := range libraryVariableSets {
			checkVariableSet(lvs.ID, "Library variable set \""+lvs.Name+"\"")
		}
	}

	if err := g.Wait(); err != nil {
		logging.VerboseError("Failed to scan for debug variables in check "+o.Id(), zap.Error(err))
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
			"The following variables write every variable into the deployment or runbook log, which can expose "+
				"values such as connection strings stored as plain variables. Remove them once you have finished "+
				"troubleshooting",
			allFindings,
			o.Id(),
			"",
			DebugVariablesSeverity,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No project or library variable set turns on debug variable logging",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// debugVariableFinding returns a finding if v turns on debug variable logging. A value that is an Octopus expression
// (e.g. "#{DebugMode}") is reported too, because it could evaluate to true.
func debugVariableFinding(ownerID string, location string, v *variables.Variable) (checks.OctopusCheckFinding, bool) {
	if v == nil || !isDebugVariable(v.Name) {
		return checks.OctopusCheckFinding{}, false
	}

	value := strings.TrimSpace(v.Value)
	isExpression := strings.Contains(value, "#{")

	if !strings.EqualFold(value, "true") && !isExpression {
		return checks.OctopusCheckFinding{}, false
	}

	notes := []string{}
	if isExpression {
		notes = append(notes, "set by an expression that may evaluate to true")
	}
	if !v.Scope.IsEmpty() {
		notes = append(notes, "scoped")
	}

	return checks.OctopusCheckFinding{
		SourceID:          ownerID,
		SourceDescription: location,
		Type:              "debug-variable-enabled",
		Value:             v.Name,
		Details:           strings.Join(notes, "; "),
	}, true
}

// isDebugVariable reports whether name is one of the debug variables. Octopus variable names are not case-sensitive.
func isDebugVariable(name string) bool {
	for _, debugVariable := range debugVariables {
		if strings.EqualFold(strings.TrimSpace(name), debugVariable) {
			return true
		}
	}
	return false
}
