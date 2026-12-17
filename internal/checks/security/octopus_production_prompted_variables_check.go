package security

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	projects2 "github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/projects"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/variables"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/client_wrapper"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintProductionPromptedVariables = "OctoLintProductionPromptedVariables"

// OctopusProductionPromptedVariablesCheck reports prompted project variables that apply in production environments.
// The value of a prompted variable is set by whoever creates the deployment, who only needs permission to deploy,
// not to edit variables, and the value isn't reviewed the way a variable change is. If the variable feeds a
// connection string, URL, image or script argument, any deployer can change what production does for that deployment.
type OctopusProductionPromptedVariablesCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusProductionPromptedVariablesCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusProductionPromptedVariablesCheck {
	return OctopusProductionPromptedVariablesCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusProductionPromptedVariablesCheck) Id() string {
	return OctoLintProductionPromptedVariables
}

func (o OctopusProductionPromptedVariablesCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	if o.config == nil {
		return nil, errors.New("config is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	productionPattern, err := regexp.Compile(o.config.ProductionEnvironmentRegex)
	if err != nil {
		return checks.NewOctopusCheckResultImpl(
			"The supplied regex "+o.config.ProductionEnvironmentRegex+" does not compile: "+err.Error(),
			o.Id(),
			"",
			checks.Error,
			checks.Security), nil
	}

	environments, err := getEnvironments(o.client)
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}
	productionEnvironments := map[string]string{}
	for _, environment := range environments {
		if productionPattern.MatchString(environment.Name) {
			productionEnvironments[environment.Id] = environment.Name
		}
	}

	if len(productionEnvironments) == 0 {
		return checks.NewOctopusCheckResultImpl(
			"No environments match the production environment regex "+o.config.ProductionEnvironmentRegex,
			o.Id(),
			"",
			checks.Ok,
			checks.Security), nil
	}

	allProjects, err := client_wrapper.GetProjectsWithFilter(
		o.client,
		o.client.GetSpaceID(),
		o.config.ExcludeProjectsExcept,
		o.config.ExcludeProjects,
		o.config.MaxProductionPromptedVariablesProjects)
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	findings := threadsafe.NewSlice[checks.OctopusCheckFinding]()
	goroutineErrors := threadsafe.NewSlice[error]()

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	for _, p := range allProjects {
		g.Go(func() error {
			projectVariables, err := o.projectVariables(p)
			if err != nil {
				logging.VerboseError("Failed to get the variables of project "+p.Name+" in check "+o.Id(), zap.Error(err))
				if !o.errorHandler.ShouldContinue(err) {
					goroutineErrors.Append(err)
				}
				return nil
			}

			for _, finding := range productionPromptedVariableFindings(p.ID, p.Name, projectVariables, productionEnvironments) {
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
			"The following prompted variables apply in production environments, so whoever creates a production deployment "+
				"sets their values, without needing permission to edit variables. Remove the prompt, or restrict the prompted "+
				"variable to environments other than production",
			allFindings,
			o.Id(),
			"",
			checks.Warning,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No prompted variables apply in production environments",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// projectVariables returns a project's variables. For a version-controlled project whose variables are in Git, the
// non-sensitive variables are read from the default branch, and the sensitive variables from the database.
func (o OctopusProductionPromptedVariablesCheck) projectVariables(p *projects2.Project) ([]*variables.Variable, error) {
	variableSet, err := o.client.Variables.GetAll(p.ID)
	if err != nil {
		return nil, err
	}
	all := append([]*variables.Variable{}, variableSet.Variables...)

	if !p.IsVersionControlled {
		return all, nil
	}

	gitSettings, ok := p.PersistenceSettings.(projects2.GitPersistenceSettings)
	if !ok || gitSettings.DefaultBranch() == "" || !gitSettings.VariablesAreInGit() {
		return all, nil
	}

	gitRef := gitSettings.DefaultBranch()
	if !strings.HasPrefix(gitRef, "refs/") {
		gitRef = "refs/heads/" + gitRef
	}

	gitVariables, err := newclient.Get[variables.VariableSet](
		o.client.HttpSession(),
		o.client.HttpSession().BaseURL.String()+"/api/"+o.client.GetSpaceID()+"/projects/"+p.ID+"/"+url.PathEscape(gitRef)+"/variables")
	if err != nil {
		return nil, err
	}

	return append(all, gitVariables.Variables...), nil
}

// productionPromptedVariableFindings returns a finding for each prompted variable that applies in a production
// environment: either it is restricted to one, or it isn't restricted to any environment.
func productionPromptedVariableFindings(projectID string, projectName string, projectVariables []*variables.Variable, productionEnvironments map[string]string) []checks.OctopusCheckFinding {
	findings := []checks.OctopusCheckFinding{}
	seen := map[string]bool{}

	for _, v := range projectVariables {
		if v == nil || v.Prompt == nil || seen[v.ID] {
			continue
		}
		seen[v.ID] = true

		details := ""
		if len(v.Scope.Environments) == 0 {
			details = "Prompted, and not restricted to environments, so it applies in every environment, including production"
		} else {
			names := []string{}
			for _, id := range v.Scope.Environments {
				if name, ok := productionEnvironments[id]; ok {
					names = append(names, name)
				}
			}
			if len(names) == 0 {
				continue
			}
			sort.Strings(names)
			details = "Prompted, and applies in " + strings.Join(names, ", ")
		}

		if v.Prompt.IsRequired {
			details += ". A value is required"
		}
		if v.IsSensitive {
			details += ". The variable is sensitive"
		}

		findings = append(findings, checks.OctopusCheckFinding{
			SourceID:          projectID,
			SourceDescription: `Project "` + projectName + `" variable "` + v.Name + `"`,
			Type:              "production-prompted-variable",
			Value:             v.Name,
			Details:           details,
		})
	}

	return findings
}
