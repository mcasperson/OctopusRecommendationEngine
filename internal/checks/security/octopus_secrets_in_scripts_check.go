package security

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	projects2 "github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/projects"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/resources"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/client_wrapper"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintSecretsInScripts = "OctoLintSecretsInScripts"

// scriptBodyProperty holds an inline script (see KnownVariables.Action.Script.ScriptBody in the Octopus Server source).
const scriptBodyProperty = "Octopus.Action.Script.ScriptBody"

// customScriptPropertyPrefix starts the properties that hold a package step's pre-deployment, deployment and
// post-deployment scripts, e.g. Octopus.Action.CustomScripts.PreDeploy.ps1.
const customScriptPropertyPrefix = "Octopus.Action.CustomScripts."

// scriptModulePattern matches the variable that holds a script module's script, e.g. "Octopus.Script.Module[Helpers]"
// (see SpecialVariables.IsLibraryScriptModule in the Octopus Server source). The script module's language is held in a
// separate variable, which this does not match.
var scriptModulePattern = regexp.MustCompile(`^Octopus\.Script\.Module\[(.*)\]$`)

// processStep is the subset of a deployment or runbook process step that the checks read.
type processStep struct {
	Name    string          `json:"Name"`
	Actions []processAction `json:"Actions"`
}

// processAction is the subset of a step's action that the checks read.
type processAction struct {
	Name       string                     `json:"Name"`
	ActionType string                     `json:"ActionType"`
	IsDisabled bool                       `json:"IsDisabled"`
	Properties map[string]json.RawMessage `json:"Properties"`
	// Container is the execution container the action runs in, if any.
	Container *struct {
		Image  string `json:"Image"`
		FeedId string `json:"FeedId"`
	} `json:"Container"`
	// GitDependencies are the Git repositories the action pulls files from.
	GitDependencies []struct {
		Name          string `json:"Name"`
		RepositoryUri string `json:"RepositoryUri"`
	} `json:"GitDependencies"`
}

// process is the subset of a deployment or runbook process that this check reads.
type process struct {
	Steps []processStep `json:"Steps"`
}

// runbookSummary is the subset of a runbook that this check reads.
type runbookSummary struct {
	Name             string `json:"Name"`
	RunbookProcessId string `json:"RunbookProcessId"`
}

// templateWithProperties is the subset of a step template that this check reads.
type templateWithProperties struct {
	Id         string                     `json:"Id"`
	Name       string                     `json:"Name"`
	Properties map[string]json.RawMessage `json:"Properties"`
}

// variableWithValue is the subset of a variable that this check reads.
type variableWithValue struct {
	Name  string `json:"Name"`
	Value string `json:"Value"`
}

// OctopusSecretsInScriptsCheck reports secrets written directly into inline scripts: in deployment processes,
// runbooks, step templates and script modules. A secret in a script is visible to anyone who can view the process,
// is copied into every release and runbook snapshot, and isn't masked in logs the way a sensitive variable is.
// Scripts loaded from packages can't be scanned.
type OctopusSecretsInScriptsCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusSecretsInScriptsCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusSecretsInScriptsCheck {
	return OctopusSecretsInScriptsCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusSecretsInScriptsCheck) Id() string {
	return OctoLintSecretsInScripts
}

func (o OctopusSecretsInScriptsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	// Scripts are scanned with the same rules as deployment logs. The variable rule relies on "Name = Value" text,
	// which scripts aren't.
	scanner, _, err := getSecretScanners()
	if err != nil {
		return nil, err
	}

	findings := threadsafe.NewSlice[checks.OctopusCheckFinding]()
	goroutineErrors := threadsafe.NewSlice[error]()

	recordError := func(message string, err error) {
		logging.VerboseError(message+" in check "+o.Id(), zap.Error(err))
		if !o.errorHandler.ShouldContinue(err) {
			goroutineErrors.Append(err)
		}
	}

	scanScript := func(location string, sourceID string, script string) {
		for _, f := range scanForSecrets(scanner, location, script, o.config.PrintPotentialSecrets) {
			f.SourceID = sourceID
			findings.Append(f)
		}
	}

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	walkScripts(o.client, o.config, o.config.MaxSecretsInScriptsProjects, g, scanScript, recordError)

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
			"The following scripts appear to contain secrets. Move each secret into a sensitive variable and reference the "+
				"variable from the script, and rotate any secret that has been exposed (note these may include false positives)",
			allFindings,
			o.Id(),
			"",
			checks.Critical,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No secrets were found in scripts",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// walkScripts calls scanScript, from up to the group's limit of goroutines, with each inline script in the space: in
// the deployment process and runbooks of up to maxProjects projects (0 means all), in step templates, and in script
// modules. It is called with where the script is, the ID of the resource that holds it, and the script.
func walkScripts(c *client.Client, cfg *config.OctolintConfig, maxProjects int, g *errgroup.Group, scanScript func(string, string, string), recordError func(string, error)) {
	walkProjectScripts(c, cfg, maxProjects, g, scanScript, recordError)
	walkStepTemplateScripts(c, scanScript, recordError)
	walkScriptModules(c, g, scanScript, recordError)
}

// walkProjectScripts scans the scripts in each project's deployment process and runbooks.
func walkProjectScripts(c *client.Client, cfg *config.OctolintConfig, maxProjects int, g *errgroup.Group, scanScript func(string, string, string), recordError func(string, error)) {
	allProjects, err := client_wrapper.GetProjectsWithFilter(
		c,
		c.GetSpaceID(),
		cfg.ExcludeProjectsExcept,
		cfg.ExcludeProjects,
		maxProjects)
	if err != nil {
		recordError("Failed to get projects", err)
		return
	}

	walkProjectProcesses(c, allProjects, g, func(owner string, projectID string, p process) {
		scanProcess(scanScript, owner, projectID, p)
	}, recordError)
}

// walkStepTemplateScripts scans the scripts in the space's step templates.
func walkStepTemplateScripts(c *client.Client, scanScript func(string, string, string), recordError func(string, error)) {
	templates, err := newclient.Get[[]templateWithProperties](
		c.HttpSession(),
		c.HttpSession().BaseURL.String()+"/api/"+c.GetSpaceID()+"/actiontemplates/all")
	if err != nil {
		recordError("Failed to get step templates", err)
		return
	}

	for _, template := range *templates {
		for _, script := range scriptProperties(template.Properties) {
			scanScript(`Step template "`+template.Name+`"`+script.label, template.Id, script.body)
		}
	}
}

// walkScriptModules scans the space's script modules, which are library variable sets holding a script.
func walkScriptModules(c *client.Client, g *errgroup.Group, scanScript func(string, string, string), recordError func(string, error)) {
	sets, err := newclient.Get[[]struct {
		Id          string `json:"Id"`
		Name        string `json:"Name"`
		ContentType string `json:"ContentType"`
	}](c.HttpSession(), c.HttpSession().BaseURL.String()+"/api/"+c.GetSpaceID()+"/libraryvariablesets/all")
	if err != nil {
		recordError("Failed to get library variable sets", err)
		return
	}

	for _, set := range *sets {
		if set.ContentType != "ScriptModule" {
			continue
		}

		g.Go(func() error {
			variableSet, err := newclient.Get[struct {
				Variables []variableWithValue `json:"Variables"`
			}](c.HttpSession(), c.HttpSession().BaseURL.String()+"/api/"+c.GetSpaceID()+"/variables/variableset-"+url.PathEscape(set.Id))
			if err != nil {
				recordError("Failed to get script module "+set.Name, err)
				return nil
			}

			for _, v := range variableSet.Variables {
				if scriptModulePattern.MatchString(v.Name) {
					scanScript(`Script module "`+set.Name+`"`, set.Id, v.Value)
				}
			}
			return nil
		})
	}
}

// scanProcess scans the scripts in every step of a process.
func scanProcess(scanScript func(string, string, string), owner string, sourceID string, p process) {
	for _, step := range p.Steps {
		for _, action := range step.Actions {
			name := action.Name
			if name == "" {
				name = step.Name
			}
			for _, script := range scriptProperties(action.Properties) {
				scanScript(owner+` step "`+name+`"`+script.label, sourceID, script.body)
			}
		}
	}
}

// stepScript is one script held by a step's properties.
type stepScript struct {
	// label identifies the script when a step has more than one, e.g. ` (PreDeploy.ps1)`. It is empty for the main
	// inline script.
	label string
	body  string
}

// scriptProperties returns the scripts held by a step's properties: its inline script, and any pre-deployment,
// deployment and post-deployment scripts. Properties that aren't strings, such as sensitive values, are skipped.
func scriptProperties(properties map[string]json.RawMessage) []stepScript {
	keys := []string{}
	for key := range properties {
		if key == scriptBodyProperty || strings.HasPrefix(key, customScriptPropertyPrefix) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)

	scripts := []stepScript{}
	for _, key := range keys {
		var body string
		if err := json.Unmarshal(properties[key], &body); err != nil || strings.TrimSpace(body) == "" {
			continue
		}

		label := ""
		if key != scriptBodyProperty {
			label = " (" + strings.TrimPrefix(key, customScriptPropertyPrefix) + ")"
		}
		scripts = append(scripts, stepScript{label: label, body: body})
	}

	return scripts
}

// walkProjectProcesses calls visit, from up to the group's limit of goroutines, with the deployment process and the
// runbook processes of each project. The deployment process of a version-controlled project is read from its default
// branch. The runbooks of version-controlled projects are stored in Git, and are not visited.
func walkProjectProcesses(c *client.Client, allProjects []*projects2.Project, g *errgroup.Group, visit func(owner string, projectID string, p process), recordError func(string, error)) {
	spaceURL := c.HttpSession().BaseURL.String() + "/api/" + c.GetSpaceID()

	for _, p := range allProjects {
		g.Go(func() error {
			deploymentProcessURL := spaceURL + "/deploymentprocesses/" + url.PathEscape(p.DeploymentProcessID)
			if p.IsVersionControlled {
				gitSettings, ok := p.PersistenceSettings.(projects2.GitPersistenceSettings)
				if !ok || gitSettings.DefaultBranch() == "" {
					return nil
				}
				gitRef := gitSettings.DefaultBranch()
				if !strings.HasPrefix(gitRef, "refs/") {
					gitRef = "refs/heads/" + gitRef
				}
				deploymentProcessURL = spaceURL + "/projects/" + url.PathEscape(p.ID) + "/" + url.PathEscape(gitRef) + "/deploymentprocesses"
			}

			deploymentProcess, err := newclient.Get[process](c.HttpSession(), deploymentProcessURL)
			if err != nil {
				recordError("Failed to get the deployment process of project "+p.Name, err)
			} else {
				visit(`Project "`+p.Name+`"`, p.ID, *deploymentProcess)
			}

			// Runbooks of version-controlled projects are stored in Git, and are not visited
			if p.IsVersionControlled {
				return nil
			}

			runbooks, err := getRunbooks(c, spaceURL, p.ID)
			if err != nil {
				recordError("Failed to get the runbooks of project "+p.Name, err)
				return nil
			}

			for _, runbook := range runbooks {
				runbookProcess, err := newclient.Get[process](
					c.HttpSession(), spaceURL+"/runbookProcesses/"+url.PathEscape(runbook.RunbookProcessId))
				if err != nil {
					recordError("Failed to get the process of runbook "+runbook.Name+" in project "+p.Name, err)
					continue
				}
				visit(`Project "`+p.Name+`" runbook "`+runbook.Name+`"`, p.ID, *runbookProcess)
			}

			return nil
		})
	}
}

// getRunbooks returns all the runbooks of a project.
func getRunbooks(c *client.Client, spaceURL string, projectID string) ([]runbookSummary, error) {
	runbooks := []runbookSummary{}

	for skip := 0; ; skip += pageSize {
		page, err := newclient.Get[resources.Resources[runbookSummary]](
			c.HttpSession(),
			spaceURL+"/projects/"+url.PathEscape(projectID)+"/runbooks?skip="+strconv.Itoa(skip)+"&take="+strconv.Itoa(pageSize))
		if err != nil {
			return nil, err
		}

		runbooks = append(runbooks, page.Items...)

		if len(page.Items) < pageSize {
			return runbooks, nil
		}
	}
}
