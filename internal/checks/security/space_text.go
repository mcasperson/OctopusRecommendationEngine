package security

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/core"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	projects2 "github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/projects"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/tasks"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/tenants"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/variables"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/client_wrapper"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

// maxTaskLogBytes caps how much of a single deployment log is downloaded and scanned, so one very large log
// can't exhaust memory.
const maxTaskLogBytes = 20 * 1024 * 1024

// pageSize is the number of tasks requested per API call.
const pageSize = 100

// spaceTextLimits caps how much of a space is walked. Zero means no limit.
type spaceTextLimits struct {
	maxProjects       int
	maxTenants        int
	maxDeploymentLogs int
}

// spaceTextVisitor receives the text found in a space. Both functions are called concurrently.
type spaceTextVisitor struct {
	// variable is called for every non-sensitive variable with a value. location identifies the variable,
	// e.g. `Project "Web" variable "Db.Password"`, and sourceID is the ID of the project, library variable set or
	// tenant it belongs to.
	variable func(location string, sourceID string, name string, value string)
	// log is called with the raw log of each recent deployment. sourceID is the ID of the deployment.
	log func(location string, sourceID string, content string)
}

// spaceTextWalker walks the text in a space that checks scan for sensitive data: project variables (including
// those stored in Git by version-controlled projects), library variable sets, tenant variables, and recent
// deployment logs. Sensitive variables are skipped, because Octopus never returns their values.
type spaceTextWalker struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
	limits       spaceTextLimits
	// checkID is used in log messages
	checkID string
}

// walk visits all the text in the space, using up to concurrency goroutines. Errors the error handler says are
// safe to ignore (e.g. permissions) are logged and the affected item skipped; otherwise the first error is returned.
func (w spaceTextWalker) walk(concurrency int, visitor spaceTextVisitor) error {
	goroutineErrors := threadsafe.NewSlice[error]()

	recordError := func(message string, err error) {
		logging.VerboseError(message+" in check "+w.checkID, zap.Error(err))
		if !w.errorHandler.ShouldContinue(err) {
			goroutineErrors.Append(err)
		}
	}

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	w.walkProjectVariables(g, visitor, recordError)
	w.walkLibraryVariableSets(g, visitor, recordError)
	w.walkTenantVariables(g, visitor, recordError)
	w.walkDeploymentLogs(g, visitor, recordError)

	if err := g.Wait(); err != nil {
		return err
	}

	// Treat the first error as the root cause
	if goroutineErrors.Length() > 0 {
		return goroutineErrors.Values()[0]
	}

	return nil
}

func (w spaceTextWalker) walkProjectVariables(g *errgroup.Group, visitor spaceTextVisitor, recordError func(string, error)) {
	projects, err := client_wrapper.GetProjectsWithFilter(
		w.client,
		w.client.GetSpaceID(),
		w.config.ExcludeProjectsExcept,
		w.config.ExcludeProjects,
		w.limits.maxProjects)

	if err != nil {
		recordError("Failed to get projects", err)
		return
	}

	for _, p := range projects {
		// For version-controlled projects this returns only the sensitive variables, which are skipped anyway,
		// but it is still the right call for projects whose variables are not stored in Git.
		g.Go(func() error {
			variableSet, err := w.client.Variables.GetAll(p.ID)
			if err != nil {
				recordError("Failed to get variables for project "+p.Name, err)
				return nil
			}

			visitVariables(visitor, "Project \""+p.Name+"\"", p.ID, variableSet.Variables)
			return nil
		})

		if p.IsVersionControlled {
			g.Go(func() error {
				w.walkGitProjectVariables(visitor, recordError, p)
				return nil
			})
		}
	}
}

// walkGitProjectVariables visits the non-sensitive variables a version-controlled project stores in Git, on the
// project's default branch.
func (w spaceTextWalker) walkGitProjectVariables(visitor spaceTextVisitor, recordError func(string, error), p *projects2.Project) {
	gitSettings, ok := p.PersistenceSettings.(projects2.GitPersistenceSettings)
	if !ok || gitSettings.DefaultBranch() == "" {
		zap.L().Debug("Could not find the default branch of version-controlled project " + p.Name + " in check " + w.checkID)
		return
	}

	// A version-controlled project only has its variables in Git once they have been converted. Until then
	// the Git repo has no variables file, and requesting it fails with a "schema_version.ocl does not exist" error.
	if !gitSettings.VariablesAreInGit() {
		zap.L().Debug("Variables of version-controlled project " + p.Name + " are not stored in Git in check " + w.checkID)
		return
	}

	gitRef := gitSettings.DefaultBranch()
	if !strings.HasPrefix(gitRef, "refs/") {
		gitRef = "refs/heads/" + gitRef
	}

	// The ref is a single path segment, so its slashes must be escaped
	variableSet, err := newclient.Get[variables.VariableSet](
		w.client.HttpSession(),
		w.client.HttpSession().BaseURL.String()+"/api/"+w.client.GetSpaceID()+"/projects/"+p.ID+"/"+url.PathEscape(gitRef)+"/variables")

	if err != nil {
		recordError("Failed to get the Git variables for project "+p.Name, err)
		return
	}

	visitVariables(visitor, "Project \""+p.Name+"\" (branch "+gitSettings.DefaultBranch()+")", p.ID, variableSet.Variables)
}

func (w spaceTextWalker) walkLibraryVariableSets(g *errgroup.Group, visitor spaceTextVisitor, recordError func(string, error)) {
	libraryVariableSets, err := client_wrapper.GetVariableLibraryVariableSets(w.client, w.client.GetSpaceID())

	if err != nil {
		recordError("Failed to get library variable sets", err)
		return
	}

	for _, lvs := range libraryVariableSets {
		g.Go(func() error {
			variableSet, err := w.client.Variables.GetAll(lvs.ID)
			if err != nil {
				recordError("Failed to get variables for library variable set "+lvs.Name, err)
				return nil
			}

			visitVariables(visitor, "Library variable set \""+lvs.Name+"\"", lvs.ID, variableSet.Variables)
			return nil
		})
	}
}

func visitVariables(visitor spaceTextVisitor, owner string, ownerID string, vars []*variables.Variable) {
	for _, v := range vars {
		// Octopus never returns the value of a sensitive variable
		if v == nil || v.IsSensitive || strings.TrimSpace(v.Value) == "" {
			continue
		}
		visitor.variable(owner+" variable \""+v.Name+"\"", ownerID, v.Name, v.Value)
	}
}

func (w spaceTextWalker) walkTenantVariables(g *errgroup.Group, visitor spaceTextVisitor, recordError func(string, error)) {
	allTenants, err := client_wrapper.GetTenants(w.limits.maxTenants, w.client, w.client.GetSpaceID())

	if err != nil {
		recordError("Failed to get tenants", err)
		return
	}

	visitValue := func(owner string, tenantID string, name string, value core.PropertyValue) {
		if value.IsSensitive || strings.TrimSpace(value.Value) == "" {
			return
		}
		visitor.variable(owner+" variable \""+name+"\"", tenantID, name, value.Value)
	}

	for _, t := range allTenants {
		g.Go(func() error {
			commonVariables, err := tenants.GetCommonVariables(w.client, variables.GetTenantCommonVariablesQuery{
				TenantID: t.ID,
				SpaceID:  w.client.GetSpaceID(),
			})
			if err != nil {
				recordError("Failed to get common variables for tenant "+t.Name, err)
				return nil
			}

			for _, v := range commonVariables.Variables {
				visitValue("Tenant \""+t.Name+"\" library variable set \""+v.LibraryVariableSetName+"\"", t.ID, v.Template.Name, v.Value)
			}

			projectVariables, err := tenants.GetProjectVariables(w.client, variables.GetTenantProjectVariablesQuery{
				TenantID: t.ID,
				SpaceID:  w.client.GetSpaceID(),
			})
			if err != nil {
				recordError("Failed to get project variables for tenant "+t.Name, err)
				return nil
			}

			for _, v := range projectVariables.Variables {
				visitValue("Tenant \""+t.Name+"\" project \""+v.ProjectName+"\"", t.ID, v.Template.Name, v.Value)
			}

			return nil
		})
	}
}

// walkDeploymentLogs visits the raw logs of the most recent deployments in the space. Octopus masks the values of
// sensitive variables in logs, so anything found here was printed by a script or tool, or never stored as a
// sensitive variable.
func (w spaceTextWalker) walkDeploymentLogs(g *errgroup.Group, visitor spaceTextVisitor, recordError func(string, error)) {
	limit := w.limits.maxDeploymentLogs

	for skip := 0; limit == 0 || skip < limit; skip += pageSize {
		take := pageSize
		if limit != 0 {
			take = min(pageSize, limit-skip)
		}

		// The tasks endpoint is not space scoped, so without the Spaces filter it returns tasks from every space
		page, err := w.client.Tasks.Get(tasks.TasksQuery{
			Name:   "Deploy",
			Spaces: []string{w.client.GetSpaceID()},
			Skip:   skip,
			Take:   take,
		})

		if err != nil {
			recordError("Failed to get deployment tasks", err)
			return
		}

		for _, task := range page.Items {
			g.Go(func() error {
				log, err := w.getRawTaskLog(task)
				if err != nil {
					recordError("Failed to get the log for task "+task.GetID(), err)
					return nil
				}

				visitor.log("Deployment log for "+task.GetID()+" ("+task.Description+")", deploymentID(task), log)
				return nil
			})
		}

		if len(page.Items) < take {
			return
		}
	}
}

// deploymentID returns the ID of the deployment a deployment task ran, e.g. "Deployments-123". Octopus records it in
// the task's DeploymentId argument. The task ID is returned if the argument is missing.
func deploymentID(task *tasks.Task) string {
	if id, ok := task.Arguments["DeploymentId"].(string); ok && id != "" {
		return id
	}
	return task.GetID()
}

func (w spaceTextWalker) getRawTaskLog(task *tasks.Task) (string, error) {
	rawLink, ok := task.GetLinks()["Raw"]
	if !ok || rawLink == "" {
		rawLink = "/api/" + w.client.GetSpaceID() + "/tasks/" + task.GetID() + "/raw"
	}

	req, err := http.NewRequest(http.MethodGet, rawLink, nil)
	if err != nil {
		return "", err
	}

	resp, err := w.client.HttpSession().DoRawRequest(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected status %d when getting the log for task %s", resp.StatusCode, task.GetID())
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTaskLogBytes))
	if err != nil {
		return "", err
	}

	return string(body), nil
}
