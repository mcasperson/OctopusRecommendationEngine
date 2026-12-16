package security

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/resources"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/client_wrapper"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintTentacleLocalAdmin = "OctoLintTentacleLocalAdmin"

// The health check of each machine is logged in its own section of the task, named after the machine (see
// HealthCheckMachinePlanner in the Octopus Server source).
const (
	healthCheckWorkerPrefix = "Check worker: "
	healthCheckTargetPrefix = "Check deployment target: "
)

// runningAsPattern matches the line the built-in Windows health check script writes about the account Tentacle runs
// as, e.g. "Running As: WORKGROUP\SYSTEM (Local Administrator: True)". The script decides whether the account is
// a local administrator with WindowsPrincipal.IsInRole (see HealthCheck.ps1 in the Octopus Server source). Linux
// machines, and machines whose machine policy uses a custom health check script, don't write it.
var runningAsPattern = regexp.MustCompile(`Running As: (.+?) \(Local Administrator: (True|False)\)`)

// healthCheckTask is the subset of a server task this check reads.
type healthCheckTask struct {
	Id        string     `json:"Id"`
	StartTime *time.Time `json:"StartTime"`
}

// healthCheckActivity is one section of a task's log. Sections are nested, and each machine checked by a health
// check has its own section.
type healthCheckActivity struct {
	Name        string                `json:"Name"`
	Started     *time.Time            `json:"Started"`
	Children    []healthCheckActivity `json:"Children"`
	LogElements []struct {
		MessageText string `json:"MessageText"`
	} `json:"LogElements"`
}

// healthCheckTaskDetails is the subset of /api/tasks/{id}/details this check reads.
type healthCheckTaskDetails struct {
	ActivityLogs []healthCheckActivity `json:"ActivityLogs"`
}

// machineKey identifies a machine by its kind and name, which is how health check logs refer to it.
type machineKey struct {
	isWorker bool
	name     string
}

// runningAsResult is what a health check reported about the account Tentacle runs as on one machine.
type runningAsResult struct {
	account    string
	localAdmin bool
	taskID     string
	checkedAt  time.Time
}

// OctopusTentacleLocalAdminCheck reports Windows workers and deployment targets whose Tentacle runs as a local
// administrator, according to their most recent health check. A Tentacle runs scripts as its own account, so any
// step, script or person able to run scripts on the machine gets full control of it.
type OctopusTentacleLocalAdminCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusTentacleLocalAdminCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusTentacleLocalAdminCheck {
	return OctopusTentacleLocalAdminCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusTentacleLocalAdminCheck) Id() string {
	return OctoLintTentacleLocalAdmin
}

func (o OctopusTentacleLocalAdminCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	targets, err := client_wrapper.GetMachines(0, o.client, o.client.GetSpaceID())
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	workers, err := client_wrapper.GetWorkers(0, o.client, o.client.GetSpaceID())
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	tasks, err := o.recentHealthChecks()
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	// The latest result for each machine, across all the health checks read
	latest := map[machineKey]runningAsResult{}
	var latestMutex sync.Mutex
	goroutineErrors := threadsafe.NewSlice[error]()

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	for _, task := range tasks {
		g.Go(func() error {
			details, err := newclient.Get[healthCheckTaskDetails](
				o.client.HttpSession(),
				o.client.HttpSession().BaseURL.String()+"/api/tasks/"+url.PathEscape(task.Id)+"/details")
			if err != nil {
				logging.VerboseError("Failed to get the details of health check "+task.Id+" in check "+o.Id(), zap.Error(err))
				if !o.errorHandler.ShouldContinue(err) {
					goroutineErrors.Append(err)
				}
				return nil
			}

			results := runningAsResults(task, details.ActivityLogs)

			latestMutex.Lock()
			defer latestMutex.Unlock()
			mergeLatestResults(latest, results)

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

	findings := []checks.OctopusCheckFinding{}
	for _, t := range targets {
		if finding, ok := localAdminFinding(t.ID, `Target "`+t.Name+`"`, latest[machineKey{isWorker: false, name: t.Name}]); ok {
			findings = append(findings, finding)
		}
	}
	for _, w := range workers {
		if finding, ok := localAdminFinding(w.ID, `Worker "`+w.Name+`"`, latest[machineKey{isWorker: true, name: w.Name}]); ok {
			findings = append(findings, finding)
		}
	}

	if len(findings) > 0 {
		checks.SortFindings(findings)

		return checks.NewOctopusCheckResultWithFindings(
			"The following workers and deployment targets run Tentacle as a local administrator, according to their most recent health check. "+
				"Run Tentacle as a dedicated account with only the permissions your deployments need",
			findings,
			o.Id(),
			"",
			checks.Error,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No workers or deployment targets run Tentacle as a local administrator, according to their most recent health check",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// recentHealthChecks returns the most recent health check tasks in the space, newest first.
func (o OctopusTentacleLocalAdminCheck) recentHealthChecks() ([]healthCheckTask, error) {
	limit := o.config.MaxLocalAdminHealthChecks
	tasks := []healthCheckTask{}

	for skip := 0; limit == 0 || skip < limit; skip += pageSize {
		take := pageSize
		if limit != 0 {
			take = min(pageSize, limit-skip)
		}

		// The tasks endpoint is not space scoped, so without the spaces filter it returns tasks from every space
		page, err := newclient.Get[resources.Resources[healthCheckTask]](
			o.client.HttpSession(),
			o.client.HttpSession().BaseURL.String()+"/api/tasks?name=Health&spaces="+url.QueryEscape(o.client.GetSpaceID())+
				"&skip="+strconv.Itoa(skip)+"&take="+strconv.Itoa(take))
		if err != nil {
			return nil, err
		}

		tasks = append(tasks, page.Items...)

		if len(page.Items) < take {
			break
		}
	}

	return tasks, nil
}

// runningAsResults finds the account each machine in a health check runs Tentacle as. Machines whose section has no
// "Running As" line, such as Linux machines, are left out.
func runningAsResults(task healthCheckTask, activities []healthCheckActivity) map[machineKey]runningAsResult {
	results := map[machineKey]runningAsResult{}

	var walk func(activity healthCheckActivity)
	walk = func(activity healthCheckActivity) {
		if key, ok := machineFromSection(activity.Name); ok {
			for _, element := range activity.LogElements {
				match := runningAsPattern.FindStringSubmatch(element.MessageText)
				if match == nil {
					continue
				}

				result := runningAsResult{account: match[1], localAdmin: match[2] == "True", taskID: task.Id}
				switch {
				case activity.Started != nil:
					result.checkedAt = *activity.Started
				case task.StartTime != nil:
					result.checkedAt = *task.StartTime
				}
				results[key] = result
				break
			}
		}

		for _, child := range activity.Children {
			walk(child)
		}
	}

	for _, activity := range activities {
		walk(activity)
	}

	return results
}

// mergeLatestResults adds results to latest, keeping the most recent result for each machine. Tasks are read
// concurrently, so results don't arrive in order.
func mergeLatestResults(latest map[machineKey]runningAsResult, results map[machineKey]runningAsResult) {
	for key, result := range results {
		if existing, ok := latest[key]; !ok || result.checkedAt.After(existing.checkedAt) {
			latest[key] = result
		}
	}
}

// machineFromSection returns the machine a health check log section is for, from the section's name.
func machineFromSection(name string) (machineKey, bool) {
	if strings.HasPrefix(name, healthCheckWorkerPrefix) {
		return machineKey{isWorker: true, name: strings.TrimPrefix(name, healthCheckWorkerPrefix)}, true
	}
	if strings.HasPrefix(name, healthCheckTargetPrefix) {
		return machineKey{isWorker: false, name: strings.TrimPrefix(name, healthCheckTargetPrefix)}, true
	}
	return machineKey{}, false
}

// localAdminFinding returns a finding if a machine's latest health check says Tentacle runs as a local administrator.
func localAdminFinding(id string, description string, result runningAsResult) (checks.OctopusCheckFinding, bool) {
	if !result.localAdmin {
		return checks.OctopusCheckFinding{}, false
	}

	details := "Reported by health check " + result.taskID
	if !result.checkedAt.IsZero() {
		details += " on " + result.checkedAt.UTC().Format("2006-01-02")
	}

	return checks.OctopusCheckFinding{
		SourceID:          id,
		SourceDescription: description,
		Type:              "tentacle-running-as-local-admin",
		Value:             result.account,
		Details:           details,
	}, true
}
