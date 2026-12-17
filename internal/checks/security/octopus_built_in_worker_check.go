package security

import (
	"errors"
	"net/url"
	"strconv"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/workerpools"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/samber/lo"
	"go.uber.org/zap"
)

const OctoLintBuiltInWorkerEnabled = "OctoLintBuiltInWorkerEnabled"

// featuresConfiguration is the subset of /api/featuresconfiguration that this check reads. The built-in worker is
// enabled by default, although Octopus Cloud turns it off.
type featuresConfiguration struct {
	IsBuiltInWorkerEnabled *bool `json:"IsBuiltInWorkerEnabled"`
}

// poolWorker is the subset of a worker that this check reads.
type poolWorker struct {
	IsDisabled bool `json:"IsDisabled"`
}

// poolWorkers is a page of /api/{space}/workerpools/{id}/workers.
type poolWorkers struct {
	Items        []poolWorker `json:"Items"`
	TotalResults int          `json:"TotalResults"`
}

// defaultPoolUsage describes how the built-in worker relates to the space's default worker pool.
type defaultPoolUsage struct {
	// Name is the name of the default worker pool, or empty if the space has none.
	Name string
	// Dynamic is true if the default worker pool is a dynamic worker pool, which never uses the built-in worker.
	Dynamic bool
	// HasEnabledWorkers is true if the default worker pool has at least one enabled worker.
	HasEnabledWorkers bool
}

// runsOnBuiltInWorker reports whether steps that use the default worker pool run on the built-in worker. The Octopus
// Server uses the built-in worker for the default worker pool when it is a static pool with no enabled workers (see
// DefaultWorkerLeaser and WorkerLeaserService in the Octopus Server source).
func (d defaultPoolUsage) runsOnBuiltInWorker() bool {
	return d.Name != "" && !d.Dynamic && !d.HasEnabledWorkers
}

// OctopusBuiltInWorkerCheck reports when the built-in worker is enabled. The built-in worker runs deployment and
// runbook scripts on the Octopus Server itself, by default as the account the Octopus Server runs as, so anyone who
// can edit a deployment process or runbook can run code on the server, with access to its files, master key and
// database connection string.
type OctopusBuiltInWorkerCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusBuiltInWorkerCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusBuiltInWorkerCheck {
	return OctopusBuiltInWorkerCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusBuiltInWorkerCheck) Id() string {
	return OctoLintBuiltInWorkerEnabled
}

func (o OctopusBuiltInWorkerCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	features, err := newclient.Get[featuresConfiguration](
		o.client.HttpSession(),
		o.client.HttpSession().BaseURL.String()+"/api/featuresconfiguration")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	if features.IsBuiltInWorkerEnabled == nil || !*features.IsBuiltInWorkerEnabled {
		return checks.NewOctopusCheckResultImpl(
			"The built-in worker is disabled",
			o.Id(),
			"",
			checks.Ok,
			checks.Security), nil
	}

	usage, err := o.defaultPoolUsage()
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	finding, severity := builtInWorkerFinding(usage)

	return checks.NewOctopusCheckResultWithFindings(
		"The built-in worker is enabled, so scripts can run on the Octopus Server itself, by default as the account the "+
			"Octopus Server runs as. Add workers to the default worker pool of each space, then disable the built-in worker "+
			"under Configuration > Features",
		[]checks.OctopusCheckFinding{finding},
		o.Id(),
		"",
		severity,
		checks.Security), nil
}

// defaultPoolUsage reads the space's default worker pool, and whether it has any enabled workers.
func (o OctopusBuiltInWorkerCheck) defaultPoolUsage() (defaultPoolUsage, error) {
	pools, err := o.client.WorkerPools.GetAll()
	if err != nil {
		return defaultPoolUsage{}, err
	}

	defaultPool, found := lo.Find(pools, func(p *workerpools.WorkerPoolListResult) bool {
		return p.IsDefault
	})
	if !found {
		return defaultPoolUsage{}, nil
	}

	usage := defaultPoolUsage{Name: defaultPool.Name, Dynamic: defaultPool.WorkerPoolType == workerpools.WorkerPoolTypeDynamic}
	if usage.Dynamic {
		return usage, nil
	}

	usage.HasEnabledWorkers, err = o.hasEnabledWorkers(defaultPool.ID)
	return usage, err
}

// hasEnabledWorkers reports whether a worker pool has at least one enabled worker.
func (o OctopusBuiltInWorkerCheck) hasEnabledWorkers(poolID string) (bool, error) {
	for skip := 0; ; skip += pageSize {
		page, err := newclient.Get[poolWorkers](
			o.client.HttpSession(),
			o.client.HttpSession().BaseURL.String()+"/api/"+url.PathEscape(o.client.GetSpaceID())+"/workerpools/"+
				url.PathEscape(poolID)+"/workers?skip="+strconv.Itoa(skip)+"&take="+strconv.Itoa(pageSize))
		if err != nil {
			return false, err
		}

		if lo.SomeBy(page.Items, func(w poolWorker) bool {
			return !w.IsDisabled
		}) {
			return true, nil
		}

		if len(page.Items) == 0 || skip+len(page.Items) >= page.TotalResults {
			return false, nil
		}
	}
}

// builtInWorkerFinding describes the enabled built-in worker. It is High severity when steps in this space that use
// the default worker pool run on the built-in worker, and Warning otherwise, because other spaces may still use it,
// and anyone who can remove or disable the workers in a default worker pool can make steps run on it.
func builtInWorkerFinding(usage defaultPoolUsage) (checks.OctopusCheckFinding, int) {
	finding := checks.OctopusCheckFinding{
		SourceID:          "featuresconfiguration",
		SourceDescription: "Built-in worker",
		Type:              "built-in-worker-enabled",
	}

	switch {
	case usage.runsOnBuiltInWorker():
		finding.Details = `The default worker pool "` + usage.Name + `" has no enabled workers, so steps in this space that ` +
			"use it run on the Octopus Server"
		return finding, checks.High
	case usage.Name == "":
		finding.Details = "This space has no default worker pool"
	case usage.Dynamic:
		finding.Details = `The default worker pool "` + usage.Name + `" is a dynamic worker pool, so steps in this space ` +
			"don't run on the built-in worker, but other spaces may"
	default:
		finding.Details = `The default worker pool "` + usage.Name + `" has enabled workers, so steps in this space don't ` +
			"currently run on the built-in worker, but they will if those workers are removed or disabled"
	}

	return finding, checks.Warning
}
