package organization

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintOutdatedStepTemplateUsage = "OctoLintOutdatedStepTemplateUsage"

// stepTemplate is the subset of a step template that this check reads.
type stepTemplate struct {
	Id      string `json:"Id"`
	Name    string `json:"Name"`
	Version int    `json:"Version"`
}

// stepTemplateUsage is one step that uses a step template, as returned by
// /api/{space}/actiontemplates/{id}/usage (see ActionTemplateUsageResource in the Octopus Server source).
type stepTemplateUsage struct {
	ProjectId   string `json:"ProjectId"`
	ProjectName string `json:"ProjectName"`
	RunbookName string `json:"RunbookName"`
	StepName    string `json:"StepName"`
	ActionName  string `json:"ActionName"`
	Version     string `json:"Version"`
	Branch      string `json:"Branch"`
	Release     string `json:"Release"`
}

// OctopusOutdatedStepTemplateUsageCheck reports deployment and runbook steps that use an older version of a step
// template than the template's current version. Changes to a step template, including fixes to its scripts, don't
// reach a step until the step is updated. The Octopus Server decides which steps are outdated: with withUpdates set,
// the template usage endpoint only returns steps whose template version differs from the template's current
// version (see GetActionTemplateUsagesRequestHandler in the Octopus Server source). For version-controlled projects,
// the server reports the steps in the most recent release or runbook snapshot.
type OctopusOutdatedStepTemplateUsageCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusOutdatedStepTemplateUsageCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusOutdatedStepTemplateUsageCheck {
	return OctopusOutdatedStepTemplateUsageCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusOutdatedStepTemplateUsageCheck) Id() string {
	return OctoLintOutdatedStepTemplateUsage
}

func (o OctopusOutdatedStepTemplateUsageCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	spaceURL := o.client.HttpSession().BaseURL.String() + "/api/" + o.client.GetSpaceID()

	templates, err := newclient.Get[[]stepTemplate](o.client.HttpSession(), spaceURL+"/actiontemplates/all")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Organization, err)
	}

	findings := threadsafe.NewSlice[checks.OctopusCheckFinding]()
	goroutineErrors := threadsafe.NewSlice[error]()

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	for _, template := range *templates {
		g.Go(func() error {
			usages, err := newclient.Get[[]stepTemplateUsage](
				o.client.HttpSession(),
				spaceURL+"/actiontemplates/"+url.PathEscape(template.Id)+"/usage?withUpdates=true")
			if err != nil {
				logging.VerboseError("Failed to get the usage of step template "+template.Name+" in check "+o.Id(), zap.Error(err))
				if !o.errorHandler.ShouldContinue(err) {
					goroutineErrors.Append(err)
				}
				return nil
			}

			for _, usage := range *usages {
				findings.Append(outdatedStepTemplateFinding(template, usage))
			}
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, err
	}

	// Treat the first error as the root cause
	if goroutineErrors.Length() > 0 {
		return o.errorHandler.HandleError(o.Id(), checks.Organization, goroutineErrors.Values()[0])
	}

	if findings.Length() > 0 {
		allFindings := findings.Values()
		checks.SortFindings(allFindings)

		return checks.NewOctopusCheckResultWithFindings(
			"The following steps use an older version of a step template. Update them to get the template's latest changes",
			allFindings,
			o.Id(),
			"",
			checks.Warning,
			checks.Organization), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"All steps use the latest version of their step templates",
		o.Id(),
		"",
		checks.Ok,
		checks.Organization), nil
}

// outdatedStepTemplateFinding returns the finding for a step that uses an older version of a step template.
func outdatedStepTemplateFinding(template stepTemplate, usage stepTemplateUsage) checks.OctopusCheckFinding {
	description := `Project "` + usage.ProjectName + `"`
	if usage.RunbookName != "" {
		description += ` runbook "` + usage.RunbookName + `"`
	}
	stepName := usage.StepName
	if stepName == "" {
		stepName = usage.ActionName
	}
	description += ` step "` + stepName + `"`

	details := []string{"Uses version " + usage.Version + "; the current version is " + strconv.Itoa(template.Version)}
	if usage.Branch != "" {
		details = append(details, "branch "+strings.TrimPrefix(usage.Branch, "refs/heads/"))
	}
	// Runbook usages from version-controlled projects report "na" rather than a release
	if usage.Release != "" && usage.Release != "na" {
		details = append(details, "release "+usage.Release)
	}

	return checks.OctopusCheckFinding{
		SourceID:          usage.ProjectId,
		SourceDescription: description,
		Type:              "outdated-step-template",
		Value:             template.Name,
		Details:           strings.Join(details, "; "),
	}
}
