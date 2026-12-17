package security

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/client_wrapper"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintUnrestrictedManualInterventions = "OctoLintUnrestrictedManualInterventions"
const OctoLintMutableContainerImages = "OctoLintMutableContainerImages"

const manualInterventionActionType = "Octopus.Manual"
const responsibleTeamIdsProperty = "Octopus.Action.Manual.ResponsibleTeamIds"
const legacyResponsibleTeamIdProperty = "Octopus.Action.Manual.ResponsibleTeamId"
const preventAgentResponsesProperty = "Octopus.Action.Manual.PreventAgentResponses"

// processStepCheck reports problems with the steps in each project's deployment process and runbooks.
type processStepCheck struct {
	id           string
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
	// maxProjects returns the maximum number of projects to check from the configuration.
	maxProjects func(c *config.OctolintConfig) int
	// findings returns the findings for the steps of a process.
	findings func(owner string, projectID string, p process) []checks.OctopusCheckFinding
	summary  string
	okResult string
}

func (o processStepCheck) execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	if o.config == nil {
		return nil, errors.New("config is nil")
	}

	zap.L().Debug("Starting check " + o.id)

	defer func() {
		zap.L().Debug("Ended check " + o.id)
	}()

	allProjects, err := client_wrapper.GetProjectsWithFilter(
		o.client,
		o.client.GetSpaceID(),
		o.config.ExcludeProjectsExcept,
		o.config.ExcludeProjects,
		o.maxProjects(o.config))
	if err != nil {
		return o.errorHandler.HandleError(o.id, checks.Security, err)
	}

	findings := threadsafe.NewSlice[checks.OctopusCheckFinding]()
	goroutineErrors := threadsafe.NewSlice[error]()

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	walkProjectProcesses(o.client, allProjects, g, func(owner string, projectID string, p process) {
		for _, finding := range o.findings(owner, projectID, p) {
			findings.Append(finding)
		}
	}, func(message string, err error) {
		logging.VerboseError(message+" in check "+o.id, zap.Error(err))
		if !o.errorHandler.ShouldContinue(err) {
			goroutineErrors.Append(err)
		}
	})

	if err := g.Wait(); err != nil {
		return nil, err
	}

	// Treat the first error as the root cause
	if goroutineErrors.Length() > 0 {
		return o.errorHandler.HandleError(o.id, checks.Security, goroutineErrors.Values()[0])
	}

	if findings.Length() > 0 {
		allFindings := findings.Values()
		checks.SortFindings(allFindings)

		return checks.NewOctopusCheckResultWithFindings(o.summary, allFindings, o.id, "", checks.Warning, checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(o.okResult, o.id, "", checks.Ok, checks.Security), nil
}

// enabledActions calls visit with each enabled action of a process, and the name to report it by.
func enabledActions(p process, visit func(name string, action processAction)) {
	for _, step := range p.Steps {
		for _, action := range step.Actions {
			if action.IsDisabled {
				continue
			}
			name := action.Name
			if name == "" {
				name = step.Name
			}
			visit(name, action)
		}
	}
}

// stringProperty returns the value of an action property, or an empty string if it isn't set or isn't a string, such
// as a sensitive value.
func stringProperty(action processAction, name string) string {
	raw, ok := action.Properties[name]
	if !ok {
		return ""
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return ""
	}
	return strings.TrimSpace(value)
}

// OctopusUnrestrictedManualInterventionsCheck reports Manual Intervention steps that anyone, or any AI agent, can
// approve. Without responsible teams, anyone with permission to respond to manual interventions can approve, including
// the person who started the deployment (see InterruptionUpdateRestriction in the Octopus Server source). AI agents
// can respond unless the step blocks them (see AgentResponsesSettingParser), so an agent can approve its own deployment.
type OctopusUnrestrictedManualInterventionsCheck struct {
	processStepCheck
}

func NewOctopusUnrestrictedManualInterventionsCheck(client *client.Client, cfg *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusUnrestrictedManualInterventionsCheck {
	return OctopusUnrestrictedManualInterventionsCheck{processStepCheck{
		id:           OctoLintUnrestrictedManualInterventions,
		client:       client,
		errorHandler: errorHandler,
		config:       cfg,
		maxProjects:  func(c *config.OctolintConfig) int { return c.MaxUnrestrictedManualInterventionsProjects },
		findings:     manualInterventionFindings,
		summary: "The following Manual Intervention steps don't limit who can approve them. Choose the teams responsible " +
			"for each step, so the person who started a deployment can't approve it themselves, and turn on Block AI agents " +
			"so an AI agent can't approve a deployment",
		okResult: "All Manual Intervention steps have responsible teams and block AI agents",
	}}
}

func (o OctopusUnrestrictedManualInterventionsCheck) Id() string {
	return o.id
}

func (o OctopusUnrestrictedManualInterventionsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	return o.execute(concurrency)
}

// manualInterventionFindings returns a finding for each Manual Intervention step that has no responsible teams, or
// doesn't block AI agents.
func manualInterventionFindings(owner string, projectID string, p process) []checks.OctopusCheckFinding {
	findings := []checks.OctopusCheckFinding{}

	enabledActions(p, func(name string, action processAction) {
		if action.ActionType != manualInterventionActionType {
			return
		}

		problems := []string{}

		if stringProperty(action, responsibleTeamIdsProperty) == "" && stringProperty(action, legacyResponsibleTeamIdProperty) == "" {
			problems = append(problems, "Has no responsible teams, so anyone who can respond to manual interventions can "+
				"approve it, including the person who started the deployment")
		}

		// An empty value, or false, allows AI agents. Any other value, such as a variable, blocks them at run time.
		prevent := stringProperty(action, preventAgentResponsesProperty)
		if prevented, err := strconv.ParseBool(prevent); prevent == "" || (err == nil && !prevented) {
			problems = append(problems, "Doesn't block AI agents, so an AI agent can approve it")
		}

		if len(problems) == 0 {
			return
		}

		findings = append(findings, checks.OctopusCheckFinding{
			SourceID:          projectID,
			SourceDescription: owner + ` step "` + name + `"`,
			Type:              "unrestricted-manual-intervention",
			Details:           strings.Join(problems, ". "),
		})
	})

	return findings
}

// OctopusMutableContainerImagesCheck reports steps whose execution container image has no tag, or the latest tag. The
// execution container runs the step's scripts and gets its variables, including sensitive values and cloud credentials,
// so with a tag that can move, whoever can push to the image repository decides what runs in the next deployment.
type OctopusMutableContainerImagesCheck struct {
	processStepCheck
}

func NewOctopusMutableContainerImagesCheck(client *client.Client, cfg *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusMutableContainerImagesCheck {
	return OctopusMutableContainerImagesCheck{processStepCheck{
		id:           OctoLintMutableContainerImages,
		client:       client,
		errorHandler: errorHandler,
		config:       cfg,
		maxProjects:  func(c *config.OctolintConfig) int { return c.MaxMutableContainerImagesProjects },
		findings:     mutableContainerImageFindings,
		summary: "The following steps run in an execution container whose image has no tag, or the latest tag, so the image " +
			"can change between deployments. Pin each image to a version tag or a digest",
		okResult: "No steps run in an execution container with a mutable image tag",
	}}
}

func (o OctopusMutableContainerImagesCheck) Id() string {
	return o.id
}

func (o OctopusMutableContainerImagesCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	return o.execute(concurrency)
}

// mutableContainerImageFindings returns a finding for each step whose execution container image has a mutable tag.
func mutableContainerImageFindings(owner string, projectID string, p process) []checks.OctopusCheckFinding {
	findings := []checks.OctopusCheckFinding{}

	enabledActions(p, func(name string, action processAction) {
		if action.Container == nil {
			return
		}

		problem := mutableImageProblem(action.Container.Image)
		if problem == "" {
			return
		}

		findings = append(findings, checks.OctopusCheckFinding{
			SourceID:          projectID,
			SourceDescription: owner + ` step "` + name + `"`,
			Type:              "mutable-container-image",
			Value:             strings.TrimSpace(action.Container.Image),
			Details:           problem,
		})
	})

	return findings
}

// mutableImageProblem describes why an image reference can change, or returns an empty string if it is pinned to a
// digest or a tag other than latest. Images that come from a variable can't be checked.
func mutableImageProblem(image string) string {
	image = strings.TrimSpace(image)
	if image == "" || strings.Contains(image, "#{") || strings.Contains(image, "@sha256:") {
		return ""
	}

	// The tag follows the last colon after the last slash. A colon before the last slash is a registry port.
	lastSlash := strings.LastIndex(image, "/")
	colon := strings.LastIndex(image, ":")
	if colon <= lastSlash {
		return "Has no tag, so it uses latest"
	}

	if strings.EqualFold(image[colon+1:], "latest") {
		return "Uses the latest tag"
	}

	return ""
}
