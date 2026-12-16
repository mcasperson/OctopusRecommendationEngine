package security

import (
	"errors"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"go.uber.org/zap"
)

const OctoLintOutdatedTentacles = "OctoLintOutdatedTentacles"

// tentacleVersionDetails is how the Octopus Server describes a Tentacle's version, and whether it should be upgraded
// (see TentacleDetailsResource in the Octopus Server source). The upgrade flags are cumulative: a Tentacle that
// requires an upgrade also has UpgradeSuggested set.
type tentacleVersionDetails struct {
	Version          string `json:"Version"`
	UpgradeRequired  bool   `json:"UpgradeRequired"`
	UpgradeSuggested bool   `json:"UpgradeSuggested"`
	UpgradeLocked    bool   `json:"UpgradeLocked"`
}

// tentacleMachine is the subset of a deployment target or worker that this check reads.
type tentacleMachine struct {
	Id         string `json:"Id"`
	Name       string `json:"Name"`
	IsDisabled bool   `json:"IsDisabled"`
	Endpoint   struct {
		TentacleVersionDetails *tentacleVersionDetails `json:"TentacleVersionDetails"`
	} `json:"Endpoint"`
}

// OctopusOutdatedTentaclesCheck reports workers and deployment targets whose Tentacle the Octopus Server says should
// be upgraded. Older Tentacles miss security fixes, and Tentacles too far behind the server are no longer supported.
// The server records whether an upgrade is required or suggested when it health checks a machine, so the check reads
// the server's own assessment rather than comparing versions itself.
type OctopusOutdatedTentaclesCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusOutdatedTentaclesCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusOutdatedTentaclesCheck {
	return OctopusOutdatedTentaclesCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusOutdatedTentaclesCheck) Id() string {
	return OctoLintOutdatedTentacles
}

func (o OctopusOutdatedTentaclesCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	spaceURL := o.client.HttpSession().BaseURL.String() + "/api/" + o.client.GetSpaceID()

	targets, err := newclient.Get[[]tentacleMachine](o.client.HttpSession(), spaceURL+"/machines/all")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	workers, err := newclient.Get[[]tentacleMachine](o.client.HttpSession(), spaceURL+"/workers/all")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	findings := []checks.OctopusCheckFinding{}
	for _, t := range *targets {
		if finding, ok := outdatedTentacleFinding(t, `Target "`+t.Name+`"`); ok {
			findings = append(findings, finding)
		}
	}
	for _, w := range *workers {
		if finding, ok := outdatedTentacleFinding(w, `Worker "`+w.Name+`"`); ok {
			findings = append(findings, finding)
		}
	}

	if len(findings) > 0 {
		checks.SortFindings(findings)

		return checks.NewOctopusCheckResultWithFindings(
			"The Octopus Server reports that the Tentacles on the following workers and deployment targets should be upgraded. "+
				"Older Tentacles miss security fixes, and Tentacles too far behind the server are no longer supported",
			findings,
			o.Id(),
			"",
			checks.Warning,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No workers or deployment targets need their Tentacle upgraded",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// outdatedTentacleFinding returns a finding if the server says a machine's Tentacle should be upgraded. Machines
// without Tentacle version details, such as SSH targets and cloud targets, aren't reported. Disabled machines aren't
// reported either: they aren't health checked, so their version details may be out of date.
func outdatedTentacleFinding(machine tentacleMachine, description string) (checks.OctopusCheckFinding, bool) {
	details := machine.Endpoint.TentacleVersionDetails
	if machine.IsDisabled || details == nil {
		return checks.OctopusCheckFinding{}, false
	}

	var findingType, message string
	switch {
	case details.UpgradeRequired:
		findingType = "tentacle-upgrade-required"
		message = "The Octopus Server reports that this Tentacle must be upgraded"
	case details.UpgradeSuggested:
		findingType = "tentacle-upgrade-suggested"
		message = "The Octopus Server suggests upgrading this Tentacle"
	default:
		return checks.OctopusCheckFinding{}, false
	}

	if details.UpgradeLocked {
		message += ". Automatic upgrades are blocked for this machine, so it must be upgraded manually or unlocked"
	}

	return checks.OctopusCheckFinding{
		SourceID:          machine.Id,
		SourceDescription: description,
		Type:              findingType,
		Value:             details.Version,
		Details:           message,
	}, true
}
