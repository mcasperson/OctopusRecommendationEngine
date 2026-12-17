package security

import (
	"errors"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"go.uber.org/zap"
)

const OctoLintDeprecatedSshAlgorithms = "OctoLintDeprecatedSshAlgorithms"

// deprecatedSshTogglePrefix starts the name of each feature toggle that keeps a deprecated SSH algorithm available,
// e.g. "allow-deprecated-ssh-cipher-arcfour" (see the AllowDeprecatedSsh*FeatureToggle classes in the Octopus Server
// source). Matching on the prefix picks up toggles added in later versions of Octopus.
const deprecatedSshTogglePrefix = "allow-deprecated-ssh-"

// deprecatedSshAlgorithmKinds maps the part of a toggle's name after the prefix to the kind of algorithm it allows.
var deprecatedSshAlgorithmKinds = []struct {
	prefix string
	kind   string
}{
	{"cipher-", "cipher"},
	{"hmac-", "HMAC"},
	{"host-key-", "host key algorithm"},
}

// featureToggles is the response of /api/configuration/feature-toggles.
type featureToggles struct {
	FeatureToggles []struct {
		Name      string `json:"Name"`
		IsEnabled bool   `json:"IsEnabled"`
	} `json:"FeatureToggles"`
}

// OctopusDeprecatedSshAlgorithmsCheck reports deprecated SSH algorithms, such as the Arcfour (RC4) ciphers, MD5 HMACs
// and DSA host keys, that the Octopus Server still allows when connecting to SSH targets. Octopus keeps each one
// available behind its own feature toggle, enabled by default while it is being deprecated, so that SSH targets that
// still need it keep working. While an algorithm is allowed, a connection to an SSH target can be negotiated down to
// it, and these algorithms are considered weak.
type OctopusDeprecatedSshAlgorithmsCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusDeprecatedSshAlgorithmsCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusDeprecatedSshAlgorithmsCheck {
	return OctopusDeprecatedSshAlgorithmsCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusDeprecatedSshAlgorithmsCheck) Id() string {
	return OctoLintDeprecatedSshAlgorithms
}

func (o OctopusDeprecatedSshAlgorithmsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	toggles, err := newclient.Get[featureToggles](
		o.client.HttpSession(),
		o.client.HttpSession().BaseURL.String()+"/api/configuration/feature-toggles")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	findings := []checks.OctopusCheckFinding{}
	for _, toggle := range toggles.FeatureToggles {
		if finding, ok := deprecatedSshAlgorithmFinding(toggle.Name, toggle.IsEnabled); ok {
			findings = append(findings, finding)
		}
	}

	if len(findings) > 0 {
		checks.SortFindings(findings)

		return checks.NewOctopusCheckResultWithFindings(
			"The Octopus Server still allows the following deprecated SSH algorithms when connecting to SSH targets. "+
				"Turn off each feature toggle once no SSH target needs the algorithm, and update SSH targets that still do",
			findings,
			o.Id(),
			"",
			checks.Warning,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No deprecated SSH algorithms are allowed",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// deprecatedSshAlgorithmFinding returns a finding if a feature toggle allows a deprecated SSH algorithm and is enabled.
func deprecatedSshAlgorithmFinding(name string, isEnabled bool) (checks.OctopusCheckFinding, bool) {
	if !isEnabled || !strings.HasPrefix(name, deprecatedSshTogglePrefix) {
		return checks.OctopusCheckFinding{}, false
	}

	algorithm := strings.TrimPrefix(name, deprecatedSshTogglePrefix)
	kind := "algorithm"
	for _, k := range deprecatedSshAlgorithmKinds {
		if strings.HasPrefix(algorithm, k.prefix) {
			algorithm = strings.TrimPrefix(algorithm, k.prefix)
			kind = k.kind
			break
		}
	}

	return checks.OctopusCheckFinding{
		SourceID:          name,
		SourceDescription: "Feature toggle " + name,
		Type:              "deprecated-ssh-algorithm",
		Value:             algorithm,
		Details:           "Allows the deprecated SSH " + kind + " " + algorithm,
	}, true
}
