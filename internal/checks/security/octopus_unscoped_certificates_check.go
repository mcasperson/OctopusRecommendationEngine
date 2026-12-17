package security

import (
	"errors"
	"fmt"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"go.uber.org/zap"
)

const OctoLintUnscopedCertificates = "OctoLintUnscopedCertificates"

// certificateSummary is the subset of a certificate that this check reads. It never reads the certificate's private
// key or password.
type certificateSummary struct {
	Id                string   `json:"Id"`
	Name              string   `json:"Name"`
	SubjectCommonName string   `json:"SubjectCommonName"`
	EnvironmentIds    []string `json:"EnvironmentIds"`
	Archived          *string  `json:"Archived"`
	ReplacedBy        *string  `json:"ReplacedBy"`
}

// OctopusUnscopedCertificatesCheck reports certificates that are not restricted to any environments. A certificate
// with no environments is available in every environment, so, for example, a production certificate and its private
// key can be used by a deployment to a development environment.
type OctopusUnscopedCertificatesCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusUnscopedCertificatesCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusUnscopedCertificatesCheck {
	return OctopusUnscopedCertificatesCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusUnscopedCertificatesCheck) Id() string {
	return OctoLintUnscopedCertificates
}

func (o OctopusUnscopedCertificatesCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	environments, err := getEnvironments(o.client)
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	// With a single environment, restricting a certificate to it changes nothing
	if len(environments) <= 1 {
		return checks.NewOctopusCheckResultImpl(
			"The space has one environment or fewer, so certificates don't need to be restricted to environments",
			o.Id(),
			"",
			checks.Ok,
			checks.Security), nil
	}

	certificates, err := newclient.Get[[]certificateSummary](
		o.client.HttpSession(),
		o.client.HttpSession().BaseURL.String()+"/api/"+o.client.GetSpaceID()+"/certificates/all")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	findings := []checks.OctopusCheckFinding{}
	for _, certificate := range *certificates {
		if finding, ok := unscopedCertificateFinding(certificate, len(environments)); ok {
			findings = append(findings, finding)
		}
	}

	if len(findings) > 0 {
		checks.SortFindings(findings)

		return checks.NewOctopusCheckResultWithFindings(
			"The following certificates are not restricted to any environments, so they are available in every environment. "+
				"Restrict each certificate to the environments that need it",
			findings,
			o.Id(),
			"",
			checks.Error,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"All certificates are restricted to specific environments",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// unscopedCertificateFinding returns a finding if a certificate is not restricted to any environments.
// environmentCount is the number of environments in the space. Archived certificates, and certificates that have
// been replaced by a newer one, are not reported, because they are no longer offered to deployments.
func unscopedCertificateFinding(certificate certificateSummary, environmentCount int) (checks.OctopusCheckFinding, bool) {
	if len(certificate.EnvironmentIds) != 0 {
		return checks.OctopusCheckFinding{}, false
	}
	if certificate.Archived != nil && *certificate.Archived != "" {
		return checks.OctopusCheckFinding{}, false
	}
	if certificate.ReplacedBy != nil && *certificate.ReplacedBy != "" {
		return checks.OctopusCheckFinding{}, false
	}

	return checks.OctopusCheckFinding{
		SourceID:          certificate.Id,
		SourceDescription: certificate.Name,
		Type:              "unscoped-certificate",
		Value:             certificate.SubjectCommonName,
		Details:           fmt.Sprintf("Available in all %d environments in the space", environmentCount),
	}, true
}
