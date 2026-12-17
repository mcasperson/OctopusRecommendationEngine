package security

import (
	"errors"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"go.uber.org/zap"
)

const OctoLintOAuthRedirectAllowlistDisabled = "OctoLintOAuthRedirectAllowlistDisabled"
const OctoLintSha1TentacleCertificatesAllowed = "OctoLintSha1TentacleCertificatesAllowed"

// authorizationServerValues is the subset of /api/configuration/authorization-server/values that this check reads.
// The redirect URI allowlist is enforced by default.
type authorizationServerValues struct {
	IsRedirectUriAllowlistEnabled bool `json:"IsRedirectUriAllowlistEnabled"`
}

// machinesValues is the subset of /api/configuration/machines/values that this check reads. SHA-1 certificates are
// allowed by default.
type machinesValues struct {
	AllowSha1Certificates bool `json:"AllowSha1Certificates"`
}

// getConfigurationValues reads the values of a server configuration section. The returned bool is false if the
// section doesn't exist, for example because the server is an older version of Octopus without the setting.
func getConfigurationValues[T any](c *client.Client, section string) (*T, bool, error) {
	values, err := newclient.Get[T](c.HttpSession(), c.HttpSession().BaseURL.String()+"/api/configuration/"+section+"/values")
	if err != nil {
		if isMissingConfigurationSection(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return values, true, nil
}

// OctopusOAuthRedirectAllowlistCheck reports when the Octopus OAuth authorization server doesn't enforce its redirect
// URI allowlist. With the allowlist turned off, OAuth clients can redirect to any host, so a crafted sign in link can
// deliver an authorization code to a site an attacker controls.
type OctopusOAuthRedirectAllowlistCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusOAuthRedirectAllowlistCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusOAuthRedirectAllowlistCheck {
	return OctopusOAuthRedirectAllowlistCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusOAuthRedirectAllowlistCheck) Id() string {
	return OctoLintOAuthRedirectAllowlistDisabled
}

func (o OctopusOAuthRedirectAllowlistCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	values, found, err := getConfigurationValues[authorizationServerValues](o.client, "authorization-server")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	if !found {
		return checks.NewOctopusCheckResultImpl(
			"This version of Octopus doesn't have an OAuth authorization server redirect URI allowlist",
			o.Id(),
			"",
			checks.Ok,
			checks.Security), nil
	}

	if finding, ok := oauthRedirectAllowlistFinding(*values); ok {
		return checks.NewOctopusCheckResultWithFindings(
			"The Octopus OAuth authorization server doesn't enforce its redirect URI allowlist, so OAuth clients can redirect "+
				"authorization codes to any host. Turn on Enforce the redirect URI allowlist in the Authorization Server "+
				"settings, and add the hosts your OAuth clients use",
			[]checks.OctopusCheckFinding{finding},
			o.Id(),
			"",
			checks.High,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"The OAuth authorization server enforces its redirect URI allowlist",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// oauthRedirectAllowlistFinding returns a finding if the redirect URI allowlist isn't enforced.
func oauthRedirectAllowlistFinding(values authorizationServerValues) (checks.OctopusCheckFinding, bool) {
	if values.IsRedirectUriAllowlistEnabled {
		return checks.OctopusCheckFinding{}, false
	}

	return checks.OctopusCheckFinding{
		SourceID:          "authorization-server",
		SourceDescription: "Authorization Server settings",
		Type:              "oauth-redirect-allowlist-disabled",
		Details:           "IsRedirectUriAllowlistEnabled is turned off",
	}, true
}

// OctopusSha1TentacleCertificatesCheck reports when the Octopus Server accepts Tentacles that identify themselves with
// SHA-1 certificates. SHA-1 is no longer considered secure for signatures. The setting is on by default.
type OctopusSha1TentacleCertificatesCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusSha1TentacleCertificatesCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusSha1TentacleCertificatesCheck {
	return OctopusSha1TentacleCertificatesCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusSha1TentacleCertificatesCheck) Id() string {
	return OctoLintSha1TentacleCertificatesAllowed
}

func (o OctopusSha1TentacleCertificatesCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	values, found, err := getConfigurationValues[machinesValues](o.client, "machines")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	if !found {
		return checks.NewOctopusCheckResultImpl(
			"This version of Octopus doesn't have a setting for SHA-1 Tentacle certificates",
			o.Id(),
			"",
			checks.Ok,
			checks.Security), nil
	}

	if finding, ok := sha1TentacleCertificatesFinding(*values); ok {
		return checks.NewOctopusCheckResultWithFindings(
			"The Octopus Server accepts Tentacles that identify themselves with SHA-1 certificates. Regenerate the certificates "+
				"of any Tentacles that still use SHA-1, then turn off Allow SHA1 certificates in the Machines settings",
			[]checks.OctopusCheckFinding{finding},
			o.Id(),
			"",
			checks.Warning,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"The Octopus Server doesn't accept SHA-1 Tentacle certificates",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// sha1TentacleCertificatesFinding returns a finding if SHA-1 Tentacle certificates are allowed.
func sha1TentacleCertificatesFinding(values machinesValues) (checks.OctopusCheckFinding, bool) {
	if !values.AllowSha1Certificates {
		return checks.OctopusCheckFinding{}, false
	}

	return checks.OctopusCheckFinding{
		SourceID:          "machines",
		SourceDescription: "Machines settings",
		Type:              "sha1-tentacle-certificates-allowed",
		Details:           "AllowSha1Certificates is turned on",
	}, true
}
