package security

import (
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/core"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"go.uber.org/zap"
)

const OctoLintAuthProviderIgnoresTlsErrors = "OctoLintAuthProviderIgnoresTlsErrors"

// authenticationProviders are the authentication providers whose settings are checked, by the ID of their
// configuration section, and their names.
var authenticationProviders = []struct {
	id   string
	name string
}{
	{"authentication-ldap", "LDAP"},
	{"authentication-aad", "Azure AD"},
	{"authentication-googleapps", "Google Apps"},
	{"authentication-generic-oidc", "Generic OIDC"},
	{"authentication-octopusid", "Octopus ID"},
	{"authentication-guest", "Guest"},
}

// missingConfigurationSection starts the error the Octopus Server returns for a configuration section that doesn't
// exist, for example because its authentication provider isn't installed (see GetConfigurationSectionValuesRequestHandler
// in the Octopus Server source).
const missingConfigurationSection = "Could not find a configuration set matching id"

// authenticationProviderValues is the subset of an authentication provider's settings that this check reads. Only some
// providers, such as LDAP, have an IgnoreSslErrors setting.
type authenticationProviderValues struct {
	IsEnabled       bool `json:"IsEnabled"`
	IgnoreSslErrors bool `json:"IgnoreSslErrors"`
}

// OctopusAuthProviderTlsCheck reports enabled authentication providers that ignore TLS certificate errors. With
// certificate validation turned off, anyone able to intercept the connection between Octopus and the identity provider
// can impersonate it, and read or change what is sent, such as the passwords users sign in with.
type OctopusAuthProviderTlsCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusAuthProviderTlsCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusAuthProviderTlsCheck {
	return OctopusAuthProviderTlsCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusAuthProviderTlsCheck) Id() string {
	return OctoLintAuthProviderIgnoresTlsErrors
}

func (o OctopusAuthProviderTlsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	findings := []checks.OctopusCheckFinding{}
	unreadable := []string{}

	for _, provider := range authenticationProviders {
		values, err := newclient.Get[authenticationProviderValues](
			o.client.HttpSession(),
			o.client.HttpSession().BaseURL.String()+"/api/configuration/"+provider.id+"/values")

		if err != nil {
			if isMissingConfigurationSection(err) {
				// The provider isn't installed on this server
				continue
			}

			logging.VerboseError("Failed to get the settings of the "+provider.name+" authentication provider in check "+o.Id(), zap.Error(err))
			if !o.errorHandler.ShouldContinue(err) {
				return o.errorHandler.HandleError(o.Id(), checks.Security, err)
			}
			unreadable = append(unreadable, provider.name)
			continue
		}

		if finding, ok := authProviderTlsFinding(provider.id, provider.name, *values); ok {
			findings = append(findings, finding)
		}
	}

	note := unreadableProvidersNote(unreadable)

	if len(findings) > 0 {
		checks.SortFindings(findings)

		return checks.NewOctopusCheckResultWithFindings(
			"The following enabled authentication providers ignore TLS certificate errors, so anyone able to intercept their "+
				"connections can impersonate the identity provider. Turn off the Ignore SSL Errors setting, and make sure the "+
				"Octopus Server trusts the identity provider's certificate"+note,
			findings,
			o.Id(),
			"",
			checks.Error,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No enabled authentication providers ignore TLS certificate errors"+note,
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// authProviderTlsFinding returns a finding if an authentication provider is enabled and ignores TLS certificate errors.
func authProviderTlsFinding(id string, name string, values authenticationProviderValues) (checks.OctopusCheckFinding, bool) {
	if !values.IsEnabled || !values.IgnoreSslErrors {
		return checks.OctopusCheckFinding{}, false
	}

	return checks.OctopusCheckFinding{
		SourceID:          id,
		SourceDescription: name + " authentication provider",
		Type:              "auth-provider-ignores-tls-errors",
		Details:           "IgnoreSslErrors is turned on",
	}, true
}

// isMissingConfigurationSection reports whether an error means the configuration section doesn't exist on the server.
func isMissingConfigurationSection(err error) bool {
	var apiError *core.APIError
	if !errors.As(err, &apiError) {
		return false
	}

	if apiError.StatusCode == http.StatusNotFound {
		return true
	}

	for _, message := range append([]string{apiError.ErrorMessage}, apiError.Errors...) {
		if strings.Contains(message, missingConfigurationSection) {
			return true
		}
	}
	return false
}

// unreadableProvidersNote describes the providers whose settings couldn't be read, for example because reading the
// Octopus ID settings needs the AdministerSystem permission.
func unreadableProvidersNote(names []string) string {
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	return ". The settings of these providers couldn't be read, so they were not checked: " + strings.Join(names, ", ")
}
