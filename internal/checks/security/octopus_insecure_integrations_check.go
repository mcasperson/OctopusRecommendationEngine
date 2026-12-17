package security

import (
	"errors"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"go.uber.org/zap"
)

const OctoLintInsecureIntegrations = "OctoLintInsecureIntegrations"

// integrationConnection is one connection of an integration, such as a ServiceNow instance.
type integrationConnection struct {
	Id             string `json:"Id"`
	ConnectionName string `json:"ConnectionName"`
	BaseUrl        string `json:"BaseUrl"`
}

// integrationValues is the subset of an integration's settings that this check reads. Integrations with several
// connections, such as ServiceNow, list them in Connections, and others, such as Jira, have a single BaseUrl.
type integrationValues struct {
	IsEnabled   bool                    `json:"IsEnabled"`
	BaseUrl     string                  `json:"BaseUrl"`
	Connections []integrationConnection `json:"Connections"`
}

// integrations are the integrations whose URLs are checked, by the ID of their configuration section, and their names.
// Each sends credentials, such as passwords, API tokens or personal access tokens, with its requests.
var integrations = []struct {
	id   string
	name string
}{
	{"servicenow-integration", "ServiceNow"},
	{"jiraservicemanagement-integration", "Jira Service Management"},
	{"jira-integration", "Jira"},
	{"issuetracker-azuredevops-v2", "Azure DevOps"},
}

// OctopusInsecureIntegrationsCheck reports enabled integrations, such as ServiceNow, Jira Service Management, Jira and
// Azure DevOps, that connect over HTTP. These integrations send credentials with every request, and ServiceNow and
// Jira Service Management change requests decide whether deployments may proceed. Octopus accepts HTTP URLs for them
// (see JiraCredentialsConnectivityCheckAction and AzureDevOpsConnectivityCheckAction in the Octopus Server source).
type OctopusInsecureIntegrationsCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusInsecureIntegrationsCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusInsecureIntegrationsCheck {
	return OctopusInsecureIntegrationsCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusInsecureIntegrationsCheck) Id() string {
	return OctoLintInsecureIntegrations
}

func (o OctopusInsecureIntegrationsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	findings := []checks.OctopusCheckFinding{}
	unreadable := []string{}

	for _, integration := range integrations {
		values, found, err := getConfigurationValues[integrationValues](o.client, integration.id)
		if err != nil {
			logging.VerboseError("Failed to get the settings of the "+integration.name+" integration in check "+o.Id(), zap.Error(err))
			if !o.errorHandler.ShouldContinue(err) {
				return o.errorHandler.HandleError(o.Id(), checks.Security, err)
			}
			unreadable = append(unreadable, integration.name)
			continue
		}

		// The integration isn't installed on this server
		if !found {
			continue
		}

		findings = append(findings, insecureIntegrationFindings(integration.id, integration.name, *values)...)
	}

	note := ""
	if len(unreadable) > 0 {
		note = ". The settings of these integrations couldn't be read, so they were not checked: " + strings.Join(unreadable, ", ")
	}

	if len(findings) > 0 {
		checks.SortFindings(findings)

		return checks.NewOctopusCheckResultWithFindings(
			"The following integrations connect over HTTP, so their credentials, and what they send and receive, can be read "+
				"or changed in transit. Change each URL to HTTPS, and rotate the credentials"+note,
			findings,
			o.Id(),
			"",
			checks.Error,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No enabled integrations connect over HTTP"+note,
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// insecureIntegrationFindings returns a finding for each HTTP URL of an enabled integration.
func insecureIntegrationFindings(id string, name string, values integrationValues) []checks.OctopusCheckFinding {
	findings := []checks.OctopusCheckFinding{}
	if !values.IsEnabled {
		return findings
	}

	if isHTTPURL(values.BaseUrl) {
		findings = append(findings, checks.OctopusCheckFinding{
			SourceID:          id,
			SourceDescription: name + " integration",
			Type:              "insecure-integration",
			Value:             redactURLCredentials(values.BaseUrl),
		})
	}

	for _, connection := range values.Connections {
		if !isHTTPURL(connection.BaseUrl) {
			continue
		}

		description := name + " integration"
		if connection.ConnectionName != "" {
			description += ` connection "` + connection.ConnectionName + `"`
		}

		sourceID := id
		if connection.Id != "" {
			sourceID = id + "/" + connection.Id
		}

		findings = append(findings, checks.OctopusCheckFinding{
			SourceID:          sourceID,
			SourceDescription: description,
			Type:              "insecure-integration",
			Value:             redactURLCredentials(connection.BaseUrl),
		})
	}

	return findings
}

// isHTTPURL reports whether a URL uses unencrypted HTTP.
func isHTTPURL(u string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "http://")
}
