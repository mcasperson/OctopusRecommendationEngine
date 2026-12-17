package security

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/client_wrapper"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"go.uber.org/zap"
)

const OctoLintNonSensitiveSecretParameters = "OctoLintNonSensitiveSecretParameters"

// controlTypeSetting is the display setting that holds a template parameter's control type.
const controlTypeSetting = "Octopus.ControlType"

// textControlTypes are the control types whose values are free text, and so can hold a secret. Other control types,
// such as checkboxes and drop-down lists, are skipped.
var textControlTypes = []string{"SingleLineText", "MultiLineText"}

// templateParameter is the subset of a step template parameter, or a project or library variable set variable
// template, that this check reads. The default value of a sensitive parameter is returned as an object without its
// value, and other default values as strings.
type templateParameter struct {
	Name            string            `json:"Name"`
	Label           string            `json:"Label"`
	DisplaySettings map[string]string `json:"DisplaySettings"`
	DefaultValue    json.RawMessage   `json:"DefaultValue"`
}

// templateOwner is something that has template parameters: a step template, or a library variable set.
type templateOwner struct {
	Id         string              `json:"Id"`
	Name       string              `json:"Name"`
	Parameters []templateParameter `json:"Parameters"`
	Templates  []templateParameter `json:"Templates"`
}

// OctopusNonSensitiveSecretParametersCheck reports template parameters whose names suggest secrets, but whose control
// type isn't sensitive: in step templates, project variable templates and library variable set variable templates. The
// control type decides how every value entered for the parameter is stored, so a non-sensitive API key parameter means
// every step or tenant that uses it stores the key in plain text.
type OctopusNonSensitiveSecretParametersCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusNonSensitiveSecretParametersCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusNonSensitiveSecretParametersCheck {
	return OctopusNonSensitiveSecretParametersCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusNonSensitiveSecretParametersCheck) Id() string {
	return OctoLintNonSensitiveSecretParameters
}

func (o OctopusNonSensitiveSecretParametersCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	if o.config == nil {
		return nil, errors.New("config is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	spaceURL := o.client.HttpSession().BaseURL.String() + "/api/" + o.client.GetSpaceID()
	findings := []checks.OctopusCheckFinding{}

	// Step templates
	stepTemplates, err := newclient.Get[[]templateOwner](o.client.HttpSession(), spaceURL+"/actiontemplates/all")
	if err != nil {
		if !o.errorHandler.ShouldContinue(err) {
			return o.errorHandler.HandleError(o.Id(), checks.Security, err)
		}
		logging.VerboseError("Failed to get step templates in check "+o.Id(), zap.Error(err))
	} else {
		for _, template := range *stepTemplates {
			findings = append(findings, nonSensitiveSecretParameterFindings(template.Id, `Step template "`+template.Name+`"`, "parameter", template.Parameters)...)
		}
	}

	// Library variable set variable templates, which define common tenant variables
	libraryVariableSets, err := newclient.Get[[]templateOwner](o.client.HttpSession(), spaceURL+"/libraryvariablesets/all")
	if err != nil {
		if !o.errorHandler.ShouldContinue(err) {
			return o.errorHandler.HandleError(o.Id(), checks.Security, err)
		}
		logging.VerboseError("Failed to get library variable sets in check "+o.Id(), zap.Error(err))
	} else {
		for _, set := range *libraryVariableSets {
			findings = append(findings, nonSensitiveSecretParameterFindings(set.Id, `Library variable set "`+set.Name+`"`, "variable template", set.Templates)...)
		}
	}

	// Project variable templates, which define project tenant variables
	allProjects, err := client_wrapper.GetProjectsWithFilter(o.client, o.client.GetSpaceID(), o.config.ExcludeProjectsExcept, o.config.ExcludeProjects, 0)
	if err != nil {
		if !o.errorHandler.ShouldContinue(err) {
			return o.errorHandler.HandleError(o.Id(), checks.Security, err)
		}
		logging.VerboseError("Failed to get projects in check "+o.Id(), zap.Error(err))
	} else {
		for _, p := range allProjects {
			parameters := []templateParameter{}
			for _, template := range p.Templates {
				defaultValue := json.RawMessage(nil)
				if template.DefaultValue != nil && template.DefaultValue.Value != "" {
					defaultValue, _ = json.Marshal(template.DefaultValue.Value)
				}
				parameters = append(parameters, templateParameter{
					Name:            template.Name,
					Label:           template.Label,
					DisplaySettings: template.DisplaySettings,
					DefaultValue:    defaultValue,
				})
			}
			findings = append(findings, nonSensitiveSecretParameterFindings(p.ID, `Project "`+p.Name+`"`, "variable template", parameters)...)
		}
	}

	if len(findings) > 0 {
		checks.SortFindings(findings)

		return checks.NewOctopusCheckResultWithFindings(
			"The following template parameters appear to hold secrets, but aren't sensitive, so every value entered for "+
				"them is stored in plain text and isn't masked in task logs. Change each one's control type to Sensitive/password "+
				"box, then re-enter the values (note these may include false positives)",
			findings,
			o.Id(),
			"",
			checks.Warning,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No template parameters with secret names are stored in plain text",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// nonSensitiveSecretParameterFindings returns a finding for each free text parameter whose name or label suggests a
// secret. The default value is never included, only whether one is set.
func nonSensitiveSecretParameterFindings(ownerID string, owner string, kind string, parameters []templateParameter) []checks.OctopusCheckFinding {
	findings := []checks.OctopusCheckFinding{}

	for _, parameter := range parameters {
		controlType := parameter.DisplaySettings[controlTypeSetting]
		if !isTextControlType(controlType) {
			continue
		}

		if !secretVariableNamePattern.MatchString(parameter.Name) && !secretVariableNamePattern.MatchString(parameter.Label) {
			continue
		}

		if controlType == "" {
			controlType = "SingleLineText (the default)"
		}

		details := "Control type is " + controlType
		if hasPlainTextDefault(parameter.DefaultValue) {
			details += ", and it has a default value, which is stored in plain text"
		}

		findings = append(findings, checks.OctopusCheckFinding{
			SourceID:          ownerID,
			SourceDescription: owner + " " + kind + ` "` + parameter.Name + `"`,
			Type:              "non-sensitive-secret-parameter",
			Value:             parameter.Name,
			Details:           details,
		})
	}

	return findings
}

// isTextControlType reports whether a control type holds free text. A parameter with no control type is a single line
// of text.
func isTextControlType(controlType string) bool {
	if controlType == "" {
		return true
	}
	for _, textType := range textControlTypes {
		if strings.EqualFold(controlType, textType) {
			return true
		}
	}
	return false
}

// hasPlainTextDefault reports whether a default value is a non-empty string.
func hasPlainTextDefault(defaultValue json.RawMessage) bool {
	var value string
	return json.Unmarshal(defaultValue, &value) == nil && strings.TrimSpace(value) != ""
}
