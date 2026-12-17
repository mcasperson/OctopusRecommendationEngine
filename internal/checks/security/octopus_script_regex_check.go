package security

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintScriptRegex = "OctoLintScriptRegex"

// maxScriptMatchLength caps how much of a matching line is included in a finding.
const maxScriptMatchLength = 200

// OctopusScriptRegexCheck reports lines of inline scripts that match a user-supplied regular expression, such as one
// that finds scripts turning off TLS certificate checks, or running code downloaded over HTTP. The check only runs
// when the regular expression is set.
type OctopusScriptRegexCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusScriptRegexCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusScriptRegexCheck {
	return OctopusScriptRegexCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusScriptRegexCheck) Id() string {
	return OctoLintScriptRegex
}

func (o OctopusScriptRegexCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	if o.config == nil {
		return nil, errors.New("config is nil")
	}

	// The check only runs when a regular expression is supplied
	if strings.TrimSpace(o.config.ScriptRegex) == "" {
		return nil, nil
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	regex, err := regexp.Compile(o.config.ScriptRegex)
	if err != nil {
		return checks.NewOctopusCheckResultImpl(
			"The supplied regex "+o.config.ScriptRegex+" does not compile: "+err.Error(),
			o.Id(),
			"",
			checks.Error,
			checks.Security), nil
	}

	findings := threadsafe.NewSlice[checks.OctopusCheckFinding]()
	goroutineErrors := threadsafe.NewSlice[error]()

	recordError := func(message string, err error) {
		logging.VerboseError(message+" in check "+o.Id(), zap.Error(err))
		if !o.errorHandler.ShouldContinue(err) {
			goroutineErrors.Append(err)
		}
	}

	scanScript := func(location string, sourceID string, script string) {
		for _, finding := range scriptRegexFindings(regex, location, sourceID, script) {
			findings.Append(finding)
		}
	}

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	walkScripts(o.client, o.config, o.config.MaxScriptRegexProjects, g, scanScript, recordError)

	if err := g.Wait(); err != nil {
		return nil, err
	}

	// Treat the first error as the root cause
	if goroutineErrors.Length() > 0 {
		return o.errorHandler.HandleError(o.Id(), checks.Security, goroutineErrors.Values()[0])
	}

	if findings.Length() > 0 {
		allFindings := findings.Values()
		checks.SortFindings(allFindings)

		return checks.NewOctopusCheckResultWithFindings(
			"The following script lines match the regular expression "+o.config.ScriptRegex,
			allFindings,
			o.Id(),
			"",
			checks.Error,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No script lines match the regular expression "+o.config.ScriptRegex,
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// scriptRegexFindings returns a finding for each line of a script that matches the regular expression.
func scriptRegexFindings(regex *regexp.Regexp, location string, sourceID string, script string) []checks.OctopusCheckFinding {
	findings := []checks.OctopusCheckFinding{}

	for i, line := range strings.Split(strings.ReplaceAll(script, "\r\n", "\n"), "\n") {
		match := regex.FindString(line)
		if match == "" && !regex.MatchString(line) {
			continue
		}

		match = strings.TrimSpace(match)
		if len(match) > maxScriptMatchLength {
			match = match[:maxScriptMatchLength] + "..."
		}

		findings = append(findings, checks.OctopusCheckFinding{
			SourceID:          sourceID,
			SourceDescription: location,
			Type:              "script-regex-match",
			Value:             match,
			Lines:             []int{i + 1},
		})
	}

	return findings
}
