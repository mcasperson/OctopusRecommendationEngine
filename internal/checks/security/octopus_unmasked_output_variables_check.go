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

const OctoLintUnmaskedSecretOutputVariables = "OctoLintUnmaskedSecretOutputVariables"

// setOutputVariablePattern matches a call that sets an output variable, and captures the variable name when it is a
// quoted string. The forms are (see https://octopus.com/docs/projects/variables/output-variables):
//
//	PowerShell: Set-OctopusVariable -name "Password" -value $value -sensitive
//	Bash:       set_octopusvariable "Password" "$value" -sensitive
//	Python:     set_octopusvariable("Password", value, True)
//	C#:         SetVariable("Password", value, true);
var setOutputVariablePattern = regexp.MustCompile(
	`(?i:\bSet-OctopusVariable\b(?:\s+-name)?|\bset_octopusvariable\b)\s*\(?\s*["']([^"']+)["']` +
		`|\bSetVariable\s*\(\s*["']([^"']+)["']`)

// sensitiveFlagPattern matches the flag that marks an output variable as sensitive: -sensitive in PowerShell and Bash,
// and a third argument of true in Python and C#.
var sensitiveFlagPattern = regexp.MustCompile(`(?i)-sensitive\b|,\s*true\s*\)|\bsensitive\s*=\s*true\b`)

// disabledSensitiveFlagPattern matches a PowerShell sensitive switch that is explicitly turned off.
var disabledSensitiveFlagPattern = regexp.MustCompile(`(?i)-sensitive:\s*\$false\b`)

// secretVariableNamePattern matches output variable names that suggest the value is a secret.
var secretVariableNamePattern = regexp.MustCompile(
	`(?i)password|passwd|secret|token|api[-_.]?key|private[-_.]?key|access[-_.]?key|credential|connection[-_.]?string`)

// OctopusUnmaskedOutputVariablesCheck reports scripts that set an output variable whose name suggests a secret without
// marking it sensitive. Octopus only masks an output variable in task logs, and stores it as a secret, when the script
// marks it sensitive (see ScriptOutputFilter in the Octopus Server source). Otherwise its value is stored in plain text
// with the deployment, and is printed unmasked whenever a later step logs it.
type OctopusUnmaskedOutputVariablesCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusUnmaskedOutputVariablesCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusUnmaskedOutputVariablesCheck {
	return OctopusUnmaskedOutputVariablesCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusUnmaskedOutputVariablesCheck) Id() string {
	return OctoLintUnmaskedSecretOutputVariables
}

func (o OctopusUnmaskedOutputVariablesCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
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

	findings := threadsafe.NewSlice[checks.OctopusCheckFinding]()
	goroutineErrors := threadsafe.NewSlice[error]()

	recordError := func(message string, err error) {
		logging.VerboseError(message+" in check "+o.Id(), zap.Error(err))
		if !o.errorHandler.ShouldContinue(err) {
			goroutineErrors.Append(err)
		}
	}

	scanScript := func(location string, sourceID string, script string) {
		for _, finding := range unmaskedOutputVariableFindings(location, sourceID, script) {
			findings.Append(finding)
		}
	}

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	walkScripts(o.client, o.config, o.config.MaxUnmaskedSecretOutputVariablesProjects, g, scanScript, recordError)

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
			"The following scripts set output variables that appear to hold secrets without marking them sensitive, so "+
				"their values are stored in plain text and aren't masked in task logs. Mark each one sensitive, and rotate any "+
				"secret that may have been exposed (note these may include false positives)",
			allFindings,
			o.Id(),
			"",
			checks.Error,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No scripts set output variables that appear to hold secrets without marking them sensitive",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// unmaskedOutputVariableFindings returns a finding for each output variable a script sets without marking it
// sensitive, when the variable's name suggests a secret. Lines continued with a PowerShell backtick or a Bash
// backslash are joined, so a flag on a continuation line is found.
func unmaskedOutputVariableFindings(location string, sourceID string, script string) []checks.OctopusCheckFinding {
	findings := []checks.OctopusCheckFinding{}

	lines := strings.Split(strings.ReplaceAll(script, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		start := i + 1
		statement := lines[i]
		for continues(statement) && i+1 < len(lines) {
			i++
			statement = strings.TrimRight(statement, " \t")
			statement = statement[:len(statement)-1] + " " + lines[i]
		}

		for _, match := range setOutputVariablePattern.FindAllStringSubmatch(statement, -1) {
			name := match[1]
			if name == "" {
				name = match[2]
			}

			if !secretVariableNamePattern.MatchString(name) || isSensitive(statement) {
				continue
			}

			findings = append(findings, checks.OctopusCheckFinding{
				SourceID:          sourceID,
				SourceDescription: location,
				Type:              "unmasked-secret-output-variable",
				Value:             name,
				Lines:             []int{start},
				Details:           "Set without marking it sensitive",
			})
		}
	}

	return findings
}

// continues reports whether a line is continued on the next one, with a PowerShell backtick or a Bash backslash.
func continues(line string) bool {
	trimmed := strings.TrimRight(line, " \t")
	return strings.HasSuffix(trimmed, "`") || strings.HasSuffix(trimmed, "\\")
}

// isSensitive reports whether a statement marks the output variable it sets as sensitive.
func isSensitive(statement string) bool {
	return sensitiveFlagPattern.MatchString(statement) && !disabledSensitiveFlagPattern.MatchString(statement)
}
