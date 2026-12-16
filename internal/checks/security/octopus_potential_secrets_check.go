package security

import (
	"errors"
	"strings"
	"sync"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	blconfig "github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/hayageek/threadsafe"
	"go.uber.org/zap"
)

const OctoLintPotentialSecrets = "OctoLintPotentialSecrets"

// PotentialSecretsSeverity is the severity reported when suspected secrets are found. It is well above checks.Error
// so that exposed secrets rank above every other finding.
const PotentialSecretsSeverity = 100

// secretNamedVariableRegex matches a "Name = Value" fragment when the name contains a word that suggests a
// credential, and captures the value. The value must be 8 to 250 characters with no whitespace, and must run to
// the end of the fragment, so multi-line values and values containing spaces are not matched. The scanner
// only evaluates the regex when the fragment contains one of the rule's Keywords, so any new name pattern
// needs a matching keyword.
const secretNamedVariableRegex = `(?i)^[^\r\n]*?(?:secret|token|passw(?:or)?d|pwd|api[ _.-]?key|access[ _.-]?key|private[ _.-]?key|cred(?:s|ential)?)[^\r\n]*? = (\S{8,250})$`

// secretNamedVariableRule catches variables whose name says they hold a credential, e.g. "Secret" or "Db.Password",
// when the value looks random enough to be one. The default betterleaks rules miss many of these: the generic
// API key rule only accepts values made of word characters, dots, equals signs and hyphens, so a password such
// as "abc123@xyz" under a name like "Secret" goes unreported.
//
// The rule relies on variables being scanned as a single "Name = Value" fragment (see scanVariable), so it is
// only added to the scanner used for variables, not the one used for deployment logs.
var secretNamedVariableRule = blconfig.Rule{
	ID:          "octopus-secret-named-variable",
	Description: "An Octopus variable whose name suggests it holds a credential has a value that looks like a secret.",
	Regex:       secretNamedVariableRegex,
	Keywords: []string{
		"secret", "token", "passw", "pwd", "apikey", "api_key", "api-key", "api.key", "api key",
		"accesskey", "access_key", "access-key", "access.key", "access key",
		"privatekey", "private_key", "private-key", "private.key", "private key", "cred",
	},
	Specificity: -90,
	Confidence:  "low",
	// Returning true discards the candidate
	FilterExpr: `
entropy(finding["secret"]) < 3.0
|| containsAny(finding["secret"], ["#{"])
|| matchesAny(finding["secret"], [
	"^\\*+$",
	"(?i)^https?://[^@\\s]*$",
	"(?i)^(?:true|false|null|none|changeme|password|secret|placeholder|example|redacted)$"
])
|| matchesAny(finding["match"], [
	"(?i)^[^=]*(?:name|user|login|email|account|id|url|uri|path|file|type|version|expiry|expiration|header|endpoint|length|ttl|timeout)\\s*=\\s"
])`,
}

var (
	secretScannerOnce sync.Once
	logSecretScanner  *scan.Scanner
	varSecretScanner  *scan.Scanner
	secretScannerErr  error
)

// getSecretScanners builds the betterleaks scanners: one with the default rules for deployment logs, and one with
// the default rules plus secretNamedVariableRule for variables. Building a scanner compiles hundreds of rules,
// so it is done once and shared: betterleaks scanners are safe for concurrent use. The scanners only match
// text locally; they never send candidate secrets to a provider to validate them.
func getSecretScanners() (logScanner *scan.Scanner, variableScanner *scan.Scanner, err error) {
	secretScannerOnce.Do(func() {
		logCfg, err := blconfig.Default()
		if err != nil {
			secretScannerErr = err
			return
		}
		logSecretScanner, err = scan.New(logCfg)
		if err != nil {
			secretScannerErr = err
			return
		}

		varCfg, err := blconfig.Default()
		if err != nil {
			secretScannerErr = err
			return
		}
		varCfg.Rules = append(varCfg.Rules, secretNamedVariableRule)
		varSecretScanner, secretScannerErr = scan.New(varCfg)
	})

	return logSecretScanner, varSecretScanner, secretScannerErr
}

// OctopusPotentialSecretsCheck scans project variables, library variable sets, tenant variables and deployment logs
// for values that look like secrets. Sensitive variables are skipped, because Octopus never returns their values.
// Anything found is in plain text, visible to anyone who can view the variable or the deployment.
type OctopusPotentialSecretsCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusPotentialSecretsCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusPotentialSecretsCheck {
	return OctopusPotentialSecretsCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusPotentialSecretsCheck) Id() string {
	return OctoLintPotentialSecrets
}

func (o OctopusPotentialSecretsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	logScanner, variableScanner, err := getSecretScanners()
	if err != nil {
		logging.VerboseError("Failed to create the secret scanner in check "+o.Id(), zap.Error(err))
		return nil, err
	}

	findings := threadsafe.NewSlice[checks.OctopusCheckFinding]()

	findingsAdder := func(scanner *scan.Scanner) func(string, string, string) {
		return func(location string, sourceID string, content string) {
			for _, f := range scanForSecrets(scanner, location, content, o.config.PrintPotentialSecrets) {
				f.SourceID = sourceID
				findings.Append(f)
			}
		}
	}
	addVariableFindings := findingsAdder(variableScanner)
	addLogFindings := findingsAdder(logScanner)

	walker := spaceTextWalker{
		client:       o.client,
		errorHandler: o.errorHandler,
		config:       o.config,
		checkID:      o.Id(),
		limits: spaceTextLimits{
			maxProjects:       o.config.MaxPotentialSecretsProjects,
			maxTenants:        o.config.MaxPotentialSecretsTenants,
			maxDeploymentLogs: o.config.MaxPotentialSecretsDeploymentLogs,
		},
	}

	err = walker.walk(concurrency, spaceTextVisitor{
		// Scanning "name = value" rather than the bare value lets rules that rely on a key name (e.g. "api_key")
		// match, which they can't when they only see the value.
		variable: func(location string, sourceID string, name string, value string) {
			addVariableFindings(location, sourceID, name+" = "+value)
		},
		log: addLogFindings,
	})

	if err != nil {
		logging.VerboseError("Failed to scan for secrets in check "+o.Id(), zap.Error(err))
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	if findings.Length() > 0 {
		allFindings := findings.Values()
		checks.SortFindings(allFindings)

		return checks.NewOctopusCheckResultWithFindings(
			"The following values look like secrets stored in plain text. Move secrets into sensitive variables, "+
				"and rotate any secret that has been exposed (note these may include false positives)",
			allFindings,
			o.Id(),
			"",
			PotentialSecretsSeverity,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No values that look like secrets were found in variables or deployment logs",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// scanForSecrets returns one finding per secret found in content, identifying where the secret is and which rule
// matched it. Findings only include the secret itself when printValues is true, because the report may be shared
// or saved to a file.
func scanForSecrets(scanner *scan.Scanner, location string, content string, printValues bool) []checks.OctopusCheckFinding {
	findings := []checks.OctopusCheckFinding{}
	seen := map[string]bool{}
	multiLine := strings.Contains(content, "\n")

	for _, match := range scanner.ScanString(content) {
		finding := checks.OctopusCheckFinding{
			SourceDescription: location,
			Type:              match.RuleID,
		}
		if match.Location.StartLine > 0 && multiLine {
			finding.Lines = []int{match.Location.StartLine}
		}
		if printValues {
			finding.Value = match.Match.Value
			if finding.Value == "" {
				finding.Value = match.Match.Full
			}
		}

		// The same secret can match more than once, e.g. after decoding
		key := finding.String()
		if !seen[key] {
			seen[key] = true
			findings = append(findings, finding)
		}
	}

	return findings
}
