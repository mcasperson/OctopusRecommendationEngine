package security

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/core"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/libraryvariablesets"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/tasks"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/tenants"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/variables"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/client_wrapper"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	blconfig "github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/hayageek/threadsafe"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintPotentialSecrets = "OctoLintPotentialSecrets"

// maxTaskLogBytes caps how much of a single deployment log is downloaded and scanned, so one very large log
// can't exhaust memory.
const maxTaskLogBytes = 20 * 1024 * 1024

// pageSize is the number of library variable sets or tasks requested per API call.
const pageSize = 100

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
		zap.L().Error("Failed to create the secret scanner in check "+o.Id(), zap.Error(err))
		return nil, err
	}

	findings := threadsafe.NewSlice[string]()
	goroutineErrors := threadsafe.NewSlice[error]()

	// Record an API error. Errors the handler says are safe to ignore (e.g. permissions) are logged and skipped.
	recordError := func(message string, err error) {
		zap.L().Error(message+" in check "+o.Id(), zap.Error(err))
		if !o.errorHandler.ShouldContinue(err) {
			goroutineErrors.Append(err)
		}
	}

	findingsAdder := func(scanner *scan.Scanner) func(string, string) {
		return func(location string, content string) {
			for _, f := range scanForSecrets(scanner, location, content, o.config.PrintPotentialSecrets) {
				findings.Append(f)
			}
		}
	}
	addVariableFindings := findingsAdder(variableScanner)
	addLogFindings := findingsAdder(logScanner)

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	o.scanProjectVariables(g, addVariableFindings, recordError)
	o.scanLibraryVariableSets(g, addVariableFindings, recordError)
	o.scanTenantVariables(g, addVariableFindings, recordError)
	o.scanDeploymentLogs(g, addLogFindings, recordError)

	if err := g.Wait(); err != nil {
		zap.L().Error("Failed to scan for secrets in check "+o.Id(), zap.Error(err))
		return nil, err
	}

	// Treat the first error as the root cause
	if goroutineErrors.Length() > 0 {
		return o.errorHandler.HandleError(o.Id(), checks.Security, goroutineErrors.Values()[0])
	}

	if findings.Length() > 0 {
		messages := findings.Values()
		sort.Strings(messages)

		return checks.NewOctopusCheckResultImpl(
			"The following values look like secrets stored in plain text. Move secrets into sensitive variables, "+
				"and rotate any secret that has been exposed (note these may include false positives):\n"+strings.Join(messages, "\n"),
			o.Id(),
			"",
			checks.Warning,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No values that look like secrets were found in variables or deployment logs",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

func (o OctopusPotentialSecretsCheck) scanProjectVariables(g *errgroup.Group, addFindings func(string, string), recordError func(string, error)) {
	projects, err := client_wrapper.GetProjectsWithFilter(
		o.client,
		o.client.GetSpaceID(),
		o.config.ExcludeProjectsExcept,
		o.config.ExcludeProjects,
		o.config.MaxPotentialSecretsProjects)

	if err != nil {
		recordError("Failed to get projects", err)
		return
	}

	for _, p := range projects {
		g.Go(func() error {
			variableSet, err := o.client.Variables.GetAll(p.ID)
			if err != nil {
				recordError("Failed to get variables for project "+p.Name, err)
				return nil
			}

			for _, v := range variableSet.Variables {
				o.scanVariable(addFindings, "Project \""+p.Name+"\" variable", v)
			}

			return nil
		})
	}
}

func (o OctopusPotentialSecretsCheck) scanLibraryVariableSets(g *errgroup.Group, addFindings func(string, string), recordError func(string, error)) {
	for skip := 0; ; skip += pageSize {
		page, err := libraryvariablesets.Get(o.client, o.client.GetSpaceID(), variables.LibraryVariablesQuery{
			ContentType: "Variables",
			Skip:        skip,
			Take:        pageSize,
		})

		if err != nil {
			recordError("Failed to get library variable sets", err)
			return
		}

		for _, lvs := range page.Items {
			g.Go(func() error {
				variableSet, err := o.client.Variables.GetAll(lvs.ID)
				if err != nil {
					recordError("Failed to get variables for library variable set "+lvs.Name, err)
					return nil
				}

				for _, v := range variableSet.Variables {
					o.scanVariable(addFindings, "Library variable set \""+lvs.Name+"\" variable", v)
				}

				return nil
			})
		}

		if len(page.Items) < pageSize {
			return
		}
	}
}

func (o OctopusPotentialSecretsCheck) scanVariable(addFindings func(string, string), location string, v *variables.Variable) {
	// Octopus never returns the value of a sensitive variable
	if v.IsSensitive || strings.TrimSpace(v.Value) == "" {
		return
	}

	// Scanning "name = value" rather than the bare value lets rules that rely on a key name (e.g. "api_key")
	// match, which they can't when they only see the value.
	addFindings(location+" \""+v.Name+"\"", v.Name+" = "+v.Value)
}

func (o OctopusPotentialSecretsCheck) scanTenantVariables(g *errgroup.Group, addFindings func(string, string), recordError func(string, error)) {
	allTenants, err := client_wrapper.GetTenants(o.config.MaxPotentialSecretsTenants, o.client, o.client.GetSpaceID())

	if err != nil {
		recordError("Failed to get tenants", err)
		return
	}

	scanValue := func(location string, name string, value core.PropertyValue) {
		if value.IsSensitive || strings.TrimSpace(value.Value) == "" {
			return
		}
		addFindings(location, name+" = "+value.Value)
	}

	for _, t := range allTenants {
		g.Go(func() error {
			commonVariables, err := tenants.GetCommonVariables(o.client, variables.GetTenantCommonVariablesQuery{
				TenantID: t.ID,
				SpaceID:  o.client.GetSpaceID(),
			})
			if err != nil {
				recordError("Failed to get common variables for tenant "+t.Name, err)
				return nil
			}

			for _, v := range commonVariables.Variables {
				scanValue(
					"Tenant \""+t.Name+"\" library variable set \""+v.LibraryVariableSetName+"\" variable \""+v.Template.Name+"\"",
					v.Template.Name,
					v.Value)
			}

			projectVariables, err := tenants.GetProjectVariables(o.client, variables.GetTenantProjectVariablesQuery{
				TenantID: t.ID,
				SpaceID:  o.client.GetSpaceID(),
			})
			if err != nil {
				recordError("Failed to get project variables for tenant "+t.Name, err)
				return nil
			}

			for _, v := range projectVariables.Variables {
				scanValue(
					"Tenant \""+t.Name+"\" project \""+v.ProjectName+"\" variable \""+v.Template.Name+"\"",
					v.Template.Name,
					v.Value)
			}

			return nil
		})
	}
}

// scanDeploymentLogs scans the raw logs of the most recent deployments. Octopus masks the values of sensitive
// variables in logs, so a secret found here was printed by a script or tool, or never stored as a sensitive variable.
func (o OctopusPotentialSecretsCheck) scanDeploymentLogs(g *errgroup.Group, addFindings func(string, string), recordError func(string, error)) {
	limit := o.config.MaxPotentialSecretsDeploymentLogs

	for skip := 0; limit == 0 || skip < limit; skip += pageSize {
		take := pageSize
		if limit != 0 {
			take = min(pageSize, limit-skip)
		}

		// The tasks endpoint is not space scoped, so without the Spaces filter it returns tasks from every space
		page, err := o.client.Tasks.Get(tasks.TasksQuery{
			Name:   "Deploy",
			Spaces: []string{o.client.GetSpaceID()},
			Skip:   skip,
			Take:   take,
		})

		if err != nil {
			recordError("Failed to get deployment tasks", err)
			return
		}

		for _, task := range page.Items {
			g.Go(func() error {
				log, err := o.getRawTaskLog(task)
				if err != nil {
					recordError("Failed to get the log for task "+task.GetID(), err)
					return nil
				}

				addFindings("Deployment log for "+task.GetID()+" ("+task.Description+")", log)
				return nil
			})
		}

		if len(page.Items) < take {
			return
		}
	}
}

func (o OctopusPotentialSecretsCheck) getRawTaskLog(task *tasks.Task) (string, error) {
	rawLink, ok := task.GetLinks()["Raw"]
	if !ok || rawLink == "" {
		rawLink = "/api/" + o.client.GetSpaceID() + "/tasks/" + task.GetID() + "/raw"
	}

	req, err := http.NewRequest(http.MethodGet, rawLink, nil)
	if err != nil {
		return "", err
	}

	resp, err := o.client.HttpSession().DoRawRequest(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected status %d when getting the log for task %s", resp.StatusCode, task.GetID())
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTaskLogBytes))
	if err != nil {
		return "", err
	}

	return string(body), nil
}

// scanForSecrets returns one message per secret found in content. Messages identify where the secret is and which
// rule matched it. They only include the secret itself when printValues is true, because the report may be shared
// or saved to a file.
func scanForSecrets(scanner *scan.Scanner, location string, content string, printValues bool) []string {
	messages := []string{}
	seen := map[string]bool{}

	for _, finding := range scanner.ScanString(content) {
		message := location + ": " + finding.RuleID
		if finding.Location.StartLine > 0 && strings.Contains(content, "\n") {
			message += fmt.Sprintf(" (line %d)", finding.Location.StartLine)
		}
		if printValues {
			value := finding.Match.Value
			if value == "" {
				value = finding.Match.Full
			}
			// Quoting keeps each finding on one line, even if the value contains line breaks
			message += " " + strconv.Quote(value)
		}

		// The same secret can match more than once, e.g. after decoding
		if !seen[message] {
			seen[message] = true
			messages = append(messages, message)
		}
	}

	return messages
}
