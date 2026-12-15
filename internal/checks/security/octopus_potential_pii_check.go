package security

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/hayageek/threadsafe"
	"github.com/hoophq/alcatraz"
	"github.com/hoophq/alcatraz/entities"
	"go.uber.org/zap"
)

const OctoLintPotentialPII = "OctoLintPotentialPII"

// maxPIIExamples is how many line numbers, or values when printing them, are listed for each type of PII found
// in one place. A deployment log can contain the same email address on hundreds of lines.
const maxPIIExamples = 5

// piiTypeMinimumScores raises the minimum score for PII types that are noisy in Octopus data. Deployment logs and
// variables are full of 10 digit numbers, such as Unix timestamps, that score 0.5 as phone numbers. A phone
// number preceded by a word like "phone" or "mobile" scores 0.85, so requiring more than 0.5 keeps labelled
// numbers and drops bare ones.
var piiTypeMinimumScores = map[string]float64{
	entities.PhoneNumber: 0.6,
}

var (
	piiEngineOnce sync.Once
	piiEngine     *alcatraz.Engine
)

// getPIIEngine builds the alcatraz engine with its built-in English recognizers. Building it compiles every
// recognizer's regular expressions, so it is done once and shared: the engine is safe for concurrent use. Detection
// is pattern based and runs in process; nothing is sent over the network.
func getPIIEngine() *alcatraz.Engine {
	piiEngineOnce.Do(func() {
		piiEngine = alcatraz.NewEngine()
	})
	return piiEngine
}

// piiScanner finds PII with alcatraz, applying the check's score thresholds and ignored types.
type piiScanner struct {
	engine      *alcatraz.Engine
	options     alcatraz.Options
	minScore    float64
	printValues bool
}

// newPIIScanner returns a scanner that reports PII scoring at least minScore, except for the ignoredTypes.
func newPIIScanner(minScore float64, ignoredTypes []string, printValues bool) piiScanner {
	engine := getPIIEngine()

	ignored := map[string]bool{}
	for _, t := range ignoredTypes {
		ignored[strings.ToUpper(strings.TrimSpace(t))] = true
	}

	// Only running the wanted recognizers is faster than filtering their results afterwards
	wanted := []string{}
	for _, t := range engine.SupportedEntities("en") {
		if !ignored[t] {
			wanted = append(wanted, t)
		}
	}

	return piiScanner{
		engine:      engine,
		options:     alcatraz.Options{Entities: wanted, Threshold: &minScore},
		minScore:    minScore,
		printValues: printValues,
	}
}

// piiMatch is one piece of PII found in some text.
type piiMatch struct {
	entityType string
	value      string
	// line is the 1-based line the match starts on
	line int
}

// find returns the PII in text, ignoring anything that starts before offset.
func (s piiScanner) find(text string, offset int, fromLog bool) []piiMatch {
	if len(s.options.Entities) == 0 {
		return nil
	}

	matches := []piiMatch{}
	var lineStarts []int
	for _, r := range s.engine.Analyze(text, s.options) {
		if r.Start < offset {
			continue
		}
		if r.Score < max(s.minScore, piiTypeMinimumScores[r.EntityType]) {
			continue
		}
		// Logs are full of 9 digit numbers, such as byte counts, that pass the SSN checks. Only report SSNs
		// written with separators there, e.g. 078-05-1120.
		if fromLog && r.EntityType == entities.USSSN && !strings.ContainsAny(r.Text, "- ") {
			continue
		}

		matches = append(matches, piiMatch{
			entityType: r.EntityType,
			value:      r.Text,
			line:       lineNumber(text, &lineStarts, r.Start),
		})
	}

	return matches
}

// lineNumber returns the 1-based line containing the byte at offset. The offsets of the line starts are calculated
// on first use and cached in lineStarts, so a log with many matches is only read once.
func lineNumber(text string, lineStarts *[]int, offset int) int {
	if *lineStarts == nil {
		*lineStarts = []int{0}
		for i := 0; i < len(text); i++ {
			if text[i] == '\n' {
				*lineStarts = append(*lineStarts, i+1)
			}
		}
	}

	// The number of line starts at or before offset is the line number
	return sort.Search(len(*lineStarts), func(i int) bool { return (*lineStarts)[i] > offset })
}

// scanVariable returns one message per type of PII found in a variable's value. The name is scanned too, as
// "Name = Value", because a name such as "Customer.Email" raises the score of the value, but PII in the name
// itself is not reported.
func (s piiScanner) scanVariable(location string, name string, value string) []string {
	prefix := name + " = "
	return s.messages(location, s.find(prefix+value, len(prefix), false), false)
}

// scanLog returns one message per type of PII found in a log, with the lines it was found on.
func (s piiScanner) scanLog(location string, content string) []string {
	return s.messages(location, s.find(content, 0, true), true)
}

// messages groups matches by PII type, one message per type. Messages only include the values when printValues
// is set, because the report may be shared or saved to a file.
func (s piiScanner) messages(location string, matches []piiMatch, withLines bool) []string {
	byType := map[string][]piiMatch{}
	types := []string{}
	for _, m := range matches {
		if _, ok := byType[m.entityType]; !ok {
			types = append(types, m.entityType)
		}
		byType[m.entityType] = append(byType[m.entityType], m)
	}
	sort.Strings(types)

	messages := []string{}
	for _, t := range types {
		message := location + ": " + t

		if withLines {
			lines := []int{}
			seen := map[int]bool{}
			for _, m := range byType[t] {
				if !seen[m.line] {
					seen[m.line] = true
					lines = append(lines, m.line)
				}
			}
			message += " (" + describeExamples(lines, "line", func(l int) string { return strconv.Itoa(l) }) + ")"
		}

		if s.printValues {
			values := []string{}
			seen := map[string]bool{}
			for _, m := range byType[t] {
				if !seen[m.value] {
					seen[m.value] = true
					values = append(values, m.value)
				}
			}
			// Quoting keeps each finding on one line, even if a value contains line breaks
			message += " " + describeExamples(values, "", strconv.Quote)
		}

		messages = append(messages, message)
	}

	return messages
}

// describeExamples lists up to maxPIIExamples items, e.g. "lines 3, 7 and 12 more". noun is pluralized with an
// "s" when there is more than one item; an empty noun is omitted.
func describeExamples[T any](items []T, noun string, format func(T) string) string {
	shown := []string{}
	for _, item := range items[:min(len(items), maxPIIExamples)] {
		shown = append(shown, format(item))
	}

	result := strings.Join(shown, ", ")
	if noun != "" {
		if len(items) > 1 {
			noun += "s"
		}
		result = noun + " " + result
	}
	if len(items) > maxPIIExamples {
		result += fmt.Sprintf(" and %d more", len(items)-maxPIIExamples)
	}

	return result
}

// OctopusPotentialPIICheck scans project variables, library variable sets, tenant variables and deployment logs
// for personally identifiable information, such as email addresses, phone numbers, credit card numbers and
// national identity numbers. Detection uses alcatraz (https://github.com/hoophq/alcatraz). Sensitive variables
// are skipped, because Octopus never returns their values.
type OctopusPotentialPIICheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusPotentialPIICheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusPotentialPIICheck {
	return OctopusPotentialPIICheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusPotentialPIICheck) Id() string {
	return OctoLintPotentialPII
}

func (o OctopusPotentialPIICheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	scanner := newPIIScanner(
		o.config.PotentialPIIMinScore,
		strings.Split(o.config.PotentialPIIIgnoreTypes, ","),
		o.config.PrintPotentialPII)

	findings := threadsafe.NewSlice[string]()
	appendAll := func(messages []string) {
		for _, m := range messages {
			findings.Append(m)
		}
	}

	walker := spaceTextWalker{
		client:       o.client,
		errorHandler: o.errorHandler,
		config:       o.config,
		checkID:      o.Id(),
		limits: spaceTextLimits{
			maxProjects:       o.config.MaxPotentialPIIProjects,
			maxTenants:        o.config.MaxPotentialPIITenants,
			maxDeploymentLogs: o.config.MaxPotentialPIIDeploymentLogs,
		},
	}

	err := walker.walk(concurrency, spaceTextVisitor{
		variable: func(location string, name string, value string) {
			appendAll(scanner.scanVariable(location, name, value))
		},
		log: func(location string, content string) {
			appendAll(scanner.scanLog(location, content))
		},
	})

	if err != nil {
		zap.L().Error("Failed to scan for PII in check "+o.Id(), zap.Error(err))
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	if findings.Length() > 0 {
		messages := findings.Values()
		sort.Strings(messages)

		return checks.NewOctopusCheckResultImpl(
			"The following variables and deployment logs appear to contain personally identifiable information (PII). "+
				"Anyone who can view them can read it. Remove it, or move it into sensitive variables "+
				"(note these may include false positives):\n"+strings.Join(messages, "\n"),
			o.Id(),
			"",
			checks.Warning,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No personally identifiable information was found in variables or deployment logs",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}
