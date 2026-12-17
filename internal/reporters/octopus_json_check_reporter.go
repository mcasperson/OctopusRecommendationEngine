package reporters

import (
	"encoding/json"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

// OctopusJsonCheckReport is the JSON document produced by the OctopusJsonCheckReporter.
type OctopusJsonCheckReport struct {
	Results []OctopusJsonCheckResult `json:"results"`
	// Message explains an empty report, including how to include warnings when the minimum severity hides them.
	Message string `json:"message,omitempty"`
}

// OctopusJsonCheckResult describes a single check result within the JSON document.
type OctopusJsonCheckResult struct {
	Code string `json:"code"`
	// Description is the result's summary. Checks that find several problems, such as suspected secrets, list
	// them in Findings rather than in the description.
	Description string `json:"description"`
	// Findings lists the individual problems found, with separate fields for where each was found, what was
	// found, and, if requested, the value itself.
	Findings []checks.OctopusCheckFinding `json:"findings,omitempty"`
	Link     string                       `json:"link"`
	Severity int                          `json:"severity"`
	Category string                       `json:"category"`
}

// OctopusJsonCheckReporter prints the lint reports as a JSON document to std out.
type OctopusJsonCheckReporter struct {
	minSeverity int
}

func NewOctopusJsonCheckReporter(minSeverity int) OctopusJsonCheckReporter {
	return OctopusJsonCheckReporter{minSeverity: minSeverity}
}

func (o OctopusJsonCheckReporter) Generate(results []checks.OctopusCheckResult) (string, error) {
	report := OctopusJsonCheckReport{Results: []OctopusJsonCheckResult{}}

	for _, r := range results {
		if r.Severity() >= o.minSeverity {
			report.Results = append(report.Results, OctopusJsonCheckResult{
				Code:        r.Code(),
				Description: r.Summary(),
				Findings:    r.Findings(),
				Link:        r.Link(),
				Severity:    r.Severity(),
				Category:    r.Category(),
			})
		}
	}

	if len(report.Results) == 0 && len(results) != 0 {
		report.Message = noIssuesMessage(results, o.minSeverity)
	}

	output, err := json.MarshalIndent(report, "", "  ")

	if err != nil {
		return "", err
	}

	return string(output), nil
}
