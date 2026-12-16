package reporters

import (
	"encoding/json"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

// OctopusJsonCheckReport is the JSON document produced by the OctopusJsonCheckReporter.
type OctopusJsonCheckReport struct {
	Results []OctopusJsonCheckResult `json:"results"`
}

// OctopusJsonCheckResult describes a single check result within the JSON document.
type OctopusJsonCheckResult struct {
	Code        string `json:"code"`
	Description string `json:"description"`
	Link        string `json:"link"`
	Severity    int    `json:"severity"`
	Category    string `json:"category"`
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
				Description: r.Description(),
				Link:        r.Link(),
				Severity:    r.Severity(),
				Category:    r.Category(),
			})
		}
	}

	output, err := json.MarshalIndent(report, "", "  ")

	if err != nil {
		return "", err
	}

	return string(output), nil
}
