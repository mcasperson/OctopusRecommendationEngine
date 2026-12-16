package checks

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	Error      int = 20
	Warning        = 15
	Info           = 10
	Permission     = 5
	Ok             = 0
)

const (
	Organization string = "Organization"
	Naming       string = "Naming"
	Security            = "Security"
	Performance         = "Performance"
	Optimization        = "Optimization"
	GeneralError        = "GeneralError"
)

// OctopusCheckResult describes the result of an OctopusCheck
type OctopusCheckResult interface {
	// Description is the full text of the result: the summary, followed by one line per finding.
	Description() string
	// Summary is the result's heading, without the findings. It is the same as Description for results with no
	// findings.
	Summary() string
	// Findings lists the individual problems found, for results that report them separately. It is empty for
	// results that describe everything in their summary.
	Findings() []OctopusCheckFinding
	Code() string
	Link() string
	Severity() int
	Category() string
}

// OctopusCheckFinding is one problem found by a check, such as a suspected secret in a deployment log.
type OctopusCheckFinding struct {
	// SourceID is the ID of the Octopus resource the problem was found in, e.g. "Deployments-123" for a deployment
	// log, or "Projects-1" for a project variable.
	SourceID string `json:"sourceId,omitempty"`
	// SourceDescription describes where the problem was found, e.g. `Project "Web" variable "Db.Password"` or
	// "Deployment log for ServerTasks-1 (Deploy Web release 1.0.0 to Dev)".
	SourceDescription string `json:"sourceDescription"`
	// DestinationID is the ID of a second Octopus resource the problem relates the source to, e.g. the project
	// that a duplicated variable is also defined in. It is empty for findings that involve a single resource.
	DestinationID string `json:"destinationId,omitempty"`
	// DestinationDescription describes the second resource, e.g. `Orders/MONGO_DB_HOSTNAME`.
	DestinationDescription string `json:"destinationDescription,omitempty"`
	// Type is what was found, e.g. "aws-access-token" or "EMAIL_ADDRESS".
	Type string `json:"type"`
	// Lines are all the 1-based lines of the source the problem was found on. It is empty for single line
	// sources, such as variable values.
	Lines []int `json:"lines,omitempty"`
	// Value is the problem value itself, e.g. an invalid target role, or a suspected secret. Checks that find
	// sensitive values only set it when the user has asked for values to be included in the report.
	Value string `json:"value,omitempty"`
	// Details explains this particular finding when the type and value aren't enough, e.g. why a setting is
	// insecure, or how long a deployment was queued.
	Details string `json:"details,omitempty"`
}

// maxTextLines is how many line numbers String lists before summarizing the rest, e.g. "lines 1, 2, 3, 4, 5 and
// 300 more". A deployment log can contain the same email address on hundreds of lines, which would make the plain
// text report unreadable. Findings always hold every line, so the JSON report lists them all.
const maxTextLines = 5

// String formats the finding as one line of text, e.g.
// `Deployment log for ServerTasks-1 (Deploy Web): aws-access-token (lines 12, 40 and 3 more) "AKIA..."`.
func (f OctopusCheckFinding) String() string {
	text := f.SourceDescription + ": " + f.Type

	if len(f.Lines) != 0 {
		shown := f.Lines[:min(len(f.Lines), maxTextLines)]
		lines := make([]string, len(shown))
		for i, l := range shown {
			lines[i] = strconv.Itoa(l)
		}

		noun := "line"
		if len(f.Lines) > 1 {
			noun = "lines"
		}

		text += " (" + noun + " " + strings.Join(lines, ", ")
		if len(f.Lines) > len(shown) {
			text += fmt.Sprintf(" and %d more", len(f.Lines)-len(shown))
		}
		text += ")"
	}

	if f.DestinationDescription != "" {
		text += " -> " + f.DestinationDescription
	}

	if f.Value != "" {
		// Quoting keeps each finding on one line, even if the value contains line breaks
		text += " " + strconv.Quote(f.Value)
	}

	if f.Details != "" {
		text += " - " + f.Details
	}

	return text
}

type OctopusCheckResultImpl struct {
	summary  string
	findings []OctopusCheckFinding
	code     string
	link     string
	severity int
	category string
}

func NewOctopusCheckResultImpl(description string, code string, link string, severity int, category string) OctopusCheckResultImpl {
	return OctopusCheckResultImpl{
		summary:  description,
		code:     code,
		link:     link,
		severity: severity,
		category: category,
	}
}

// NewOctopusCheckResultWithFindings creates a result that reports each problem separately. The summary is the
// heading, e.g. "The following values look like secrets", without a trailing colon.
func NewOctopusCheckResultWithFindings(summary string, findings []OctopusCheckFinding, code string, link string, severity int, category string) OctopusCheckResultImpl {
	return OctopusCheckResultImpl{
		summary:  summary,
		findings: findings,
		code:     code,
		link:     link,
		severity: severity,
		category: category,
	}
}

func (o OctopusCheckResultImpl) Description() string {
	if len(o.findings) == 0 {
		return o.summary
	}

	lines := make([]string, len(o.findings))
	for i, f := range o.findings {
		lines[i] = f.String()
	}

	return o.summary + ":\n" + strings.Join(lines, "\n")
}

func (o OctopusCheckResultImpl) Summary() string {
	return o.summary
}

func (o OctopusCheckResultImpl) Findings() []OctopusCheckFinding {
	return o.findings
}

func (o OctopusCheckResultImpl) Code() string {
	return o.code
}

func (o OctopusCheckResultImpl) Link() string {
	return o.link
}

func (o OctopusCheckResultImpl) Severity() int {
	return o.severity
}

func (o OctopusCheckResultImpl) Category() string {
	return o.category
}

// SortFindings orders findings by source description, then source ID, then type, then the first line they were found on, then value, so
// reports are stable and line numbers sort numerically.
func SortFindings(findings []OctopusCheckFinding) {
	firstLine := func(f OctopusCheckFinding) int {
		if len(f.Lines) == 0 {
			return 0
		}
		return f.Lines[0]
	}

	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.SourceDescription != b.SourceDescription {
			return a.SourceDescription < b.SourceDescription
		}
		if a.SourceID != b.SourceID {
			return a.SourceID < b.SourceID
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		if firstLine(a) != firstLine(b) {
			return firstLine(a) < firstLine(b)
		}
		if a.DestinationDescription != b.DestinationDescription {
			return a.DestinationDescription < b.DestinationDescription
		}
		return a.Value < b.Value
	})
}
