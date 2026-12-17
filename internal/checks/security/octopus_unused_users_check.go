package security

import (
	"context"
	"errors"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/resources"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintUnusedUsers = "OctoLintUnusedUsers"

// maxTimeSinceUserActivity is how long a user can go without any recorded activity before it is reported.
const maxTimeSinceUserActivity = time.Hour * 24 * 90

// eventTimeFormat is the format of the from and to parameters of the events API.
const eventTimeFormat = "2006-01-02T15:04:05-0700"

// octopusUser is the subset of a user returned by /api/users/all that this check reads. The go client's User type
// doesn't include when the user was created.
type octopusUser struct {
	Id          string `json:"Id"`
	Username    string `json:"Username"`
	DisplayName string `json:"DisplayName"`
	IsActive    bool   `json:"IsActive"`
	IsService   bool   `json:"IsService"`
	// ServiceAccountType is "Agent" for AI agent service accounts, and "Standard" for other service accounts.
	ServiceAccountType string     `json:"ServiceAccountType"`
	Created            *time.Time `json:"Created"`
}

// userEvent is the subset of an audit event that this check reads.
type userEvent struct {
	Occurred time.Time `json:"Occurred"`
}

// OctopusUnusedUsersCheck reports active user accounts, including service accounts, that have no recorded activity
// in the last 90 days. Octopus doesn't record when a user last signed in on the user itself, but every sign in
// (the LoginSucceeded event) and every change a user makes is recorded in the audit log against the user, so a user
// with no audit events in that time has not been used. Unused accounts are credentials that nobody is watching, and
// should be disabled.
type OctopusUnusedUsersCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusUnusedUsersCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusUnusedUsersCheck {
	return OctopusUnusedUsersCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusUnusedUsersCheck) Id() string {
	return OctoLintUnusedUsers
}

func (o OctopusUnusedUsersCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	allUsers, err := newclient.Get[[]octopusUser](o.client.HttpSession(), o.client.HttpSession().BaseURL.String()+"/api/users/all")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	now := time.Now()
	since := now.Add(-maxTimeSinceUserActivity)

	candidates := []octopusUser{}
	for _, u := range *allUsers {
		if isUnusedUserCandidate(u, since) {
			candidates = append(candidates, u)
		}
	}

	// Check users in a stable order, so a limit always checks the same users
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Id < candidates[j].Id })
	if limit := o.config.MaxUnusedUsers; limit > 0 && len(candidates) > limit {
		candidates = candidates[:limit]
	}

	findings := threadsafe.NewSlice[checks.OctopusCheckFinding]()
	goroutineErrors := threadsafe.NewSlice[error]()

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	for _, u := range candidates {
		g.Go(func() error {
			recent, err := o.latestEvent(u.Id, &since)
			if err != nil {
				logging.VerboseError("Failed to get the audit events for user "+u.Username+" in check "+o.Id(), zap.Error(err))
				if !o.errorHandler.ShouldContinue(err) {
					goroutineErrors.Append(err)
				}
				return nil
			}

			if recent != nil {
				return nil
			}

			// The user has no recent activity, so find when it was last active to include in the report. If that
			// fails the user is still reported, without the date.
			last, err := o.latestEvent(u.Id, nil)
			if err != nil {
				logging.VerboseError("Failed to get the last audit event for user "+u.Username+" in check "+o.Id(), zap.Error(err))
			}

			findings.Append(unusedUserFinding(u, last))
			return nil
		})
	}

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
			"The following users have no recorded activity in the last 90 days. Disable accounts that are no longer needed",
			allFindings,
			o.Id(),
			"",
			checks.Error,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"All active users have been used in the last 90 days",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// latestEvent returns the most recent audit event recorded against a user, optionally only since a time, or nil if
// there is none. The events API is not space scoped: it returns the events from every space the API key can view.
func (o OctopusUnusedUsersCheck) latestEvent(userID string, since *time.Time) (*userEvent, error) {
	query := "/api/events?take=1&users=" + url.QueryEscape(userID)
	if since != nil {
		query += "&from=" + url.QueryEscape(since.Format(eventTimeFormat))
	}

	events, err := newclient.Get[resources.Resources[userEvent]](o.client.HttpSession(), o.client.HttpSession().BaseURL.String()+query)
	if err != nil {
		return nil, err
	}

	if len(events.Items) == 0 {
		return nil, nil
	}

	return &events.Items[0], nil
}

// isUnusedUserCandidate reports whether a user should be checked for recent activity. Disabled users are already
// unusable, users created since the start of the period haven't had the chance to be used, and the built-in guest
// user is managed by the guest login setting rather than as an account.
func isUnusedUserCandidate(u octopusUser, since time.Time) bool {
	if !u.IsActive || strings.EqualFold(u.Username, "guest") {
		return false
	}

	return u.Created == nil || u.Created.Before(since)
}

// unusedUserFinding returns the finding for a user with no recent activity. last is the user's most recent audit
// event, or nil if it has none.
func unusedUserFinding(u octopusUser, last *userEvent) checks.OctopusCheckFinding {
	description := u.Username
	if u.DisplayName != "" && u.DisplayName != u.Username {
		description += " (" + u.DisplayName + ")"
	}

	findingType := "unused-user"
	if u.IsService {
		findingType = "unused-service-account"
	}

	details := "No recorded activity"
	if last != nil {
		details = "Last activity on " + last.Occurred.UTC().Format("2006-01-02")
	}

	return checks.OctopusCheckFinding{
		SourceID:          u.Id,
		SourceDescription: description,
		Type:              findingType,
		Details:           details,
	}
}
