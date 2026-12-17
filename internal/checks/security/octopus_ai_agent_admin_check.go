package security

import (
	"context"
	"errors"
	"sort"
	"strings"

	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/client"
	"github.com/OctopusDeploy/go-octopusdeploy/v2/pkg/newclient"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/logging"
	"github.com/hayageek/threadsafe"
	"github.com/samber/lo"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
)

const OctoLintAiAgentAdministrators = "OctoLintAiAgentAdministrators"

const agentServiceAccountType = "Agent"

// administrativePermissions are the permissions that let a user change who can do what, or change the Octopus Server
// itself. An AI agent with any of them can give itself, or anyone else, more access.
var administrativePermissions = []string{
	"AdministerSystem",
	"ConfigureServer",
	"SpaceCreate",
	"SpaceEdit",
	"TeamCreate",
	"TeamEdit",
	"UserEdit",
	"UserInvite",
	"UserRoleEdit",
}

// isBuiltInAdministratorTeam reports whether a team is one of the built-in teams that administer the server or a space:
// Octopus Administrators, Octopus Managers, and each space's Space Managers.
func isBuiltInAdministratorTeam(teamID string) bool {
	return teamID == administratorsTeamID || teamID == "teams-managers" || strings.HasPrefix(teamID, "teams-spacemanagers-")
}

// OctopusAiAgentAdministratorsCheck reports AI agent service accounts that are members of teams with administrative
// access. Octopus treats AI agents as a separate kind of actor (see OctopusPrincipal.ResolveActorType in the Octopus
// Server source), which lets steps such as manual interventions block them. An agent with administrative access can
// remove those controls, change who has access, or change the server, so a prompt injection or a leaked token has
// full control.
type OctopusAiAgentAdministratorsCheck struct {
	client       *client.Client
	errorHandler checks.OctopusClientErrorHandler
	config       *config.OctolintConfig
}

func NewOctopusAiAgentAdministratorsCheck(client *client.Client, config *config.OctolintConfig, errorHandler checks.OctopusClientErrorHandler) OctopusAiAgentAdministratorsCheck {
	return OctopusAiAgentAdministratorsCheck{config: config, client: client, errorHandler: errorHandler}
}

func (o OctopusAiAgentAdministratorsCheck) Id() string {
	return OctoLintAiAgentAdministrators
}

func (o OctopusAiAgentAdministratorsCheck) Execute(concurrency int) (checks.OctopusCheckResult, error) {
	if o.client == nil {
		return nil, errors.New("octoclient is nil")
	}

	zap.L().Debug("Starting check " + o.Id())

	defer func() {
		zap.L().Debug("Ended check " + o.Id())
	}()

	baseURL := o.client.HttpSession().BaseURL.String()

	allUsers, err := newclient.Get[[]octopusUser](o.client.HttpSession(), baseURL+"/api/users/all")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	agents := map[string]octopusUser{}
	for _, u := range *allUsers {
		if u.IsService && u.IsActive && strings.EqualFold(u.ServiceAccountType, agentServiceAccountType) {
			agents[u.Id] = u
		}
	}

	if len(agents) == 0 {
		return checks.NewOctopusCheckResultImpl(
			"There are no active AI agent service accounts",
			o.Id(),
			"",
			checks.Ok,
			checks.Security), nil
	}

	allRoles, err := newclient.Get[[]userRole](o.client.HttpSession(), baseURL+"/api/userroles/all")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}
	roles := map[string]userRole{}
	for _, r := range *allRoles {
		roles[r.Id] = r
	}

	allSpaces, err := newclient.Get[[]octopusSpace](o.client.HttpSession(), baseURL+"/api/spaces/all")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}
	spaces := map[string]string{}
	for _, s := range *allSpaces {
		spaces[s.Id] = s.Name
	}

	// All teams, in every space, and the system teams
	allTeams, err := newclient.Get[[]octopusTeam](o.client.HttpSession(), baseURL+"/api/teams/all")
	if err != nil {
		return o.errorHandler.HandleError(o.Id(), checks.Security, err)
	}

	findings := threadsafe.NewSlice[checks.OctopusCheckFinding]()
	goroutineErrors := threadsafe.NewSlice[error]()

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(max(concurrency, 1))

	for _, team := range *allTeams {
		members := lo.Filter(team.MemberUserIds, func(id string, _ int) bool {
			_, isAgent := agents[id]
			return isAgent
		})
		if len(members) == 0 {
			continue
		}

		g.Go(func() error {
			assignments := []scopedUserRole{}
			if !isBuiltInAdministratorTeam(team.Id) {
				var err error
				assignments, err = getTeamScopedUserRoles(o.client, team.Id)
				if err != nil {
					logging.VerboseError("Failed to get the roles of team "+team.Name+" in check "+o.Id(), zap.Error(err))
					if !o.errorHandler.ShouldContinue(err) {
						goroutineErrors.Append(err)
					}
					return nil
				}
			}

			reason := administrativeAccess(team, assignments, roles, spaces)
			if reason == "" {
				return nil
			}

			for _, id := range members {
				findings.Append(aiAgentAdministratorFinding(agents[id], team, spaces, reason))
			}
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
			"The following AI agent service accounts are members of teams with administrative access, so an agent, or "+
				"anyone with its token, can change who has access, remove the controls that block AI agents, or change the "+
				"server. Give each agent a team with only the permissions it needs",
			allFindings,
			o.Id(),
			"",
			checks.High,
			checks.Security), nil
	}

	return checks.NewOctopusCheckResultImpl(
		"No AI agent service accounts have administrative access",
		o.Id(),
		"",
		checks.Ok,
		checks.Security), nil
}

// administrativeAccess describes why a team has administrative access, or returns an empty string if it doesn't.
func administrativeAccess(team octopusTeam, assignments []scopedUserRole, roles map[string]userRole, spaces map[string]string) string {
	if isBuiltInAdministratorTeam(team.Id) {
		return "The team is a built-in administrator team"
	}

	reasons := []string{}
	for _, assignment := range assignments {
		role, found := roles[assignment.UserRoleId]
		if !found {
			continue
		}

		granted := lo.Intersect(administrativePermissions, append(append([]string{}, role.GrantedSystemPermissions...), role.GrantedSpacePermissions...))
		if len(granted) == 0 {
			continue
		}
		sort.Strings(granted)

		reason := `The role "` + role.Name + `"`
		if assignment.SpaceId != "" {
			reason += ` in space "` + lo.CoalesceOrEmpty(spaces[assignment.SpaceId], assignment.SpaceId) + `"`
		}
		reasons = append(reasons, reason+" grants "+strings.Join(granted, ", "))
	}

	sort.Strings(reasons)
	return strings.Join(reasons, ". ")
}

// aiAgentAdministratorFinding describes an AI agent service account's membership of a team with administrative access.
func aiAgentAdministratorFinding(agent octopusUser, team octopusTeam, spaces map[string]string, reason string) checks.OctopusCheckFinding {
	teamDescription := `team "` + team.Name + `"`
	if team.SpaceId == "" {
		teamDescription = `system team "` + team.Name + `"`
	} else {
		teamDescription += ` in space "` + lo.CoalesceOrEmpty(spaces[team.SpaceId], team.SpaceId) + `"`
	}

	return checks.OctopusCheckFinding{
		SourceID:          agent.Id,
		SourceDescription: `AI agent service account "` + agent.Username + `"`,
		Type:              "ai-agent-administrator",
		Value:             team.Name,
		Details:           "Member of the " + teamDescription + ". " + reason,
	}
}
